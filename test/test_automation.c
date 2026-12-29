#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "../src/automation.h"
#include "../src/filters.h"
#include "../src/log.h"
#include "../src/mqtt_client.h"
#include "mqtt_test_helpers.h"
#include "test.h"

int
request_serial_device_lock(const request_t *request,
                           unsigned int timeout_ms,
                           int *locked_fd,
                           char *failure_reason,
                           size_t failure_reason_size) {
    (void)request;
    (void)timeout_ms;
    if (locked_fd != NULL) {
        *locked_fd = -1;
    }
    if (failure_reason != NULL && failure_reason_size > 0) {
        failure_reason[0] = '\0';
    }
    return 0;
}

int
request_serial_device_locked_path(int locked_fd, char *path, size_t path_size) {
    (void)locked_fd;
    if (path == NULL || path_size < sizeof("/dev/null")) {
        return -1;
    }
    snprintf(path, path_size, "%s", "/dev/null");
    return 0;
}

void
request_serial_device_unlock(int locked_fd) {
    (void)locked_fd;
}

static char *
write_script_bytes(const char *source, size_t length) {
    char *path = strdup("/tmp/openmmg-automation-XXXXXX");
    if (path == NULL) {
        return NULL;
    }

    int fd = mkstemp(path);
    if (fd < 0) {
        free(path);
        return NULL;
    }

    FILE *file = fdopen(fd, "wb");
    if (file == NULL) {
        close(fd);
        unlink(path);
        free(path);
        return NULL;
    }

    if (length > 0 && fwrite(source, 1, length, file) != length) {
        fclose(file);
        unlink(path);
        free(path);
        return NULL;
    }
    fclose(file);
    return path;
}

static char *
write_script(const char *source) {
    return write_script_bytes(source, strlen(source));
}

static int
count_substrings(const char *text, const char *needle) {
    int count = 0;
    const char *cursor = text;
    while ((cursor = strstr(cursor, needle)) != NULL) {
        count++;
        cursor += strlen(needle);
    }
    return count;
}

static void
drain_pending_rounds(unsigned int rounds) {
    for (unsigned int round = 0; round < rounds; round++) {
        CU_ASSERT_EQUAL(automation_dispatch_pending(), 0);
    }
}

void
test_automation_callbacks(void) {
    set_logfile("/dev/null");
    char *path = write_script(
        "function on_mqtt_connected(event)\n"
        "  if event.name ~= 'mqtt_connected' then error('bad event') end\n"
        "  local first = gateway.now_ms()\n"
        "  local second = gateway.now_ms()\n"
        "  if type(first) ~= 'number' then error('bad clock type') end\n"
        "  if first <= 0 or second < first then error('bad clock value') end\n"
        "  gateway.log('connected')\n"
        "end\n"
        "function on_mqtt_disconnected(event)\n"
        "  if event.reason ~= 'test disconnect' then error('bad reason') end\n"
        "end\n");
    CU_ASSERT_PTR_NOT_NULL_FATAL(path);

    CU_ASSERT_EQUAL(automation_init(path), 0);
    CU_ASSERT_EQUAL(automation_emit_mqtt_connected(), 0);
    CU_ASSERT_EQUAL(automation_emit_mqtt_disconnected("test disconnect"), 0);
    automation_shutdown();

    unlink(path);
    free(path);
}

void
test_automation_instruction_limit(void) {
    set_logfile("/dev/null");
    char *path = write_script("function on_mqtt_connected(event)\n"
                              "  while true do end\n"
                              "end\n");
    CU_ASSERT_PTR_NOT_NULL_FATAL(path);

    CU_ASSERT_EQUAL(automation_init(path), 0);
    CU_ASSERT_NOT_EQUAL(automation_emit_mqtt_connected(), 0);
    automation_shutdown();

    unlink(path);
    free(path);
}

void
test_automation_memory_limit(void) {
    set_logfile("/dev/null");
    char *path =
        write_script("function on_mqtt_connected(event)\n"
                     "  local value = string.rep('x', 2 * 1024 * 1024)\n"
                     "end\n");
    CU_ASSERT_PTR_NOT_NULL_FATAL(path);

    CU_ASSERT_EQUAL(automation_init(path), 0);
    CU_ASSERT_NOT_EQUAL(automation_emit_mqtt_connected(), 0);
    automation_shutdown();

    unlink(path);
    free(path);
}

void
test_automation_string_gfind_and_rep_safety(void) {
    set_logfile("/dev/null");
    char *path = write_script(
        "function on_gateway_started(event)\n"
        "  if string.gfind ~= nil then error('gfind exposed') end\n"
        "  if string.rep('ab', 3) ~= 'ababab' then error('rep basic') end\n"
        "  local sep_result = string.rep('ab', 3, '-')\n"
        "  if sep_result ~= 'ab-ab-ab' and sep_result ~= 'ababab' then\n"
        "    error('rep sep')\n"
        "  end\n"
        "  if string.rep('x', 0) ~= '' then error('rep zero') end\n"
        "  if string.rep('', 2000000000) ~= '' then error('rep empty huge') "
        "end\n"
        "  if string.rep('', 3) ~= '' then error('rep empty default sep') end\n"
        "  if sep_result == 'ab-ab-ab' and string.rep('', 3, 'x') ~= 'xx' "
        "then\n"
        "    error('rep empty separator')\n"
        "  end\n"
        "  local ok = pcall(string.rep, 'x', 2000000000)\n"
        "  if ok then error('huge rep accepted') end\n"
        "  ok = pcall(string.rep, '', 2000000000, 'x')\n"
        "  if ok then error('huge empty separator accepted') end\n"
        "  ok = pcall(string.rep, 'x', 2 * 1024 * 1024)\n"
        "  if ok then error('over limit rep accepted') end\n"
        "  ok = pcall(string.rep, 'x', 2.5)\n"
        "  if ok then error('fractional rep accepted') end\n"
        "  ok = pcall(string.rep, 'x', '2')\n"
        "  if ok then error('string count accepted') end\n"
        "  if string.rep('z', 4) ~= 'zzzz' then error('rep after errors') end\n"
        "end\n");
    CU_ASSERT_PTR_NOT_NULL_FATAL(path);

    CU_ASSERT_EQUAL(automation_init(path), 0);
    CU_ASSERT_EQUAL(automation_emit_gateway_started(), 0);
    automation_shutdown();

    unlink(path);
    free(path);
}

void
test_automation_table_function_safety(void) {
    set_logfile("/dev/null");
    char *path = write_script(
        "function on_gateway_started(event)\n"
        "  local t = {1, 2, 3}\n"
        "  if table.concat(t, ',') ~= '1,2,3' then error('concat basic') end\n"
        "  if table.concat(t, '-', 2, 3) ~= '2-3' then error('concat range') "
        "end\n"
        "  if table.concat({}, ',') ~= '' then error('concat empty') end\n"
        "  local values = {1, 2}\n"
        "  table.insert(values, 3)\n"
        "  table.insert(values, 2, 9)\n"
        "  if table.concat(values, ',') ~= '1,9,2,3' then error('insert') "
        "end\n"
        "  if table.remove(values) ~= 3 then error('remove last') end\n"
        "  if table.remove(values, 2) ~= 9 then error('remove pos') end\n"
        "  if table.concat(values, ',') ~= '1,2' then error('remove result') "
        "end\n"
        "  local sorted = {3, 1, 2}\n"
        "  table.sort(sorted)\n"
        "  if table.concat(sorted, ',') ~= '1,2,3' then error('sort') end\n"
        "  table.sort(sorted, function(a, b) return a > b end)\n"
        "  if table.concat(sorted, ',') ~= '3,2,1' then error('sort cmp') "
        "end\n"
        "  local c_ok = pcall(table.sort, {2, 1}, string.len)\n"
        "  if c_ok then error('C comparator accepted') end\n"
        "  local c_mt = {__lt = rawget}\n"
        "  local c_objs = {setmetatable({}, c_mt), setmetatable({}, c_mt)}\n"
        "  c_ok = pcall(table.sort, c_objs)\n"
        "  if c_ok then error('C __lt metamethod accepted') end\n"
        "  local called = false\n"
        "  local mt = {\n"
        "    __len = function() called = true; return 1000000000 end,\n"
        "    __index = function() called = true; return 1 end,\n"
        "    __newindex = function() called = true end,\n"
        "  }\n"
        "  local guarded = setmetatable({1, 2, 3}, mt)\n"
        "  local ok = pcall(table.concat, guarded)\n"
        "  if ok or called then error('guarded concat') end\n"
        "  called = false; ok = pcall(table.insert, guarded, 4)\n"
        "  if ok or called then error('guarded insert') end\n"
        "  called = false; ok = pcall(table.remove, guarded)\n"
        "  if ok or called then error('guarded remove') end\n"
        "  called = false; ok = pcall(table.sort, guarded)\n"
        "  if ok or called then error('guarded sort') end\n"
        "  ok = pcall(table.concat, setmetatable({1}, {}))\n"
        "  if ok then error('generic metatable accepted') end\n"
        "  local large = {}\n"
        "  for i = 1, 4097 do large[i] = i end\n"
        "  ok = pcall(table.concat, large)\n"
        "  if ok then error('oversized concat') end\n"
        "  ok = pcall(table.insert, large, 4098)\n"
        "  if ok then error('oversized insert') end\n"
        "  ok = pcall(table.remove, large)\n"
        "  if ok then error('oversized remove') end\n"
        "  ok = pcall(table.sort, large)\n"
        "  if ok then error('oversized sort') end\n"
        "  local small = {1, 2}\n"
        "  ok = pcall(table.concat, small, ',', 1, 1000000000)\n"
        "  if ok then error('huge concat range') end\n"
        "  ok = pcall(table.insert, small, 1000000000, 3)\n"
        "  if ok then error('huge insert position') end\n"
        "  ok = pcall(table.remove, small, 1000000000)\n"
        "  if ok then error('huge remove position') end\n"
        "  ok = pcall(table.concat, {1, nil, 3}, ',', 1, 3)\n"
        "  if ok then error('hole concat') end\n"
        "  if table.concat(small, ',') ~= '1,2' then\n"
        "    error('small concat after rejects')\n"
        "  end\n"
        "end\n");
    CU_ASSERT_PTR_NOT_NULL_FATAL(path);

    CU_ASSERT_EQUAL(automation_init(path), 0);
    CU_ASSERT_EQUAL(automation_emit_gateway_started(), 0);
    automation_shutdown();

    unlink(path);
    free(path);
}

void
test_automation_collectgarbage_disabled_and_recovery(void) {
    set_logfile("/dev/null");
    char *path = write_script(
        "function on_gateway_started(event)\n"
        "  if collectgarbage ~= nil then error('collectgarbage exposed') end\n"
        "  local ok = pcall(function()\n"
        "    local list = {}\n"
        "    for i = 1, 10000 do\n"
        "      list[i] = string.rep('q', 1000) .. tostring(i)\n"
        "    end\n"
        "  end)\n"
        "  if ok then error('allocation pcall unexpectedly succeeded') end\n"
        "  local parts = {}\n"
        "  for i = 1, 100 do parts[i] = string.rep('a', 10) end\n"
        "  if string.len(table.concat(parts)) ~= 1000 then\n"
        "    error('allocation recovery failed')\n"
        "  end\n"
        "end\n"
        "function on_mqtt_connected(event)\n"
        "  local value = string.rep('x', 2 * 1024 * 1024)\n"
        "end\n"
        "function on_mqtt_disconnected(event)\n"
        "  local list = {}\n"
        "  for i = 1, 10000 do\n"
        "    list[i] = string.rep('y', 1000) .. tostring(i)\n"
        "  end\n"
        "end\n");
    CU_ASSERT_PTR_NOT_NULL_FATAL(path);

    CU_ASSERT_EQUAL(automation_init(path), 0);
    CU_ASSERT_EQUAL(automation_emit_gateway_started(), 0);
    CU_ASSERT_NOT_EQUAL(automation_emit_mqtt_connected(), 0);
    CU_ASSERT_NOT_EQUAL(automation_emit_mqtt_disconnected("test"), 0);
    CU_ASSERT_EQUAL(automation_emit_gateway_started(), 0);
    CU_ASSERT_NOT_EQUAL(automation_emit_mqtt_disconnected("test"), 0);
    CU_ASSERT_EQUAL(automation_emit_gateway_started(), 0);
    automation_shutdown();

    unlink(path);
    free(path);
}

void
test_automation_request_hooks(void) {
    set_logfile("/dev/null");
    char *path = write_script(
        "function on_before_read(request)\n"
        "  request.address = 7\n"
        "  request.count = 2\n"
        "end\n"
        "function on_before_read_registers(request)\n"
        "  if request.function_code ~= 3 then error('wrong request') end\n"
        "end\n"
        "function on_after_read_registers(response)\n"
        "  response.values[1] = 99\n"
        "end\n"
        "function on_before_write(request)\n"
        "  return false, 'writes are disabled'\n"
        "end\n");
    CU_ASSERT_PTR_NOT_NULL_FATAL(path);

    request_t request;
    config_t config;
    memset(&request, 0, sizeof(request));
    memset(&config, 0, sizeof(config));
    request.function = 3;
    request.register_addr = 1;
    request.register_count = 1;

    CU_ASSERT_EQUAL(automation_init(path), 0);
    char reason[64] = {0};
    CU_ASSERT_EQUAL(
        automation_intercept_request(&config, &request, reason, sizeof(reason)),
        0);
    CU_ASSERT_EQUAL(request.register_addr, 6);
    CU_ASSERT_EQUAL(request.register_count, 2);
    request.data[0] = 12;
    CU_ASSERT_EQUAL(automation_transform_response(&request), 0);
    CU_ASSERT_EQUAL(request.data[0], 99);

    request.function = 16;
    CU_ASSERT_EQUAL(
        automation_intercept_request(&config, &request, reason, sizeof(reason)),
        1);
    CU_ASSERT_STRING_EQUAL(reason, "writes are disabled");
    automation_shutdown();
    unlink(path);
    free(path);
}

void
test_automation_submit_write_to(void) {
    set_logfile("/dev/null");
    mqtt_test_reset();

    config_t config;
    serial_gateway_t gateway;
    mqtt_test_setup_serial_config(&config, &gateway);
    config.timeout = 5;
    mqtt_test_add_serial_filter(&config, "ttyusb0", 7, 16, 0, 15);

    char *path = write_script(
        "function on_request_accepted(event)\n"
        "  local target = event.target\n"
        "  local ok, err = gateway.submit_write_to(target, 10, { 70000 })\n"
        "  if ok or not err then error('invalid value submitted') end\n"
        "  ok, err = gateway.submit_write_to(target, 20, { 1 })\n"
        "  if ok or not err then error('blocked write submitted') end\n"
        "  ok, err = gateway.submit_write_to(target, 10, { 123, 456 })\n"
        "  if not ok then error('submit failed: ' .. tostring(err)) end\n"
        "end\n");
    CU_ASSERT_PTR_NOT_NULL_FATAL(path);
    CU_ASSERT_EQUAL(automation_init(path), 0);
    automation_set_config(&config);

    request_t request;
    memset(&request, 0, sizeof(request));
    request.format = 1;
    request.slave_id = 7;
    request.function = 16;
    request.timeout = 5;
    strncpy(request.serial_id, "ttyusb0", sizeof(request.serial_id) - 1);

    CU_ASSERT_EQUAL(automation_emit_request_accepted(&request), 0);
    CU_ASSERT_EQUAL(mqtt_test_submit_count(), 1);

    request_t *submitted = mqtt_test_take_submitted_request();
    CU_ASSERT_PTR_NOT_NULL_FATAL(submitted);
    CU_ASSERT_TRUE(submitted->internal);
    CU_ASSERT_PTR_NULL(submitted->mosq);
    CU_ASSERT_EQUAL(submitted->format, 1);
    CU_ASSERT_EQUAL(submitted->slave_id, 7);
    CU_ASSERT_EQUAL(submitted->function, 16);
    CU_ASSERT_EQUAL(submitted->register_addr, 9);
    CU_ASSERT_EQUAL(submitted->register_count, 2);
    CU_ASSERT_EQUAL(submitted->data[0], 123);
    CU_ASSERT_EQUAL(submitted->data[1], 456);
    CU_ASSERT_EQUAL(submitted->timeout, 5);
    CU_ASSERT_EQUAL(submitted->response_topic[0], '\0');
    free(submitted);

    automation_shutdown();
    filter_free(&config.head);
    unlink(path);
    free(path);
}

void
test_automation_result_queue_growth(void) {
    mqtt_test_silence_logs();
    mqtt_test_reset();
    CU_ASSERT_EQUAL(automation_init(NULL), 0);

    request_t request;
    memset(&request, 0, sizeof(request));
    request.function = 6;
    strncpy(
        request.response_topic, "response", sizeof(request.response_topic) - 1);

    automation_queue_modbus_result(NULL, 1, NULL);
    for (unsigned int i = 0; i < 1100; i++) {
        request.cookie = i;
        automation_queue_modbus_result(&request, 1, NULL);
    }
    CU_ASSERT_EQUAL(mqtt_test_publish_count(), 76);
    drain_pending_rounds(20);
    CU_ASSERT_EQUAL(mqtt_test_publish_count(), 1100);
    CU_ASSERT_STRING_EQUAL(mqtt_test_last_payload(), "1023 OK");
    automation_shutdown();
}

void
test_automation_rejects_invalid_edits_and_reinitializes(void) {
    mqtt_test_silence_logs();
    char *path = write_script(
        "function on_before_request(request)\n"
        "  if request.cookie == 1 then request.count = 1.5 end\n"
        "  if request.cookie == 2 then request.values[1] = '7' end\n"
        "  if request.cookie == 3 then request.count = 2 end\n"
        "  if request.cookie == 5 then gateway.write_registers(1, {1.5}) end\n"
        "  if request.cookie == 6 then gateway.write_registers(1, {'7'}) end\n"
        "end\n"
        "function on_after_read(response) response.values[1] = 88 end\n"
        "function on_after_read_registers(response) response.values[1] = 'bad' "
        "end\n"
        "function on_mqtt_connected(event) error('still enabled') end\n");
    CU_ASSERT_PTR_NOT_NULL_FATAL(path);
    CU_ASSERT_EQUAL(automation_init(path), 0);

    config_t config;
    request_t request;
    char reason[64] = {0};
    memset(&config, 0, sizeof(config));
    memset(&request, 0, sizeof(request));
    request.function = 3;
    request.register_addr = 1;
    request.register_count = 1;

    request.cookie = 1;
    CU_ASSERT_NOT_EQUAL(
        automation_intercept_request(&config, &request, reason, sizeof(reason)),
        0);

    request.cookie = 4;
    request.function = 3;
    request.register_count = 1;
    request.data[0] = 12;
    CU_ASSERT_NOT_EQUAL(automation_transform_response(&request), 0);
    CU_ASSERT_EQUAL(request.data[0], 12);
    request.cookie = 2;
    request.register_count = 1;
    CU_ASSERT_NOT_EQUAL(
        automation_intercept_request(&config, &request, reason, sizeof(reason)),
        0);
    request.cookie = 3;
    request.function = 16;
    request.register_count = 1;
    request.data[0] = 9;
    CU_ASSERT_NOT_EQUAL(
        automation_intercept_request(&config, &request, reason, sizeof(reason)),
        0);

    request.cookie = 5;
    request.function = 3;
    request.register_count = 1;
    CU_ASSERT_NOT_EQUAL(
        automation_intercept_request(&config, &request, reason, sizeof(reason)),
        0);
    request.cookie = 6;
    CU_ASSERT_NOT_EQUAL(
        automation_intercept_request(&config, &request, reason, sizeof(reason)),
        0);

    request.cookie = 7;
    request.function = 1;
    request.register_count = 1;
    request.data[0] = 1;
    CU_ASSERT_NOT_EQUAL(automation_transform_response(&request), 0);
    CU_ASSERT_EQUAL(request.data[0], 1);

    mqtt_test_reset();
    request.cookie = 8;
    request.function = 3;
    request.register_count = 1;
    request.data[0] = 12;
    strncpy(
        request.response_topic, "response", sizeof(request.response_topic) - 1);
    automation_queue_modbus_result(&request, 1, NULL);
    CU_ASSERT_NOT_EQUAL(automation_dispatch_pending(), 0);
    CU_ASSERT_EQUAL(mqtt_test_publish_count(), 1);
    CU_ASSERT_STRING_EQUAL(mqtt_test_last_payload(),
                           "8 ERROR: response automation failed");

    CU_ASSERT_EQUAL(automation_init(NULL), 0);
    CU_ASSERT_EQUAL(automation_emit_mqtt_connected(), 0);
    automation_shutdown();
    unlink(path);
    free(path);
}

void
test_automation_pcall_budget_bypass(void) {
    set_logfile("/dev/null");
    char *path = write_script(
        "function on_mqtt_connected(event)\n"
        "  while true do\n"
        "    pcall(function() while true do end end)\n"
        "  end\n"
        "end\n"
        "function on_mqtt_disconnected(event)\n"
        "  while true do\n"
        "    xpcall(function() while true do end end, function(err) return err "
        "end)\n"
        "  end\n"
        "end\n"
        "function on_gateway_started(event)\n"
        "  local ok, a, b = pcall(function() return 11, 22 end)\n"
        "  if not ok or a ~= 11 or b ~= 22 then error('pcall success path "
        "broken') end\n"
        "  local ok2, err = pcall(function() error('caught') end)\n"
        "  if ok2 or string.sub(tostring(err), -6) ~= 'caught' then\n"
        "    error('pcall error path broken')\n"
        "  end\n"
        "  local ok3, err3 = xpcall(function() error('xp') end,\n"
        "    function(e) return 'H:' .. tostring(e) end)\n"
        "  if ok3 or string.sub(tostring(err3), 1, 2) ~= 'H:' then\n"
        "    error('xpcall path broken')\n"
        "  end\n"
        "end\n");
    CU_ASSERT_PTR_NOT_NULL_FATAL(path);

    CU_ASSERT_EQUAL(automation_init(path), 0);
    CU_ASSERT_EQUAL(automation_emit_gateway_started(), 0);
    CU_ASSERT_NOT_EQUAL(automation_emit_mqtt_connected(), 0);
    CU_ASSERT_NOT_EQUAL(automation_emit_mqtt_disconnected("test"), 0);
    CU_ASSERT_EQUAL(automation_emit_gateway_started(), 0);
    automation_shutdown();

    unlink(path);
    free(path);
}

void
test_automation_sandbox_restrictions(void) {
    set_logfile("/dev/null");
    char *path = write_script(
        "function on_gateway_started(event)\n"
        "  if type(event.timestamp_ms) ~= 'number' or event.timestamp_ms <= 0 "
        "then\n"
        "    error('bad event timestamp')\n"
        "  end\n"
        "  if load ~= nil or loadstring ~= nil then error('dynamic loader "
        "exposed') end\n"
        "  if loadfile ~= nil or dofile ~= nil then error('file loader "
        "exposed') end\n"
        "  if io ~= nil or os ~= nil or package ~= nil or debug ~= nil then\n"
        "    error('forbidden library exposed')\n"
        "  end\n"
        "  if coroutine ~= nil or getfenv ~= nil or setfenv ~= nil or\n"
        "     newproxy ~= nil or gcinfo ~= nil or module ~= nil or\n"
        "     collectgarbage ~= nil then\n"
        "    error('legacy sandbox global exposed')\n"
        "  end\n"
        "  if print ~= nil or warn ~= nil then\n"
        "    error('direct output global exposed')\n"
        "  end\n"
        "  if pcall(tostring, {}) then error('tostring on table accepted') "
        "end\n"
        "  if string.dump ~= nil then error('string.dump exposed') end\n"
        "  if string.find ~= nil or string.match ~= nil or\n"
        "     string.gmatch ~= nil or string.gsub ~= nil or\n"
        "     string.gfind ~= nil then\n"
        "    error('string pattern function exposed')\n"
        "  end\n"
        "  if string.pack ~= nil or string.packsize ~= nil or\n"
        "     string.unpack ~= nil then\n"
        "    error('string binary packing exposed')\n"
        "  end\n"
        "  if table.move ~= nil or table.foreach ~= nil or\n"
        "     table.foreachi ~= nil or table.maxn ~= nil or\n"
        "     table.getn ~= nil or table.setn ~= nil or\n"
        "     table.pack ~= nil or table.unpack ~= nil or\n"
        "     unpack ~= nil then\n"
        "    error('table bulk helper exposed')\n"
        "  end\n"
        "  if type(string.rep) ~= 'function' or type(string.sub) ~= 'function' "
        "or\n"
        "     type(string.format) ~= 'function' or\n"
        "     type(string.byte) ~= 'function' or\n"
        "     type(string.char) ~= 'function' or\n"
        "     type(string.len) ~= 'function' or\n"
        "     type(string.lower) ~= 'function' or\n"
        "     type(string.upper) ~= 'function' or\n"
        "     type(string.reverse) ~= 'function' then\n"
        "    error('safe string function missing')\n"
        "  end\n"
        "  if type(table.concat) ~= 'function' or\n"
        "     type(table.insert) ~= 'function' or\n"
        "     type(table.remove) ~= 'function' or\n"
        "     type(table.sort) ~= 'function' then\n"
        "    error('safe table function missing')\n"
        "  end\n"
        "end\n");
    CU_ASSERT_PTR_NOT_NULL_FATAL(path);

    CU_ASSERT_EQUAL(automation_init(path), 0);
    CU_ASSERT_EQUAL(automation_emit_gateway_started(), 0);
    automation_shutdown();

    unlink(path);
    free(path);
}

void
test_automation_hardened_lua_access(void) {
    mqtt_test_silence_logs();
    char *path = write_script(
        "local mt = {\n"
        "  __index = function() error('index metamethod called') end,\n"
        "  __newindex = function() error('newindex metamethod called') end,\n"
        "  __len = function() error('len metamethod called') end,\n"
        "}\n"
        "function on_gateway_started(event)\n"
        "  setmetatable(_G, mt)\n"
        "end\n"
        "function on_gateway_stopping(event) error(12345) end\n"
        "function on_mqtt_connected(event) error(setmetatable({}, mt)) end\n"
        "function on_before_request(request)\n"
        "  setmetatable(request, mt)\n"
        "end\n");
    CU_ASSERT_PTR_NOT_NULL_FATAL(path);

    CU_ASSERT_EQUAL(automation_init(path), 0);
    CU_ASSERT_EQUAL(automation_emit_gateway_started(), 0);
    CU_ASSERT_NOT_EQUAL(automation_emit_gateway_stopping(), 0);
    CU_ASSERT_NOT_EQUAL(automation_emit_mqtt_connected(), 0);
    CU_ASSERT_EQUAL(automation_emit_mqtt_disconnected("test"), 0);

    config_t config;
    request_t request;
    char reason[64] = {0};
    memset(&config, 0, sizeof(config));
    memset(&request, 0, sizeof(request));
    request.function = 3;
    request.register_addr = 1;
    request.register_count = 1;
    CU_ASSERT_EQUAL(
        automation_intercept_request(&config, &request, reason, sizeof(reason)),
        0);

    automation_shutdown();
    unlink(path);
    free(path);
}

void
test_automation_request_fields_and_cookie_text(void) {
    set_logfile("/dev/null");
    char *path = write_script(
        "function on_before_request(request)\n"
        "  if request.cookie_text ~= '18446744073709551615' then\n"
        "    error('bad cookie_text')\n"
        "  end\n"
        "  if request.cookie == nil then error('missing cookie') end\n"
        "  if request.flags ~= 192 then error('bad flags') end\n"
        "  if request.format ~= 0 then error('bad format') end\n"
        "  if request.ip_type ~= 1 then error('bad ip_type') end\n"
        "  if request.ip ~= '2001:db8::1' then error('bad ip') end\n"
        "  if request.port ~= '1502' then error('bad port') end\n"
        "  if request.slave_id ~= 9 then error('bad slave') end\n"
        "  if request.function_code ~= 3 then error('bad function') end\n"
        "  if request.address ~= 10 or request.count ~= 1 then\n"
        "    error('bad address or count')\n"
        "  end\n"
        "end\n"
        "function on_request_accepted(event)\n"
        "  if event.cookie_text ~= '18446744073709551615' then\n"
        "    error('bad event cookie_text')\n"
        "  end\n"
        "  if event.flags ~= 192 then error('bad event flags') end\n"
        "  if event.ip_type ~= 1 or event.ip ~= '2001:db8::1' or\n"
        "     event.port ~= '1502' then error('bad event endpoint') end\n"
        "  if not event.target or event.target.id ~= 1 then\n"
        "    error('bad event target')\n"
        "  end\n"
        "end\n");
    CU_ASSERT_PTR_NOT_NULL_FATAL(path);

    config_t config;
    request_t request;
    char reason[64] = {0};
    memset(&config, 0, sizeof(config));
    memset(&request, 0, sizeof(request));
    request.cookie = UINT64_MAX;
    request.flags = REQUEST_FLAG_VERIFY | REQUEST_FLAG_VERBOSE;
    request.format = 0;
    request.ip_type = IP_TYPE_IPV6;
    strncpy(request.ip, "2001:db8::1", sizeof(request.ip) - 1);
    strncpy(request.port, "1502", sizeof(request.port) - 1);
    request.slave_id = 9;
    request.function = 3;
    request.register_addr = 9;
    request.register_count = 1;

    CU_ASSERT_EQUAL(automation_init(path), 0);
    CU_ASSERT_EQUAL(
        automation_intercept_request(&config, &request, reason, sizeof(reason)),
        0);
    CU_ASSERT_EQUAL(automation_emit_request_accepted(&request), 0);
    automation_shutdown();

    unlink(path);
    free(path);
}

void
test_automation_internal_write_event(void) {
    mqtt_test_silence_logs();
    mqtt_test_reset();
    char *path = write_script(
        "function on_internal_write(event)\n"
        "  if event.function_code ~= 16 or event.register_address ~= 5\n"
        "     or event.register_count ~= 1 then\n"
        "    error('bad internal write fields')\n"
        "  end\n"
        "  if not event.target or type(event.target.id) ~= 'number' then\n"
        "    error('missing internal write target')\n"
        "  end\n"
        "  if event.name == 'internal_write_succeeded' then\n"
        "    if event.reason ~= nil then error('unexpected failure reason') "
        "end\n"
        "  elseif event.name == 'internal_write_failed' then\n"
        "    if event.reason ~= 'boom' then error('bad failure reason') end\n"
        "  else\n"
        "    error('bad internal write event')\n"
        "  end\n"
        "end\n"
        "function on_modbus_succeeded(event)\n"
        "  error('internal write triggered external success callback')\n"
        "end\n"
        "function on_modbus_failed(event)\n"
        "  error('internal write triggered external failure callback')\n"
        "end\n");
    CU_ASSERT_PTR_NOT_NULL_FATAL(path);
    CU_ASSERT_EQUAL(automation_init(path), 0);

    request_t request;
    memset(&request, 0, sizeof(request));
    request.internal = true;
    request.format = 1;
    request.slave_id = 1;
    request.function = 16;
    request.register_addr = 4;
    request.register_count = 1;
    request.data[0] = 7;
    strncpy(request.serial_id, "ttyusb0", sizeof(request.serial_id) - 1);

    automation_queue_modbus_result(&request, 1, NULL);
    CU_ASSERT_EQUAL(automation_dispatch_pending(), 0);
    automation_queue_modbus_result(&request, 0, "boom");
    CU_ASSERT_EQUAL(automation_dispatch_pending(), 0);
    CU_ASSERT_EQUAL(mqtt_test_publish_count(), 0);

    automation_shutdown();
    unlink(path);
    free(path);
}

void
test_automation_rejected_event_and_after_hook_context(void) {
    mqtt_test_silence_logs();
    char *path = write_script(
        "function on_request_rejected(event)\n"
        "  if event.cookie_text ~= '9007199254740993' then\n"
        "    error('bad rejected cookie_text')\n"
        "  end\n"
        "  if event.cookie == nil then error('missing rejected cookie') end\n"
        "  if event.error ~= 7 then error('bad rejected error') end\n"
        "  if event.target ~= nil then error('synthetic target exposed') end\n"
        "end\n"
        "function on_request_accepted(event)\n"
        "  if not event.target or event.target.id ~= 1 then\n"
        "    error('rejected event polluted target cache')\n"
        "  end\n"
        "end\n"
        "function on_after_read_registers(response)\n"
        "  local ok, err = gateway.write_registers(10, { 1 })\n"
        "  if ok then error('unexpected synchronous write success') end\n"
        "  if err ~= 'auxiliary write was blocked or could not connect' then\n"
        "    error('bad write error: ' .. tostring(err))\n"
        "  end\n"
        "  local values, read_err = gateway.read_registers(10, 1)\n"
        "  if values ~= nil then error('unexpected synchronous read success') "
        "end\n"
        "  if read_err ~= 'auxiliary read was blocked or could not connect' "
        "then\n"
        "    error('bad read error: ' .. tostring(read_err))\n"
        "  end\n"
        "  response.values[1] = 42\n"
        "end\n");
    CU_ASSERT_PTR_NOT_NULL_FATAL(path);
    CU_ASSERT_EQUAL(automation_init(path), 0);

    CU_ASSERT_EQUAL(
        automation_emit_request_rejected(UINT64_C(9007199254740993), 7), 0);

    request_t request;
    memset(&request, 0, sizeof(request));
    request.cookie = 123;
    request.format = 0;
    request.function = 3;
    request.register_count = 1;
    request.data[0] = 5;
    CU_ASSERT_EQUAL(automation_emit_request_accepted(&request), 0);
    CU_ASSERT_EQUAL(automation_transform_response(&request), 0);
    CU_ASSERT_EQUAL(request.data[0], 42);
    automation_shutdown();

    unlink(path);
    free(path);
}

void
test_automation_xpcall_handler_budget(void) {
    set_logfile("/dev/null");
    char *path = write_script(
        "function on_gateway_started(event)\n"
        "  local ok, a, b = xpcall(function() return 10, 20 end,\n"
        "    function(e) return e end)\n"
        "  if not ok or a ~= 10 or b ~= 20 then\n"
        "    error('xpcall success path broken')\n"
        "  end\n"
        "  local ok2, res = xpcall(function() error('xp') end,\n"
        "    function(e) return 'H:' .. tostring(e) end)\n"
        "  if ok2 or string.sub(tostring(res), 1, 2) ~= 'H:' then\n"
        "    error('xpcall error path broken')\n"
        "  end\n"
        "  local ok3, inner_ok, inner_res = pcall(function()\n"
        "    local x, y = xpcall(function() error('inner') end,\n"
        "      function(e) return 'I' end)\n"
        "    if x then error('inner xpcall unexpected success') end\n"
        "    return y\n"
        "  end)\n"
        "  if not ok3 or inner_ok ~= 'I' then\n"
        "    error('nested xpcall broken')\n"
        "  end\n"
        "  local ok4, p1, p2 = pcall(function() return 3, 4 end)\n"
        "  if not ok4 or p1 ~= 3 or p2 ~= 4 then\n"
        "    error('pcall results broken')\n"
        "  end\n"
        "end\n"
        "function on_mqtt_connected(event)\n"
        "  xpcall(function() error('trigger') end,\n"
        "    function(e) while true do end end)\n"
        "end\n"
        "function on_mqtt_disconnected(event)\n"
        "  pcall(function()\n"
        "    xpcall(function() error('trigger') end, function(e)\n"
        "      pcall(function() while true do end end)\n"
        "      return 'unreachable'\n"
        "    end)\n"
        "  end)\n"
        "end\n"
        "function on_gateway_stopping(event)\n"
        "  xpcall(function() error('trigger') end, function(e)\n"
        "    xpcall(function() while true do end end,\n"
        "      function(e2) return e2 end)\n"
        "  end)\n"
        "end\n");
    CU_ASSERT_PTR_NOT_NULL_FATAL(path);

    CU_ASSERT_EQUAL(automation_init(path), 0);
    CU_ASSERT_EQUAL(automation_emit_gateway_started(), 0);
    CU_ASSERT_NOT_EQUAL(automation_emit_mqtt_connected(), 0);
    CU_ASSERT_NOT_EQUAL(automation_emit_mqtt_disconnected("test"), 0);
    CU_ASSERT_NOT_EQUAL(automation_emit_gateway_stopping(), 0);
    CU_ASSERT_EQUAL(automation_emit_gateway_started(), 0);
    automation_shutdown();

    unlink(path);
    free(path);
}

void
test_automation_sandbox_disabled_globals(void) {
    set_logfile("/dev/null");
    char *path = write_script(
        "function on_gateway_started(event)\n"
        "  local names = {'coroutine', 'getfenv', 'setfenv', 'newproxy',\n"
        "                 'gcinfo', 'module', 'print', 'warn',\n"
        "                 'collectgarbage'}\n"
        "  for _, name in ipairs(names) do\n"
        "    if _G[name] ~= nil then\n"
        "      error('forbidden global exposed: ' .. name)\n"
        "    end\n"
        "  end\n"
        "  if type(pcall) ~= 'function' or type(xpcall) ~= 'function' then\n"
        "    error('protected call helpers missing')\n"
        "  end\n"
        "  local mt = {__index = function() return 7 end}\n"
        "  local t = setmetatable({}, mt)\n"
        "  if t.missing ~= 7 then error('normal metatable broken') end\n"
        "  if pcall(setmetatable, {}, {__gc = function() end}) then\n"
        "    error('__gc metatable accepted')\n"
        "  end\n"
        "end\n");
    CU_ASSERT_PTR_NOT_NULL_FATAL(path);

    CU_ASSERT_EQUAL(automation_init(path), 0);
    CU_ASSERT_EQUAL(automation_emit_gateway_started(), 0);
    automation_shutdown();

    unlink(path);
    free(path);
}

static int
wait_for_child_bounded(pid_t pid, unsigned int timeout_ms) {
    unsigned int waited_ms = 0;
    while (waited_ms < timeout_ms) {
        int status = 0;
        pid_t result = waitpid(pid, &status, WNOHANG);
        if (result == pid) {
            if (!WIFEXITED(status)) {
                return -1;
            }
            return WEXITSTATUS(status);
        }
        if (result < 0) {
            return -1;
        }
        struct timespec delay = {0, 10 * 1000 * 1000};
        nanosleep(&delay, NULL);
        waited_ms += 10;
    }
    kill(pid, SIGKILL);
    waitpid(pid, NULL, 0);
    return -1;
}

void
test_automation_shutdown_finalizer_bounded(void) {
    mqtt_test_silence_logs();
    char *path = write_script(
        "local mt = {}\n"
        "local t = setmetatable({}, mt)\n"
        "mt.__gc = function() while true do end end\n"
        "t = nil\n"
        "function on_gateway_started(event)\n"
        "  local ok = pcall(function()\n"
        "    setmetatable({}, {__gc = function() while true do end end})\n"
        "  end)\n"
        "  if ok then error('__gc finalizer accepted') end\n"
        "  if newproxy ~= nil then error('newproxy exposed') end\n"
        "end\n");
    CU_ASSERT_PTR_NOT_NULL_FATAL(path);

    automation_shutdown();
    pid_t pid = fork();
    CU_ASSERT_TRUE_FATAL(pid >= 0);
    if (pid == 0) {
        set_logfile("/dev/null");
        int status = 0;
        if (automation_init(path) != 0) {
            status = 2;
        } else if (automation_emit_gateway_started() != 0) {
            automation_shutdown();
            status = 3;
        } else {
            automation_shutdown();
        }
        close_logfile();
        unlink(path);
        free(path);
        _exit(status);
    }

    CU_ASSERT_EQUAL(wait_for_child_bounded(pid, 3000), 0);
    unlink(path);
    free(path);
}

void
test_automation_internal_queue_full(void) {
    mqtt_test_silence_logs();
    mqtt_test_reset();
    char *path = write_script(
        "internal_count = 0\n"
        "function on_internal_write(event)\n"
        "  internal_count = internal_count + 1\n"
        "end\n"
        "function on_gateway_started(event)\n"
        "  if internal_count ~= 1024 then\n"
        "    error('unexpected internal count: ' .. tostring(internal_count))\n"
        "  end\n"
        "end\n");
    CU_ASSERT_PTR_NOT_NULL_FATAL(path);
    CU_ASSERT_EQUAL(automation_init(path), 0);

    request_t request;
    memset(&request, 0, sizeof(request));
    request.internal = true;
    request.format = 1;
    request.slave_id = 1;
    request.function = 16;
    request.register_addr = 4;
    request.register_count = 1;
    request.data[0] = 7;
    strncpy(request.serial_id, "ttyusb0", sizeof(request.serial_id) - 1);

    for (unsigned int i = 0; i < 1100; i++) {
        request.cookie = i;
        automation_queue_modbus_result(&request, 1, NULL);
    }
    drain_pending_rounds(20);
    CU_ASSERT_EQUAL(automation_emit_gateway_started(), 0);
    automation_shutdown();

    unlink(path);
    free(path);
}

void
test_automation_internal_queue_isolated(void) {
    mqtt_test_silence_logs();
    mqtt_test_reset();
    char *path = write_script(
        "internal_count = 0\n"
        "function on_internal_write(event)\n"
        "  internal_count = internal_count + 1\n"
        "end\n"
        "function on_gateway_started(event)\n"
        "  if internal_count ~= 1 then\n"
        "    error('internal event starved: ' .. tostring(internal_count))\n"
        "  end\n"
        "end\n");
    CU_ASSERT_PTR_NOT_NULL_FATAL(path);
    CU_ASSERT_EQUAL(automation_init(path), 0);

    request_t external;
    memset(&external, 0, sizeof(external));
    external.function = 6;
    strncpy(external.response_topic,
            "response",
            sizeof(external.response_topic) - 1);
    for (unsigned int i = 0; i < 1030; i++) {
        external.cookie = i;
        automation_queue_modbus_result(&external, 1, NULL);
    }
    CU_ASSERT_EQUAL(mqtt_test_publish_count(), 6);

    request_t internal;
    memset(&internal, 0, sizeof(internal));
    internal.internal = true;
    internal.format = 1;
    internal.slave_id = 1;
    internal.function = 16;
    internal.register_addr = 4;
    internal.register_count = 1;
    internal.data[0] = 7;
    strncpy(internal.serial_id, "ttyusb0", sizeof(internal.serial_id) - 1);
    automation_queue_modbus_result(&internal, 1, NULL);

    drain_pending_rounds(20);
    CU_ASSERT_EQUAL(mqtt_test_publish_count(), 1030);
    CU_ASSERT_EQUAL(automation_emit_gateway_started(), 0);
    automation_shutdown();

    unlink(path);
    free(path);
}

void
test_automation_after_hook_failure_event(void) {
    mqtt_test_silence_logs();
    mqtt_test_reset();
    char *path = write_script(
        "succeeded_called = false\n"
        "failed_reason = nil\n"
        "function on_after_read_registers(response)\n"
        "  response.values[1] = 'bad'\n"
        "end\n"
        "function on_modbus_succeeded(event)\n"
        "  succeeded_called = true\n"
        "end\n"
        "function on_modbus_failed(event)\n"
        "  failed_reason = event.reason\n"
        "end\n"
        "function on_gateway_started(event)\n"
        "  if succeeded_called then\n"
        "    error('modbus_succeeded emitted after transform failure')\n"
        "  end\n"
        "  if failed_reason ~= 'response automation failed' then\n"
        "    error('bad failure reason: ' .. tostring(failed_reason))\n"
        "  end\n"
        "end\n");
    CU_ASSERT_PTR_NOT_NULL_FATAL(path);
    CU_ASSERT_EQUAL(automation_init(path), 0);

    request_t request;
    memset(&request, 0, sizeof(request));
    request.cookie = 55;
    request.function = 3;
    request.register_count = 1;
    request.data[0] = 12;
    strncpy(
        request.response_topic, "response", sizeof(request.response_topic) - 1);

    automation_queue_modbus_result(&request, 1, NULL);
    CU_ASSERT_NOT_EQUAL(automation_dispatch_pending(), 0);
    CU_ASSERT_EQUAL(mqtt_test_publish_count(), 1);
    CU_ASSERT_STRING_EQUAL(mqtt_test_last_payload(),
                           "55 ERROR: response automation failed");
    CU_ASSERT_EQUAL(automation_emit_gateway_started(), 0);
    automation_shutdown();

    unlink(path);
    free(path);
}

void
test_automation_integer_coercion(void) {
    mqtt_test_silence_logs();
    mqtt_test_reset();
    char *path = write_script(
        "function on_before_request(request)\n"
        "  if request.cookie == 1 then\n"
        "    request.address = 2.0\n"
        "    request.count = 2.0\n"
        "    request.values[1] = 7.0\n"
        "  elseif request.cookie == 2 then\n"
        "    request.count = 2.5\n"
        "  elseif request.cookie == 3 then\n"
        "    request.values[1] = '7'\n"
        "  elseif request.cookie == 4 then\n"
        "    request.count = 126.0\n"
        "  end\n"
        "end\n"
        "function on_request_accepted(event)\n"
        "  local target = event.target\n"
        "  local ok, err = gateway.submit_write_to(target, 10.0, {1.0})\n"
        "  if not ok then\n"
        "    error('integral float submit failed: ' .. tostring(err))\n"
        "  end\n"
        "  ok, err = gateway.submit_write_to(target, 10.5, {1.0})\n"
        "  if ok then error('non-integral address accepted') end\n"
        "  ok, err = gateway.submit_write_to(target, 10.0, {'1'})\n"
        "  if ok then error('string value accepted') end\n"
        "end\n");
    CU_ASSERT_PTR_NOT_NULL_FATAL(path);

    config_t config;
    serial_gateway_t gateway;
    mqtt_test_setup_serial_config(&config, &gateway);
    config.timeout = 5;
    mqtt_test_add_serial_filter(&config, "ttyusb0", 7, 16, 0, 15);

    CU_ASSERT_EQUAL(automation_init(path), 0);
    automation_set_config(&config);

    request_t request;
    char reason[64] = {0};
    memset(&request, 0, sizeof(request));
    request.function = 3;
    request.register_addr = 0;
    request.register_count = 1;

    request.cookie = 1;
    CU_ASSERT_EQUAL(
        automation_intercept_request(&config, &request, reason, sizeof(reason)),
        0);
    CU_ASSERT_EQUAL(request.register_addr, 1);
    CU_ASSERT_EQUAL(request.register_count, 2);
    CU_ASSERT_EQUAL(request.data[0], 7);

    request.cookie = 2;
    request.function = 3;
    request.register_addr = 0;
    request.register_count = 1;
    CU_ASSERT_NOT_EQUAL(
        automation_intercept_request(&config, &request, reason, sizeof(reason)),
        0);

    request.cookie = 3;
    request.function = 3;
    request.register_addr = 0;
    request.register_count = 1;
    CU_ASSERT_NOT_EQUAL(
        automation_intercept_request(&config, &request, reason, sizeof(reason)),
        0);

    request.cookie = 4;
    request.function = 3;
    request.register_addr = 0;
    request.register_count = 1;
    CU_ASSERT_NOT_EQUAL(
        automation_intercept_request(&config, &request, reason, sizeof(reason)),
        0);

    request_t accepted;
    memset(&accepted, 0, sizeof(accepted));
    accepted.format = 1;
    accepted.slave_id = 7;
    accepted.function = 16;
    accepted.timeout = 5;
    strncpy(accepted.serial_id, "ttyusb0", sizeof(accepted.serial_id) - 1);
    CU_ASSERT_EQUAL(automation_emit_request_accepted(&accepted), 0);
    CU_ASSERT_EQUAL(mqtt_test_submit_count(), 1);
    request_t *submitted = mqtt_test_take_submitted_request();
    CU_ASSERT_PTR_NOT_NULL_FATAL(submitted);
    CU_ASSERT_EQUAL(submitted->register_addr, 9);
    CU_ASSERT_EQUAL(submitted->register_count, 1);
    CU_ASSERT_EQUAL(submitted->data[0], 1);
    free(submitted);

    automation_shutdown();
    filter_free(&config.head);
    unlink(path);
    free(path);
}

void
test_automation_gateway_log_quota_and_sanitization(void) {
    char log_path[] = "/tmp/openmmg-automation-log-XXXXXX";
    int log_fd = mkstemp(log_path);
    CU_ASSERT_TRUE_FATAL(log_fd >= 0);
    close(log_fd);
    set_logfile(log_path);

    char *path =
        write_script("function on_gateway_started(event)\n"
                     "  local control = string.char(10, 13, 27, 65, 66)\n"
                     "  gateway.log('prefix' .. control .. 'suffix' ..\n"
                     "    string.rep('X', 600))\n"
                     "  for i = 1, 40 do\n"
                     "    gateway.log('flood ' .. tostring(i))\n"
                     "  end\n"
                     "end\n");
    CU_ASSERT_PTR_NOT_NULL_FATAL(path);

    CU_ASSERT_EQUAL(automation_init(path), 0);
    CU_ASSERT_EQUAL(automation_emit_gateway_started(), 0);
    CU_ASSERT_EQUAL(automation_emit_gateway_started(), 0);
    automation_shutdown();
    close_logfile();

    FILE *log = fopen(log_path, "rb");
    CU_ASSERT_PTR_NOT_NULL_FATAL(log);
    char buffer[32768];
    size_t length = fread(buffer, 1, sizeof(buffer) - 1, log);
    fclose(log);
    buffer[length] = '\0';

    int line_count = 0;
    int safe_text = 1;
    for (size_t i = 0; i < length; i++) {
        unsigned char ch = (unsigned char)buffer[i];
        if (ch == '\n') {
            line_count++;
        } else if (ch < 0x20 || ch >= 0x7f) {
            safe_text = 0;
        }
    }
    CU_ASSERT_EQUAL(safe_text, 1);
    CU_ASSERT_EQUAL(line_count, 66);
    CU_ASSERT_PTR_NOT_NULL(strstr(buffer, "prefix???ABsuffix"));
    CU_ASSERT_EQUAL(count_substrings(buffer, "log quota exceeded"), 2);

    size_t max_x_run = 0;
    size_t x_run = 0;
    for (size_t i = 0; i < length; i++) {
        if (buffer[i] == 'X') {
            x_run++;
            if (x_run > max_x_run) {
                max_x_run = x_run;
            }
        } else {
            x_run = 0;
        }
    }
    CU_ASSERT_TRUE(max_x_run > 0);
    CU_ASSERT_TRUE(max_x_run <= 256);

    unlink(path);
    free(path);
    unlink(log_path);
}

void
test_automation_error_and_reason_sanitization(void) {
    char log_path[] = "/tmp/openmmg-automation-log-XXXXXX";
    int log_fd = mkstemp(log_path);
    CU_ASSERT_TRUE_FATAL(log_fd >= 0);
    close(log_fd);
    set_logfile(log_path);

    char *path = write_script(
        "function on_gateway_started(event)\n"
        "  error('bad' .. string.char(10, 13, 27) .. 'tail')\n"
        "end\n"
        "function on_mqtt_connected(event)\n"
        "  error(string.rep('E', 400))\n"
        "end\n"
        "function on_before_request(request)\n"
        "  if request.cookie == 1 then\n"
        "    return false, 'rejected' .. string.char(10, 13, 27) ..\n"
        "      string.rep('R', 300)\n"
        "  end\n"
        "  if request.cookie == 2 then\n"
        "    request.cancel = 'cancel' .. string.char(10, 27) .. 'now'\n"
        "  end\n"
        "end\n");
    CU_ASSERT_PTR_NOT_NULL_FATAL(path);
    CU_ASSERT_EQUAL(automation_init(path), 0);

    CU_ASSERT_NOT_EQUAL(automation_emit_gateway_started(), 0);
    CU_ASSERT_NOT_EQUAL(automation_emit_mqtt_connected(), 0);

    config_t config;
    request_t request;
    char reason[128];
    memset(&config, 0, sizeof(config));
    memset(&request, 0, sizeof(request));
    request.function = 3;
    request.register_addr = 1;
    request.register_count = 1;

    request.cookie = 1;
    memset(reason, 0, sizeof(reason));
    CU_ASSERT_EQUAL(
        automation_intercept_request(&config, &request, reason, sizeof(reason)),
        1);
    CU_ASSERT_EQUAL(strlen(reason), sizeof(reason) - 1);
    CU_ASSERT_EQUAL(strncmp(reason, "rejected???", 11), 0);
    int reason_safe = 1;
    for (size_t i = 0; reason[i] != '\0'; i++) {
        unsigned char ch = (unsigned char)reason[i];
        if (ch < 0x20 || ch >= 0x7f) {
            reason_safe = 0;
        }
    }
    CU_ASSERT_EQUAL(reason_safe, 1);

    request.cookie = 2;
    memset(reason, 0, sizeof(reason));
    CU_ASSERT_EQUAL(
        automation_intercept_request(&config, &request, reason, sizeof(reason)),
        1);
    CU_ASSERT_STRING_EQUAL(reason, "cancel??now");

    automation_shutdown();
    close_logfile();

    FILE *log = fopen(log_path, "rb");
    CU_ASSERT_PTR_NOT_NULL_FATAL(log);
    char buffer[8192];
    size_t length = fread(buffer, 1, sizeof(buffer) - 1, log);
    fclose(log);
    buffer[length] = '\0';

    int line_count = 0;
    int safe_text = 1;
    for (size_t i = 0; i < length; i++) {
        unsigned char ch = (unsigned char)buffer[i];
        if (ch == '\n') {
            line_count++;
        } else if (ch < 0x20 || ch >= 0x7f) {
            safe_text = 0;
        }
    }
    CU_ASSERT_EQUAL(safe_text, 1);
    CU_ASSERT_EQUAL(line_count, 2);
    CU_ASSERT_PTR_NOT_NULL(strstr(buffer, "bad???tail"));

    size_t max_e_run = 0;
    size_t e_run = 0;
    for (size_t i = 0; i < length; i++) {
        if (buffer[i] == 'E') {
            e_run++;
            if (e_run > max_e_run) {
                max_e_run = e_run;
            }
        } else {
            e_run = 0;
        }
    }
    CU_ASSERT_TRUE(max_e_run > 0);
    CU_ASSERT_TRUE(max_e_run <= 256);

    unlink(path);
    free(path);
    unlink(log_path);
}

void
test_automation_submit_write_quota(void) {
    mqtt_test_silence_logs();
    mqtt_test_reset();

    config_t config;
    serial_gateway_t gateway;
    mqtt_test_setup_serial_config(&config, &gateway);
    config.timeout = 5;
    mqtt_test_add_serial_filter(&config, "ttyusb0", 7, 16, 0, 15);

    char *path = write_script(
        "function on_request_accepted(event)\n"
        "  local target = event.target\n"
        "  local successes = 0\n"
        "  local quota_errors = 0\n"
        "  for i = 1, 40 do\n"
        "    local ok, err = gateway.submit_write_to(target, 10, { 1 })\n"
        "    if ok then\n"
        "      successes = successes + 1\n"
        "    elseif ok ~= nil then\n"
        "      error('failure did not return nil')\n"
        "    elseif err ~= 'submission quota exceeded' then\n"
        "      error('unexpected submission error: ' .. tostring(err))\n"
        "    else\n"
        "      quota_errors = quota_errors + 1\n"
        "    end\n"
        "  end\n"
        "  if successes ~= 16 or quota_errors ~= 24 then\n"
        "    error('unexpected quota counts: ' .. tostring(successes) ..\n"
        "      '/' .. tostring(quota_errors))\n"
        "  end\n"
        "end\n");
    CU_ASSERT_PTR_NOT_NULL_FATAL(path);
    CU_ASSERT_EQUAL(automation_init(path), 0);
    automation_set_config(&config);

    request_t request;
    memset(&request, 0, sizeof(request));
    request.format = 1;
    request.slave_id = 7;
    request.function = 16;
    request.timeout = 5;
    strncpy(request.serial_id, "ttyusb0", sizeof(request.serial_id) - 1);

    CU_ASSERT_EQUAL(automation_emit_request_accepted(&request), 0);
    CU_ASSERT_EQUAL(mqtt_test_submit_count(), 16);
    request_t *submitted = mqtt_test_take_submitted_request();
    CU_ASSERT_PTR_NOT_NULL_FATAL(submitted);
    free(submitted);

    CU_ASSERT_EQUAL(automation_emit_request_accepted(&request), 0);
    CU_ASSERT_EQUAL(mqtt_test_submit_count(), 32);
    submitted = mqtt_test_take_submitted_request();
    CU_ASSERT_PTR_NOT_NULL_FATAL(submitted);
    free(submitted);

    automation_shutdown();
    filter_free(&config.head);
    unlink(path);
    free(path);
}

void
test_automation_legacy_operation_quota(void) {
    mqtt_test_silence_logs();
    char *path = write_script(
        "function on_after_read_registers(response)\n"
        "  local blocked = 0\n"
        "  local quota = 0\n"
        "  for i = 1, 20 do\n"
        "    local ok, err = gateway.write_registers(10, {1})\n"
        "    if ok then error('unexpected synchronous write success') end\n"
        "    if err == 'auxiliary write was blocked or could not connect' "
        "then\n"
        "      blocked = blocked + 1\n"
        "    elseif err == 'submission quota exceeded' then\n"
        "      quota = quota + 1\n"
        "    else\n"
        "      error('unexpected error: ' .. tostring(err))\n"
        "    end\n"
        "  end\n"
        "  if blocked ~= 16 or quota ~= 4 then\n"
        "    error('unexpected quota counts: ' .. tostring(blocked) .. '/' ..\n"
        "      tostring(quota))\n"
        "  end\n"
        "  local values, err = gateway.read_registers(10, 1)\n"
        "  if values ~= nil then error('unexpected synchronous read success') "
        "end\n"
        "  if err ~= 'submission quota exceeded' then\n"
        "    error('unexpected read quota error: ' .. tostring(err))\n"
        "  end\n"
        "  response.values[1] = 77\n"
        "end\n");
    CU_ASSERT_PTR_NOT_NULL_FATAL(path);
    CU_ASSERT_EQUAL(automation_init(path), 0);

    request_t request;
    memset(&request, 0, sizeof(request));
    request.format = 0;
    request.function = 3;
    request.register_count = 1;
    request.data[0] = 5;

    CU_ASSERT_EQUAL(automation_transform_response(&request), 0);
    CU_ASSERT_EQUAL(request.data[0], 77);
    CU_ASSERT_EQUAL(automation_transform_response(&request), 0);
    CU_ASSERT_EQUAL(request.data[0], 77);
    automation_shutdown();

    unlink(path);
    free(path);
}

void
test_automation_internal_submission_backpressure(void) {
    mqtt_test_silence_logs();
    mqtt_test_reset();
    char *path = write_script(
        "internal_events = 0\n"
        "expect_full = true\n"
        "function on_request_accepted(event)\n"
        "  local ok, err = gateway.submit_write_to(event.target, 10, {1})\n"
        "  if expect_full then\n"
        "    if ok then error('submission accepted while queue full') end\n"
        "    if not err then error('missing queue full error') end\n"
        "  else\n"
        "    if not ok then\n"
        "      error('submission failed after drain: ' .. tostring(err))\n"
        "    end\n"
        "  end\n"
        "end\n"
        "function on_internal_write(event)\n"
        "  internal_events = internal_events + 1\n"
        "end\n"
        "function on_gateway_started(event)\n"
        "  if internal_events ~= 1024 then\n"
        "    error('unexpected internal events: ' .. "
        "tostring(internal_events))\n"
        "  end\n"
        "  expect_full = false\n"
        "end\n");
    CU_ASSERT_PTR_NOT_NULL_FATAL(path);

    config_t config;
    serial_gateway_t gateway;
    mqtt_test_setup_serial_config(&config, &gateway);
    config.timeout = 5;
    mqtt_test_add_serial_filter(&config, "ttyusb0", 7, 16, 0, 15);

    CU_ASSERT_EQUAL(automation_init(path), 0);
    automation_set_config(&config);

    request_t internal;
    memset(&internal, 0, sizeof(internal));
    internal.internal = true;
    internal.format = 1;
    internal.slave_id = 1;
    internal.function = 16;
    internal.register_addr = 4;
    internal.register_count = 1;
    internal.data[0] = 7;
    strncpy(internal.serial_id, "ttyusb0", sizeof(internal.serial_id) - 1);
    for (unsigned int i = 0; i < 1024; i++) {
        internal.cookie = i;
        automation_queue_modbus_result(&internal, 1, NULL);
    }

    request_t request;
    memset(&request, 0, sizeof(request));
    request.format = 1;
    request.slave_id = 7;
    request.function = 16;
    request.timeout = 5;
    strncpy(request.serial_id, "ttyusb0", sizeof(request.serial_id) - 1);

    CU_ASSERT_EQUAL(automation_emit_request_accepted(&request), 0);
    CU_ASSERT_EQUAL(mqtt_test_submit_count(), 0);
    drain_pending_rounds(20);
    CU_ASSERT_EQUAL(automation_emit_gateway_started(), 0);

    CU_ASSERT_EQUAL(automation_emit_request_accepted(&request), 0);
    CU_ASSERT_EQUAL(mqtt_test_submit_count(), 1);
    request_t *submitted = mqtt_test_take_submitted_request();
    CU_ASSERT_PTR_NOT_NULL_FATAL(submitted);
    free(submitted);

    automation_shutdown();
    filter_free(&config.head);
    unlink(path);
    free(path);
}

void
test_automation_internal_write_resubmission_blocked(void) {
    mqtt_test_silence_logs();
    mqtt_test_reset();
    char *path = write_script(
        "reentrant_ok = nil\n"
        "reentrant_err = nil\n"
        "function on_request_accepted(event)\n"
        "  local ok, err = gateway.submit_write_to(event.target, 10, {1})\n"
        "  if not ok then error('submit failed: ' .. tostring(err)) end\n"
        "end\n"
        "function on_internal_write(event)\n"
        "  local ok, err = gateway.submit_write_to(event.target, 11, {2})\n"
        "  reentrant_ok = ok\n"
        "  reentrant_err = err\n"
        "  if ok then error('reentrant submit allowed') end\n"
        "  if not err then error('missing reentrant error') end\n"
        "end\n"
        "function on_mqtt_connected(event)\n"
        "  if reentrant_ok ~= nil then error('reentrant callback not run') "
        "end\n"
        "  if type(reentrant_err) ~= 'string' then\n"
        "    error('missing reentrant failure reason')\n"
        "  end\n"
        "end\n");
    CU_ASSERT_PTR_NOT_NULL_FATAL(path);

    config_t config;
    serial_gateway_t gateway;
    mqtt_test_setup_serial_config(&config, &gateway);
    config.timeout = 5;
    mqtt_test_add_serial_filter(&config, "ttyusb0", 7, 16, 0, 15);

    CU_ASSERT_EQUAL(automation_init(path), 0);
    automation_set_config(&config);

    request_t request;
    memset(&request, 0, sizeof(request));
    request.format = 1;
    request.slave_id = 7;
    request.function = 16;
    request.timeout = 5;
    strncpy(request.serial_id, "ttyusb0", sizeof(request.serial_id) - 1);

    CU_ASSERT_EQUAL(automation_emit_request_accepted(&request), 0);
    CU_ASSERT_EQUAL(mqtt_test_submit_count(), 1);
    request_t *submitted = mqtt_test_take_submitted_request();
    CU_ASSERT_PTR_NOT_NULL_FATAL(submitted);
    free(submitted);

    request_t internal;
    memset(&internal, 0, sizeof(internal));
    internal.internal = true;
    internal.format = 1;
    internal.slave_id = 7;
    internal.function = 16;
    internal.register_addr = 4;
    internal.register_count = 1;
    internal.data[0] = 7;
    strncpy(internal.serial_id, "ttyusb0", sizeof(internal.serial_id) - 1);
    automation_queue_modbus_result(&internal, 1, NULL);
    CU_ASSERT_EQUAL(automation_dispatch_pending(), 0);
    CU_ASSERT_EQUAL(mqtt_test_submit_count(), 1);
    CU_ASSERT_EQUAL(automation_emit_mqtt_connected(), 0);

    CU_ASSERT_EQUAL(automation_emit_request_accepted(&request), 0);
    CU_ASSERT_EQUAL(mqtt_test_submit_count(), 2);
    submitted = mqtt_test_take_submitted_request();
    CU_ASSERT_PTR_NOT_NULL_FATAL(submitted);
    free(submitted);

    automation_shutdown();
    filter_free(&config.head);
    unlink(path);
    free(path);
}

void
test_automation_rejects_huge_and_shebang_scripts(void) {
    set_logfile("/dev/null");
    char *shebang_path = write_script("#!/usr/bin/env lua\n"
                                      "function on_gateway_started(event)\n"
                                      "end\n");
    CU_ASSERT_PTR_NOT_NULL_FATAL(shebang_path);
    CU_ASSERT_EQUAL(automation_init(shebang_path), 0);
    CU_ASSERT_EQUAL(automation_emit_gateway_started(), 0);
    automation_shutdown();
    unlink(shebang_path);
    free(shebang_path);

    size_t huge_length = 2U * 1024U * 1024U;
    char *huge = malloc(huge_length);
    CU_ASSERT_PTR_NOT_NULL_FATAL(huge);
    memset(huge, ' ', huge_length - 1);
    huge[huge_length - 1] = '\n';
    char *huge_path = write_script_bytes(huge, huge_length);
    free(huge);
    CU_ASSERT_PTR_NOT_NULL_FATAL(huge_path);
    CU_ASSERT_NOT_EQUAL(automation_init(huge_path), 0);
    unlink(huge_path);
    free(huge_path);
}

void
test_automation_chain_aggregate_log_quota(void) {
    char log_path[] = "/tmp/openmmg-automation-log-XXXXXX";
    int log_fd = mkstemp(log_path);
    CU_ASSERT_TRUE_FATAL(log_fd >= 0);
    close(log_fd);
    set_logfile(log_path);

    char *path = write_script(
        "function flood(tag)\n"
        "  for i = 1, 20 do gateway.log(tag) end\n"
        "end\n"
        "function on_before_request(request) flood('before_request') end\n"
        "function on_before_read(request) flood('before_read') end\n"
        "function on_before_read_registers(request) flood('before_specific') "
        "end\n"
        "function on_after_request(response) flood('after_request') end\n"
        "function on_after_read(response) flood('after_read') end\n"
        "function on_after_read_registers(response) flood('after_specific') "
        "end\n"
        "function on_gateway_started(event) flood('lifecycle') end\n");
    CU_ASSERT_PTR_NOT_NULL_FATAL(path);
    CU_ASSERT_EQUAL(automation_init(path), 0);

    CU_ASSERT_EQUAL(automation_emit_gateway_started(), 0);

    config_t config;
    request_t request;
    char reason[64] = {0};
    memset(&config, 0, sizeof(config));
    memset(&request, 0, sizeof(request));
    request.function = 3;
    request.register_addr = 0;
    request.register_count = 1;
    request.data[0] = 12;

    CU_ASSERT_EQUAL(
        automation_intercept_request(&config, &request, reason, sizeof(reason)),
        0);
    CU_ASSERT_EQUAL(
        automation_intercept_request(&config, &request, reason, sizeof(reason)),
        0);
    CU_ASSERT_EQUAL(automation_transform_response(&request), 0);
    CU_ASSERT_EQUAL(automation_transform_response(&request), 0);

    automation_shutdown();
    close_logfile();

    FILE *log = fopen(log_path, "rb");
    CU_ASSERT_PTR_NOT_NULL_FATAL(log);
    char buffer[65536];
    size_t length = fread(buffer, 1, sizeof(buffer) - 1, log);
    fclose(log);
    buffer[length] = '\0';

    // Lifecycle: 20 accepted. Each of the four hook chains has 60 calls across
    // three hooks but is capped at 32 accepted messages plus one quota notice.
    int line_count = 0;
    for (size_t i = 0; i < length; i++) {
        if (buffer[i] == '\n') {
            line_count++;
        }
    }
    CU_ASSERT_EQUAL(line_count, 20 + 4 * 33);
    CU_ASSERT_EQUAL(count_substrings(buffer, "automation: log quota exceeded"),
                    4);
    CU_ASSERT_EQUAL(count_substrings(buffer, "automation: before_request"), 40);
    CU_ASSERT_EQUAL(count_substrings(buffer, "automation: before_read"), 24);
    CU_ASSERT_EQUAL(count_substrings(buffer, "automation: before_specific"), 0);
    CU_ASSERT_EQUAL(count_substrings(buffer, "automation: after_request"), 40);
    CU_ASSERT_EQUAL(count_substrings(buffer, "automation: after_read"), 24);
    CU_ASSERT_EQUAL(count_substrings(buffer, "automation: after_specific"), 0);

    unlink(path);
    free(path);
    unlink(log_path);
}

void
test_automation_chain_aggregate_submission_quota(void) {
    mqtt_test_silence_logs();
    char *path = write_script(
        "local function consume(label, expected_blocked, expected_quota)\n"
        "  local blocked, quota = 0, 0\n"
        "  for i = 1, expected_blocked + expected_quota do\n"
        "    local ok, err = gateway.write_registers(10, {1})\n"
        "    if ok then error('unexpected synchronous write success') end\n"
        "    if err == 'auxiliary write was blocked or could not connect' "
        "then\n"
        "      blocked = blocked + 1\n"
        "    elseif err == 'submission quota exceeded' then\n"
        "      quota = quota + 1\n"
        "    else\n"
        "      error('unexpected error: ' .. tostring(err))\n"
        "    end\n"
        "  end\n"
        "  if blocked ~= expected_blocked or quota ~= expected_quota then\n"
        "    error(label .. ' counts: ' .. tostring(blocked) .. '/' ..\n"
        "      tostring(quota))\n"
        "  end\n"
        "end\n"
        "function on_before_request(request)\n"
        "  consume('before_request', 12, 0)\n"
        "end\n"
        "function on_before_read(request)\n"
        "  consume('before_read', 4, 6)\n"
        "end\n"
        "function on_before_read_registers(request)\n"
        "  consume('before_specific', 0, 5)\n"
        "end\n"
        "function on_after_request(response)\n"
        "  consume('after_request', 12, 0)\n"
        "end\n"
        "function on_after_read(response)\n"
        "  consume('after_read', 4, 6)\n"
        "end\n"
        "function on_after_read_registers(response)\n"
        "  consume('after_specific', 0, 5)\n"
        "end\n");
    CU_ASSERT_PTR_NOT_NULL_FATAL(path);
    CU_ASSERT_EQUAL(automation_init(path), 0);

    config_t config;
    request_t request;
    char reason[64] = {0};
    memset(&config, 0, sizeof(config));
    memset(&request, 0, sizeof(request));
    request.format = 0;
    request.function = 3;
    request.register_count = 1;
    request.data[0] = 5;

    for (int cycle = 0; cycle < 2; cycle++) {
        CU_ASSERT_EQUAL(automation_intercept_request(
                            &config, &request, reason, sizeof(reason)),
                        0);
        CU_ASSERT_EQUAL(automation_transform_response(&request), 0);
    }

    automation_shutdown();
    unlink(path);
    free(path);
}

void
test_automation_legacy_strict_integer_parsing(void) {
    mqtt_test_silence_logs();
    char *path = write_script(
        "function on_before_read(request)\n"
        "  local ok = pcall(gateway.read_registers, '1', 1)\n"
        "  if ok then error('read accepted string address') end\n"
        "  ok = pcall(gateway.read_registers, 1.5, 1)\n"
        "  if ok then error('read accepted fractional address') end\n"
        "  ok = pcall(gateway.read_registers, 1, '1')\n"
        "  if ok then error('read accepted string count') end\n"
        "  ok = pcall(gateway.read_registers, 1, 1.5)\n"
        "  if ok then error('read accepted fractional count') end\n"
        "  ok = pcall(gateway.write_registers, '1', {1})\n"
        "  if ok then error('write accepted string address') end\n"
        "  ok = pcall(gateway.write_registers, 1.5, {1})\n"
        "  if ok then error('write accepted fractional address') end\n"
        "  ok = pcall(gateway.write_registers, 1, {'7'})\n"
        "  if ok then error('write accepted string value') end\n"
        "  ok = pcall(gateway.write_registers, 1, {1.5})\n"
        "  if ok then error('write accepted fractional value') end\n"
        "  local values, err = gateway.read_registers(1.0, 1.0)\n"
        "  if values ~= nil then error('unexpected read success') end\n"
        "  if err ~= 'auxiliary read was blocked or could not connect' then\n"
        "    error('unexpected integral read error: ' .. tostring(err))\n"
        "  end\n"
        "  ok, err = gateway.write_registers(1.0, {1.0})\n"
        "  if ok then error('unexpected write success') end\n"
        "  if err ~= 'auxiliary write was blocked or could not connect' then\n"
        "    error('unexpected integral write error: ' .. tostring(err))\n"
        "  end\n"
        "end\n");
    CU_ASSERT_PTR_NOT_NULL_FATAL(path);
    CU_ASSERT_EQUAL(automation_init(path), 0);

    config_t config;
    request_t request;
    char reason[64] = {0};
    memset(&config, 0, sizeof(config));
    memset(&request, 0, sizeof(request));
    request.function = 3;
    request.register_addr = 0;
    request.register_count = 1;
    CU_ASSERT_EQUAL(
        automation_intercept_request(&config, &request, reason, sizeof(reason)),
        0);

    automation_shutdown();
    unlink(path);
    free(path);
}

static long long
test_monotonic_ms(void) {
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (long long)now.tv_sec * 1000LL + now.tv_nsec / 1000000LL;
}

void
test_automation_chain_aggregate_deadline(void) {
    mqtt_test_silence_logs();
    int listener = socket(AF_INET, SOCK_STREAM, 0);
    CU_ASSERT_TRUE_FATAL(listener >= 0);
    int reuse = 1;
    setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));

    struct sockaddr_in address;
    memset(&address, 0, sizeof(address));
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    address.sin_port = 0;
    CU_ASSERT_EQUAL_FATAL(
        bind(listener, (struct sockaddr *)&address, sizeof(address)), 0);
    CU_ASSERT_EQUAL_FATAL(listen(listener, 1), 0);
    socklen_t address_length = sizeof(address);
    CU_ASSERT_EQUAL_FATAL(
        getsockname(listener, (struct sockaddr *)&address, &address_length), 0);
    unsigned int port = ntohs(address.sin_port);
    char port_text[16];
    snprintf(port_text, sizeof(port_text), "%u", port);

    char *path = write_script(
        "function on_before_request(request)\n"
        "  local values, err = gateway.read_registers(1, 1)\n"
        "  if values ~= nil then error('unexpected read success') end\n"
        "  if type(err) ~= 'string' or err == '' then\n"
        "    error('missing read failure reason')\n"
        "  end\n"
        "end\n"
        "function on_before_read_registers(request)\n"
        "  local started = gateway.now_ms()\n"
        "  local values, err = gateway.read_registers(1, 1)\n"
        "  local elapsed = gateway.now_ms() - started\n"
        "  if values ~= nil then error('unexpected second read success') end\n"
        "  error('second hook ran after shared deadline: ' ..\n"
        "    tostring(elapsed) .. '/' .. tostring(err))\n"
        "end\n");
    CU_ASSERT_PTR_NOT_NULL_FATAL(path);
    CU_ASSERT_EQUAL(automation_init(path), 0);

    config_t config;
    filter_t filter;
    memset(&config, 0, sizeof(config));
    memset(&filter, 0, sizeof(filter));
    CU_ASSERT_EQUAL(ip_cidr_to_in6("::ffff:127.0.0.1/128", &filter.iprange), 0);
    filter.applies_tcp = 1;
    filter.has_ip_range = 1;
    filter.has_port_range = 1;
    filter.port_min = (uint16_t)port;
    filter.port_max = (uint16_t)port;
    filter.slave_id = 5;
    filter.function_code = 3;
    filter.register_address_min = 0;
    filter.register_address_max = 125;
    config.head = &filter;

    request_t request;
    char reason[64] = {0};
    memset(&request, 0, sizeof(request));
    request.format = 0;
    request.ip_type = IP_TYPE_IPV4;
    strncpy(request.ip, "127.0.0.1", sizeof(request.ip) - 1);
    strncpy(request.port, port_text, sizeof(request.port) - 1);
    request.slave_id = 5;
    request.function = 3;
    request.register_addr = 0;
    request.register_count = 1;
    request.timeout = 5;

    long long started = test_monotonic_ms();
    CU_ASSERT_NOT_EQUAL(
        automation_intercept_request(&config, &request, reason, sizeof(reason)),
        0);
    long long elapsed = test_monotonic_ms() - started;
    CU_ASSERT_TRUE(elapsed >= 4000);
    CU_ASSERT_TRUE(elapsed < 8000);

    close(listener);
    automation_shutdown();
    unlink(path);
    free(path);
}

void
test_automation_rejects_bytecode_script(void) {
    set_logfile("/dev/null");
    const unsigned char fake_bytecode[] = {0x1b, 'L', 'u', 'a', 0x53, 0x00};
    char *bytecode_path =
        write_script_bytes((const char *)fake_bytecode, sizeof(fake_bytecode));
    CU_ASSERT_PTR_NOT_NULL_FATAL(bytecode_path);
    CU_ASSERT_NOT_EQUAL(automation_init(bytecode_path), 0);
    unlink(bytecode_path);
    free(bytecode_path);

    const char truncated[] = {0x1b};
    char *truncated_path = write_script_bytes(truncated, sizeof(truncated));
    CU_ASSERT_PTR_NOT_NULL_FATAL(truncated_path);
    CU_ASSERT_NOT_EQUAL(automation_init(truncated_path), 0);
    unlink(truncated_path);
    free(truncated_path);

    char *text_path = write_script("function on_gateway_started(event)\n"
                                   "end\n");
    CU_ASSERT_PTR_NOT_NULL_FATAL(text_path);
    CU_ASSERT_EQUAL(automation_init(text_path), 0);
    CU_ASSERT_EQUAL(automation_emit_gateway_started(), 0);
    automation_shutdown();
    unlink(text_path);
    free(text_path);
}

void
test_automation_rejects_fifo_script(void) {
    mqtt_test_silence_logs();
    char path[] = "/tmp/openmmg-automation-fifo-XXXXXX";
    int fd = mkstemp(path);
    CU_ASSERT_NOT_EQUAL_FATAL(fd, -1);
    close(fd);
    CU_ASSERT_EQUAL_FATAL(unlink(path), 0);
    CU_ASSERT_EQUAL_FATAL(mkfifo(path, 0600), 0);

    // A non-regular device path must be rejected without reading.
    CU_ASSERT_NOT_EQUAL(automation_init("/dev/null"), 0);

    automation_shutdown();
    pid_t pid = fork();
    CU_ASSERT_TRUE_FATAL(pid >= 0);
    if (pid == 0) {
        set_logfile("/dev/null");
        int status = automation_init(path) != 0 ? 0 : 2;
        close_logfile();
        _exit(status);
    }
    CU_ASSERT_EQUAL(wait_for_child_bounded(pid, 3000), 0);
    unlink(path);
}

void
test_automation_script_size_limit_boundary(void) {
    mqtt_test_silence_logs();
    const size_t limit = 1024U * 1024U;
    const char prefix[] = "function on_gateway_started(event)\nend\n";
    size_t prefix_length = sizeof(prefix) - 1;
    CU_ASSERT_TRUE_FATAL(prefix_length < limit);

    char *content = malloc(limit + 1);
    CU_ASSERT_PTR_NOT_NULL_FATAL(content);
    memcpy(content, prefix, prefix_length);
    memset(content + prefix_length, ' ', limit - prefix_length);
    content[limit] = ' ';

    char *exact_path = write_script_bytes(content, limit);
    CU_ASSERT_PTR_NOT_NULL_FATAL(exact_path);
    CU_ASSERT_EQUAL(automation_init(exact_path), 0);
    CU_ASSERT_EQUAL(automation_emit_gateway_started(), 0);
    automation_shutdown();

    char link_path[sizeof("/tmp/openmmg-automation-XXXXXX") + 8];
    int written = snprintf(link_path, sizeof(link_path), "%s.link", exact_path);
    CU_ASSERT_TRUE_FATAL(written > 0 && (size_t)written < sizeof(link_path));
    CU_ASSERT_EQUAL_FATAL(symlink(exact_path, link_path), 0);
    CU_ASSERT_NOT_EQUAL(automation_init(link_path), 0);
    automation_shutdown();
    unlink(link_path);
    unlink(exact_path);
    free(exact_path);

    char *oversized_path = write_script_bytes(content, limit + 1);
    CU_ASSERT_PTR_NOT_NULL_FATAL(oversized_path);
    CU_ASSERT_NOT_EQUAL(automation_init(oversized_path), 0);
    unlink(oversized_path);
    free(oversized_path);
    free(content);
}

void
test_automation_submit_write_timeout_bounded(void) {
    mqtt_test_silence_logs();
    mqtt_test_reset();

    config_t config;
    serial_gateway_t gateway;
    mqtt_test_setup_serial_config(&config, &gateway);
    mqtt_test_add_serial_filter(&config, "ttyusb0", 7, 16, 0, 15);

    char *path = write_script(
        "function on_request_accepted(event)\n"
        "  local ok, err = gateway.submit_write_to(event.target, 10, {1})\n"
        "  if not ok then error('submit failed: ' .. tostring(err)) end\n"
        "end\n");
    CU_ASSERT_PTR_NOT_NULL_FATAL(path);
    CU_ASSERT_EQUAL(automation_init(path), 0);
    automation_set_config(&config);

    request_t request;
    memset(&request, 0, sizeof(request));
    request.format = 1;
    request.slave_id = 7;
    request.function = 16;
    request.timeout = 5;
    strncpy(request.serial_id, "ttyusb0", sizeof(request.serial_id) - 1);

    const struct {
        uint16_t configured_timeout;
        uint16_t max_request_timeout;
        uint16_t expected;
    } cases[] = {
        {999, 7, 7},
        {3, 7, 3},
        {0, 0, 10},
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        config.timeout = cases[i].configured_timeout;
        config.max_request_timeout = cases[i].max_request_timeout;
        CU_ASSERT_EQUAL(automation_emit_request_accepted(&request), 0);
        request_t *submitted = mqtt_test_take_submitted_request();
        CU_ASSERT_PTR_NOT_NULL_FATAL(submitted);
        CU_ASSERT_EQUAL(submitted->timeout, cases[i].expected);
        free(submitted);
    }

    automation_shutdown();
    filter_free(&config.head);
    unlink(path);
    free(path);
}

void
test_automation_string_rep_instruction_budget(void) {
    set_logfile("/dev/null");
    char *path = write_script("function on_mqtt_connected(event)\n"
                              "  for i = 1, 100 do\n"
                              "    local s = string.rep('x', 200000)\n"
                              "  end\n"
                              "end\n");
    CU_ASSERT_PTR_NOT_NULL_FATAL(path);
    CU_ASSERT_EQUAL(automation_init(path), 0);
    CU_ASSERT_NOT_EQUAL(automation_emit_mqtt_connected(), 0);
    automation_shutdown();
    unlink(path);
    free(path);
}

void
test_automation_table_concat_instruction_budget(void) {
    set_logfile("/dev/null");
    char *path = write_script(
        "function on_gateway_started(event)\n"
        "  local values = {}\n"
        "  for i = 1, 4096 do values[i] = i end\n"
        "  for round = 1, 10 do\n"
        "    local joined = table.concat(values, ',')\n"
        "    if type(joined) ~= 'string' then error('concat failed') end\n"
        "  end\n"
        "end\n");
    CU_ASSERT_PTR_NOT_NULL_FATAL(path);
    CU_ASSERT_EQUAL(automation_init(path), 0);
    CU_ASSERT_NOT_EQUAL(automation_emit_gateway_started(), 0);
    automation_shutdown();
    unlink(path);
    free(path);
}

void
test_automation_internal_log_flood_bounded(void) {
    char log_path[] = "/tmp/openmmg-automation-internal-log-XXXXXX";
    int log_fd = mkstemp(log_path);
    CU_ASSERT_TRUE_FATAL(log_fd >= 0);
    close(log_fd);
    set_logfile(log_path);

    char *path =
        write_script("function on_internal_write(event)\n"
                     "  for i = 1, 40 do\n"
                     "    gateway.log('internal flood ' .. tostring(i))\n"
                     "  end\n"
                     "end\n");
    CU_ASSERT_PTR_NOT_NULL_FATAL(path);
    CU_ASSERT_EQUAL(automation_init(path), 0);

    request_t request;
    memset(&request, 0, sizeof(request));
    request.internal = true;
    request.format = 1;
    request.slave_id = 1;
    request.function = 16;
    request.register_addr = 4;
    request.register_count = 1;
    request.data[0] = 7;
    strncpy(request.serial_id, "ttyusb0", sizeof(request.serial_id) - 1);
    for (unsigned int i = 0; i < 128; i++) {
        request.cookie = i;
        automation_queue_modbus_result(&request, 1, NULL);
    }
    drain_pending_rounds(4);
    automation_shutdown();
    close_logfile();

    FILE *log = fopen(log_path, "rb");
    CU_ASSERT_PTR_NOT_NULL_FATAL(log);
    char buffer[65536];
    size_t length = fread(buffer, 1, sizeof(buffer) - 1, log);
    fclose(log);
    buffer[length] = '\0';

    int line_count = 0;
    for (size_t i = 0; i < length; i++) {
        if (buffer[i] == '\n') {
            line_count++;
        }
    }
    CU_ASSERT_TRUE(line_count > 32);
    CU_ASSERT_TRUE(line_count <= 600);
    CU_ASSERT_TRUE(count_substrings(buffer, "automation: internal flood") <=
                   512);
    CU_ASSERT_TRUE(count_substrings(buffer, "global log rate limit exceeded") >=
                   1);

    unlink(path);
    free(path);
    unlink(log_path);
}

static int
automation_modbus_serve_once(int listener_fd) {
    struct pollfd poll_fd = {.fd = listener_fd, .events = POLLIN};
    if (poll(&poll_fd, 1, 5000) <= 0) {
        return -1;
    }
    int client_fd = accept(listener_fd, NULL, NULL);
    if (client_fd < 0) {
        return -1;
    }

    unsigned char request[260];
    ssize_t received = 0;
    struct pollfd client_poll = {.fd = client_fd, .events = POLLIN};
    if (poll(&client_poll, 1, 5000) > 0) {
        received = recv(client_fd, request, sizeof(request), 0);
    }
    int served = -1;
    if (received >= 12) {
        unsigned char response[11];
        response[0] = request[0];
        response[1] = request[1];
        response[2] = 0;
        response[3] = 0;
        response[4] = 0;
        response[5] = 5;
        response[6] = request[6];
        response[7] = 3;
        response[8] = 2;
        response[9] = 0x12;
        response[10] = 0x34;
        if (send(client_fd, response, sizeof(response), MSG_NOSIGNAL) ==
            (ssize_t)sizeof(response)) {
            served = 0;
        }
    }
    close(client_fd);
    return served;
}

void
test_automation_helper_uses_pinned_address(void) {
    mqtt_test_silence_logs();

    int listener_fd = socket(AF_INET, SOCK_STREAM, 0);
    CU_ASSERT_NOT_EQUAL_FATAL(listener_fd, -1);
    int reuse = 1;
    setsockopt(listener_fd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
    struct sockaddr_in address;
    memset(&address, 0, sizeof(address));
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    address.sin_port = 0;
    CU_ASSERT_EQUAL_FATAL(
        bind(listener_fd, (struct sockaddr *)&address, sizeof(address)), 0);
    CU_ASSERT_EQUAL_FATAL(listen(listener_fd, 1), 0);
    socklen_t address_length = sizeof(address);
    CU_ASSERT_EQUAL_FATAL(
        getsockname(listener_fd, (struct sockaddr *)&address, &address_length),
        0);
    unsigned int port = ntohs(address.sin_port);
    char port_text[16];
    snprintf(port_text, sizeof(port_text), "%u", port);

    // The test harness stubs pthread_create, so serve the Modbus response from
    // a forked child process instead of a thread.
    pid_t server_pid = fork();
    CU_ASSERT_TRUE_FATAL(server_pid >= 0);
    if (server_pid == 0) {
        int serve_result = automation_modbus_serve_once(listener_fd);
        _exit(serve_result == 0 ? 0 : 1);
    }

    char *path = write_script(
        "function on_before_request(request)\n"
        "  local values, err = gateway.read_registers(1, 1)\n"
        "  if values == nil then error('helper read failed: ' .. "
        "tostring(err)) end\n"
        "  if values[1] ~= 0x1234 then error('bad helper value') end\n"
        "end\n");
    CU_ASSERT_PTR_NOT_NULL_FATAL(path);
    CU_ASSERT_EQUAL(automation_init(path), 0);

    config_t config;
    filter_t filter;
    memset(&config, 0, sizeof(config));
    memset(&filter, 0, sizeof(filter));
    filter.applies_tcp = 1;
    filter.has_hostname = 1;
    strncpy(
        filter.hostname, "pinned-target.invalid", sizeof(filter.hostname) - 1);
    filter.has_port_range = 1;
    filter.port_min = (uint16_t)port;
    filter.port_max = (uint16_t)port;
    filter.slave_id = 5;
    filter.function_code = 3;
    filter.register_address_min = 0;
    filter.register_address_max = 125;
    filter.pinned_address_count = 1;
    strncpy(filter.pinned_addresses[0],
            "127.0.0.1",
            sizeof(filter.pinned_addresses[0]) - 1);
    filter.pinned_address_types[0] = IP_TYPE_IPV4;
    config.head = &filter;

    request_t request;
    char reason[64] = {0};
    memset(&request, 0, sizeof(request));
    request.format = 0;
    request.ip_type = IP_TYPE_HOSTNAME;
    strncpy(request.ip, "pinned-target.invalid", sizeof(request.ip) - 1);
    strncpy(request.port, port_text, sizeof(request.port) - 1);
    request.slave_id = 5;
    request.function = 3;
    request.register_addr = 0;
    request.register_count = 1;
    request.timeout = 5;

    CU_ASSERT_EQUAL(
        automation_intercept_request(&config, &request, reason, sizeof(reason)),
        0);
    automation_shutdown();
    close(listener_fd);
    CU_ASSERT_EQUAL(wait_for_child_bounded(server_pid, 5000), 0);
    unlink(path);
    free(path);
}

void
test_automation_tcp_target_pins_resolved_ip(void) {
    mqtt_test_silence_logs();
    mqtt_test_reset();

    config_t config;
    filter_t filter;
    memset(&config, 0, sizeof(config));
    memset(&filter, 0, sizeof(filter));
    config.timeout = 5;
    config.max_request_timeout = 60;
    filter.applies_tcp = 1;
    filter.has_hostname = 1;
    strncpy(
        filter.hostname, "pinned-target.invalid", sizeof(filter.hostname) - 1);
    filter.has_port_range = 1;
    filter.port_min = 1502;
    filter.port_max = 1502;
    filter.slave_id = 7;
    filter.function_code = 16;
    filter.register_address_min = 0;
    filter.register_address_max = 125;
    filter.pinned_address_count = 1;
    strncpy(filter.pinned_addresses[0],
            "127.0.0.1",
            sizeof(filter.pinned_addresses[0]) - 1);
    filter.pinned_address_types[0] = IP_TYPE_IPV4;
    config.head = &filter;

    char *path = write_script(
        "ids = {}\n"
        "submitted = false\n"
        "function on_request_accepted(event)\n"
        "  ids[#ids + 1] = event.target.id\n"
        "  if event.cookie == 1 then\n"
        "    local ok, err = gateway.submit_write_to(event.target, 10, {123})\n"
        "    if not ok then error('submit failed: ' .. tostring(err)) end\n"
        "    submitted = true\n"
        "  end\n"
        "end\n"
        "function on_gateway_started(event)\n"
        "  if #ids ~= 2 then error('missing targets') end\n"
        "  if ids[1] == ids[2] then\n"
        "    error('stale target reused across resolved address change')\n"
        "  end\n"
        "  if not submitted then error('write was not submitted') end\n"
        "end\n");
    CU_ASSERT_PTR_NOT_NULL_FATAL(path);
    CU_ASSERT_EQUAL(automation_init(path), 0);
    automation_set_config(&config);

    request_t request;
    memset(&request, 0, sizeof(request));
    request.format = 0;
    request.ip_type = IP_TYPE_HOSTNAME;
    strncpy(request.ip, "pinned-target.invalid", sizeof(request.ip) - 1);
    strncpy(request.port, "1502", sizeof(request.port) - 1);
    request.slave_id = 7;
    request.function = 16;
    request.register_addr = 0;
    request.register_count = 1;
    request.timeout = 5;
    request.resolved_ip_type = IP_TYPE_IPV4;
    strncpy(request.resolved_ip, "127.0.0.2", sizeof(request.resolved_ip) - 1);
    request.cookie = 1;
    CU_ASSERT_EQUAL(automation_emit_request_accepted(&request), 0);

    strncpy(request.resolved_ip, "127.0.0.1", sizeof(request.resolved_ip) - 1);
    request.cookie = 2;
    CU_ASSERT_EQUAL(automation_emit_request_accepted(&request), 0);
    CU_ASSERT_EQUAL(automation_emit_gateway_started(), 0);

    request_t *submitted = mqtt_test_take_submitted_request();
    CU_ASSERT_PTR_NOT_NULL_FATAL(submitted);
    CU_ASSERT_STRING_EQUAL(submitted->resolved_ip, "127.0.0.1");
    CU_ASSERT_EQUAL(submitted->resolved_ip_type, IP_TYPE_IPV4);
    CU_ASSERT_EQUAL(submitted->timeout, 5);
    free(submitted);

    automation_shutdown();
    unlink(path);
    free(path);
}

void
test_automation_table_sort_budget(void) {
    set_logfile("/dev/null");
    char *path = write_script("function on_mqtt_connected(event)\n"
                              "  local long = string.rep('a', 4096)\n"
                              "  local values = {}\n"
                              "  for i = 1, 4096 do values[i] = long end\n"
                              "  table.sort(values)\n"
                              "end\n");
    CU_ASSERT_PTR_NOT_NULL_FATAL(path);
    CU_ASSERT_EQUAL(automation_init(path), 0);
    CU_ASSERT_NOT_EQUAL(automation_emit_mqtt_connected(), 0);
    automation_shutdown();
    unlink(path);
    free(path);
}

void
test_automation_sort_mutation_guard(void) {
    set_logfile("/dev/null");
    char *path = write_script(
        "function on_mqtt_connected(event)\n"
        "  local big = string.rep('a', 1000)\n"
        "  local T = {}\n"
        "  local first = true\n"
        "  local mt = {__lt = function(a, b)\n"
        "    if first then\n"
        "      first = false\n"
        "      for i = 1, 16 do T[i] = big end\n"
        "    end\n"
        "    return false\n"
        "  end}\n"
        "  local obj = setmetatable({}, mt)\n"
        "  for i = 1, 16 do T[i] = obj end\n"
        "  local ok = pcall(table.sort, T)\n"
        "  if ok then error('metatable element sort accepted') end\n"
        "  ok = pcall(table.sort, {1, 'x'})\n"
        "  if ok then error('mixed-type sort accepted') end\n"
        "end\n");
    CU_ASSERT_PTR_NOT_NULL_FATAL(path);
    CU_ASSERT_EQUAL(automation_init(path), 0);
    CU_ASSERT_EQUAL(automation_emit_mqtt_connected(), 0);
    automation_shutdown();
    unlink(path);
    free(path);
}

void
test_automation_publish_retry_does_not_retransform(void) {
    mqtt_test_silence_logs();
    mqtt_test_reset();
    char *path = write_script(
        "calls = 0\n"
        "function on_after_read_registers(response)\n"
        "  calls = calls + 1\n"
        "  response.values[1] = response.values[1] + 1\n"
        "end\n"
        "function on_gateway_started(event)\n"
        "  if calls ~= 1 then error('after hook calls: ' .. tostring(calls)) "
        "end\n"
        "end\n");
    CU_ASSERT_PTR_NOT_NULL_FATAL(path);
    CU_ASSERT_EQUAL(automation_init(path), 0);

    request_t request;
    memset(&request, 0, sizeof(request));
    request.cookie = 79;
    request.function = 3;
    request.register_count = 1;
    request.data[0] = 10;
    strncpy(
        request.response_topic, "response", sizeof(request.response_topic) - 1);
    automation_queue_modbus_result(&request, 1, NULL);

    mqtt_test_set_publish_result(MOSQ_ERR_NO_CONN);
    CU_ASSERT_EQUAL(automation_dispatch_pending(), 0);
    CU_ASSERT_EQUAL(mqtt_test_publish_count(), 1);

    mqtt_client_set_connected(true);
    mqtt_test_set_publish_result(MOSQ_ERR_SUCCESS);
    CU_ASSERT_EQUAL(automation_dispatch_pending(), 0);
    CU_ASSERT_EQUAL(mqtt_test_publish_count(), 2);
    CU_ASSERT_STRING_EQUAL(mqtt_test_last_payload(), "79 OK 11");
    CU_ASSERT_EQUAL(automation_emit_gateway_started(), 0);

    automation_shutdown();
    mqtt_test_reset();
    unlink(path);
    free(path);
}

void
test_automation_after_hook_chain_aborts(void) {
    set_logfile("/dev/null");
    char *path = write_script(
        "second_called = false\n"
        "function on_after_request(response)\n"
        "  if response.cookie == 1 then return false, 'stop' end\n"
        "  while true do end\n"
        "end\n"
        "function on_after_read_registers(response)\n"
        "  second_called = true\n"
        "end\n"
        "function on_gateway_started(event)\n"
        "  if second_called then error('after-hook chain continued') end\n"
        "end\n");
    CU_ASSERT_PTR_NOT_NULL_FATAL(path);
    CU_ASSERT_EQUAL(automation_init(path), 0);

    request_t request;
    memset(&request, 0, sizeof(request));
    request.function = 3;
    request.register_count = 1;
    request.data[0] = 7;
    request.cookie = 1;
    CU_ASSERT_NOT_EQUAL(automation_transform_response(&request), 0);

    request.cookie = 2;
    CU_ASSERT_NOT_EQUAL(automation_transform_response(&request), 0);
    CU_ASSERT_EQUAL(automation_emit_gateway_started(), 0);

    automation_shutdown();
    unlink(path);
    free(path);
}

void
test_automation_defers_replies_when_disconnected(void) {
    mqtt_test_silence_logs();
    mqtt_test_reset();
    CU_ASSERT_EQUAL(automation_init(NULL), 0);

    request_t request;
    memset(&request, 0, sizeof(request));
    request.cookie = 77;
    request.function = 6;
    strncpy(
        request.response_topic, "response", sizeof(request.response_topic) - 1);
    automation_queue_modbus_result(&request, 1, NULL);

    mqtt_client_set_connected(false);
    CU_ASSERT_EQUAL(automation_dispatch_pending(), 0);
    CU_ASSERT_EQUAL(mqtt_test_publish_count(), 0);

    mqtt_client_set_connected(true);
    CU_ASSERT_EQUAL(automation_dispatch_pending(), 0);
    CU_ASSERT_EQUAL(mqtt_test_publish_count(), 1);
    CU_ASSERT_STRING_EQUAL(mqtt_test_last_payload(), "77 OK");

    automation_shutdown();
    mqtt_test_reset();
}

void
test_automation_retries_failed_publish(void) {
    mqtt_test_silence_logs();
    mqtt_test_reset();
    CU_ASSERT_EQUAL(automation_init(NULL), 0);

    request_t request;
    memset(&request, 0, sizeof(request));
    request.cookie = 78;
    request.function = 6;
    strncpy(
        request.response_topic, "response", sizeof(request.response_topic) - 1);
    automation_queue_modbus_result(&request, 1, NULL);

    mqtt_test_set_publish_result(MOSQ_ERR_NO_CONN);
    CU_ASSERT_EQUAL(automation_dispatch_pending(), 0);
    CU_ASSERT_EQUAL(mqtt_test_publish_count(), 1);

    mqtt_client_set_connected(true);
    mqtt_test_set_publish_result(MOSQ_ERR_SUCCESS);
    CU_ASSERT_EQUAL(automation_dispatch_pending(), 0);
    CU_ASSERT_EQUAL(mqtt_test_publish_count(), 2);
    CU_ASSERT_STRING_EQUAL(mqtt_test_last_payload(), "78 OK");

    automation_shutdown();
    mqtt_test_reset();
}

void
test_automation_lua_deadline_exhaustion(void) {
    char log_path[] = "/tmp/openmmg-automation-deadline-log-XXXXXX";
    int log_fd = mkstemp(log_path);
    CU_ASSERT_TRUE_FATAL(log_fd >= 0);
    close(log_fd);
    set_logfile(log_path);

    int listener = socket(AF_INET, SOCK_STREAM, 0);
    CU_ASSERT_TRUE_FATAL(listener >= 0);
    int reuse = 1;
    setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
    struct sockaddr_in address;
    memset(&address, 0, sizeof(address));
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    address.sin_port = 0;
    CU_ASSERT_EQUAL_FATAL(
        bind(listener, (struct sockaddr *)&address, sizeof(address)), 0);
    CU_ASSERT_EQUAL_FATAL(listen(listener, 1), 0);
    socklen_t address_length = sizeof(address);
    CU_ASSERT_EQUAL_FATAL(
        getsockname(listener, (struct sockaddr *)&address, &address_length), 0);
    unsigned int port = ntohs(address.sin_port);
    char port_text[16];
    snprintf(port_text, sizeof(port_text), "%u", port);

    char *path = write_script(
        "function on_before_request(request)\n"
        "  local ok, err = pcall(function()\n"
        "    local values, read_err = gateway.read_registers(1, 1)\n"
        "    for i = 1, 8 do gateway.read_registers(1, 1) end\n"
        "    while true do end\n"
        "  end)\n"
        "  if ok then error('pcall swallowed callback deadline') end\n"
        "end\n");
    CU_ASSERT_PTR_NOT_NULL_FATAL(path);
    CU_ASSERT_EQUAL(automation_init(path), 0);

    config_t config;
    filter_t filter;
    memset(&config, 0, sizeof(config));
    memset(&filter, 0, sizeof(filter));
    CU_ASSERT_EQUAL(ip_cidr_to_in6("::ffff:127.0.0.1/128", &filter.iprange), 0);
    filter.applies_tcp = 1;
    filter.has_ip_range = 1;
    filter.has_port_range = 1;
    filter.port_min = (uint16_t)port;
    filter.port_max = (uint16_t)port;
    filter.slave_id = 5;
    filter.function_code = 3;
    filter.register_address_min = 0;
    filter.register_address_max = 125;
    config.head = &filter;

    request_t request;
    char reason[64] = {0};
    memset(&request, 0, sizeof(request));
    request.format = 0;
    request.ip_type = IP_TYPE_IPV4;
    strncpy(request.ip, "127.0.0.1", sizeof(request.ip) - 1);
    strncpy(request.port, port_text, sizeof(request.port) - 1);
    request.slave_id = 5;
    request.function = 3;
    request.register_addr = 0;
    request.register_count = 1;
    request.timeout = 5;

    long long started = test_monotonic_ms();
    CU_ASSERT_NOT_EQUAL(
        automation_intercept_request(&config, &request, reason, sizeof(reason)),
        0);
    long long elapsed = test_monotonic_ms() - started;
    CU_ASSERT_TRUE(elapsed >= 4000);
    CU_ASSERT_TRUE(elapsed < 8000);

    close(listener);
    automation_shutdown();
    close_logfile();

    FILE *log = fopen(log_path, "rb");
    CU_ASSERT_PTR_NOT_NULL_FATAL(log);
    char buffer[8192];
    size_t length = fread(buffer, 1, sizeof(buffer) - 1, log);
    fclose(log);
    buffer[length] = '\0';
    CU_ASSERT_PTR_NOT_NULL(
        strstr(buffer, "automation callback time budget exceeded"));

    unlink(path);
    free(path);
    unlink(log_path);
}
