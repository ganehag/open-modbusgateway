#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include <errno.h>
#include <fcntl.h>
#include <float.h>
#include <lauxlib.h>
#include <limits.h>
#include <lua.h>
#include <lualib.h>
#include <modbus/modbus.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "automation.h"
#include "filters.h"
#include "log.h"
#include "mqtt_client.h"
#include "request.h"

#define AUTOMATION_INSTRUCTION_LIMIT 100000
#define AUTOMATION_CALLBACK_BUDGET_MS 5000
#define AUTOMATION_MEMORY_LIMIT (1024U * 1024U)
#define AUTOMATION_HOOK_INTERVAL 1000
#define AUTOMATION_TARGET_CAPACITY 64
#define AUTOMATION_TARGET_ID_MAX ((unsigned int)INT_MAX)
#define AUTOMATION_MAX_PENDING_RESULTS 1024
#define AUTOMATION_MAX_PENDING_INTERNAL_RESULTS 1024
#define AUTOMATION_MAX_EVENTS_PER_DISPATCH 64U
#define AUTOMATION_LOG_MESSAGE_LIMIT 256
#define AUTOMATION_LOG_LINE_QUOTA 32
#define AUTOMATION_LOG_BYTE_QUOTA 8192
#define AUTOMATION_GLOBAL_LOG_WINDOW_MS 1000
#define AUTOMATION_GLOBAL_LOG_LINE_QUOTA 256
#define AUTOMATION_GLOBAL_LOG_BYTE_QUOTA 65536
#define AUTOMATION_SUBMISSION_QUOTA 16
#define AUTOMATION_TABLE_LENGTH_LIMIT 4096
#define AUTOMATION_TABLE_CONCAT_INSTRUCTION_COST 8U
#define AUTOMATION_DEFAULT_REQUEST_TIMEOUT 10U
#define AUTOMATION_SCRIPT_SIZE_LIMIT (1024U * 1024U)
#define AUTOMATION_REGISTRY_SETMETATABLE "openmmg.automation.setmetatable"
#define AUTOMATION_REGISTRY_TOSTRING "openmmg.automation.tostring"
#define AUTOMATION_REGISTRY_TONUMBER "openmmg.automation.tonumber"
#define AUTOMATION_REGISTRY_STRING_REP "openmmg.automation.string.rep"
#define AUTOMATION_REGISTRY_STRING_LOWER "openmmg.automation.string.lower"
#define AUTOMATION_REGISTRY_STRING_UPPER "openmmg.automation.string.upper"
#define AUTOMATION_REGISTRY_STRING_SUB "openmmg.automation.string.sub"
#define AUTOMATION_REGISTRY_STRING_REVERSE "openmmg.automation.string.reverse"
#define AUTOMATION_REGISTRY_STRING_FORMAT "openmmg.automation.string.format"
#define AUTOMATION_REGISTRY_STRING_BYTE "openmmg.automation.string.byte"
#define AUTOMATION_REGISTRY_STRING_CHAR "openmmg.automation.string.char"
#define AUTOMATION_CALLBACK_ALLOC_LIMIT (8U * 1024U * 1024U)
#define AUTOMATION_REGISTRY_TABLE_CONCAT "openmmg.automation.table.concat"
#define AUTOMATION_REGISTRY_TABLE_INSERT "openmmg.automation.table.insert"
#define AUTOMATION_REGISTRY_TABLE_REMOVE "openmmg.automation.table.remove"
#define AUTOMATION_REGISTRY_TABLE_SORT "openmmg.automation.table.sort"

static lua_State *automation_state;
static int instruction_budget;
static int instruction_exhausted;
static int deadline_exhausted;
static int64_t callback_deadline_ms;
static unsigned int callback_log_lines;
static size_t callback_log_bytes;
static int callback_log_quota_notified;
static int64_t global_log_window_start_ms;
static unsigned int global_log_lines;
static size_t global_log_bytes;
static int global_log_window_ready;
static int global_log_quota_notified;
static unsigned int callback_submissions;
static int callback_chain_depth;
static int in_internal_write_callback;
static int memory_error_pending;
static int protected_trampoline_ref = -1;
static size_t automation_memory_used;
static uint64_t callback_allocated_bytes;
static int64_t active_dispatch_deadline_ms;
static int64_t last_timer_ms;
static const config_t *active_config;
static const request_t *active_request;
static const config_t *automation_config;

static int automation_deadline_remaining_ms(unsigned int *remaining_ms);
static int automation_global_log_allowed(size_t length);
static int automation_get_integer(lua_State *state,
                                  int index,
                                  lua_Integer minimum,
                                  lua_Integer maximum,
                                  lua_Integer *value);

typedef struct {
    unsigned int id;
    request_t request;
} automation_target_t;

static automation_target_t targets[AUTOMATION_TARGET_CAPACITY];
static unsigned int next_target_id = 1;

typedef struct automation_event {
    char reason[128];
    int succeeded;
    int response_transformed;
    int transform_failed;
    request_t request;
    struct automation_event *next;
} automation_event_t;

typedef struct {
    automation_event_t *head;
    automation_event_t *tail;
    size_t count;
} automation_event_queue_t;

static automation_event_queue_t event_queue;
static automation_event_queue_t internal_event_queue;
static size_t internal_submissions_outstanding;
static pthread_mutex_t event_queue_mutex = PTHREAD_MUTEX_INITIALIZER;

#if LUA_VERSION_NUM < 502
#define LUA_OK 0
#define lua_rawlen lua_objlen

static void
automation_lua_requiref(lua_State *state,
                        const char *name,
                        lua_CFunction open_function,
                        int set_global) {
    lua_pushcfunction(state, open_function);
    lua_pushstring(state, name);
    lua_call(state, 1, 1);
    if (set_global) {
        lua_pushvalue(state, -1);
        lua_setglobal(state, name);
    }
}
#else
#define automation_lua_requiref luaL_requiref
#endif

static int
automation_now_ms(int64_t *now_ms) {
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) {
        return -1;
    }
    *now_ms = (int64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000;
    return 0;
}

static void *
automation_lua_alloc(void *userdata,
                     void *pointer,
                     size_t old_size,
                     size_t new_size) {
    size_t *used = userdata;
    size_t previous_size = pointer != NULL ? old_size : 0;
    if (new_size == 0) {
        free(pointer);
        *used = previous_size <= *used ? *used - previous_size : 0;
        return NULL;
    }
    if (*used > AUTOMATION_MEMORY_LIMIT ||
        (new_size > previous_size &&
         new_size - previous_size > AUTOMATION_MEMORY_LIMIT - *used)) {
        return NULL;
    }
    if (new_size > previous_size) {
        uint64_t growth = (uint64_t)(new_size - previous_size);
        if (growth > AUTOMATION_CALLBACK_ALLOC_LIMIT ||
            callback_allocated_bytes >
                AUTOMATION_CALLBACK_ALLOC_LIMIT - growth) {
            return NULL;
        }
    }
    void *result = realloc(pointer, new_size);
    if (result != NULL) {
        if (new_size > previous_size) {
            callback_allocated_bytes += (uint64_t)(new_size - previous_size);
        }
        *used = *used - previous_size + new_size;
    }
    return result;
}

static void
automation_collect_garbage(lua_State *state) {
    if (state != NULL) {
        lua_gc(state, LUA_GCCOLLECT, 0);
    }
}

static void
automation_reclaim_after_memory_error(lua_State *state, int status) {
    if (status != LUA_ERRMEM) {
        return;
    }
    memory_error_pending = 1;
    automation_collect_garbage(state);
    memory_error_pending = 0;
}

static void
automation_free_events(automation_event_t *event) {
    while (event != NULL) {
        automation_event_t *next = event->next;
        free(event);
        event = next;
    }
}

static void
automation_event_queue_push_back(automation_event_queue_t *queue,
                                 automation_event_t *event) {
    event->next = NULL;
    if (queue->tail == NULL) {
        queue->head = event;
    } else {
        queue->tail->next = event;
    }
    queue->tail = event;
    queue->count++;
}

static void
automation_event_queue_push_front(automation_event_queue_t *queue,
                                  automation_event_t *event) {
    event->next = queue->head;
    queue->head = event;
    if (queue->tail == NULL) {
        queue->tail = event;
    }
    queue->count++;
}

static automation_event_t *
automation_event_queue_pop_front(automation_event_queue_t *queue) {
    automation_event_t *event = queue->head;
    if (event == NULL) {
        return NULL;
    }
    queue->head = event->next;
    if (queue->head == NULL) {
        queue->tail = NULL;
    }
    queue->count--;
    event->next = NULL;
    return event;
}

static automation_event_t *
automation_event_queue_detach_all(automation_event_queue_t *queue) {
    automation_event_t *event = queue->head;
    queue->head = NULL;
    queue->tail = NULL;
    queue->count = 0;
    return event;
}

static void
automation_clear_event_queue(void) {
    pthread_mutex_lock(&event_queue_mutex);
    automation_event_t *external =
        automation_event_queue_detach_all(&event_queue);
    automation_event_t *internal =
        automation_event_queue_detach_all(&internal_event_queue);
    internal_submissions_outstanding = 0;
    pthread_mutex_unlock(&event_queue_mutex);

    automation_free_events(external);
    automation_free_events(internal);
}

static int
automation_abs_index(lua_State *state, int index) {
    if (index > 0 || index <= LUA_REGISTRYINDEX) {
        return index;
    }
    return lua_gettop(state) + index + 1;
}

static void
automation_push_global_table(lua_State *state) {
#if LUA_VERSION_NUM >= 502
    lua_pushglobaltable(state);
#else
    lua_pushvalue(state, LUA_GLOBALSINDEX);
#endif
}

static void
automation_raw_get_global(lua_State *state, const char *name) {
    automation_push_global_table(state);
    lua_pushstring(state, name);
    lua_rawget(state, -2);
    lua_remove(state, -2);
}

static void
automation_set_raw_global(lua_State *state, const char *name, int value_index) {
    int value = automation_abs_index(state, value_index);
    automation_push_global_table(state);
    lua_pushstring(state, name);
    lua_pushvalue(state, value);
    lua_rawset(state, -3);
    lua_pop(state, 1);
}

static void
automation_set_integer_field(lua_State *state,
                             const char *key,
                             lua_Integer value) {
    lua_pushinteger(state, value);
    lua_setfield(state, -2, key);
}

static void
automation_set_string_field(lua_State *state,
                            const char *key,
                            const char *value) {
    lua_pushstring(state, value);
    lua_setfield(state, -2, key);
}

static void
automation_set_cfunction_field(lua_State *state,
                               const char *key,
                               lua_CFunction function) {
    lua_pushcfunction(state, function);
    lua_setfield(state, -2, key);
}

static void
automation_push_u16_array(lua_State *state,
                          const uint16_t *values,
                          uint16_t count) {
    lua_newtable(state);
    for (uint16_t i = 0; i < count; i++) {
        lua_pushinteger(state, values[i]);
        lua_rawseti(state, -2, i + 1);
    }
}

static int
automation_table_to_u16(lua_State *state,
                        int table_index,
                        uint16_t *values,
                        size_t count,
                        lua_Integer max_value) {
    int table = automation_abs_index(state, table_index);
    for (size_t i = 0; i < count; i++) {
        lua_rawgeti(state, table, (int)i + 1);
        lua_Integer value;
        int invalid =
            automation_get_integer(state, -1, 0, max_value, &value) != 0;
        lua_pop(state, 1);
        if (invalid) {
            return -1;
        }
        values[i] = (uint16_t)value;
    }
    return 0;
}

static void
automation_raw_get_field(lua_State *state, int index, const char *key) {
    int table = automation_abs_index(state, index);
    lua_pushstring(state, key);
    lua_rawget(state, table);
}

static void
automation_registry_set(lua_State *state, const char *key, int value_index) {
    int value = automation_abs_index(state, value_index);
    lua_pushstring(state, key);
    lua_pushvalue(state, value);
    lua_rawset(state, LUA_REGISTRYINDEX);
}

static void
automation_registry_get(lua_State *state, const char *key) {
    lua_pushstring(state, key);
    lua_rawget(state, LUA_REGISTRYINDEX);
}

// Call only inside a protected operation or Lua callback; number conversion
// may allocate.
static const char *
automation_optional_string(lua_State *state, int index) {
    int type = lua_type(state, index);
    if (type != LUA_TSTRING && type != LUA_TNUMBER) {
        return NULL;
    }
    return lua_tostring(state, index);
}

static void
automation_push_cookie_number(lua_State *state, unsigned long long cookie) {
#if LUA_VERSION_NUM >= 503
    if (cookie <= (unsigned long long)LUA_MAXINTEGER) {
        lua_pushinteger(state, (lua_Integer)cookie);
        return;
    }
#else
    // Use lua_pushinteger only when lua_Integer is wide enough to hold the
    // signed value without truncation; otherwise use a double (exact up to
    // 2^53) and rely on cookie_text for the lossless decimal value.
    if (sizeof(lua_Integer) >= sizeof(long long) &&
        cookie <= (unsigned long long)LLONG_MAX) {
        lua_pushinteger(state, (lua_Integer)cookie);
        return;
    }
#endif
    lua_pushnumber(state, (lua_Number)cookie);
}

static void
automation_push_timestamp(lua_State *state, int64_t timestamp_ms) {
#if LUA_VERSION_NUM >= 503
    if (timestamp_ms >= (int64_t)LUA_MININTEGER &&
        timestamp_ms <= (int64_t)LUA_MAXINTEGER) {
        lua_pushinteger(state, (lua_Integer)timestamp_ms);
        return;
    }
#endif
    // Lua 5.1/5.2 use 64-bit doubles for numbers; millisecond timestamps fit
    // exactly within the 53-bit mantissa for practical uptimes.
    lua_pushnumber(state, (lua_Number)timestamp_ms);
}

static int
automation_push_error(lua_State *state, const char *message) {
    lua_pushnil(state);
    lua_pushstring(state, message);
    return 2;
}

// Replace control characters (including newlines and ESC) with '?' so script
// supplied text cannot forge log lines or inject terminal escapes.
static size_t
automation_sanitize_text(char *destination,
                         size_t destination_size,
                         const char *source,
                         size_t source_length) {
    if (destination == NULL || destination_size == 0) {
        return 0;
    }
    size_t out = 0;
    if (source != NULL) {
        for (size_t i = 0; i < source_length && out + 1 < destination_size;
             i++) {
            unsigned char ch = (unsigned char)source[i];
            destination[out++] = (ch >= 0x20 && ch < 0x7f) ? (char)ch : '?';
        }
    }
    destination[out] = '\0';
    return out;
}

static size_t
automation_sanitize_cstring(char *destination,
                            size_t destination_size,
                            const char *source) {
    return automation_sanitize_text(destination,
                                    destination_size,
                                    source,
                                    source != NULL ? strlen(source) : 0);
}

static int
lua_instruction_hook_step(lua_State *state) {
    if (callback_deadline_ms > 0) {
        int64_t now_ms = 0;
        if (automation_now_ms(&now_ms) != 0 || now_ms >= callback_deadline_ms) {
            instruction_budget = 0;
            deadline_exhausted = 1;
            return luaL_error(state,
                              "automation callback time budget exceeded");
        }
    }
    if (instruction_budget > AUTOMATION_HOOK_INTERVAL) {
        instruction_budget -= AUTOMATION_HOOK_INTERVAL;
        return 0;
    }
    instruction_budget = 0;
    instruction_exhausted = 1;
    return luaL_error(state, "automation instruction limit exceeded");
}

static void
lua_instruction_hook(lua_State *state, lua_Debug *debug) {
    (void)debug;
    (void)lua_instruction_hook_step(state);
}

typedef int (*automation_lua_operation_t)(lua_State *state, void *data);

typedef struct {
    automation_lua_operation_t operation;
    void *data;
} automation_operation_t;

static int
automation_protected_trampoline(lua_State *state) {
    automation_operation_t *operation =
        (automation_operation_t *)lua_touserdata(state, 1);
    if (operation == NULL || operation->operation == NULL) {
        return luaL_error(state, "invalid automation operation");
    }
    return operation->operation(state, operation->data);
}

static int
automation_pcall(lua_State *state, int argument_count, int result_count) {
    int status = lua_pcall(state, argument_count, result_count, 0);
    if (status == LUA_ERRMEM) {
        memory_error_pending = 1;
    }
    return status;
}

static int
automation_push_registry_function(lua_State *state, const char *key) {
    automation_registry_get(state, key);
    return lua_isfunction(state, -1) ? 0 : -1;
}

static int
automation_run_protected(automation_lua_operation_t operation, void *data) {
    if (automation_state == NULL || protected_trampoline_ref < 0) {
        return -1;
    }
    if (!lua_checkstack(automation_state, 2)) {
        return -1;
    }
    lua_rawgeti(automation_state, LUA_REGISTRYINDEX, protected_trampoline_ref);
    automation_operation_t context;
    context.operation = operation;
    context.data = data;
    lua_pushlightuserdata(automation_state, &context);
    return automation_pcall(automation_state, 1, 0);
}

static void
automation_log_limited(const char *format, ...) {
    char message[AUTOMATION_LOG_MESSAGE_LIMIT + 128];
    va_list args;
    va_start(args, format);
    vsnprintf(message, sizeof(message), format, args);
    va_end(args);
    size_t length = strlen(message);
    if (automation_global_log_allowed(length)) {
        flog(NULL, "%s", message);
    }
}

static void
automation_log_lua_error(const char *label) {
    if (automation_state == NULL) {
        automation_log_limited("%s: unknown Lua error\n", label);
        return;
    }
    int type = lua_type(automation_state, -1);
    if (type == LUA_TSTRING) {
        size_t length = 0;
        const char *message = lua_tolstring(automation_state, -1, &length);
        char safe_message[AUTOMATION_LOG_MESSAGE_LIMIT + 1];
        automation_sanitize_text(
            safe_message, sizeof(safe_message), message, length);
        automation_log_limited("%s: %s\n", label, safe_message);
    } else if (type == LUA_TNUMBER) {
        automation_log_limited(
            "%s: %.14g\n", label, (double)lua_tonumber(automation_state, -1));
    } else {
        automation_log_limited("%s: unknown Lua error\n", label);
    }
}

static void
automation_report_lua_error(const char *label, int status) {
    if (status > 0) {
        automation_log_lua_error(label);
        lua_pop(automation_state, 1);
    } else {
        automation_log_limited("%s: Lua execution unavailable\n", label);
    }
}

static void
automation_reset_callback_quotas(void) {
    callback_log_lines = 0;
    callback_log_bytes = 0;
    callback_log_quota_notified = 0;
    callback_submissions = 0;
}

static void
automation_reset_global_log_limiter(void) {
    global_log_window_start_ms = 0;
    global_log_lines = 0;
    global_log_bytes = 0;
    global_log_window_ready = 0;
    global_log_quota_notified = 0;
}

static int
automation_abort_pending(void) {
    return instruction_exhausted || deadline_exhausted;
}

static int
automation_raise_abort(lua_State *state) {
    if (deadline_exhausted) {
        return luaL_error(state, "automation callback time budget exceeded");
    }
    return luaL_error(state, "automation instruction limit exceeded");
}

static int
automation_clear_and_raise_abort(lua_State *state) {
    lua_settop(state, 0);
    return automation_raise_abort(state);
}

static int64_t
automation_callback_deadline(int64_t now_ms) {
    int64_t deadline = now_ms + AUTOMATION_CALLBACK_BUDGET_MS;
    if (active_dispatch_deadline_ms > 0 &&
        active_dispatch_deadline_ms < deadline) {
        deadline = active_dispatch_deadline_ms;
    }
    return deadline;
}

// Hook chains (before-request hooks and after-response hooks) share one
// wall-clock deadline and one log/submission quota. Lifecycle/event callbacks
// and script loading still run with fresh per-callback budgets.
static int
automation_begin_budget_chain(void) {
    if (callback_chain_depth > 0) {
        callback_chain_depth++;
        return 0;
    }
    int64_t now_ms = 0;
    if (automation_now_ms(&now_ms) != 0) {
        return -1;
    }
    callback_deadline_ms = automation_callback_deadline(now_ms);
    automation_reset_callback_quotas();
    callback_chain_depth = 1;
    return 0;
}

static void
automation_end_budget_chain(void) {
    if (callback_chain_depth <= 0) {
        return;
    }
    callback_chain_depth--;
    if (callback_chain_depth == 0) {
        callback_deadline_ms = 0;
    }
}

#if LUA_VERSION_NUM >= 502
static unsigned int automation_gc_counter;
#endif

static int
automation_run_budgeted(const char *label,
                        automation_lua_operation_t operation,
                        void *data,
                        int chain_member) {
    if (automation_state == NULL) {
        return -1;
    }
    // Lua 5.1/LuaJIT do not retry allocations after GC on failure; reclaim
    // unreachable garbage left by a previous rejected allocation when memory
    // pressure is high or periodically, rather than on every callback.
#if LUA_VERSION_NUM < 502
    automation_collect_garbage(automation_state);
#else
    automation_gc_counter++;
    if (automation_memory_used >= AUTOMATION_MEMORY_LIMIT / 2U ||
        (automation_gc_counter % 64U) == 0U) {
        automation_collect_garbage(automation_state);
    }
#endif
    callback_allocated_bytes = 0;
    memory_error_pending = 0;
    instruction_budget = AUTOMATION_INSTRUCTION_LIMIT;
    instruction_exhausted = 0;
    deadline_exhausted = 0;
    if (chain_member) {
        unsigned int remaining_ms = 0;
        if (callback_chain_depth <= 0 ||
            automation_deadline_remaining_ms(&remaining_ms) != 0) {
            automation_log_limited(
                "%s: automation callback time budget exceeded\n", label);
            return -1;
        }
    } else {
        automation_reset_callback_quotas();
        callback_deadline_ms = 0;
        int64_t now_ms = 0;
        if (automation_now_ms(&now_ms) != 0) {
            automation_log_limited("%s: clock unavailable\n", label);
            return -1;
        }
        callback_deadline_ms = automation_callback_deadline(now_ms);
    }
    lua_sethook(automation_state,
                lua_instruction_hook,
                LUA_MASKCOUNT,
                AUTOMATION_HOOK_INTERVAL);
    int status = automation_run_protected(operation, data);
    lua_sethook(automation_state, NULL, 0, 0);
    // A blocking C library call can return after the deadline without another
    // Lua hook invocation; enforce the deadline again after the callback.
    if (!deadline_exhausted && callback_deadline_ms > 0) {
        int64_t now_ms = 0;
        if (automation_now_ms(&now_ms) != 0 || now_ms >= callback_deadline_ms) {
            deadline_exhausted = 1;
        }
    }
    if (!chain_member) {
        callback_deadline_ms = 0;
    }
    if (memory_error_pending) {
        automation_collect_garbage(automation_state);
        memory_error_pending = 0;
    }
    if (deadline_exhausted || instruction_exhausted) {
        if (status > 0) {
            lua_pop(automation_state, 1);
        }
        automation_log_limited(
            deadline_exhausted
                ? "%s: automation callback time budget exceeded\n"
                : "%s: automation instruction limit exceeded\n",
            label);
        return -1;
    }
    if (status != LUA_OK) {
        automation_report_lua_error(label, status);
        return -1;
    }
    return 0;
}

static int
lua_automation_pcall(lua_State *state) {
    int argument_count = lua_gettop(state);
    if (argument_count < 1) {
        return luaL_error(state, "bad argument #1 to 'pcall' (value expected)");
    }
    int status = automation_pcall(state, argument_count - 1, LUA_MULTRET);
    automation_reclaim_after_memory_error(state, status);
    // Script pcall/xpcall must not be able to swallow instruction or deadline
    // exhaustion; re-raise until the protected top-level callback catches it.
    if (automation_abort_pending()) {
        return automation_clear_and_raise_abort(state);
    }
    if (status == LUA_OK) {
        lua_pushboolean(state, 1);
        lua_insert(state, 1);
        return lua_gettop(state);
    }
    lua_pushboolean(state, 0);
    lua_insert(state, -2);
    return 2;
}

static int
lua_automation_xpcall(lua_State *state) {
    luaL_checkany(state, 1);
    luaL_checktype(state, 2, LUA_TFUNCTION);
    int argument_count = lua_gettop(state);
    int target_argument_count = argument_count - 2;
#if LUA_VERSION_NUM < 502
    target_argument_count = 0;
#endif

    // Arrange [handler, target, args...] so the target can be run without a
    // script message handler. The handler is only invoked afterwards under a
    // separate protected call while the instruction hook remains active.
    lua_pushvalue(state, 2);
    lua_insert(state, 1);
    lua_remove(state, 3);
#if LUA_VERSION_NUM < 502
    lua_settop(state, 2);
#endif
    int status = automation_pcall(state, target_argument_count, LUA_MULTRET);
    automation_reclaim_after_memory_error(state, status);
    if (automation_abort_pending()) {
        return automation_clear_and_raise_abort(state);
    }
    if (status == LUA_OK) {
        lua_remove(state, 1);
        lua_pushboolean(state, 1);
        lua_insert(state, 1);
        return lua_gettop(state);
    }
    if (status == LUA_ERRMEM) {
        lua_remove(state, 1);
        lua_pushboolean(state, 0);
        lua_insert(state, 1);
        return 2;
    }

    // Stack is [handler, error]. Invoke the message handler in a protected
    // call so an error or instruction exhaustion inside it stays contained.
    int handler_status = automation_pcall(state, 1, 1);
    automation_reclaim_after_memory_error(state, handler_status);
    if (automation_abort_pending()) {
        return automation_clear_and_raise_abort(state);
    }
    if (handler_status != LUA_OK) {
        lua_pop(state, 1);
        lua_pushliteral(state, "error in error handling");
    }
    lua_pushboolean(state, 0);
    lua_insert(state, 1);
    return 2;
}

static int
automation_get_integer(lua_State *state,
                       int index,
                       lua_Integer minimum,
                       lua_Integer maximum,
                       lua_Integer *value) {
    if (lua_type(state, index) != LUA_TNUMBER) {
        return -1;
    }
#if LUA_VERSION_NUM >= 503
    if (lua_isinteger(state, index)) {
        lua_Integer parsed = lua_tointeger(state, index);
        if (parsed < minimum || parsed > maximum) {
            return -1;
        }
        *value = parsed;
        return 0;
    }
#endif
    // Accept integral floating-point numbers (for example 2.0) on every Lua
    // version while rejecting strings, non-integral values, and out-of-range
    // numbers before converting to lua_Integer.
    lua_Number number = lua_tonumber(state, index);
    if (number != number || number < (lua_Number)minimum ||
        number > (lua_Number)maximum) {
        return -1;
    }
    lua_Integer parsed = (lua_Integer)number;
    if ((lua_Number)parsed != number || parsed < minimum || parsed > maximum) {
        return -1;
    }
    *value = parsed;
    return 0;
}

// Async submit_write_to and legacy synchronous read/write helpers share the
// per-callback quota so a callback cannot bypass limits through legacy calls.
static int
automation_consume_submission_quota(void) {
    if (callback_submissions >= AUTOMATION_SUBMISSION_QUOTA) {
        return -1;
    }
    callback_submissions++;
    return 0;
}

static int
automation_call_registry_function(lua_State *state,
                                  const char *key,
                                  int result_count) {
    int argument_count = lua_gettop(state);
    if (automation_push_registry_function(state, key) != 0) {
        return luaL_error(state, "automation helper unavailable");
    }
    lua_insert(state, 1);
    int status = automation_pcall(state, argument_count, result_count);
    automation_reclaim_after_memory_error(state, status);
    if (status != LUA_OK) {
        return lua_error(state);
    }
    return result_count == LUA_MULTRET ? lua_gettop(state) : result_count;
}

static void
automation_charge_instruction_cost(lua_State *state, uint64_t cost) {
    if (cost == 0) {
        return;
    }
    if (instruction_budget <= 0 || cost >= (uint64_t)instruction_budget) {
        instruction_budget = 0;
        instruction_exhausted = 1;
        luaL_error(state, "automation instruction limit exceeded");
    }
    instruction_budget -= (int)cost;
}

static int
lua_automation_string_rep(lua_State *state) {
    size_t length = 0;
    luaL_checklstring(state, 1, &length);
    size_t separator_length = 0;
    luaL_optlstring(state, 3, "", &separator_length);

    uint64_t limit = AUTOMATION_MEMORY_LIMIT;
    uint64_t repeat_count = limit + 1;
    if (lua_type(state, 2) != LUA_TNUMBER) {
        return luaL_argerror(state, 2, "number expected");
    }
    lua_Number raw = lua_tonumber(state, 2);
    // Reject NaN/infinity and non-integral counts. Values beyond 2^53 are
    // already integral as doubles, so only inspect the exact range.
    if (raw != raw || raw > DBL_MAX || raw < -DBL_MAX) {
        return luaL_argerror(state, 2, "number has no integer representation");
    }
    if (raw >= -9007199254740992.0 && raw <= 9007199254740992.0) {
        long long parsed = (long long)raw;
        if ((lua_Number)parsed != raw) {
            return luaL_argerror(
                state, 2, "number has no integer representation");
        }
        if (parsed <= 0) {
            repeat_count = 0;
        } else if ((uint64_t)parsed <= limit) {
            repeat_count = (uint64_t)parsed;
        }
    } else if (raw < 0) {
        repeat_count = 0;
    }

    uint64_t base_length = (uint64_t)length;
    uint64_t separator = (uint64_t)separator_length;
    if (repeat_count > limit) {
        // Only an empty result can be valid for a huge repeat count: empty
        // base string and no separator.
        if (base_length == 0 && separator == 0) {
            lua_pushliteral(state, "");
            return 1;
        }
        return luaL_error(state, "string.rep result exceeds memory limit");
    }
    if (repeat_count == 0) {
        lua_pushliteral(state, "");
        return 1;
    }
    uint64_t total = 0;
    if (base_length > 0) {
        if (base_length > limit / repeat_count) {
            return luaL_error(state, "string.rep result exceeds memory limit");
        }
        total = base_length * repeat_count;
    }
    if (separator > 0 && repeat_count > 1) {
        uint64_t gaps = repeat_count - 1;
        if (separator > limit || separator > (limit - total) / gaps) {
            return luaL_error(state, "string.rep result exceeds memory limit");
        }
        total += separator * gaps;
    }
    if (total == 0) {
        lua_pushliteral(state, "");
        return 1;
    }
    uint64_t repeat_cost = total / 64U + 1U;
    automation_charge_instruction_cost(state, repeat_cost);
    return automation_call_registry_function(
        state, AUTOMATION_REGISTRY_STRING_REP, 1);
}

static int
lua_automation_string_bounded_transform(lua_State *state) {
    const char *registry_key = lua_tostring(state, lua_upvalueindex(1));
    if (registry_key == NULL) {
        return luaL_error(state, "automation helper unavailable");
    }
    size_t length = 0;
    luaL_checklstring(state, 1, &length);
    uint64_t cost = (uint64_t)length / 64U + 1U;
    automation_charge_instruction_cost(state, cost);
    return automation_call_registry_function(state, registry_key, 1);
}

static int
lua_automation_string_format(lua_State *state) {
    int argument_count = lua_gettop(state);
    uint64_t estimated = 0;
    for (int i = 1; i <= argument_count; i++) {
        int type = lua_type(state, i);
        if (type == LUA_TSTRING) {
            estimated += (uint64_t)lua_rawlen(state, i);
        } else if (type == LUA_TNUMBER || type == LUA_TBOOLEAN ||
                   type == LUA_TNIL) {
            estimated += 32U;
        } else {
            return luaL_argerror(
                state, i, "string.format supports primitive values only");
        }
    }
    size_t format_length = 0;
    const char *format = luaL_checklstring(state, 1, &format_length);
    for (size_t i = 0; i < format_length; i++) {
        if (format[i] != '%') {
            continue;
        }
        i++;
        if (i < format_length && format[i] == '%') {
            continue;
        }
        // Estimate the widest possible formatted output including width and
        // precision digits, not just input string lengths.
        uint64_t spec_cost = 400U;
        uint64_t digits = 0;
        while (i < format_length &&
               (format[i] == '-' || format[i] == '+' || format[i] == ' ' ||
                format[i] == '#' || format[i] == '0')) {
            i++;
        }
        while (i < format_length && format[i] >= '0' && format[i] <= '9') {
            digits = digits * 10U + (uint64_t)(format[i] - '0');
            i++;
        }
        if (i < format_length && format[i] == '.') {
            i++;
            uint64_t precision = 0;
            while (i < format_length && format[i] >= '0' && format[i] <= '9') {
                precision = precision * 10U + (uint64_t)(format[i] - '0');
                i++;
            }
            spec_cost += precision;
        }
        spec_cost += digits;
        if (estimated > UINT64_MAX - spec_cost) {
            estimated = UINT64_MAX;
        } else {
            estimated += spec_cost;
        }
    }
    uint64_t cost = estimated / 64U + 1U;
    automation_charge_instruction_cost(state, cost);
    return automation_call_registry_function(
        state, AUTOMATION_REGISTRY_STRING_FORMAT, 1);
}

static int
lua_automation_string_byte(lua_State *state) {
    size_t length = 0;
    luaL_checklstring(state, 1, &length);
    uint64_t cost = (uint64_t)length / 8U + 1U;
    automation_charge_instruction_cost(state, cost);
    return automation_call_registry_function(
        state, AUTOMATION_REGISTRY_STRING_BYTE, LUA_MULTRET);
}

static int
lua_automation_string_char(lua_State *state) {
    int argument_count = lua_gettop(state);
    uint64_t cost = (uint64_t)argument_count * 2U + 1U;
    automation_charge_instruction_cost(state, cost);
    return automation_call_registry_function(
        state, AUTOMATION_REGISTRY_STRING_CHAR, 1);
}

static int
lua_automation_tostring(lua_State *state) {
    int type = lua_type(state, 1);
    if (type == LUA_TSTRING) {
        lua_settop(state, 1);
        return 1;
    }
    if (type != LUA_TNUMBER && type != LUA_TBOOLEAN && type != LUA_TNIL) {
        return luaL_error(state, "tostring supports only primitive values");
    }
    return automation_call_registry_function(
        state, AUTOMATION_REGISTRY_TOSTRING, 1);
}

static int
lua_automation_tonumber(lua_State *state) {
    uint64_t cost = 1U;
    if (lua_type(state, 1) == LUA_TSTRING) {
        cost += (uint64_t)lua_rawlen(state, 1) / 8U;
    }
    automation_charge_instruction_cost(state, cost);
    return automation_call_registry_function(
        state, AUTOMATION_REGISTRY_TONUMBER, 1);
}

static int
automation_require_plain_table(lua_State *state,
                               int index,
                               const char *function_name,
                               size_t *length) {
    int table = automation_abs_index(state, index);
    luaL_checktype(state, table, LUA_TTABLE);
    if (lua_getmetatable(state, table)) {
        lua_pop(state, 1);
        return luaL_argerror(state, table, "table must not have a metatable");
    }
    *length = lua_rawlen(state, table);
    if (*length > AUTOMATION_TABLE_LENGTH_LIMIT) {
        return luaL_error(state, "%s table too large", function_name);
    }
    return table;
}

static int
lua_automation_table_concat(lua_State *state) {
    size_t length = 0;
    int table =
        automation_require_plain_table(state, 1, "table.concat", &length);
    size_t ignored_separator_length = 0;
    luaL_optlstring(state, 2, "", &ignored_separator_length);
    lua_Integer start = 1;
    lua_Integer end = (lua_Integer)length;
    if (!lua_isnoneornil(state, 3)) {
        if (automation_get_integer(
                state, 3, 1, (lua_Integer)length + 1, &start) != 0) {
            return luaL_error(state, "table.concat start out of range");
        }
    }
    if (!lua_isnoneornil(state, 4)) {
        if (automation_get_integer(state, 4, 0, (lua_Integer)length, &end) !=
            0) {
            return luaL_error(state, "table.concat end out of range");
        }
    }
    if (start > end) {
        lua_pushliteral(state, "");
        return 1;
    }
    // The native C implementation converts every numeric element without
    // invoking Lua hooks. Charge a proportional instruction cost so repeated
    // full-table conversions cannot bypass the callback budget.
    uint64_t element_count = (uint64_t)(end - start + 1);
    uint64_t instruction_cost =
        element_count * (uint64_t)AUTOMATION_TABLE_CONCAT_INSTRUCTION_COST;
    automation_charge_instruction_cost(state, instruction_cost);
    uint64_t byte_cost = 0;
    for (lua_Integer i = start; i <= end; i++) {
        lua_rawgeti(state, table, (int)i);
        int type = lua_type(state, -1);
        if (type != LUA_TSTRING && type != LUA_TNUMBER) {
            lua_pop(state, 1);
            return luaL_error(state, "table.concat table contains holes");
        }
        if (type == LUA_TSTRING) {
            uint64_t length_bytes = (uint64_t)lua_rawlen(state, -1);
            uint64_t cost = length_bytes / 64U;
            byte_cost =
                UINT64_MAX - byte_cost < cost ? UINT64_MAX : byte_cost + cost;
        }
        lua_pop(state, 1);
    }
    if (ignored_separator_length > 0 && element_count > 1) {
        uint64_t separator_bytes = (uint64_t)ignored_separator_length;
        if (element_count - 1 > UINT64_MAX / separator_bytes) {
            byte_cost = UINT64_MAX;
        } else {
            uint64_t cost = ((element_count - 1) * separator_bytes) / 64U;
            byte_cost =
                UINT64_MAX - byte_cost < cost ? UINT64_MAX : byte_cost + cost;
        }
    }
    automation_charge_instruction_cost(state, byte_cost);
    return automation_call_registry_function(
        state, AUTOMATION_REGISTRY_TABLE_CONCAT, 1);
}

static int
lua_automation_table_insert(lua_State *state) {
    size_t length = 0;
    automation_require_plain_table(state, 1, "table.insert", &length);
    int argument_count = lua_gettop(state);
    if (argument_count != 2 && argument_count != 3) {
        return luaL_error(state, "wrong number of arguments to 'insert'");
    }
    if (length >= AUTOMATION_TABLE_LENGTH_LIMIT) {
        return luaL_error(state, "table.insert table too large");
    }
    if (argument_count == 3) {
        lua_Integer position = 0;
        if (automation_get_integer(
                state, 2, 1, (lua_Integer)length + 1, &position) != 0) {
            return luaL_error(state, "table.insert position out of range");
        }
    }
    automation_charge_instruction_cost(state, (uint64_t)length + 1U);
    return automation_call_registry_function(
        state, AUTOMATION_REGISTRY_TABLE_INSERT, 0);
}

static int
lua_automation_table_remove(lua_State *state) {
    size_t length = 0;
    automation_require_plain_table(state, 1, "table.remove", &length);
    int argument_count = lua_gettop(state);
    if (argument_count != 1 && argument_count != 2) {
        return luaL_error(state, "wrong number of arguments to 'remove'");
    }
    if (argument_count == 2 && !lua_isnil(state, 2)) {
        lua_Integer position = 0;
        if (automation_get_integer(
                state, 2, 1, (lua_Integer)length + 1, &position) != 0) {
            return luaL_error(state, "table.remove position out of range");
        }
    }
    automation_charge_instruction_cost(state, (uint64_t)length + 1U);
    return automation_call_registry_function(
        state, AUTOMATION_REGISTRY_TABLE_REMOVE, 1);
}

static int
automation_is_lua_function(lua_State *state, int index) {
    int function_index = automation_abs_index(state, index);
    if (!lua_isfunction(state, function_index) ||
        lua_iscfunction(state, function_index)) {
        return 0;
    }
    int top = lua_gettop(state);
    lua_pushvalue(state, function_index);
    lua_Debug info;
    memset(&info, 0, sizeof(info));
    int ok = lua_getinfo(state, ">S", &info);
    lua_settop(state, top);
    if (!ok || info.what == NULL || info.linedefined < 0) {
        return 0;
    }
    return strcmp(info.what, "Lua") == 0 || strcmp(info.what, "main") == 0;
}

static int
lua_automation_table_sort(lua_State *state) {
    size_t length = 0;
    int table = automation_require_plain_table(state, 1, "table.sort", &length);
    int argument_count = lua_gettop(state);
    if (argument_count > 2) {
        return luaL_error(state, "wrong number of arguments to 'sort'");
    }
    int custom_comparator = argument_count == 2 && !lua_isnil(state, 2);
    if (custom_comparator && !automation_is_lua_function(state, 2)) {
        // C functions (and LuaJIT fast functions masquerading as Lua
        // functions) would execute O(n log n) calls without invoking the Lua
        // instruction hook, bypassing the callback budget.
        return luaL_argerror(state, 2, "Lua function expected");
    }
    // Work on an internal snapshot containing only primitive values. Lua
    // callbacks (custom comparator or element metamethods) must never be able
    // to mutate the data being sorted after validation/cost accounting, and
    // elements with metatables are rejected outright so comparisons cannot
    // invoke hook-free C metamethods.
    lua_newtable(state);
    int snapshot = lua_gettop(state);
    size_t max_string_length = 0;
    int element_type = -1;
    for (size_t i = 1; i <= length; i++) {
        lua_rawgeti(state, table, (int)i);
        int type = lua_type(state, -1);
        if (type != LUA_TSTRING && type != LUA_TNUMBER) {
            return luaL_error(
                state, "table.sort supports only string and number elements");
        }
        if (element_type == -1) {
            element_type = type;
        } else if (element_type != type) {
            return luaL_error(
                state, "table.sort does not support mixed element types");
        }
        if (type == LUA_TSTRING) {
            size_t string_length = lua_rawlen(state, -1);
            if (string_length > max_string_length) {
                max_string_length = string_length;
            }
        }
        lua_rawseti(state, snapshot, (int)i);
    }
    // The native C sort performs string comparisons without invoking Lua
    // hooks. Charge a proportional cost based on n*log2(n) comparisons and the
    // longest string so long-string sorts cannot block past the instruction or
    // wall-clock budget.
    uint64_t comparisons = 0;
    if (length > 1) {
        size_t levels = 0;
        for (size_t n = length - 1; n > 0; n >>= 1) {
            levels++;
        }
        comparisons = (uint64_t)length * (uint64_t)levels;
    }
    uint64_t per_comparison = 1;
    if (max_string_length > 16) {
        per_comparison += (uint64_t)(max_string_length / 16);
    }
    uint64_t sort_cost = UINT64_MAX;
    if (per_comparison == 0 || comparisons <= UINT64_MAX / per_comparison) {
        sort_cost = comparisons * per_comparison;
    }
    automation_charge_instruction_cost(state, sort_cost);

    if (automation_push_registry_function(
            state, AUTOMATION_REGISTRY_TABLE_SORT) != 0) {
        return luaL_error(state, "automation helper unavailable");
    }
    lua_pushvalue(state, snapshot);
    if (custom_comparator) {
        lua_pushvalue(state, 2);
    }
    int status = automation_pcall(state, custom_comparator ? 2 : 1, 0);
    automation_reclaim_after_memory_error(state, status);
    if (status != LUA_OK) {
        return lua_error(state);
    }
    for (size_t i = 1; i <= length; i++) {
        lua_rawgeti(state, snapshot, (int)i);
        lua_rawseti(state, table, (int)i);
    }
    lua_settop(state, argument_count);
    return 0;
}

static unsigned int
automation_allocate_target_id(void) {
    if (next_target_id == 0 || next_target_id > AUTOMATION_TARGET_ID_MAX) {
        // Never reuse IDs after the monotonic range is exhausted: scripts may
        // still hold old IDs, which must not alias newly issued endpoints.
        return 0;
    }
    return next_target_id++;
}

static unsigned int
automation_store_target(const request_t *request) {
    for (size_t i = 0; i < AUTOMATION_TARGET_CAPACITY; i++) {
        request_t *saved = &targets[i].request;
        if (targets[i].id != 0 && saved->format == request->format &&
            saved->slave_id == request->slave_id &&
            saved->resolved_ip_type == request->resolved_ip_type &&
            strcmp(saved->resolved_ip, request->resolved_ip) == 0 &&
            ((request->format == 1 &&
              strcmp(saved->serial_id, request->serial_id) == 0) ||
             (request->format == 0 && saved->ip_type == request->ip_type &&
              strcmp(saved->ip, request->ip) == 0 &&
              strcmp(saved->port, request->port) == 0))) {
            // Refresh metadata such as the latest pinned address without
            // changing the stable target ID.
            targets[i].request = *request;
            return targets[i].id;
        }
    }
    unsigned int id = automation_allocate_target_id();
    if (id == 0) {
        return 0;
    }
    size_t slot = (id - 1) % AUTOMATION_TARGET_CAPACITY;
    targets[slot].id = id;
    targets[slot].request = *request;
    return id;
}

static int
automation_push_target(lua_State *state, const request_t *request) {
    unsigned int id = automation_store_target(request);
    if (id == 0) {
        return -1;
    }
    lua_newtable(state);
    automation_set_integer_field(state, "id", id);
    return 0;
}

static int
automation_global_log_allowed(size_t length) {
    int64_t now_ms = 0;
    if (automation_now_ms(&now_ms) != 0) {
        now_ms = global_log_window_start_ms;
    }
    if (!global_log_window_ready || now_ms < global_log_window_start_ms ||
        now_ms - global_log_window_start_ms >=
            AUTOMATION_GLOBAL_LOG_WINDOW_MS) {
        global_log_window_ready = 1;
        global_log_window_start_ms = now_ms;
        global_log_lines = 0;
        global_log_bytes = 0;
        global_log_quota_notified = 0;
    }
    if (global_log_lines >= AUTOMATION_GLOBAL_LOG_LINE_QUOTA ||
        length > AUTOMATION_GLOBAL_LOG_BYTE_QUOTA ||
        global_log_bytes > AUTOMATION_GLOBAL_LOG_BYTE_QUOTA - length) {
        if (!global_log_quota_notified) {
            global_log_quota_notified = 1;
            flog(NULL,
                 "automation: global log rate limit exceeded; further "
                 "messages dropped\n");
        }
        return 0;
    }
    global_log_lines++;
    global_log_bytes += length;
    return 1;
}

static int
lua_gateway_log(lua_State *state) {
    size_t message_length = 0;
    const char *message = luaL_checklstring(state, 1, &message_length);
    char safe_message[AUTOMATION_LOG_MESSAGE_LIMIT + 1];
    automation_sanitize_text(
        safe_message, sizeof(safe_message), message, message_length);
    size_t safe_length = strlen(safe_message);
    if (callback_log_lines >= AUTOMATION_LOG_LINE_QUOTA ||
        callback_log_bytes + safe_length > AUTOMATION_LOG_BYTE_QUOTA) {
        if (!callback_log_quota_notified) {
            callback_log_quota_notified = 1;
            static const char notice[] =
                "automation: log quota exceeded; further messages dropped\n";
            if (automation_global_log_allowed(sizeof(notice) - 1)) {
                flog(NULL, "%s", notice);
            }
        }
        return 0;
    }
    if (!automation_global_log_allowed(safe_length)) {
        return 0;
    }
    callback_log_lines++;
    callback_log_bytes += safe_length;
    flog(NULL, "automation: %s\n", safe_message);
    return 0;
}

static int
lua_gateway_now_ms(lua_State *state) {
    int64_t now;
    if (automation_now_ms(&now) != 0) {
        return automation_push_error(state, "monotonic clock unavailable");
    }
    automation_push_timestamp(state, now);
    return 1;
}

static uint16_t
automation_request_value_count(const request_t *request) {
    return (request_function_is_read(request->function) ||
            request_function_is_multi_write(request->function))
               ? request->register_count
               : 0;
}

static void
automation_push_request_values(lua_State *state, const request_t *request) {
    automation_push_u16_array(
        state, request->data, automation_request_value_count(request));
    lua_setfield(state, -2, "values");
}

static void
automation_push_request_common(lua_State *state,
                               const request_t *request,
                               int event_style) {
    char cookie_text[32];
    snprintf(cookie_text,
             sizeof(cookie_text),
             "%llu",
             (unsigned long long)request->cookie);
    automation_push_cookie_number(state, request->cookie);
    lua_setfield(state, -2, "cookie");
    automation_set_string_field(state, "cookie_text", cookie_text);
    automation_set_integer_field(state, "flags", request->flags);
    automation_set_integer_field(state, "format", request->format);
    automation_set_integer_field(state, "slave_id", request->slave_id);
    automation_set_integer_field(state, "function_code", request->function);
    automation_set_integer_field(state,
                                 event_style ? "register_address" : "address",
                                 request->register_addr + 1);
    automation_set_integer_field(state,
                                 event_style ? "register_count" : "count",
                                 request->register_count);
    if (request->format == 1) {
        automation_set_string_field(state, "serial_id", request->serial_id);
    } else {
        automation_set_integer_field(state, "ip_type", request->ip_type);
        automation_set_string_field(state, "ip", request->ip);
        automation_set_string_field(state, "port", request->port);
    }
    automation_push_request_values(state, request);
}

static void
automation_push_request(lua_State *state, const request_t *request) {
    lua_newtable(state);
    automation_push_request_common(state, request, 0);
}

// Returns 0 when present and valid, 1 when absent and optional, -1 otherwise.
static int
automation_read_integer_field(lua_State *state,
                              int table,
                              const char *key,
                              lua_Integer minimum,
                              lua_Integer maximum,
                              int optional,
                              lua_Integer *value) {
    automation_raw_get_field(state, table, key);
    if (lua_isnil(state, -1)) {
        lua_pop(state, 1);
        return optional ? 1 : -1;
    }
    int result = automation_get_integer(state, -1, minimum, maximum, value);
    lua_pop(state, 1);
    return result == 0 ? 0 : -1;
}

static int
automation_request_from_table(lua_State *state, int index, request_t *request) {
    int table = automation_abs_index(state, index);
    if (!lua_istable(state, table)) {
        return -1;
    }
    lua_Integer value = 0;
    int field_result = automation_read_integer_field(
        state, table, "address", 1, REQUEST_MAX_ADDRESS_ONE_BASED, 1, &value);
    if (field_result < 0) {
        return -1;
    }
    if (field_result == 0) {
        request->register_addr = (uint32_t)value - 1;
    }

    lua_Integer max_count =
        request->function == 6 ? UINT16_MAX : REQUEST_MAX_WRITE_REGISTERS;
    if (request_function_is_read(request->function)) {
        max_count = REQUEST_MAX_READ_REGISTERS;
    }
    field_result = automation_read_integer_field(
        state, table, "count", 0, max_count, 1, &value);
    if (field_result < 0) {
        return -1;
    }
    if (field_result == 0) {
        request->register_count = (uint16_t)value;
    }

    automation_raw_get_field(state, table, "values");
    if (!lua_istable(state, -1)) {
        lua_pop(state, 1);
        return -1;
    }
    size_t count = lua_rawlen(state, -1);
    size_t max_values = request_function_is_read(request->function)
                            ? REQUEST_MAX_READ_REGISTERS
                            : REQUEST_MAX_WRITE_REGISTERS;
    lua_Integer max_value = (request->function == 1 || request->function == 2 ||
                             request->function == 15)
                                ? 1
                                : UINT16_MAX;
    int invalid =
        count > max_values ||
        ((request->function == 5 || request->function == 6) && count != 0) ||
        ((request->function == 15 || request->function == 16) &&
         count != request->register_count);
    if (invalid || automation_table_to_u16(
                       state, -1, request->data, count, max_value) != 0) {
        lua_pop(state, 1);
        return -1;
    }
    lua_pop(state, 1);
    return 0;
}

static const char *
automation_function_handler(uint8_t function, int after) {
    static const struct {
        uint8_t function;
        const char *before;
        const char *after;
    } handlers[] = {
        {1, "on_before_read_coils", "on_after_read_coils"},
        {2, "on_before_read_discrete_inputs", "on_after_read_discrete_inputs"},
        {3, "on_before_read_registers", "on_after_read_registers"},
        {4, "on_before_read_input_registers", "on_after_read_input_registers"},
        {5, "on_before_write_coil", "on_after_write_coil"},
        {6, "on_before_write_register", "on_after_write_register"},
        {15, "on_before_write_coils", "on_after_write_coils"},
        {16, "on_before_write_registers", "on_after_write_registers"},
    };
    for (size_t i = 0; i < sizeof(handlers) / sizeof(handlers[0]); i++) {
        if (handlers[i].function == function) {
            return after ? handlers[i].after : handlers[i].before;
        }
    }
    return NULL;
}

typedef struct {
    const char *handler;
    request_t *request;
    char *reason;
    size_t reason_size;
    int result;
} automation_interceptor_context_t;

static int
automation_interceptor_operation(lua_State *state, void *data) {
    automation_interceptor_context_t *context = data;
    int base = lua_gettop(state);
    int result = 0;
    automation_raw_get_global(state, context->handler);
    if (!lua_isfunction(state, -1)) {
        goto done;
    }
    automation_push_request(state, context->request);
    lua_pushvalue(state, -1);
    lua_insert(state, base + 1);
    int request_index = base + 1;
    lua_call(state, 1, 2);

    if (lua_isboolean(state, base + 2) && !lua_toboolean(state, base + 2)) {
        const char *message = automation_optional_string(state, base + 3);
        automation_sanitize_cstring(context->reason,
                                    context->reason_size,
                                    message != NULL ? message
                                                    : "rejected by automation");
        result = 1;
        goto done;
    }

    automation_raw_get_field(state, request_index, "cancel");
    const char *cancel = automation_optional_string(state, -1);
    if (cancel != NULL) {
        automation_sanitize_cstring(
            context->reason, context->reason_size, cancel);
        result = 1;
        goto done;
    }
    lua_pop(state, 1);

    request_t updated = *context->request;
    if (automation_request_from_table(state, request_index, &updated) != 0) {
        result = -1;
        goto done;
    }
    *context->request = updated;

done:
    lua_settop(state, base);
    context->result = result;
    return 0;
}

static int
automation_call_interceptor(const char *handler,
                            request_t *request,
                            char *reason,
                            size_t reason_size) {
    automation_interceptor_context_t context = {
        .handler = handler,
        .request = request,
        .reason = reason,
        .reason_size = reason_size,
        .result = 0,
    };
    if (automation_run_budgeted("automation interceptor failed",
                                automation_interceptor_operation,
                                &context,
                                1) != 0) {
        return -1;
    }
    return context.result;
}

static modbus_t *
automation_modbus_new_rtu(const request_t *request, const char *device) {
#ifdef HAVE_MODBUS_RTU_FLOW_CONTROL
    return modbus_new_rtu(device,
                          request->serial_baud,
                          request->serial_parity,
                          request->serial_data_bits,
                          request->serial_stop_bits,
                          0);
#else
    return modbus_new_rtu(device,
                          request->serial_baud,
                          request->serial_parity,
                          request->serial_data_bits,
                          request->serial_stop_bits);
#endif
}

static int
automation_modbus_read_registers(modbus_t *ctx,
                                 int address,
                                 int count,
                                 uint16_t *values) {
#ifdef HAVE_MODBUS_UINT16_REGISTER_BUFFERS
    return modbus_read_registers(ctx, address, count, values);
#else
    return modbus_read_registers(ctx, address, count, (uint8_t *)values);
#endif
}

static int
automation_deadline_remaining_ms(unsigned int *remaining_ms) {
    if (callback_deadline_ms <= 0) {
        return -1;
    }
    int64_t now_ms = 0;
    if (automation_now_ms(&now_ms) != 0 || now_ms >= callback_deadline_ms) {
        return -1;
    }
    int64_t remaining = callback_deadline_ms - now_ms;
    if (remaining > (int64_t)UINT_MAX) {
        remaining = (int64_t)UINT_MAX;
    }
    *remaining_ms = (unsigned int)remaining;
    return 0;
}

static int
automation_update_response_timeout(modbus_t *ctx, unsigned int timeout_ms) {
    unsigned int remaining_ms = 0;
    if (automation_deadline_remaining_ms(&remaining_ms) != 0) {
        return -1;
    }
    if (remaining_ms < timeout_ms) {
        timeout_ms = remaining_ms;
    }
    if (timeout_ms == 0) {
        return -1;
    }
    if (modbus_set_response_timeout(
            ctx, timeout_ms / 1000U, (timeout_ms % 1000U) * 1000U) == -1) {
        return -1;
    }
    // Bound partial reads by the same overall deadline rather than resetting a
    // fixed per-byte timeout for every chunk.
    return modbus_set_byte_timeout(ctx, 0, 0) == -1 ? -1 : 0;
}

static int
automation_helper_timeout_ms(uint16_t request_timeout_s,
                             unsigned int *timeout_ms) {
    uint64_t request_ms = (uint64_t)request_timeout_s * 1000U;
    unsigned int remaining_ms = 0;
    if (automation_deadline_remaining_ms(&remaining_ms) != 0) {
        return -1;
    }
    if (request_ms == 0 || remaining_ms < request_ms) {
        request_ms = remaining_ms;
    }
    if (request_ms == 0) {
        return -1;
    }
    if (request_ms > UINT_MAX) {
        request_ms = UINT_MAX;
    }
    *timeout_ms = (unsigned int)request_ms;
    return 0;
}

static void
automation_release_modbus(const request_t *request,
                          modbus_t *ctx,
                          int *serial_lock_fd,
                          int close_ctx) {
    if (ctx != NULL) {
        if (close_ctx) {
            modbus_close(ctx);
        }
        modbus_free(ctx);
    }
    if (serial_lock_fd != NULL && *serial_lock_fd >= 0) {
        request_serial_device_unlock(*serial_lock_fd);
        *serial_lock_fd = -1;
    }
    request_transport_unlock(request);
}

static const config_t *
automation_effective_config(void) {
    return active_config != NULL ? active_config : automation_config;
}

static int
automation_filter_and_pin_request(const config_t *config,
                                  request_t *request,
                                  int copy_serial_pin) {
    if (config == NULL) {
        return -1;
    }
    request_t filter_request = *request;
    filter_request.register_addr++;
    if (filter_match(config->head, &filter_request) != 0) {
        return -1;
    }
    // Keep only the numeric target selected by the matching hostname filter;
    // never fall back to re-resolving the user-supplied hostname here.
    if (request->format == 0) {
        if (request->ip_type == IP_TYPE_HOSTNAME &&
            filter_request.resolved_ip[0] == '\0') {
            return -1;
        }
    } else if (!copy_serial_pin) {
        return 0;
    }
    memcpy(request->resolved_ip,
           filter_request.resolved_ip,
           sizeof(request->resolved_ip));
    request->resolved_ip_type = filter_request.resolved_ip_type;
    return 0;
}

static int
automation_configure_modbus(modbus_t *ctx,
                            const request_t *request,
                            unsigned int timeout_ms) {
    if (ctx == NULL || request_is_shutting_down() ||
        modbus_set_slave(ctx, request->slave_id) == -1 ||
        automation_update_response_timeout(ctx, timeout_ms) != 0) {
        return -1;
    }
    return 0;
}

static modbus_t *
automation_open_modbus(request_t *request,
                       unsigned int timeout_ms,
                       int *serial_lock_fd) {
    if (serial_lock_fd == NULL) {
        return NULL;
    }
    *serial_lock_fd = -1;
    if (request_is_shutting_down()) {
        return NULL;
    }
    if (automation_filter_and_pin_request(
            automation_effective_config(), request, 0) != 0) {
        return NULL;
    }

    // Bound the transport lock wait by the callback deadline and request
    // helper timeout, then re-check the deadline, shutdown state, and response
    // timeout after acquiring the lock. Remaining limitation: modbus_connect()
    // itself is not cancellable and may still block past the deadline.
    unsigned int lock_timeout_ms = 0;
    int64_t lock_start_ms = 0;
    if (automation_deadline_remaining_ms(&lock_timeout_ms) != 0 ||
        automation_now_ms(&lock_start_ms) != 0) {
        return NULL;
    }
    if (lock_timeout_ms > timeout_ms) {
        lock_timeout_ms = timeout_ms;
    }
    if (lock_timeout_ms == 0 || request_is_shutting_down() ||
        request_transport_lock_until(request, lock_timeout_ms) != 0) {
        return NULL;
    }

    modbus_t *ctx = NULL;
    int close_ctx = 0;
    if (request->format == 0) {
        const char *target = request->resolved_ip[0] != '\0'
                                 ? request->resolved_ip
                                 : request->ip;
        ctx = modbus_new_tcp_pi(target, request->port);
        if (automation_configure_modbus(ctx, request, timeout_ms) != 0) {
            goto cleanup;
        }
    } else {
        int64_t now_ms = 0;
        if (automation_now_ms(&now_ms) != 0) {
            goto cleanup;
        }
        int64_t lock_deadline_ms = lock_start_ms + (int64_t)lock_timeout_ms;
        if (now_ms >= lock_deadline_ms) {
            goto cleanup;
        }
        int64_t remaining_lock_ms = lock_deadline_ms - now_ms;
        unsigned int serial_timeout_ms = 0;
        if (automation_deadline_remaining_ms(&serial_timeout_ms) != 0) {
            goto cleanup;
        }
        if (remaining_lock_ms < (int64_t)serial_timeout_ms) {
            serial_timeout_ms = (unsigned int)remaining_lock_ms;
        }
        if (serial_timeout_ms > timeout_ms) {
            serial_timeout_ms = timeout_ms;
        }
        char failure_reason[128] = {0};
        if (request_serial_device_lock(request,
                                       serial_timeout_ms,
                                       serial_lock_fd,
                                       failure_reason,
                                       sizeof(failure_reason)) != 0) {
            goto cleanup;
        }
        char serial_path[64];
        if (request_serial_device_locked_path(
                *serial_lock_fd, serial_path, sizeof(serial_path)) != 0) {
            goto cleanup;
        }
        ctx = automation_modbus_new_rtu(request, serial_path);
        if (automation_configure_modbus(ctx, request, timeout_ms) != 0) {
            goto cleanup;
        }
    }
    if (modbus_connect(ctx) == -1) {
        goto cleanup;
    }
    close_ctx = 1;
    if (request_is_shutting_down() ||
        automation_update_response_timeout(ctx, timeout_ms) != 0) {
        goto cleanup;
    }
    return ctx;

cleanup:
    automation_release_modbus(request, ctx, serial_lock_fd, close_ctx);
    return NULL;
}

static int
automation_open_auxiliary_modbus(lua_State *state,
                                 request_t *request,
                                 const char *blocked_message,
                                 modbus_t **ctx_out,
                                 int *serial_lock_fd_out) {
    unsigned int timeout_ms = 0;
    if (automation_helper_timeout_ms(request->timeout, &timeout_ms) != 0) {
        return automation_push_error(
            state, "automation callback time budget exceeded");
    }
    if (automation_consume_submission_quota() != 0) {
        return automation_push_error(state, "submission quota exceeded");
    }
    int serial_lock_fd = -1;
    modbus_t *ctx =
        automation_open_modbus(request, timeout_ms, &serial_lock_fd);
    if (ctx == NULL) {
        return automation_push_error(state, blocked_message);
    }
    *ctx_out = ctx;
    *serial_lock_fd_out = serial_lock_fd;
    return 0;
}

static int
automation_finalize_auxiliary_modbus(lua_State *state,
                                     const request_t *request,
                                     modbus_t *ctx,
                                     int *serial_lock_fd,
                                     int result) {
    const char *error_message = NULL;
    if (result != request->register_count) {
        error_message = result == -1 ? modbus_strerror(errno)
                                     : "incomplete Modbus response";
    } else {
        unsigned int remaining_ms = 0;
        if (request_is_shutting_down() ||
            automation_deadline_remaining_ms(&remaining_ms) != 0) {
            error_message = "automation callback time budget exceeded";
        }
    }
    automation_release_modbus(request, ctx, serial_lock_fd, 1);
    return error_message != NULL ? automation_push_error(state, error_message)
                                 : 0;
}

static int
lua_gateway_read_registers(lua_State *state) {
    if (request_is_shutting_down()) {
        return automation_push_error(state, "gateway is shutting down");
    }
    lua_Integer address = 0;
    lua_Integer count = 0;
    if (automation_get_integer(
            state, 1, 1, REQUEST_MAX_ADDRESS_ONE_BASED, &address) != 0 ||
        automation_get_integer(
            state, 2, 1, REQUEST_MAX_READ_REGISTERS, &count) != 0 ||
        active_request == NULL ||
        address + count - 1 > REQUEST_MAX_ADDRESS_ONE_BASED) {
        return luaL_error(state, "invalid Modbus read");
    }

    request_t request = *active_request;
    request.function = 3;
    request.register_addr = (uint32_t)address - 1;
    request.register_count = (uint16_t)count;
    modbus_t *ctx = NULL;
    int serial_lock_fd = -1;
    int open_error = automation_open_auxiliary_modbus(
        state,
        &request,
        "auxiliary read was blocked or could not connect",
        &ctx,
        &serial_lock_fd);
    if (open_error != 0) {
        return open_error;
    }

    uint16_t values[REQUEST_MAX_READ_REGISTERS];
    int result = automation_modbus_read_registers(
        ctx, (int)request.register_addr, request.register_count, values);
    int finalize_error = automation_finalize_auxiliary_modbus(
        state, &request, ctx, &serial_lock_fd, result);
    if (finalize_error != 0) {
        return finalize_error;
    }
    automation_push_u16_array(state, values, (uint16_t)result);
    return 1;
}

static int
lua_gateway_write_registers(lua_State *state) {
    if (request_is_shutting_down()) {
        return automation_push_error(state, "gateway is shutting down");
    }
    lua_Integer address = 0;
    if (automation_get_integer(
            state, 1, 1, REQUEST_MAX_ADDRESS_ONE_BASED, &address) != 0) {
        return luaL_error(state, "invalid Modbus write");
    }
    luaL_checktype(state, 2, LUA_TTABLE);
    size_t count = lua_rawlen(state, 2);
    uint64_t last_address = (uint64_t)address + count - 1;
    if (active_request == NULL || count == 0 ||
        count > REQUEST_MAX_WRITE_REGISTERS ||
        last_address > REQUEST_MAX_ADDRESS_ONE_BASED) {
        return luaL_error(state, "invalid Modbus write");
    }

    request_t request = *active_request;
    request.function = 16;
    request.register_addr = (uint32_t)address - 1;
    request.register_count = (uint16_t)count;
    if (automation_table_to_u16(state, 2, request.data, count, UINT16_MAX) !=
        0) {
        return luaL_error(state, "write values must be integers");
    }

    modbus_t *ctx = NULL;
    int serial_lock_fd = -1;
    int open_error = automation_open_auxiliary_modbus(
        state,
        &request,
        "auxiliary write was blocked or could not connect",
        &ctx,
        &serial_lock_fd);
    if (open_error != 0) {
        return open_error;
    }
    int result = modbus_write_registers(
        ctx, (int)request.register_addr, request.register_count, request.data);
    int finalize_error = automation_finalize_auxiliary_modbus(
        state, &request, ctx, &serial_lock_fd, result);
    if (finalize_error != 0) {
        return finalize_error;
    }
    lua_pushboolean(state, 1);
    return 1;
}

static uint16_t
automation_internal_request_timeout(void) {
    unsigned int timeout = AUTOMATION_DEFAULT_REQUEST_TIMEOUT;
    if (automation_config != NULL && automation_config->timeout != 0) {
        timeout = automation_config->timeout;
    }
    unsigned int max_timeout = CONFIG_DEFAULT_MAX_REQUEST_TIMEOUT;
    if (automation_config != NULL &&
        automation_config->max_request_timeout != 0) {
        max_timeout = automation_config->max_request_timeout;
    }
    if (timeout > max_timeout) {
        timeout = max_timeout;
    }
    if (timeout > CONFIG_MAX_REQUEST_TIMEOUT) {
        timeout = CONFIG_MAX_REQUEST_TIMEOUT;
    }
    if (timeout == 0) {
        timeout = 1;
    }
    return (uint16_t)timeout;
}

static int
automation_request_from_target(lua_State *state,
                               int index,
                               request_t *request) {
    int table = automation_abs_index(state, index);
    if (automation_config == NULL || !lua_istable(state, table)) {
        return -1;
    }
    lua_Integer parsed_id = 0;
    if (automation_read_integer_field(state,
                                      table,
                                      "id",
                                      1,
                                      (lua_Integer)AUTOMATION_TARGET_ID_MAX,
                                      0,
                                      &parsed_id) != 0) {
        return -1;
    }
    unsigned int id = (unsigned int)parsed_id;
    for (size_t i = 0; i < AUTOMATION_TARGET_CAPACITY; i++) {
        if (targets[i].id == id) {
            *request = targets[i].request;
            request->timeout = automation_internal_request_timeout();
            return 0;
        }
    }
    return -1;
}

static int
lua_gateway_submit_write_to(lua_State *state) {
    if (request_is_shutting_down()) {
        return automation_push_error(state, "gateway is shutting down");
    }
    if (in_internal_write_callback) {
        return automation_push_error(
            state, "cannot submit write during on_internal_write");
    }
    unsigned int remaining_ms = 0;
    if (automation_deadline_remaining_ms(&remaining_ms) != 0) {
        return automation_push_error(
            state, "automation callback time budget exceeded");
    }
    if (!lua_istable(state, 1) || !lua_istable(state, 3)) {
        return automation_push_error(state, "invalid Modbus write");
    }

    lua_Integer address = 0;
    if (automation_get_integer(
            state, 2, 1, REQUEST_MAX_ADDRESS_ONE_BASED, &address) != 0) {
        return automation_push_error(state, "invalid Modbus write");
    }
    size_t count = lua_rawlen(state, 3);
    if (count == 0 || count > REQUEST_MAX_WRITE_REGISTERS ||
        (uint64_t)address + count - 1 > REQUEST_MAX_ADDRESS_ONE_BASED) {
        return automation_push_error(state, "invalid Modbus write");
    }

    uint16_t values[REQUEST_MAX_WRITE_REGISTERS];
    if (automation_table_to_u16(state, 3, values, count, UINT16_MAX) != 0) {
        return automation_push_error(state, "write values must be integers");
    }

    request_t request;
    if (automation_request_from_target(state, 1, &request) != 0) {
        return automation_push_error(state, "invalid automation target");
    }
    request.function = 16;
    request.register_addr = (uint32_t)address - 1;
    request.register_count = (uint16_t)count;
    memcpy(request.data, values, count * sizeof(values[0]));
    request.internal = true;
    request.mosq = NULL;
    request.cookie = 0;
    request.flags = 0;
    request.response_topic[0] = '\0';
    request.response_qos = 0;
    request.response_retain = 0;

    const config_t *config = automation_effective_config();
    if (config == NULL || request_validate_modbus(&request, 0) != 0 ||
        automation_filter_and_pin_request(config, &request, 1) != 0) {
        return automation_push_error(state, "auxiliary write was blocked");
    }
    if (request_is_shutting_down()) {
        return automation_push_error(state, "gateway is shutting down");
    }
    if (automation_consume_submission_quota() != 0) {
        return automation_push_error(state, "submission quota exceeded");
    }

    request_t *submitted = calloc(1, sizeof(*submitted));
    if (submitted == NULL) {
        return automation_push_error(state, "unable to queue Modbus write");
    }
    *submitted = request;
    pthread_mutex_lock(&event_queue_mutex);
    if (internal_event_queue.count + internal_submissions_outstanding >=
        AUTOMATION_MAX_PENDING_INTERNAL_RESULTS) {
        pthread_mutex_unlock(&event_queue_mutex);
        free(submitted);
        return automation_push_error(state, "internal write queue full");
    }
    internal_submissions_outstanding++;
    pthread_mutex_unlock(&event_queue_mutex);
    if (request_submit_internal(submitted) != 0) {
        pthread_mutex_lock(&event_queue_mutex);
        if (internal_submissions_outstanding > 0) {
            internal_submissions_outstanding--;
        }
        pthread_mutex_unlock(&event_queue_mutex);
        free(submitted);
        return automation_push_error(state, "unable to queue Modbus write");
    }

    lua_pushboolean(state, 1);
    return 1;
}

static int
lua_automation_setmetatable(lua_State *state) {
    if (lua_istable(state, 2)) {
        automation_raw_get_field(state, 2, "__gc");
        int has_gc = !lua_isnil(state, -1);
        lua_pop(state, 1);
        if (has_gc) {
            return luaL_error(state,
                              "automation cannot define __gc finalizers");
        }
    }
    return automation_call_registry_function(
        state, AUTOMATION_REGISTRY_SETMETATABLE, 1);
}

typedef struct {
    const char *name;
    const char *registry_key;
    lua_CFunction wrapper;
} automation_wrapper_binding_t;

static void
automation_wrap_functions(lua_State *state,
                          int table_index,
                          const automation_wrapper_binding_t *bindings,
                          size_t count) {
    int table = automation_abs_index(state, table_index);
    for (size_t i = 0; i < count; i++) {
        lua_pushstring(state, bindings[i].name);
        lua_rawget(state, table);
        if (bindings[i].registry_key != NULL && lua_isfunction(state, -1)) {
            automation_registry_set(state, bindings[i].registry_key, -1);
        }
        lua_pop(state, 1);
        lua_pushstring(state, bindings[i].name);
        if (bindings[i].registry_key != NULL) {
            lua_pushstring(state, bindings[i].registry_key);
            lua_pushcclosure(state, bindings[i].wrapper, 1);
        } else {
            lua_pushcfunction(state, bindings[i].wrapper);
        }
        lua_rawset(state, table);
    }
}

static void
automation_disable_functions(lua_State *state,
                             int table_index,
                             const char *const *names,
                             size_t count) {
    int table = automation_abs_index(state, table_index);
    for (size_t i = 0; i < count; i++) {
        lua_pushstring(state, names[i]);
        lua_pushnil(state);
        lua_rawset(state, table);
    }
}

static void
automation_harden_library(lua_State *state,
                          const char *name,
                          const char *const *disabled,
                          size_t disabled_count,
                          const automation_wrapper_binding_t *bindings,
                          size_t binding_count) {
    automation_raw_get_global(state, name);
    if (lua_istable(state, -1)) {
        automation_disable_functions(state, -1, disabled, disabled_count);
        automation_wrap_functions(state, -1, bindings, binding_count);
    }
    lua_pop(state, 1);
}

static void
automation_open_libraries(lua_State *state) {
    static const struct {
        const char *name;
        lua_CFunction open_function;
    } libraries[] = {
        {"_G", luaopen_base},
        {"string", luaopen_string},
        {"table", luaopen_table},
    };
    for (size_t i = 0; i < sizeof(libraries) / sizeof(libraries[0]); i++) {
        automation_lua_requiref(
            state, libraries[i].name, libraries[i].open_function, 1);
        lua_pop(state, 1);
    }
}

static void
automation_setup_core_globals(lua_State *state) {
    automation_push_global_table(state);
    static const automation_wrapper_binding_t core_bindings[] = {
        {"setmetatable",
         AUTOMATION_REGISTRY_SETMETATABLE,
         lua_automation_setmetatable},
        {"tostring", AUTOMATION_REGISTRY_TOSTRING, lua_automation_tostring},
        {"tonumber", AUTOMATION_REGISTRY_TONUMBER, lua_automation_tonumber},
        {"pcall", NULL, lua_automation_pcall},
        {"xpcall", NULL, lua_automation_xpcall},
    };
    automation_wrap_functions(state,
                              -1,
                              core_bindings,
                              sizeof(core_bindings) / sizeof(core_bindings[0]));

    const char *disabled_globals[] = {"dofile",
                                      "loadfile",
                                      "load",
                                      "loadstring",
                                      "collectgarbage",
                                      "coroutine",
                                      "getfenv",
                                      "setfenv",
                                      "newproxy",
                                      "gcinfo",
                                      "module",
                                      "print",
                                      "warn",
                                      "unpack"};
    automation_disable_functions(state,
                                 -1,
                                 disabled_globals,
                                 sizeof(disabled_globals) /
                                     sizeof(disabled_globals[0]));
    lua_pop(state, 1);
}

static void
automation_setup_string_library(lua_State *state) {
    // Pattern matching and binary packing run in C without instruction
    // hooks, so disable them before wrapping safe string helpers.
    const char *disabled_string_functions[] = {"dump",
                                               "find",
                                               "match",
                                               "gmatch",
                                               "gsub",
                                               "gfind",
                                               "pack",
                                               "packsize",
                                               "unpack"};
    static const automation_wrapper_binding_t string_functions[] = {
        {"rep", AUTOMATION_REGISTRY_STRING_REP, lua_automation_string_rep},
        {"lower",
         AUTOMATION_REGISTRY_STRING_LOWER,
         lua_automation_string_bounded_transform},
        {"upper",
         AUTOMATION_REGISTRY_STRING_UPPER,
         lua_automation_string_bounded_transform},
        {"sub",
         AUTOMATION_REGISTRY_STRING_SUB,
         lua_automation_string_bounded_transform},
        {"reverse",
         AUTOMATION_REGISTRY_STRING_REVERSE,
         lua_automation_string_bounded_transform},
        {"format",
         AUTOMATION_REGISTRY_STRING_FORMAT,
         lua_automation_string_format},
        {"byte", AUTOMATION_REGISTRY_STRING_BYTE, lua_automation_string_byte},
        {"char", AUTOMATION_REGISTRY_STRING_CHAR, lua_automation_string_char},
    };
    automation_harden_library(state,
                              "string",
                              disabled_string_functions,
                              sizeof(disabled_string_functions) /
                                  sizeof(disabled_string_functions[0]),
                              string_functions,
                              sizeof(string_functions) /
                                  sizeof(string_functions[0]));
}

static void
automation_setup_table_library(lua_State *state) {
    // table.move is a bulk C loop that cannot be interrupted by hooks.
    // Lua 5.1/LuaJIT likewise expose table.foreach/foreachi and
    // maxn/getn/setn; Lua 5.2+ exposes pack/unpack. Disable unwrapped C
    // helpers so they cannot serve as hook-free callbacks.
    const char *disabled_table_functions[] = {"move",
                                              "foreach",
                                              "foreachi",
                                              "maxn",
                                              "getn",
                                              "setn",
                                              "pack",
                                              "unpack"};
    static const automation_wrapper_binding_t table_functions[] = {
        {"concat",
         AUTOMATION_REGISTRY_TABLE_CONCAT,
         lua_automation_table_concat},
        {"insert",
         AUTOMATION_REGISTRY_TABLE_INSERT,
         lua_automation_table_insert},
        {"remove",
         AUTOMATION_REGISTRY_TABLE_REMOVE,
         lua_automation_table_remove},
        {"sort", AUTOMATION_REGISTRY_TABLE_SORT, lua_automation_table_sort},
    };
    automation_harden_library(
        state,
        "table",
        disabled_table_functions,
        sizeof(disabled_table_functions) / sizeof(disabled_table_functions[0]),
        table_functions,
        sizeof(table_functions) / sizeof(table_functions[0]));
}

static void
automation_setup_gateway_table(lua_State *state) {
    lua_newtable(state);
    automation_set_cfunction_field(state, "log", lua_gateway_log);
    automation_set_cfunction_field(state, "now_ms", lua_gateway_now_ms);
    automation_set_cfunction_field(
        state, "read_registers", lua_gateway_read_registers);
    automation_set_cfunction_field(
        state, "write_registers", lua_gateway_write_registers);
    automation_set_cfunction_field(
        state, "submit_write_to", lua_gateway_submit_write_to);
    automation_set_raw_global(state, "gateway", -1);
    lua_pop(state, 1);
}

static int
automation_setup_environment(lua_State *state, void *data) {
    (void)data;
    automation_open_libraries(state);
    automation_setup_core_globals(state);
    automation_setup_string_library(state);
    automation_setup_table_library(state);
    automation_setup_gateway_table(state);
    return 0;
}

typedef struct {
    const char *path;
    int loaded;
} automation_script_context_t;

static void
automation_read_script_file(const char *path,
                            char **buffer_out,
                            size_t *length_out) {
    *buffer_out = NULL;
    *length_out = 0;
    // Open once so the type/size check and the loaded bytes refer to the same
    // file description. O_NONBLOCK keeps a FIFO path from blocking at open,
    // and O_NOFOLLOW rejects a symlink swapped in after configuration parsing.
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOFOLLOW);
    if (fd < 0) {
        return;
    }

    char *buffer = NULL;
    size_t length = 0;
    struct stat info;
    if (fstat(fd, &info) != 0 || !S_ISREG(info.st_mode) ||
        info.st_size > (off_t)AUTOMATION_SCRIPT_SIZE_LIMIT) {
        goto cleanup;
    }
    size_t capacity = (size_t)AUTOMATION_SCRIPT_SIZE_LIMIT + 1;
    buffer = malloc(capacity);
    if (buffer == NULL) {
        goto cleanup;
    }
    int read_error = 0;
    while (length < capacity) {
        ssize_t received = read(fd, buffer + length, capacity - length);
        if (received > 0) {
            length += (size_t)received;
        } else if (received == 0) {
            break;
        } else if (errno == EINTR) {
            continue;
        } else {
            read_error = 1;
            break;
        }
    }
    if (read_error == 0 && length <= AUTOMATION_SCRIPT_SIZE_LIMIT) {
        *buffer_out = buffer;
        *length_out = length;
        buffer = NULL;
    }

cleanup:
    close(fd);
    free(buffer);
}

static int
automation_load_script_operation(lua_State *state, void *data) {
    automation_script_context_t *script = data;
    script->loaded = 0;
    char *buffer = NULL;
    size_t length = 0;
    automation_read_script_file(script->path, &buffer, &length);
    if (buffer == NULL) {
        return 0;
    }

    size_t offset = 0;
    if (length > 0 && buffer[0] == '#') {
        do {
            offset++;
        } while (offset < length && buffer[offset] != '\n');
        if (offset < length) {
            offset++;
        }
    }
    if (offset < length && (unsigned char)buffer[offset] == 0x1b) {
        free(buffer);
        return 0;
    }
#if LUA_VERSION_NUM >= 502
    int load_status = luaL_loadbufferx(
        state, buffer + offset, length - offset, script->path, "t");
#else
    int load_status =
        luaL_loadbuffer(state, buffer + offset, length - offset, script->path);
#endif
    free(buffer);
    if (load_status != LUA_OK) {
        lua_pop(state, 1);
        return 0;
    }
    script->loaded = 1;
    lua_call(state, 0, 0);
    return 0;
}

typedef struct {
    const char *handler;
    const char *event;
    const char *reason;
    const request_t *request;
    int include_target;
    int error;
    int64_t timestamp_ms;
} automation_emit_context_t;

static int
automation_emit_operation(lua_State *state, void *data) {
    automation_emit_context_t *event = data;
    int base = lua_gettop(state);
    automation_raw_get_global(state, event->handler);
    if (!lua_isfunction(state, -1)) {
        lua_settop(state, base);
        return 0;
    }

    lua_newtable(state);
    automation_set_string_field(state, "name", event->event);
    automation_push_timestamp(state, event->timestamp_ms);
    lua_setfield(state, -2, "timestamp_ms");
    if (event->reason != NULL) {
        automation_set_string_field(state, "reason", event->reason);
    }
    if (event->error != 0) {
        automation_set_integer_field(state, "error", event->error);
    }
    if (event->request != NULL) {
        automation_push_request_common(state, event->request, 1);
        if (event->include_target) {
            if (automation_push_target(state, event->request) != 0) {
                return luaL_error(state,
                                  "automation target identifier limit reached");
            }
            lua_setfield(state, -2, "target");
        }
    }
    lua_call(state, 1, 0);
    return 0;
}

static int
automation_emit(const char *handler,
                const char *event,
                const char *reason,
                const request_t *request,
                int include_target,
                int error) {
    if (automation_state == NULL) {
        return 0;
    }
    int64_t now;
    if (automation_now_ms(&now) != 0) {
        flog(NULL, "automation callback failed: clock unavailable\n");
        return -1;
    }
    automation_emit_context_t context = {
        .handler = handler,
        .event = event,
        .reason = reason,
        .request = request,
        .include_target = include_target,
        .error = error,
        .timestamp_ms = now,
    };
    return automation_run_budgeted(
        "automation callback failed", automation_emit_operation, &context, 0);
}

static int
automation_run_hook_chain(const char *const handlers[],
                          size_t handler_count,
                          const config_t *config,
                          request_t *request,
                          char *reason,
                          size_t reason_size) {
    const config_t *previous_config = active_config;
    const request_t *previous_request = active_request;
    active_config = config;
    active_request = request;

    int result = 0;
    for (size_t i = 0; i < handler_count; i++) {
        if (handlers[i] == NULL) {
            continue;
        }
        result = automation_call_interceptor(
            handlers[i], request, reason, reason_size);
        if (result != 0) {
            break;
        }
    }
    active_config = previous_config;
    active_request = previous_request;
    return result;
}

int
automation_intercept_request(const config_t *config,
                             request_t *request,
                             char *reason,
                             size_t reason_size) {
    if (automation_state == NULL) {
        return 0;
    }

    if (automation_begin_budget_chain() != 0) {
        automation_log_limited(
            "automation interceptor failed: clock unavailable\n");
        return -1;
    }
    const char *phase =
        request->function <= 4 ? "on_before_read" : "on_before_write";
    const char *specific = automation_function_handler(request->function, 0);
    const char *handlers[] = {"on_before_request", phase, specific};
    int result =
        automation_run_hook_chain(handlers,
                                  sizeof(handlers) / sizeof(handlers[0]),
                                  config,
                                  request,
                                  reason,
                                  reason_size);
    automation_end_budget_chain();
    return result;
}

int
automation_init(const char *script_path) {
    automation_shutdown();
    last_timer_ms = 0;
    memset(targets, 0, sizeof(targets));
    next_target_id = 1;

    if (script_path == NULL || script_path[0] == '\0') {
        return 0;
    }

    automation_state =
        lua_newstate(automation_lua_alloc, &automation_memory_used);
    if (automation_state == NULL) {
        return -1;
    }
    lua_pushcfunction(automation_state, automation_protected_trampoline);
    protected_trampoline_ref = luaL_ref(automation_state, LUA_REGISTRYINDEX);
    int setup_status =
        automation_run_protected(automation_setup_environment, NULL);
    if (setup_status != LUA_OK) {
        automation_report_lua_error(
            "unable to initialize automation environment", setup_status);
        automation_shutdown();
        return -1;
    }

    automation_script_context_t script = {
        .path = script_path,
    };
    if (automation_run_budgeted("automation script failed",
                                automation_load_script_operation,
                                &script,
                                0) != 0 ||
        !script.loaded) {
        flog(NULL, "unable to load automation script '%s'\n", script_path);
        automation_shutdown();
        return -1;
    }

    return 0;
}

void
automation_set_config(const config_t *config) {
    automation_config = config;
}

void
automation_shutdown(void) {
    if (automation_state != NULL) {
        // Script-defined __gc finalizers are rejected in setmetatable because
        // Lua 5.2+ runs finalizers during lua_close without instruction hooks.
        lua_close(automation_state);
        automation_state = NULL;
    }
    protected_trampoline_ref = -1;
    instruction_budget = 0;
    instruction_exhausted = 0;
    deadline_exhausted = 0;
    callback_deadline_ms = 0;
    automation_reset_callback_quotas();
    automation_reset_global_log_limiter();
    callback_chain_depth = 0;
    in_internal_write_callback = 0;
    memory_error_pending = 0;
    automation_memory_used = 0;
    callback_allocated_bytes = 0;
    automation_config = NULL;
    active_config = NULL;
    active_request = NULL;
    automation_clear_event_queue();
}

int
automation_emit_mqtt_connected(void) {
    return automation_emit(
        "on_mqtt_connected", "mqtt_connected", NULL, NULL, 0, 0);
}

int
automation_emit_mqtt_disconnected(const char *reason) {
    return automation_emit(
        "on_mqtt_disconnected", "mqtt_disconnected", reason, NULL, 0, 0);
}

int
automation_emit_gateway_started(void) {
    return automation_emit(
        "on_gateway_started", "gateway_started", NULL, NULL, 0, 0);
}

int
automation_emit_gateway_stopping(void) {
    return automation_emit(
        "on_gateway_stopping", "gateway_stopping", NULL, NULL, 0, 0);
}

int
automation_emit_request_accepted(const request_t *request) {
    return automation_emit(
        "on_request_accepted", "request_accepted", NULL, request, 1, 0);
}

int
automation_emit_request_rejected(unsigned long long cookie, int error) {
    request_t request;
    memset(&request, 0, sizeof(request));
    request.cookie = cookie;
    return automation_emit(
        "on_request_rejected", "request_rejected", NULL, &request, 0, error);
}

void
automation_queue_modbus_result(const request_t *request,
                               int succeeded,
                               const char *reason) {
    if (request == NULL) {
        return;
    }
    automation_event_t *event = calloc(1, sizeof(*event));
    if (event == NULL) {
        if (request->internal) {
            pthread_mutex_lock(&event_queue_mutex);
            if (internal_submissions_outstanding > 0) {
                internal_submissions_outstanding--;
            }
            pthread_mutex_unlock(&event_queue_mutex);
        }
        flog(NULL,
             "%s\n",
             request->internal ? "unable to queue internal Modbus result"
                               : "unable to queue Modbus result");
        if (!request->internal && mqtt_client_is_connected()) {
            mqtt_reply_request_error(request, "unable to queue Modbus result");
        }
        return;
    }

    event->succeeded = succeeded;
    event->request = *request;
    if (reason != NULL) {
        automation_sanitize_cstring(
            event->reason, sizeof(event->reason), reason);
    }

    pthread_mutex_lock(&event_queue_mutex);
    if (request->internal && internal_submissions_outstanding > 0) {
        internal_submissions_outstanding--;
    }
    automation_event_queue_t *queue =
        request->internal ? &internal_event_queue : &event_queue;
    size_t limit = request->internal ? AUTOMATION_MAX_PENDING_INTERNAL_RESULTS
                                     : AUTOMATION_MAX_PENDING_RESULTS;
    if (queue->count >= limit) {
        pthread_mutex_unlock(&event_queue_mutex);
        free(event);
        if (request->internal) {
            flog(NULL, "automation internal event queue full\n");
        } else {
            flog(NULL, "automation event queue full\n");
            if (mqtt_client_is_connected()) {
                mqtt_reply_request_error(request,
                                         "automation event queue full");
            }
        }
        return;
    }
    automation_event_queue_push_back(queue, event);
    pthread_mutex_unlock(&event_queue_mutex);
}

static int
automation_emit_after_request(request_t *request) {
    if (automation_begin_budget_chain() != 0) {
        automation_log_limited(
            "automation after-hook failed: clock unavailable\n");
        return -1;
    }
    const char *phase =
        request->function <= 4 ? "on_after_read" : "on_after_write";
    const char *specific = automation_function_handler(request->function, 1);
    const char *handlers[] = {"on_after_request", phase, specific};
    int result =
        automation_run_hook_chain(handlers,
                                  sizeof(handlers) / sizeof(handlers[0]),
                                  automation_effective_config(),
                                  request,
                                  NULL,
                                  0);
    if (result != 0) {
        automation_log_limited("automation after-hook rejected result\n");
        result = -1;
    }
    automation_end_budget_chain();
    return result;
}

int
automation_transform_response(request_t *request) {
    if (automation_state == NULL) {
        return 0;
    }
    request_t transformed = *request;
    int result = automation_emit_after_request(&transformed);
    if (result == 0) {
        memcpy(request->data, transformed.data, sizeof(request->data));
    }
    return result;
}

static automation_event_t *
automation_take_event(automation_event_queue_t *queue, size_t *remaining) {
    if (*remaining == 0) {
        return NULL;
    }
    pthread_mutex_lock(&event_queue_mutex);
    automation_event_t *event = automation_event_queue_pop_front(queue);
    pthread_mutex_unlock(&event_queue_mutex);
    if (event != NULL) {
        (*remaining)--;
    } else {
        *remaining = 0;
    }
    return event;
}

static void
automation_requeue_external_event(automation_event_t *event) {
    pthread_mutex_lock(&event_queue_mutex);
    if (event_queue.count >= AUTOMATION_MAX_PENDING_RESULTS) {
        pthread_mutex_unlock(&event_queue_mutex);
        free(event);
        return;
    }
    automation_event_queue_push_front(&event_queue, event);
    pthread_mutex_unlock(&event_queue_mutex);
}

static int
automation_emit_internal_result(const automation_event_t *event) {
    int previous_internal_callback = in_internal_write_callback;
    in_internal_write_callback = 1;
    int emit_result = automation_emit(
        "on_internal_write",
        event->succeeded ? "internal_write_succeeded" : "internal_write_failed",
        event->succeeded ? NULL
                         : (event->reason[0] != '\0' ? event->reason : NULL),
        &event->request,
        1,
        0);
    in_internal_write_callback = previous_internal_callback;
    return emit_result;
}

static int
automation_prepare_external_result(automation_event_t *event,
                                   const char **failure_reason) {
    if (!event->succeeded) {
        *failure_reason = event->reason[0] != '\0' ? event->reason : NULL;
        return 1;
    }
    if (!event->response_transformed) {
        event->response_transformed = 1;
        if (!request_is_shutting_down()) {
            int transform_result =
                automation_transform_response(&event->request);
            event->transform_failed = transform_result != 0;
        }
    }
    if (event->transform_failed) {
        *failure_reason = "response automation failed";
        return 1;
    }
    *failure_reason = NULL;
    return 0;
}

static int
automation_dispatch_external_event(automation_event_t *event,
                                   int have_clock,
                                   int64_t *now_ms,
                                   int64_t dispatch_deadline,
                                   int *result) {
    const char *failure_reason = NULL;
    int failed = automation_prepare_external_result(event, &failure_reason);
    if (event->transform_failed) {
        *result = -1;
    }

    int publish_rc =
        failed ? mqtt_reply_request_error(&event->request, failure_reason)
               : mqtt_reply_request_ok(&event->request);
    if (mqtt_client_publish_retryable(publish_rc)) {
        mqtt_client_set_connected(false);
        mqtt_client_request_reconnect();
        automation_requeue_external_event(event);
        return 1;
    }

    int callbacks_allowed = !request_is_shutting_down();
    if (callbacks_allowed && have_clock &&
        (automation_now_ms(now_ms) != 0 || *now_ms >= dispatch_deadline)) {
        callbacks_allowed = 0;
    }
    if (callbacks_allowed &&
        automation_emit(failed ? "on_modbus_failed" : "on_modbus_succeeded",
                        failed ? "modbus_failed" : "modbus_succeeded",
                        failed ? failure_reason : NULL,
                        &event->request,
                        1,
                        0) != 0) {
        *result = -1;
    }
    free(event);
    return 0;
}

static int
automation_dispatch_internal(int allow_shutdown) {
    int result = 0;
    pthread_mutex_lock(&event_queue_mutex);
    size_t pending_internal = internal_event_queue.count;
    size_t pending_external = event_queue.count;
    pthread_mutex_unlock(&event_queue_mutex);

    size_t processed = 0;
    int64_t now_ms = 0;
    int have_clock = automation_now_ms(&now_ms) == 0;
    int64_t dispatch_deadline =
        have_clock ? now_ms + AUTOMATION_CALLBACK_BUDGET_MS : INT64_MAX;
    int64_t previous_dispatch_deadline = active_dispatch_deadline_ms;
    active_dispatch_deadline_ms = have_clock ? dispatch_deadline : 0;
    while (pending_internal > 0 || pending_external > 0) {
        if ((!allow_shutdown && request_is_shutting_down()) ||
            processed >= AUTOMATION_MAX_EVENTS_PER_DISPATCH) {
            break;
        }
        if (have_clock &&
            (automation_now_ms(&now_ms) != 0 || now_ms >= dispatch_deadline)) {
            break;
        }
        automation_event_t *event =
            automation_take_event(&internal_event_queue, &pending_internal);
        if (event == NULL && pending_external > 0) {
            if (!mqtt_client_is_connected()) {
                // Keep result replies queued until the broker connection and
                // request subscription are usable again, otherwise the publish
                // would fail and the reply would be lost.
                break;
            }
            event = automation_take_event(&event_queue, &pending_external);
        }
        if (event == NULL) {
            break;
        }
        processed++;

        if (event->request.internal) {
            if (automation_emit_internal_result(event) != 0) {
                result = -1;
            }
            free(event);
            continue;
        }

        if (automation_dispatch_external_event(
                event, have_clock, &now_ms, dispatch_deadline, &result)) {
            break;
        }
    }
    active_dispatch_deadline_ms = previous_dispatch_deadline;
    return result;
}

int
automation_dispatch_pending(void) {
    return automation_dispatch_internal(0);
}

int
automation_dispatch_shutdown(void) {
    return automation_dispatch_internal(1);
}

int
automation_emit_timer(void) {
    int64_t now;
    if (automation_now_ms(&now) != 0) {
        automation_log_limited(
            "automation timer callback failed: clock unavailable\n");
        return -1;
    }
    if (now - last_timer_ms < 1000) {
        return 0;
    }
    int result = automation_emit("on_timer", "timer", NULL, NULL, 0, 0);
    // Anchor the next timer window to when the callback finished so a slow
    // callback does not immediately retrigger on the next scheduler tick.
    int64_t finished = 0;
    last_timer_ms = automation_now_ms(&finished) == 0 ? finished : now;
    return result;
}
