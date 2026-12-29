#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#ifdef HAVE_LUA_AUTOMATION
#include "../src/automation.h"
#endif
#include "../src/config_parser.h"
#include "../src/filters.h"
#include "../src/log.h"
#include "../src/mqtt_client.h"
#include "../src/request.h"
#include "mqtt_test_helpers.h"
#include "test.h"

#ifdef HAVE_LUA_AUTOMATION
static char *
write_automation_script(const char *source) {
    char *path = strdup("/tmp/openmmg-mqtt-test-XXXXXX");
    if (path == NULL) {
        return NULL;
    }
    int fd = mkstemp(path);
    if (fd < 0) {
        free(path);
        return NULL;
    }
    FILE *file = fdopen(fd, "w");
    if (file == NULL) {
        close(fd);
        unlink(path);
        free(path);
        return NULL;
    }
    fputs(source, file);
    fclose(file);
    return path;
}

static int
count_log_occurrences(const char *path, const char *needle) {
    FILE *file = fopen(path, "r");
    if (file == NULL) {
        return -1;
    }
    char line[512];
    size_t needle_len = strlen(needle);
    int count = 0;
    while (fgets(line, sizeof(line), file) != NULL) {
        char *cursor = line;
        while ((cursor = strstr(cursor, needle)) != NULL) {
            count++;
            cursor += needle_len;
        }
    }
    fclose(file);
    return count;
}
#endif

#define silence_logs mqtt_test_silence_logs
#define setup_basic_config mqtt_test_setup_serial_config
#define add_serial_filter mqtt_test_add_serial_filter
#define make_message mqtt_test_make_message

static int
file_contains_text(const char *path, const char *needle) {
    FILE *file = fopen(path, "r");
    if (file == NULL) {
        return 0;
    }
    char content[8192];
    size_t read_len = fread(content, 1, sizeof(content) - 1, file);
    content[read_len] = '\0';
    fclose(file);
    return strstr(content, needle) != NULL;
}

void
test_mqtt_format1_slave_override(void) {
    silence_logs();
    mqtt_test_reset();

    config_t config;
    serial_gateway_t gateway;
    setup_basic_config(&config, &gateway);
    gateway.slave_id = 17;
    add_serial_filter(&config, "ttyusb0", 17, 3, 0, 65535);

    const char *payload = "1 42 ttyusb0 5 9 3 10 2";
    struct mosquitto_message msg = make_message(payload);

    mqtt_message_callback(NULL, &config, &msg);

    request_t *captured = mqtt_test_captured_request();
    CU_ASSERT_PTR_NOT_NULL_FATAL(captured);
    CU_ASSERT_STRING_EQUAL(captured->serial_id, "ttyusb0");
    CU_ASSERT_STRING_EQUAL(captured->serial_device, "/dev/ttyUSB0");
    CU_ASSERT_EQUAL(captured->serial_baud, 9600);
    CU_ASSERT_EQUAL(captured->serial_parity, 'N');
    CU_ASSERT_EQUAL(captured->serial_data_bits, 8);
    CU_ASSERT_EQUAL(captured->serial_stop_bits, 1);
    CU_ASSERT_EQUAL(captured->slave_id, 17); // overridden by gateway
    CU_ASSERT_EQUAL(captured->function, 3);
    CU_ASSERT_EQUAL(captured->register_addr,
                    9); // register number converted later
    CU_ASSERT_EQUAL(captured->format, 1);
    CU_ASSERT_EQUAL(mqtt_test_publish_count(), 0);

    free(captured);
    mqtt_test_release_captured_request();
    filter_free(&config.head);
}

void
test_mqtt_format1_no_override(void) {
    silence_logs();
    mqtt_test_reset();

    config_t config;
    serial_gateway_t gateway;
    setup_basic_config(&config, &gateway);
    gateway.slave_id = 0; // allow payload value
    add_serial_filter(&config, "ttyusb0", 12, 4, 0, 65535);

    const char *payload = "1 99 ttyusb0 5 12 4 20 3";
    struct mosquitto_message msg = make_message(payload);

    mqtt_message_callback(NULL, &config, &msg);

    request_t *captured = mqtt_test_captured_request();
    CU_ASSERT_PTR_NOT_NULL_FATAL(captured);
    CU_ASSERT_EQUAL(captured->slave_id, 12); // payload honored
    CU_ASSERT_EQUAL(mqtt_test_publish_count(), 0);

    free(captured);
    mqtt_test_release_captured_request();
    filter_free(&config.head);
}

void
test_mqtt_format1_reject_extra_token(void) {
    silence_logs();
    mqtt_test_reset();

    config_t config;
    serial_gateway_t gateway;
    setup_basic_config(&config, &gateway);

    gateway.slave_id = 5;

    const char *payload = "1 123 ttyusb0:override 5 9 3 10 2";
    struct mosquitto_message msg = make_message(payload);

    mqtt_message_callback(NULL, &config, &msg);

    CU_ASSERT_PTR_NULL(mqtt_test_captured_request());
    CU_ASSERT_EQUAL(mqtt_test_publish_count(), 1);
    CU_ASSERT_STRING_EQUAL(mqtt_test_last_topic(), "response");
    CU_ASSERT_PTR_NOT_NULL(
        strstr(mqtt_test_last_payload(), "123 ERROR: INVALID REQUEST"));
}

void
test_mqtt_format1_missing_write_payload(void) {
    silence_logs();
    mqtt_test_reset();

    config_t config;
    serial_gateway_t gateway;
    setup_basic_config(&config, &gateway);
    add_serial_filter(&config, "ttyusb0", 7, 3, 0, 65535);

    const char *payload = "1 555 ttyusb0 5 7 16 30 2";
    struct mosquitto_message msg = make_message(payload);

    mqtt_message_callback(NULL, &config, &msg);

    CU_ASSERT_PTR_NULL(mqtt_test_captured_request());
    CU_ASSERT_EQUAL(mqtt_test_publish_count(), 1);
    CU_ASSERT_PTR_NOT_NULL(
        strstr(mqtt_test_last_payload(), "555 ERROR: INVALID REQUEST"));
    filter_free(&config.head);
}

void
test_mqtt_format1_serial_filter_blocks(void) {
    silence_logs();
    mqtt_test_reset();

    config_t config;
    serial_gateway_t gateway;
    setup_basic_config(&config, &gateway);

    add_serial_filter(&config, "ttyusb0", 5, 3, 0, 5);

    const char *payload = "1 777 ttyusb0 5 5 3 25 2";
    struct mosquitto_message msg = make_message(payload);

    mqtt_message_callback(NULL, &config, &msg);

    CU_ASSERT_PTR_NULL(mqtt_test_captured_request());
    CU_ASSERT_EQUAL(mqtt_test_publish_count(), 1);
    CU_ASSERT_PTR_NOT_NULL(
        strstr(mqtt_test_last_payload(), "777 ERROR: MESSAGE BLOCKED"));

    filter_free(&config.head);
}

void
test_mqtt_format1_serial_filter_allows(void) {
    silence_logs();
    mqtt_test_reset();

    config_t config;
    serial_gateway_t gateway;
    setup_basic_config(&config, &gateway);

    add_serial_filter(&config, "ttyusb0", 5, 3, 0, 40);

    const char *payload = "1 888 ttyusb0 5 5 3 25 2";
    struct mosquitto_message msg = make_message(payload);

    mqtt_message_callback(NULL, &config, &msg);

    request_t *captured = mqtt_test_captured_request();
    CU_ASSERT_PTR_NOT_NULL_FATAL(captured);
    CU_ASSERT_EQUAL(captured->slave_id, 5);
    CU_ASSERT_EQUAL(captured->function, 3);
    CU_ASSERT_EQUAL(mqtt_test_publish_count(), 0);

    free(captured);
    mqtt_test_release_captured_request();
    filter_free(&config.head);
}

void
test_mqtt_rejects_invalid_write_values(void) {
    silence_logs();
    mqtt_test_reset();

    config_t config;
    serial_gateway_t gateway;
    setup_basic_config(&config, &gateway);

    const char *invalid_coil = "1 901 ttyusb0 5 7 15 30 2 0,2";
    struct mosquitto_message msg = make_message(invalid_coil);
    mqtt_message_callback(NULL, &config, &msg);
    CU_ASSERT_PTR_NULL(mqtt_test_captured_request());
    CU_ASSERT_PTR_NOT_NULL(
        strstr(mqtt_test_last_payload(), "901 ERROR: INVALID REQUEST"));

    mqtt_test_reset();
    const char *invalid_register = "1 902 ttyusb0 5 7 16 30 2 0,65536";
    msg = make_message(invalid_register);
    mqtt_message_callback(NULL, &config, &msg);
    CU_ASSERT_PTR_NULL(mqtt_test_captured_request());
    CU_ASSERT_PTR_NOT_NULL(
        strstr(mqtt_test_last_payload(), "902 ERROR: INVALID REQUEST"));

    const char *malformed_lists[] = {
        "1 903 ttyusb0 5 7 16 30 2 1,,2",
        "1 904 ttyusb0 5 7 16 30 2 ,1,2",
        "1 905 ttyusb0 5 7 16 30 2 1,2,",
        "1 906 ttyusb0 5 7 16 30 2 +1,2",
    };
    for (size_t i = 0; i < sizeof(malformed_lists) / sizeof(malformed_lists[0]);
         i++) {
        mqtt_test_reset();
        msg = make_message(malformed_lists[i]);
        mqtt_message_callback(NULL, &config, &msg);
        CU_ASSERT_PTR_NULL(mqtt_test_captured_request());
        CU_ASSERT_PTR_NOT_NULL(
            strstr(mqtt_test_last_payload(), "ERROR: INVALID REQUEST"));
    }
}

void
test_mqtt_accepts_non_terminated_payload(void) {
    silence_logs();
    mqtt_test_reset();

    config_t config;
    serial_gateway_t gateway;
    setup_basic_config(&config, &gateway);
    add_serial_filter(&config, "ttyusb0", 7, 3, 0, 65535);

    char payload[] = {'1', ' ', '9', '0', '3', ' ', 't', 't',
                      'y', 'u', 's', 'b', '0', ' ', '5', ' ',
                      '7', ' ', '3', ' ', '3', '0', ' ', '2'};
    struct mosquitto_message msg = {
        .payload = payload,
        .payloadlen = (int)sizeof(payload),
        .topic = "request",
    };

    mqtt_message_callback(NULL, &config, &msg);

    request_t *captured = mqtt_test_captured_request();
    CU_ASSERT_PTR_NOT_NULL_FATAL(captured);
    CU_ASSERT_EQUAL(captured->cookie, 903);
    CU_ASSERT_EQUAL(captured->register_addr, 29);
    free(captured);
    mqtt_test_release_captured_request();
    filter_free(&config.head);
}

void
test_mqtt_rejects_invalid_tcp_address(void) {
    silence_logs();
    mqtt_test_reset();

    config_t config;
    serial_gateway_t gateway;
    setup_basic_config(&config, &gateway);

    const char *payload = "0 904 0 not-an-ip 502 5 7 3 30 2";
    struct mosquitto_message msg = make_message(payload);
    mqtt_message_callback(NULL, &config, &msg);

    CU_ASSERT_PTR_NULL(mqtt_test_captured_request());
    CU_ASSERT_PTR_NOT_NULL(
        strstr(mqtt_test_last_payload(), "904 ERROR: INVALID REQUEST"));

    mqtt_test_reset();
    const char *invalid_port = "0 905 0 127.0.0.1 invalid 5 7 3 30 2";
    msg = make_message(invalid_port);
    mqtt_message_callback(NULL, &config, &msg);
    CU_ASSERT_PTR_NULL(mqtt_test_captured_request());
    CU_ASSERT_PTR_NOT_NULL(
        strstr(mqtt_test_last_payload(), "905 ERROR: INVALID REQUEST"));
}

void
test_mqtt_rejects_malformed_numeric_fields(void) {
    silence_logs();
    mqtt_test_reset();

    config_t config;
    serial_gateway_t gateway;
    setup_basic_config(&config, &gateway);

    const char *overflow_address = "1 905 ttyusb0 5 7 3 4294967296 1";
    struct mosquitto_message msg = make_message(overflow_address);
    mqtt_message_callback(NULL, &config, &msg);
    CU_ASSERT_PTR_NULL(mqtt_test_captured_request());
    CU_ASSERT_PTR_NOT_NULL(
        strstr(mqtt_test_last_payload(), "905 ERROR: INVALID REQUEST"));

    mqtt_test_reset();
    const char *overflow_cookie = "1 18446744073709551616 ttyusb0 5 7 3 1 1";
    msg = make_message(overflow_cookie);
    mqtt_message_callback(NULL, &config, &msg);
    CU_ASSERT_PTR_NULL(mqtt_test_captured_request());
    CU_ASSERT_PTR_NOT_NULL(
        strstr(mqtt_test_last_payload(), "0 ERROR: INVALID REQUEST"));

    mqtt_test_reset();
    const char *trailing_field = "1 906 ttyusb0 5 7 3 1 1 unexpected extra";
    msg = make_message(trailing_field);
    mqtt_message_callback(NULL, &config, &msg);
    CU_ASSERT_PTR_NULL(mqtt_test_captured_request());
    CU_ASSERT_PTR_NOT_NULL(
        strstr(mqtt_test_last_payload(), "906 ERROR: INVALID REQUEST"));

    const char *leading_zero_fields[] = {
        "01 905 ttyusb0 5 7 3 1 1",
        "1 0905 ttyusb0 5 7 3 1 1",
        "1 905 ttyusb0 05 7 3 1 1",
        "1 905 ttyusb0 5 07 3 1 1",
        "1 905 ttyusb0 5 7 03 1 1",
        "1 905 ttyusb0 5 7 3 01 1",
        "1 905 ttyusb0 5 7 3 1 01",
        "1 905 ttyusb0 5 7 16 30 2 01,2",
    };
    for (size_t i = 0;
         i < sizeof(leading_zero_fields) / sizeof(leading_zero_fields[0]);
         i++) {
        mqtt_test_reset();
        msg = make_message(leading_zero_fields[i]);
        mqtt_message_callback(NULL, &config, &msg);
        CU_ASSERT_PTR_NULL(mqtt_test_captured_request());
        CU_ASSERT_EQUAL(mqtt_test_publish_count(), 1);
        CU_ASSERT_PTR_NOT_NULL(
            strstr(mqtt_test_last_payload(), "ERROR: INVALID REQUEST"));
    }
}

void
test_mqtt_rejected_reply_rate_limited(void) {
    silence_logs();
    mqtt_test_reset();

    config_t config;
    serial_gateway_t gateway;
    setup_basic_config(&config, &gateway);
    struct mosquitto_message msg = make_message("invalid");

    for (unsigned int i = 0; i < 600; i++) {
        mqtt_message_callback(NULL, &config, &msg);
    }
    CU_ASSERT_TRUE(mqtt_test_publish_count() > 0);
    CU_ASSERT_TRUE(mqtt_test_publish_count() < 600);

    mqtt_test_reset();
    mqtt_message_callback(NULL, &config, &msg);
    CU_ASSERT_EQUAL(mqtt_test_publish_count(), 1);
}

void
test_mqtt_disconnect_callback_clears_readiness(void) {
    mqtt_test_reset();
    mqtt_client_set_connected(true);
    CU_ASSERT_TRUE(mqtt_client_is_connected());
    mqtt_disconnect_callback(NULL, NULL, MOSQ_ERR_SUCCESS);
    CU_ASSERT_FALSE(mqtt_client_is_connected());
    mqtt_test_reset();
    CU_ASSERT_TRUE(mqtt_client_is_connected());
}

void
test_mqtt_parser_malformed_input_smoke(void) {
    silence_logs();

    config_t config;
    serial_gateway_t gateway;
    setup_basic_config(&config, &gateway);

    unsigned int state = 0x87654321U;
    char payload[96];
    for (size_t iteration = 0; iteration < 256; iteration++) {
        for (size_t i = 0; i < sizeof(payload) - 1; i++) {
            state = state * 1664525U + 1013904223U;
            payload[i] = (char)(32 + (state % 95));
        }
        payload[sizeof(payload) - 1] = '\0';

        mqtt_test_reset();
        struct mosquitto_message msg = {
            .payload = payload,
            .payloadlen = (int)strlen(payload),
            .topic = "request",
        };
        mqtt_message_callback(NULL, &config, &msg);
        request_t *captured = mqtt_test_captured_request();
        free(captured);
        mqtt_test_release_captured_request();
    }
}

void
test_mqtt_rejects_binary_or_oversized_payload(void) {
    silence_logs();
    mqtt_test_reset();

    config_t config;
    serial_gateway_t gateway;
    setup_basic_config(&config, &gateway);

    char binary_payload[] = {'1', ' ', '4', '2', '\0', ' ', 'x'};
    struct mosquitto_message message = {
        .payload = binary_payload,
        .payloadlen = (int)sizeof(binary_payload),
        .topic = "request",
    };
    mqtt_message_callback(NULL, NULL, &message);
    CU_ASSERT_EQUAL(mqtt_test_publish_count(), 0);

    mqtt_message_callback(NULL, &config, &message);
    CU_ASSERT_PTR_NULL(mqtt_test_captured_request());
    CU_ASSERT_PTR_NOT_NULL(
        strstr(mqtt_test_last_payload(), "0 ERROR: INVALID REQUEST"));

    mqtt_test_reset();
    char oversized_payload[2049];
    memset(oversized_payload, '1', sizeof(oversized_payload));
    message.payload = oversized_payload;
    message.payloadlen = (int)sizeof(oversized_payload);
    mqtt_message_callback(NULL, &config, &message);
    CU_ASSERT_PTR_NULL(mqtt_test_captured_request());
    CU_ASSERT_PTR_NOT_NULL(
        strstr(mqtt_test_last_payload(), "0 ERROR: INVALID REQUEST"));

    mqtt_test_reset();
    const char *retained_payload = "1 999 ttyusb0 5 7 3 1 1";
    message = make_message(retained_payload);
    message.retain = true;
    mqtt_message_callback(NULL, &config, &message);
    CU_ASSERT_PTR_NULL(mqtt_test_captured_request());
    CU_ASSERT_PTR_NOT_NULL(
        strstr(mqtt_test_last_payload(), "0 ERROR: INVALID REQUEST"));

    mqtt_test_reset();
    mqtt_reply_ok(NULL, "response", 42, 1, NULL, 0, false);
    CU_ASSERT_EQUAL(mqtt_test_publish_count(), 1);
    CU_ASSERT_PTR_NOT_NULL(
        strstr(mqtt_test_last_payload(), "42 ERROR: missing response data"));
}

void
test_mqtt_verbose_request_state_ack(void) {
    silence_logs();
    mqtt_test_reset();

    config_t config;
    serial_gateway_t gateway;
    setup_basic_config(&config, &gateway);
    add_serial_filter(&config, "ttyusb0", 7, 3, 0, 65535);
    config.qos = 1;
    config.retain = 1;

    const char *payload = "129 4242 ttyusb0 5 7 3 30 2";
    struct mosquitto_message msg = make_message(payload);
    mqtt_message_callback(NULL, &config, &msg);

    request_t *captured = mqtt_test_captured_request();
    CU_ASSERT_PTR_NOT_NULL_FATAL(captured);
    CU_ASSERT_EQUAL(captured->format, 1);
    CU_ASSERT_EQUAL(captured->flags, REQUEST_FLAG_VERBOSE);
    // The mock pthread_create does not run handle_request, so the worker-side
    // ACCEPTED state is not emitted here.
    CU_ASSERT_EQUAL(mqtt_test_publish_count(), 0);
    CU_ASSERT_EQUAL(mqtt_test_publish_count_at_request_start(), 0);

    free(captured);
    mqtt_test_release_captured_request();
    filter_free(&config.head);

    mqtt_test_reset();
    setup_basic_config(&config, &gateway);
    filter_t *tcp_filter = calloc(1, sizeof(*tcp_filter));
    CU_ASSERT_PTR_NOT_NULL_FATAL(tcp_filter);
    tcp_filter->applies_tcp = 1;
    tcp_filter->has_ip_range = 1;
    CU_ASSERT_EQUAL(ip_cidr_to_in6("127.0.0.1/32", &tcp_filter->iprange),
                    IP_CIDR_OK);
    tcp_filter->has_port_range = 1;
    tcp_filter->port_min = 502;
    tcp_filter->port_max = 502;
    tcp_filter->slave_id = 7;
    tcp_filter->function_code = 3;
    tcp_filter->register_address_min = 0;
    tcp_filter->register_address_max = 65535;
    filter_add(&config.head, tcp_filter);

    const char *tcp_payload = "128 4243 0 127.0.0.1 502 5 7 3 30 2";
    msg = make_message(tcp_payload);
    mqtt_message_callback(NULL, &config, &msg);

    captured = mqtt_test_captured_request();
    CU_ASSERT_PTR_NOT_NULL_FATAL(captured);
    CU_ASSERT_EQUAL(captured->format, 0);
    CU_ASSERT_EQUAL(captured->flags, REQUEST_FLAG_VERBOSE);
    CU_ASSERT_EQUAL(mqtt_test_publish_count(), 0);
    CU_ASSERT_EQUAL(mqtt_test_publish_count_at_request_start(), 0);

    free(captured);
    mqtt_test_release_captured_request();
    filter_free(&config.head);

    mqtt_test_reset();
    setup_basic_config(&config, &gateway);
    add_serial_filter(&config, "ttyusb0", 7, 3, 0, 5);
    const char *blocked_payload = "129 4244 ttyusb0 5 7 3 30 2";
    msg = make_message(blocked_payload);
    mqtt_message_callback(NULL, &config, &msg);
    CU_ASSERT_PTR_NULL(mqtt_test_captured_request());
    CU_ASSERT_EQUAL(mqtt_test_publish_count(), 1);
    CU_ASSERT_STRING_EQUAL(mqtt_test_last_payload(),
                           "4244 ERROR: MESSAGE BLOCKED");

    filter_free(&config.head);
}

void
test_mqtt_verify_request_flags(void) {
    silence_logs();
    mqtt_test_reset();

    config_t config;
    serial_gateway_t gateway;
    setup_basic_config(&config, &gateway);
    add_serial_filter(&config, "ttyusb0", 7, 16, 0, 65535);

    const char *payload = "65 4250 ttyusb0 5 7 16 30 2 10,20";
    struct mosquitto_message msg = make_message(payload);
    mqtt_message_callback(NULL, &config, &msg);

    request_t *captured = mqtt_test_captured_request();
    CU_ASSERT_PTR_NOT_NULL_FATAL(captured);
    CU_ASSERT_EQUAL(captured->format, 1);
    CU_ASSERT_EQUAL(captured->flags, REQUEST_FLAG_VERIFY);
    CU_ASSERT_EQUAL(mqtt_test_publish_count(), 0);

    free(captured);
    mqtt_test_release_captured_request();

    mqtt_test_reset();
    const char *verbose_verify_payload = "193 4251 ttyusb0 5 7 16 30 2 10,20";
    msg = make_message(verbose_verify_payload);
    mqtt_message_callback(NULL, &config, &msg);

    captured = mqtt_test_captured_request();
    CU_ASSERT_PTR_NOT_NULL_FATAL(captured);
    CU_ASSERT_EQUAL(captured->format, 1);
    CU_ASSERT_EQUAL(captured->flags,
                    REQUEST_FLAG_VERIFY | REQUEST_FLAG_VERBOSE);
    CU_ASSERT_EQUAL(mqtt_test_publish_count(), 0);

    free(captured);
    mqtt_test_release_captured_request();

    mqtt_test_reset();
    const char *read_payload = "65 4252 ttyusb0 5 7 3 30 2";
    msg = make_message(read_payload);
    mqtt_message_callback(NULL, &config, &msg);
    CU_ASSERT_PTR_NULL(mqtt_test_captured_request());
    CU_ASSERT_EQUAL(mqtt_test_publish_count(), 1);
    CU_ASSERT_STRING_EQUAL(mqtt_test_last_payload(),
                           "4252 ERROR: INVALID REQUEST");

    filter_free(&config.head);
}

void
test_mqtt_rejects_invalid_format_flags(void) {
    silence_logs();

    config_t config;
    serial_gateway_t gateway;
    setup_basic_config(&config, &gateway);
    add_serial_filter(&config, "ttyusb0", 7, 3, 0, 65535);

    const char *invalid_formats[] = {
        "16 501 ttyusb0 5 7 3 30 2",
        "32 501 ttyusb0 5 7 3 30 2",
        "2 502 ttyusb0 5 7 3 30 2",
        "130 503 ttyusb0 5 7 3 30 2",
        "255 504 ttyusb0 5 7 3 30 2",
    };
    for (size_t i = 0; i < sizeof(invalid_formats) / sizeof(invalid_formats[0]);
         i++) {
        mqtt_test_reset();
        struct mosquitto_message msg = make_message(invalid_formats[i]);
        mqtt_message_callback(NULL, &config, &msg);
        CU_ASSERT_PTR_NULL(mqtt_test_captured_request());
        CU_ASSERT_EQUAL(mqtt_test_publish_count(), 1);
        CU_ASSERT_PTR_NOT_NULL(
            strstr(mqtt_test_last_payload(), "ERROR: INVALID REQUEST"));
    }

    filter_free(&config.head);
}

void
test_mqtt_honors_qos_and_retain(void) {
    silence_logs();
    mqtt_test_reset();

    config_t config;
    serial_gateway_t gateway;
    setup_basic_config(&config, &gateway);
    config.qos = 2;
    config.retain = 1;
    strncpy(config.request_topic, "request", sizeof(config.request_topic) - 1);

    mqtt_connect_callback(NULL, &config, MOSQ_ERR_SUCCESS);
    CU_ASSERT_EQUAL(mqtt_test_last_subscribe_qos(), 2);

    mqtt_client_reset_connection_state();
    mqtt_test_set_subscribe_result(MOSQ_ERR_INVAL);
    mqtt_connect_callback(NULL, &config, MOSQ_ERR_SUCCESS);
    CU_ASSERT_EQUAL(mqtt_test_disconnect_count(), 1);

    const char *invalid_request = "invalid";
    struct mosquitto_message message = make_message(invalid_request);
    mqtt_message_callback(NULL, &config, &message);
    CU_ASSERT_EQUAL(mqtt_test_publish_count(), 1);
    CU_ASSERT_EQUAL(mqtt_test_last_qos(), 2);
    CU_ASSERT_FALSE(mqtt_test_last_retain());

    mqtt_test_reset();
    mqtt_reply_ok(NULL, "response", 42, 0, NULL, 2, true);
    CU_ASSERT_EQUAL(mqtt_test_publish_count(), 1);
    CU_ASSERT_EQUAL(mqtt_test_last_qos(), 2);
    CU_ASSERT_TRUE(mqtt_test_last_retain());
}

void
test_mqtt_format1_rejects_invalid_serial_tokens(void) {
    silence_logs();
    mqtt_test_reset();

    config_t config;
    serial_gateway_t gateway;
    setup_basic_config(&config, &gateway);
    add_serial_filter(&config, "ttyusb0", 7, 3, 0, 65535);

    const char *payloads[] = {
        "1 601 :ttyusb0 5 7 3 30 2",
        "1 602 ttyusb0: 5 7 3 30 2",
        "1 603 ttyusb0:: 5 7 3 30 2",
        "1 604 ttyusb0::override 5 7 3 30 2",
        "1 605 ttyusb0:override 5 7 3 30 2",
    };
    for (size_t i = 0; i < sizeof(payloads) / sizeof(payloads[0]); i++) {
        mqtt_test_reset();
        struct mosquitto_message msg = make_message(payloads[i]);
        mqtt_message_callback(NULL, &config, &msg);
        CU_ASSERT_PTR_NULL(mqtt_test_captured_request());
        CU_ASSERT_EQUAL(mqtt_test_publish_count(), 1);
        CU_ASSERT_PTR_NOT_NULL(
            strstr(mqtt_test_last_payload(), "ERROR: INVALID REQUEST"));
    }

    filter_free(&config.head);
}

void
test_mqtt_rejects_noncanonical_tcp_ports(void) {
    silence_logs();
    mqtt_test_reset();

    config_t config;
    serial_gateway_t gateway;
    setup_basic_config(&config, &gateway);

    const char *payloads[] = {
        "0 710 0 127.0.0.1 +502 5 7 3 30 2",
        "0 711 0 127.0.0.1 0502 5 7 3 30 2",
        "0 712 0 127.0.0.1 00502 5 7 3 30 2",
        "0 713 0 127.0.0.1 0 5 7 3 30 2",
        "0 714 0 127.0.0.1 65536 5 7 3 30 2",
        "0 715 0 127.0.0.1 -502 5 7 3 30 2",
        "0 716 0 127.0.0.1 502x 5 7 3 30 2",
    };
    for (size_t i = 0; i < sizeof(payloads) / sizeof(payloads[0]); i++) {
        mqtt_test_reset();
        struct mosquitto_message msg = make_message(payloads[i]);
        mqtt_message_callback(NULL, &config, &msg);
        CU_ASSERT_PTR_NULL(mqtt_test_captured_request());
        CU_ASSERT_EQUAL(mqtt_test_publish_count(), 1);
        CU_ASSERT_PTR_NOT_NULL(
            strstr(mqtt_test_last_payload(), "ERROR: INVALID REQUEST"));
    }

    mqtt_test_reset();
    filter_t *tcp_filter = calloc(1, sizeof(*tcp_filter));
    CU_ASSERT_PTR_NOT_NULL_FATAL(tcp_filter);
    tcp_filter->applies_tcp = 1;
    tcp_filter->has_ip_range = 1;
    CU_ASSERT_EQUAL(ip_cidr_to_in6("127.0.0.1/32", &tcp_filter->iprange),
                    IP_CIDR_OK);
    tcp_filter->has_port_range = 1;
    tcp_filter->port_min = 502;
    tcp_filter->port_max = 502;
    tcp_filter->slave_id = 7;
    tcp_filter->function_code = 3;
    tcp_filter->register_address_min = 0;
    tcp_filter->register_address_max = 65535;
    filter_add(&config.head, tcp_filter);

    struct mosquitto_message valid =
        make_message("0 717 0 127.0.0.1 502 5 7 3 30 2");
    mqtt_message_callback(NULL, &config, &valid);
    request_t *captured = mqtt_test_captured_request();
    CU_ASSERT_PTR_NOT_NULL_FATAL(captured);
    CU_ASSERT_STRING_EQUAL(captured->port, "502");
    CU_ASSERT_EQUAL(mqtt_test_publish_count(), 0);

    free(captured);
    mqtt_test_release_captured_request();
    filter_free(&config.head);
}

void
test_mqtt_rejected_errors_are_not_retained(void) {
    silence_logs();
    mqtt_test_reset();

    config_t config;
    serial_gateway_t gateway;
    setup_basic_config(&config, &gateway);
    add_serial_filter(&config, "ttyusb0", 7, 3, 0, 65535);
    config.qos = 1;
    config.retain = 1;

    struct mosquitto_message retained =
        make_message("1 801 ttyusb0 5 7 3 30 2");
    retained.retain = true;
    mqtt_message_callback(NULL, &config, &retained);
    CU_ASSERT_EQUAL(mqtt_test_publish_count(), 1);
    CU_ASSERT_PTR_NOT_NULL(
        strstr(mqtt_test_last_payload(), "0 ERROR: INVALID REQUEST"));
    CU_ASSERT_EQUAL(mqtt_test_last_qos(), 1);
    CU_ASSERT_FALSE(mqtt_test_last_retain());

    mqtt_test_reset();
    struct mosquitto_message invalid = make_message("invalid");
    mqtt_message_callback(NULL, &config, &invalid);
    CU_ASSERT_EQUAL(mqtt_test_publish_count(), 1);
    CU_ASSERT_PTR_NOT_NULL(
        strstr(mqtt_test_last_payload(), "ERROR: INVALID REQUEST"));
    CU_ASSERT_FALSE(mqtt_test_last_retain());

    filter_free(&config.head);
    mqtt_test_reset();
    setup_basic_config(&config, &gateway);
    add_serial_filter(&config, "ttyusb0", 7, 3, 0, 5);
    config.qos = 1;
    config.retain = 1;
    struct mosquitto_message blocked = make_message("1 802 ttyusb0 5 7 3 30 2");
    mqtt_message_callback(NULL, &config, &blocked);
    CU_ASSERT_EQUAL(mqtt_test_publish_count(), 1);
    CU_ASSERT_PTR_NOT_NULL(
        strstr(mqtt_test_last_payload(), "802 ERROR: MESSAGE BLOCKED"));
    CU_ASSERT_FALSE(mqtt_test_last_retain());

    mqtt_test_reset();
    mqtt_reply_ok(NULL, "response", 803, 0, NULL, 1, true);
    CU_ASSERT_EQUAL(mqtt_test_publish_count(), 1);
    CU_ASSERT_TRUE(mqtt_test_last_retain());

    filter_free(&config.head);
}

void
test_mqtt_reply_ok_handles_large_datalen(void) {
    silence_logs();
    mqtt_test_reset();

    size_t count = 65536;
    uint16_t *data = calloc(count, sizeof(*data));
    CU_ASSERT_PTR_NOT_NULL_FATAL(data);
    data[0] = 7;
    data[count - 1] = 9;

    mqtt_reply_ok(NULL, "response", 1234, (uint32_t)count, data, 1, false);
    CU_ASSERT_EQUAL(mqtt_test_publish_count(), 1);
    CU_ASSERT_PTR_NULL(strstr(mqtt_test_last_payload(), "ERROR"));
    CU_ASSERT_EQUAL(strncmp(mqtt_test_last_payload(), "1234 OK 7 ", 10), 0);
    size_t expected_len = (size_t)count * 2 + 7;
    CU_ASSERT_EQUAL(mqtt_test_last_payload_length(), expected_len);
    CU_ASSERT_EQUAL(strlen(mqtt_test_last_payload()), expected_len);
    CU_ASSERT_STRING_EQUAL(mqtt_test_last_payload() + expected_len - 2, " 9");
    CU_ASSERT_EQUAL(mqtt_test_last_qos(), 1);
    CU_ASSERT_FALSE(mqtt_test_last_retain());
    free(data);

    mqtt_test_reset();
    uint16_t dummy = 0;
    mqtt_reply_ok(NULL, "response", 55, UINT32_MAX, &dummy, 0, false);
    CU_ASSERT_EQUAL(mqtt_test_publish_count(), 1);
    CU_ASSERT_PTR_NOT_NULL(
        strstr(mqtt_test_last_payload(), "55 ERROR: response too large"));
}

void
test_mqtt_suback_handling(void) {
    silence_logs();
    mqtt_test_reset();

#ifdef HAVE_LUA_AUTOMATION
    char *script_path =
        write_automation_script("function on_mqtt_connected(event)\n"
                                "  gateway.log('SUBACK_CONNECTED')\n"
                                "end\n");
    CU_ASSERT_PTR_NOT_NULL_FATAL(script_path);
    char log_path[] = "/tmp/openmmg-mqtt-suback-XXXXXX";
    int log_fd = mkstemp(log_path);
    CU_ASSERT_NOT_EQUAL_FATAL(log_fd, -1);
    close(log_fd);
    CU_ASSERT_EQUAL(automation_init(script_path), 0);
    set_logfile(log_path);
#endif

    config_t config;
    serial_gateway_t gateway;
    setup_basic_config(&config, &gateway);
    config.qos = 1;

    mqtt_connect_callback(NULL, &config, MOSQ_ERR_SUCCESS);
    CU_ASSERT_EQUAL(mqtt_test_last_subscribe_qos(), 1);
    CU_ASSERT_EQUAL(mqtt_test_disconnect_count(), 0);
#ifdef HAVE_LUA_AUTOMATION
    CU_ASSERT_EQUAL(count_log_occurrences(log_path, "SUBACK_CONNECTED"), 0);
#endif

    const int granted_qos = 1;
    mqtt_subscribe_callback(NULL, &config, 1, 1, &granted_qos);
    CU_ASSERT_EQUAL(mqtt_test_disconnect_count(), 0);
#ifdef HAVE_LUA_AUTOMATION
    CU_ASSERT_EQUAL(count_log_occurrences(log_path, "SUBACK_CONNECTED"), 1);
#endif

    const int downgraded_qos = 0;
    mqtt_subscribe_callback(NULL, &config, 2, 1, &downgraded_qos);
    CU_ASSERT_EQUAL(mqtt_test_disconnect_count(), 0);
#ifdef HAVE_LUA_AUTOMATION
    // Unsolicited/duplicate SUBACKs after an established session are ignored.
    CU_ASSERT_EQUAL(count_log_occurrences(log_path, "SUBACK_CONNECTED"), 1);
#endif

    const int rejected_qos = 0x80;
    mqtt_subscribe_callback(NULL, &config, 3, 1, &rejected_qos);
    CU_ASSERT_EQUAL(mqtt_test_disconnect_count(), 1);
#ifdef HAVE_LUA_AUTOMATION
    CU_ASSERT_EQUAL(count_log_occurrences(log_path, "SUBACK_CONNECTED"), 1);
#endif

    mqtt_test_reset();
    mqtt_connect_callback(NULL, &config, MOSQ_ERR_SUCCESS);
    CU_ASSERT_EQUAL(mqtt_test_disconnect_count(), 0);
    mqtt_subscribe_callback(NULL, &config, 4, 1, NULL);
    CU_ASSERT_EQUAL(mqtt_test_disconnect_count(), 1);
#ifdef HAVE_LUA_AUTOMATION
    CU_ASSERT_EQUAL(count_log_occurrences(log_path, "SUBACK_CONNECTED"), 1);
#endif

    mqtt_test_reset();
    const int valid_qos = 1;
    mqtt_subscribe_callback(NULL, &config, 5, 0, &valid_qos);
    CU_ASSERT_EQUAL(mqtt_test_disconnect_count(), 1);
#ifdef HAVE_LUA_AUTOMATION
    CU_ASSERT_EQUAL(count_log_occurrences(log_path, "SUBACK_CONNECTED"), 1);
#endif

    mqtt_test_reset();
    const int invalid_qos = 3;
    mqtt_subscribe_callback(NULL, &config, 6, 1, &invalid_qos);
    CU_ASSERT_EQUAL(mqtt_test_disconnect_count(), 1);
#ifdef HAVE_LUA_AUTOMATION
    CU_ASSERT_EQUAL(count_log_occurrences(log_path, "SUBACK_CONNECTED"), 1);
#endif

    mqtt_test_reset();
    mqtt_test_set_subscribe_result(MOSQ_ERR_INVAL);
    mqtt_connect_callback(NULL, &config, MOSQ_ERR_SUCCESS);
    CU_ASSERT_EQUAL(mqtt_test_disconnect_count(), 1);
#ifdef HAVE_LUA_AUTOMATION
    CU_ASSERT_EQUAL(count_log_occurrences(log_path, "SUBACK_CONNECTED"), 1);
    automation_shutdown();
    close_logfile();
    mqtt_test_silence_logs();
    unlink(script_path);
    free(script_path);
    unlink(log_path);
#endif
}

void
test_mqtt_validate_modbus_boundaries(void) {
    request_t request;
    memset(&request, 0, sizeof(request));
    request.timeout = 1;
    request.slave_id = 1;
    request.function = 3;
    request.register_addr = 1;
    request.register_count = 1;

    CU_ASSERT_EQUAL(request_validate_modbus(&request, 1), 0);
    CU_ASSERT_EQUAL(request_validate_modbus(&request, 0), 0);

    request.timeout = 0;
    CU_ASSERT_NOT_EQUAL(request_validate_modbus(&request, 1), 0);
    request.timeout = 999;
    CU_ASSERT_EQUAL(request_validate_modbus(&request, 1), 0);
    request.timeout = 1000;
    CU_ASSERT_NOT_EQUAL(request_validate_modbus(&request, 1), 0);
    request.timeout = 1;

    request.slave_id = 0;
    CU_ASSERT_NOT_EQUAL(request_validate_modbus(&request, 1), 0);
    request.slave_id = 247;
    CU_ASSERT_EQUAL(request_validate_modbus(&request, 1), 0);
    request.slave_id = 248;
    CU_ASSERT_NOT_EQUAL(request_validate_modbus(&request, 1), 0);
    request.slave_id = 1;

    const uint8_t valid_functions[] = {1, 2, 3, 4, 5, 6, 15, 16};
    for (size_t i = 0; i < sizeof(valid_functions) / sizeof(valid_functions[0]);
         i++) {
        request.function = valid_functions[i];
        request.register_addr = 1;
        request.register_count = 1;
        CU_ASSERT_EQUAL(request_validate_modbus(&request, 1), 0);
    }
    const uint8_t invalid_functions[] = {0, 7, 14, 17};
    for (size_t i = 0;
         i < sizeof(invalid_functions) / sizeof(invalid_functions[0]);
         i++) {
        request.function = invalid_functions[i];
        request.register_count = 1;
        CU_ASSERT_NOT_EQUAL(request_validate_modbus(&request, 1), 0);
    }

    request.function = 3;
    request.register_addr = 1;
    request.register_count = 0;
    CU_ASSERT_NOT_EQUAL(request_validate_modbus(&request, 1), 0);
    request.register_count = 125;
    CU_ASSERT_EQUAL(request_validate_modbus(&request, 1), 0);
    request.register_count = 126;
    CU_ASSERT_NOT_EQUAL(request_validate_modbus(&request, 1), 0);

    request.function = 16;
    request.register_count = 0;
    CU_ASSERT_NOT_EQUAL(request_validate_modbus(&request, 1), 0);
    request.register_count = 123;
    CU_ASSERT_EQUAL(request_validate_modbus(&request, 1), 0);
    request.register_count = 124;
    CU_ASSERT_NOT_EQUAL(request_validate_modbus(&request, 1), 0);

    request.function = 5;
    request.register_count = 0;
    CU_ASSERT_EQUAL(request_validate_modbus(&request, 1), 0);
    request.register_count = 1;
    CU_ASSERT_EQUAL(request_validate_modbus(&request, 1), 0);
    request.register_count = 2;
    CU_ASSERT_NOT_EQUAL(request_validate_modbus(&request, 1), 0);

    request.function = 3;
    request.register_count = 1;
    request.register_addr = 0;
    CU_ASSERT_NOT_EQUAL(request_validate_modbus(&request, 1), 0);
    CU_ASSERT_EQUAL(request_validate_modbus(&request, 0), 0);
    request.register_addr = 65535;
    CU_ASSERT_EQUAL(request_validate_modbus(&request, 0), 0);
    request.register_count = 2;
    CU_ASSERT_NOT_EQUAL(request_validate_modbus(&request, 0), 0);
    request.register_count = 1;
    request.register_addr = 65536;
    CU_ASSERT_NOT_EQUAL(request_validate_modbus(&request, 0), 0);
    CU_ASSERT_EQUAL(request_validate_modbus(&request, 1), 0);
    request.register_count = 2;
    CU_ASSERT_NOT_EQUAL(request_validate_modbus(&request, 1), 0);
}

void
test_mqtt_rejection_paths_ignore_retain(void) {
    silence_logs();
    mqtt_test_reset();

    config_t config;
    serial_gateway_t gateway;
    setup_basic_config(&config, &gateway);
    add_serial_filter(&config, "ttyusb0", 7, 3, 0, 65535);
    config.qos = 1;
    config.retain = 1;

    mqtt_test_set_thread_reserve_result(0);
    struct mosquitto_message msg = make_message("1 821 ttyusb0 5 7 3 30 2");
    mqtt_message_callback(NULL, &config, &msg);
    CU_ASSERT_PTR_NULL(mqtt_test_captured_request());
    CU_ASSERT_EQUAL(mqtt_test_publish_count(), 1);
    CU_ASSERT_EQUAL(mqtt_test_last_qos(), 1);
    CU_ASSERT_FALSE(mqtt_test_last_retain());
    CU_ASSERT_STRING_EQUAL(mqtt_test_last_payload(),
                           "821 ERROR: request capacity reached");

    mqtt_test_reset();
    config.retain = 1;
    mqtt_test_set_create_result(11);
    msg = make_message("129 822 ttyusb0 5 7 3 30 2");
    mqtt_message_callback(NULL, &config, &msg);
    CU_ASSERT_PTR_NULL(mqtt_test_captured_request());
    CU_ASSERT_EQUAL(mqtt_test_publish_count(), 1);
    CU_ASSERT_EQUAL(mqtt_test_last_qos(), 1);
    CU_ASSERT_FALSE(mqtt_test_last_retain());
    CU_ASSERT_STRING_EQUAL(mqtt_test_last_payload(),
                           "822 ERROR: Unable to start request");

    mqtt_test_reset();
    mqtt_reply_ok(NULL, "response", 823, 1, NULL, 1, true);
    CU_ASSERT_EQUAL(mqtt_test_publish_count(), 1);
    CU_ASSERT_FALSE(mqtt_test_last_retain());
    CU_ASSERT_STRING_EQUAL(mqtt_test_last_payload(),
                           "823 ERROR: missing response data");

    mqtt_test_reset();
    mqtt_reply_error(NULL, "response", 824, MQTT_ERROR_MESSAGE, "failed", 1);
    CU_ASSERT_EQUAL(mqtt_test_publish_count(), 1);
    CU_ASSERT_FALSE(mqtt_test_last_retain());
    CU_ASSERT_STRING_EQUAL(mqtt_test_last_payload(), "824 ERROR: failed");

#ifdef HAVE_LUA_AUTOMATION
    mqtt_test_reset();
    config.retain = 1;
    char *script_path =
        write_automation_script("function on_before_read(request)\n"
                                "  return false, 'automation denied'\n"
                                "end\n");
    CU_ASSERT_PTR_NOT_NULL_FATAL(script_path);
    CU_ASSERT_EQUAL(automation_init(script_path), 0);
    msg = make_message("1 825 ttyusb0 5 7 3 30 2");
    mqtt_message_callback(NULL, &config, &msg);
    CU_ASSERT_PTR_NULL(mqtt_test_captured_request());
    CU_ASSERT_EQUAL(mqtt_test_publish_count(), 1);
    CU_ASSERT_EQUAL(mqtt_test_last_qos(), 1);
    CU_ASSERT_FALSE(mqtt_test_last_retain());
    CU_ASSERT_STRING_EQUAL(mqtt_test_last_payload(),
                           "825 ERROR: automation denied");
    automation_shutdown();
    unlink(script_path);
    free(script_path);
#endif

    filter_free(&config.head);
}

void
test_mqtt_blocked_log_preserves_sanitized_payload(void) {
    mqtt_test_reset();

    config_t config;
    serial_gateway_t gateway;
    setup_basic_config(&config, &gateway);
    add_serial_filter(&config, "ttyusb0", 7, 3, 0, 5);

    char log_path[] = "/tmp/openmmg-mqtt-blocked-XXXXXX";
    int log_fd = mkstemp(log_path);
    CU_ASSERT_NOT_EQUAL_FATAL(log_fd, -1);
    close(log_fd);
    set_logfile(log_path);

    struct mosquitto_message msg =
        make_message("1\t803\tttyusb0\t5\t7\t3\t30\t2");
    mqtt_message_callback(NULL, &config, &msg);

    CU_ASSERT_PTR_NOT_NULL(
        strstr(mqtt_test_last_payload(), "803 ERROR: MESSAGE BLOCKED"));
    close_logfile();
    mqtt_test_silence_logs();

    FILE *log_file = fopen(log_path, "r");
    CU_ASSERT_PTR_NOT_NULL_FATAL(log_file);
    char content[4096] = {0};
    size_t read_len = fread(content, 1, sizeof(content) - 1, log_file);
    content[read_len] = '\0';
    fclose(log_file);
    CU_ASSERT_PTR_NOT_NULL(
        strstr(content, "request blocked {1?803?ttyusb0?5?7?3?30?2}"));
    CU_ASSERT_PTR_NULL(strchr(content, '\t'));

    unlink(log_path);
    filter_free(&config.head);
}

void
test_mqtt_blocked_log_truncates_long_payload(void) {
    mqtt_test_reset();

    config_t config;
    serial_gateway_t gateway;
    setup_basic_config(&config, &gateway);
    add_serial_filter(&config, "ttyusb0", 7, 3, 0, 5);

    char log_path[] = "/tmp/openmmg-mqtt-blocked-long-XXXXXX";
    int log_fd = mkstemp(log_path);
    CU_ASSERT_NOT_EQUAL_FATAL(log_fd, -1);
    close(log_fd);
    set_logfile(log_path);

    char payload[1201];
    const char *prefix = "1\t804\tttyusb0\t5\t7\t3\t30\t2";
    size_t prefix_len = strlen(prefix);
    memcpy(payload, prefix, prefix_len);
    memset(payload + prefix_len, '\t', sizeof(payload) - 1 - prefix_len);
    payload[sizeof(payload) - 1] = '\0';

    struct mosquitto_message msg = make_message(payload);
    mqtt_message_callback(NULL, &config, &msg);

    CU_ASSERT_PTR_NOT_NULL(
        strstr(mqtt_test_last_payload(), "804 ERROR: MESSAGE BLOCKED"));
    close_logfile();
    mqtt_test_silence_logs();

    FILE *log_file = fopen(log_path, "r");
    CU_ASSERT_PTR_NOT_NULL_FATAL(log_file);
    char content[4096] = {0};
    size_t read_len = fread(content, 1, sizeof(content) - 1, log_file);
    content[read_len] = '\0';
    fclose(log_file);
    CU_ASSERT_PTR_NOT_NULL(
        strstr(content, "request blocked {1?804?ttyusb0?5?7?3?30?2"));
    CU_ASSERT_PTR_NOT_NULL(strstr(content, "...} (1200 bytes, truncated)"));
    CU_ASSERT_TRUE(strlen(content) < 512);
    CU_ASSERT_PTR_NULL(strchr(content, '\t'));

    unlink(log_path);
    filter_free(&config.head);
}

void
test_mqtt_transport_lock_until_api(void) {
    request_t request;
    memset(&request, 0, sizeof(request));

    CU_ASSERT_EQUAL(request_transport_lock_until(NULL, 0), 0);

    request.format = 0;
    CU_ASSERT_EQUAL(request_transport_lock_until(&request, 0), 0);

    request.format = 1;
    strncpy(request.serial_device,
            "/dev/ttyUSB0",
            sizeof(request.serial_device) - 1);
    CU_ASSERT_EQUAL(request_transport_lock_until(&request, 10), 0);
    request_transport_unlock(&request);
}

void
test_log_reopen_rotates_file(void) {
    silence_logs();
    mqtt_test_reset();

    char log_path[] = "/tmp/openmmg-log-reopen-XXXXXX";
    int log_fd = mkstemp(log_path);
    CU_ASSERT_NOT_EQUAL_FATAL(log_fd, -1);
    close(log_fd);

    CU_ASSERT_EQUAL(set_logfile(log_path), 0);
    flog(logfile, "before rotation\n");

    char rotated_path[sizeof(log_path) + 8];
    int written =
        snprintf(rotated_path, sizeof(rotated_path), "%s.old", log_path);
    CU_ASSERT_TRUE(written > 0 && (size_t)written < sizeof(rotated_path));
    CU_ASSERT_EQUAL(rename(log_path, rotated_path), 0);

    CU_ASSERT_EQUAL(log_reopen(), 0);
    flog(logfile, "after rotation\n");
    close_logfile();

    CU_ASSERT_TRUE(file_contains_text(rotated_path, "before rotation"));
    CU_ASSERT_FALSE(file_contains_text(rotated_path, "after rotation"));
    CU_ASSERT_TRUE(file_contains_text(log_path, "after rotation"));
    CU_ASSERT_FALSE(file_contains_text(log_path, "before rotation"));

    struct stat info;
    CU_ASSERT_EQUAL(stat(log_path, &info), 0);
    CU_ASSERT_EQUAL((info.st_mode & 0777), 0600);

    unlink(log_path);
    unlink(rotated_path);
    silence_logs();
}

void
test_log_reopen_failure_keeps_current_log(void) {
    silence_logs();
    mqtt_test_reset();

    char log_path[] = "/tmp/openmmg-log-reopen-fail-XXXXXX";
    int log_fd = mkstemp(log_path);
    CU_ASSERT_NOT_EQUAL_FATAL(log_fd, -1);
    close(log_fd);

    CU_ASSERT_EQUAL(set_logfile(log_path), 0);
    flog(logfile, "before failed reopen\n");

    char rotated_path[sizeof(log_path) + 8];
    int written =
        snprintf(rotated_path, sizeof(rotated_path), "%s.old", log_path);
    CU_ASSERT_TRUE(written > 0 && (size_t)written < sizeof(rotated_path));
    CU_ASSERT_EQUAL(rename(log_path, rotated_path), 0);
    // A directory at the configured path cannot be opened as the logfile.
    CU_ASSERT_EQUAL(mkdir(log_path, 0700), 0);

    CU_ASSERT_EQUAL(log_reopen(), -1);
    flog(logfile, "after failed reopen\n");
    close_logfile();

    CU_ASSERT_TRUE(file_contains_text(rotated_path, "before failed reopen"));
    CU_ASSERT_TRUE(file_contains_text(rotated_path, "after failed reopen"));
    CU_ASSERT_TRUE(
        file_contains_text(rotated_path, "Failed to reopen logfile"));

    rmdir(log_path);
    unlink(rotated_path);
    silence_logs();
}

void
test_log_reopen_rejects_symlink_path(void) {
    silence_logs();
    mqtt_test_reset();

    char log_path[] = "/tmp/openmmg-log-reopen-link-XXXXXX";
    int log_fd = mkstemp(log_path);
    CU_ASSERT_NOT_EQUAL_FATAL(log_fd, -1);
    close(log_fd);

    char rotated_path[sizeof(log_path) + 8];
    int written =
        snprintf(rotated_path, sizeof(rotated_path), "%s.old", log_path);
    CU_ASSERT_TRUE(written > 0 && (size_t)written < sizeof(rotated_path));

    char target_path[] = "/tmp/openmmg-log-reopen-target-XXXXXX";
    int target_fd = mkstemp(target_path);
    CU_ASSERT_NOT_EQUAL_FATAL(target_fd, -1);
    close(target_fd);

    CU_ASSERT_EQUAL(set_logfile(log_path), 0);
    flog(logfile, "before symlink reopen\n");
    CU_ASSERT_EQUAL(rename(log_path, rotated_path), 0);
    CU_ASSERT_EQUAL(symlink(target_path, log_path), 0);

    CU_ASSERT_EQUAL(log_reopen(), -1);
    flog(logfile, "after symlink reopen\n");
    close_logfile();

    CU_ASSERT_TRUE(file_contains_text(rotated_path, "before symlink reopen"));
    CU_ASSERT_TRUE(file_contains_text(rotated_path, "after symlink reopen"));
    CU_ASSERT_FALSE(file_contains_text(target_path, "before symlink reopen"));
    CU_ASSERT_FALSE(file_contains_text(target_path, "after symlink reopen"));

    unlink(log_path);
    unlink(rotated_path);
    unlink(target_path);
    silence_logs();
}

void
test_log_reopen_stale_stream_after_many_rotations(void) {
    silence_logs();
    mqtt_test_reset();

    char log_path[] = "/tmp/openmmg-log-many-rotations-XXXXXX";
    int log_fd = mkstemp(log_path);
    CU_ASSERT_NOT_EQUAL_FATAL(log_fd, -1);
    close(log_fd);

    CU_ASSERT_EQUAL(set_logfile(log_path), 0);
    FILE *stale = logfile;
    CU_ASSERT_PTR_NOT_NULL_FATAL(stale);

    for (int i = 0; i < 41; i++) {
        CU_ASSERT_EQUAL(log_reopen(), 0);
    }
    // The retired-stream history in the old implementation held 32 entries;
    // logging through the stale pointer after 41 rotations must still reach
    // the current logfile without touching the closed FILE.
    flog(stale, "stale stream after many rotations\n");
    close_logfile();

    CU_ASSERT_TRUE(
        file_contains_text(log_path, "stale stream after many rotations"));

    unlink(log_path);
    silence_logs();
}

void
test_log_reopen_pointer_reuse_does_not_misroute(void) {
    silence_logs();
    mqtt_test_reset();

    char log_path[] = "/tmp/openmmg-log-pointer-reuse-XXXXXX";
    int log_fd = mkstemp(log_path);
    CU_ASSERT_NOT_EQUAL_FATAL(log_fd, -1);
    close(log_fd);

    CU_ASSERT_EQUAL(set_logfile(log_path), 0);
    FILE *stale = logfile;
    CU_ASSERT_PTR_NOT_NULL_FATAL(stale);

    // Evict the original stream from any retired-pointer history and free its
    // FILE object so a subsequent fopen can reuse the same address.
    for (int i = 0; i < 41; i++) {
        CU_ASSERT_EQUAL(log_reopen(), 0);
    }

    FILE *opened[128] = {0};
    size_t opened_count = 0;
    FILE *reused = NULL;
    for (size_t i = 0; i < sizeof(opened) / sizeof(opened[0]); i++) {
        FILE *candidate = tmpfile();
        CU_ASSERT_PTR_NOT_NULL_FATAL(candidate);
        opened[opened_count++] = candidate;
        if ((void *)candidate == (void *)stale) {
            reused = candidate;
            break;
        }
    }
    // Sanitizers may quarantine freed FILE objects so the exact address is
    // not reused; exercise an unrelated stream either way.
    FILE *unrelated = reused != NULL ? reused : opened[0];

    flog(stale, "stale stream after reopen\n");
    flog(unrelated, "unrelated reused stream\n");

    CU_ASSERT_EQUAL(fflush(unrelated), 0);
    CU_ASSERT_EQUAL(fseek(unrelated, 0, SEEK_SET), 0);
    char content[128] = {0};
    CU_ASSERT_EQUAL(fread(content, 1, sizeof(content) - 1, unrelated), 0);

    for (size_t i = 0; i < opened_count; i++) {
        fclose(opened[i]);
    }
    close_logfile();

    CU_ASSERT_TRUE(file_contains_text(log_path, "stale stream after reopen"));
    CU_ASSERT_TRUE(file_contains_text(log_path, "unrelated reused stream"));

    unlink(log_path);
    silence_logs();
}

void
test_mqtt_single_disconnect_event_per_failure(void) {
    silence_logs();
    mqtt_test_reset();

#ifdef HAVE_LUA_AUTOMATION
    char *script_path =
        write_automation_script("function on_mqtt_connected(event)\n"
                                "  gateway.log('MQTT_EVENT_CONNECTED')\n"
                                "end\n"
                                "function on_mqtt_disconnected(event)\n"
                                "  gateway.log('MQTT_EVENT_DISCONNECTED')\n"
                                "end\n");
    CU_ASSERT_PTR_NOT_NULL_FATAL(script_path);
    char log_path[] = "/tmp/openmmg-mqtt-disconnect-XXXXXX";
    int log_fd = mkstemp(log_path);
    CU_ASSERT_NOT_EQUAL_FATAL(log_fd, -1);
    close(log_fd);
    CU_ASSERT_EQUAL(automation_init(script_path), 0);
    set_logfile(log_path);
#endif

    config_t config;
    serial_gateway_t gateway;
    setup_basic_config(&config, &gateway);

#ifdef HAVE_LUA_AUTOMATION
    // Connack rejection: the callback must not emit disconnected; the main
    // loop error path emits the single event for this failed attempt.
    mqtt_connect_callback(NULL, &config, MOSQ_ERR_CONN_REFUSED);
    CU_ASSERT_EQUAL(count_log_occurrences(log_path, "MQTT_EVENT_DISCONNECTED"),
                    0);
    automation_emit_mqtt_disconnected(
        mosquitto_connack_string(MOSQ_ERR_CONN_REFUSED));
    CU_ASSERT_EQUAL(count_log_occurrences(log_path, "MQTT_EVENT_DISCONNECTED"),
                    1);

    // SUBACK rejection and invalid SUBACK payload: callbacks only disconnect.
    mqtt_test_reset();
    mqtt_connect_callback(NULL, &config, MOSQ_ERR_SUCCESS);
    const int rejected_qos = 0x80;
    mqtt_subscribe_callback(NULL, &config, 1, 1, &rejected_qos);
    CU_ASSERT_EQUAL(mqtt_test_disconnect_count(), 1);
    CU_ASSERT_EQUAL(count_log_occurrences(log_path, "MQTT_EVENT_DISCONNECTED"),
                    1);
    automation_emit_mqtt_disconnected("MQTT subscription rejected");
    CU_ASSERT_EQUAL(count_log_occurrences(log_path, "MQTT_EVENT_DISCONNECTED"),
                    2);

    mqtt_test_reset();
    mqtt_connect_callback(NULL, &config, MOSQ_ERR_SUCCESS);
    mqtt_subscribe_callback(NULL, &config, 2, 1, NULL);
    CU_ASSERT_EQUAL(mqtt_test_disconnect_count(), 1);
    CU_ASSERT_EQUAL(count_log_occurrences(log_path, "MQTT_EVENT_DISCONNECTED"),
                    2);
    automation_emit_mqtt_disconnected("MQTT subscription rejected");
    CU_ASSERT_EQUAL(count_log_occurrences(log_path, "MQTT_EVENT_DISCONNECTED"),
                    3);

    // Immediate subscribe failure also relies on the main loop's single event.
    mqtt_test_reset();
    mqtt_test_set_subscribe_result(MOSQ_ERR_INVAL);
    mqtt_connect_callback(NULL, &config, MOSQ_ERR_SUCCESS);
    CU_ASSERT_EQUAL(mqtt_test_disconnect_count(), 1);
    CU_ASSERT_EQUAL(count_log_occurrences(log_path, "MQTT_EVENT_DISCONNECTED"),
                    3);
    automation_emit_mqtt_disconnected(mosquitto_strerror(MOSQ_ERR_INVAL));
    CU_ASSERT_EQUAL(count_log_occurrences(log_path, "MQTT_EVENT_DISCONNECTED"),
                    4);

    automation_shutdown();
    close_logfile();
    mqtt_test_silence_logs();
    unlink(script_path);
    free(script_path);
    unlink(log_path);
#else
    // Exercise all callback failure paths without Lua; callbacks must not
    // report connection errors themselves and the main loop owns the event.
    mqtt_connect_callback(NULL, &config, MOSQ_ERR_CONN_REFUSED);
    CU_ASSERT_EQUAL(mqtt_test_disconnect_count(), 0);

    mqtt_test_reset();
    mqtt_connect_callback(NULL, &config, MOSQ_ERR_SUCCESS);
    const int rejected_qos = 0x80;
    mqtt_subscribe_callback(NULL, &config, 1, 1, &rejected_qos);
    CU_ASSERT_EQUAL(mqtt_test_disconnect_count(), 1);

    mqtt_test_reset();
    mqtt_connect_callback(NULL, &config, MOSQ_ERR_SUCCESS);
    mqtt_subscribe_callback(NULL, &config, 2, 1, NULL);
    CU_ASSERT_EQUAL(mqtt_test_disconnect_count(), 1);

    mqtt_test_reset();
    mqtt_test_set_subscribe_result(MOSQ_ERR_INVAL);
    mqtt_connect_callback(NULL, &config, MOSQ_ERR_SUCCESS);
    CU_ASSERT_EQUAL(mqtt_test_disconnect_count(), 1);
#endif
}

void
test_mqtt_publish_callbacks_log_failures(void) {
    silence_logs();
    mqtt_test_reset();

    char log_path[] = "/tmp/openmmg-mqtt-publish-XXXXXX";
    int log_fd = mkstemp(log_path);
    CU_ASSERT_NOT_EQUAL_FATAL(log_fd, -1);
    close(log_fd);
    CU_ASSERT_EQUAL(set_logfile(log_path), 0);

    // Successful v3/v5 completions and null obj/config must not log or crash.
    mqtt_publish_callback(NULL, NULL, 5);
#if defined(LIBMOSQUITTO_VERSION_NUMBER) &&                                    \
    LIBMOSQUITTO_VERSION_NUMBER >= 1006000
    mqtt_publish_v5_callback(NULL, NULL, 6, 0x00, NULL);
    mqtt_publish_v5_callback(NULL, NULL, 7, 0x10, NULL);
    mqtt_publish_v5_callback(NULL, NULL, 8, 0x87, NULL);
#endif
    close_logfile();

#if defined(LIBMOSQUITTO_VERSION_NUMBER) &&                                    \
    LIBMOSQUITTO_VERSION_NUMBER >= 1006000
    CU_ASSERT_TRUE(file_contains_text(log_path, "MQTT publish failed"));
    CU_ASSERT_TRUE(file_contains_text(log_path, "mid=8"));
    CU_ASSERT_TRUE(file_contains_text(log_path, "0x87"));
    CU_ASSERT_TRUE(file_contains_text(log_path, "mock reason"));
    CU_ASSERT_FALSE(file_contains_text(log_path, "mid=6"));
    CU_ASSERT_FALSE(file_contains_text(log_path, "mid=7"));
#else
    CU_ASSERT_FALSE(file_contains_text(log_path, "MQTT publish failed"));
#endif

    unlink(log_path);
    silence_logs();
}

void
test_mqtt_request_timeout_limit(void) {
    silence_logs();
    mqtt_test_reset();

    config_t config;
    serial_gateway_t gateway;
    setup_basic_config(&config, &gateway);
    add_serial_filter(&config, "ttyusb0", 7, 3, 0, 65535);

    // Default configured maximum is 60 seconds: 60 is accepted, 61 rejected.
    const char *at_default_limit = "1 910 ttyusb0 60 7 3 30 2";
    struct mosquitto_message msg = make_message(at_default_limit);
    mqtt_message_callback(NULL, &config, &msg);
    request_t *captured = mqtt_test_captured_request();
    CU_ASSERT_PTR_NOT_NULL_FATAL(captured);
    CU_ASSERT_EQUAL(captured->timeout, 60);
    CU_ASSERT_EQUAL(mqtt_test_publish_count(), 0);
    free(captured);
    mqtt_test_release_captured_request();

    mqtt_test_reset();
    const char *above_default_limit = "1 911 ttyusb0 61 7 3 30 2";
    msg = make_message(above_default_limit);
    mqtt_message_callback(NULL, &config, &msg);
    CU_ASSERT_PTR_NULL(mqtt_test_captured_request());
    CU_ASSERT_EQUAL(mqtt_test_publish_count(), 1);
    CU_ASSERT_STRING_EQUAL(mqtt_test_last_payload(),
                           "911 ERROR: INVALID REQUEST");

    // A zero/unset runtime field falls back to the same 60 second default.
    mqtt_test_reset();
    config.max_request_timeout = 0;
    msg = make_message(above_default_limit);
    mqtt_message_callback(NULL, &config, &msg);
    CU_ASSERT_PTR_NULL(mqtt_test_captured_request());
    CU_ASSERT_STRING_EQUAL(mqtt_test_last_payload(),
                           "911 ERROR: INVALID REQUEST");

    // Custom limit applies to serial requests as well.
    mqtt_test_reset();
    config.max_request_timeout = 10;
    const char *at_custom_limit = "1 912 ttyusb0 10 7 3 30 2";
    msg = make_message(at_custom_limit);
    mqtt_message_callback(NULL, &config, &msg);
    captured = mqtt_test_captured_request();
    CU_ASSERT_PTR_NOT_NULL_FATAL(captured);
    CU_ASSERT_EQUAL(captured->timeout, 10);
    free(captured);
    mqtt_test_release_captured_request();

    mqtt_test_reset();
    const char *above_custom_limit = "1 913 ttyusb0 11 7 3 30 2";
    msg = make_message(above_custom_limit);
    mqtt_message_callback(NULL, &config, &msg);
    CU_ASSERT_PTR_NULL(mqtt_test_captured_request());
    CU_ASSERT_STRING_EQUAL(mqtt_test_last_payload(),
                           "913 ERROR: INVALID REQUEST");

    // Reserved cleanup leaves the serial filter list intact for other tests.
    filter_free(&config.head);
}

void
test_mqtt_register_publish_callbacks_selects_version(void) {
    silence_logs();
    mqtt_test_reset();

    int marker = 0;
    struct mosquitto *dummy = (struct mosquitto *)&marker;

    CU_ASSERT_EQUAL(mqtt_register_publish_callbacks(NULL, MQTT_PROTOCOL_V311),
                    -1);
    CU_ASSERT_EQUAL(mqtt_test_publish_callback_set_count(), 0);
    CU_ASSERT_EQUAL(mqtt_test_publish_v5_callback_set_count(), 0);

    CU_ASSERT_EQUAL(mqtt_register_publish_callbacks(dummy, MQTT_PROTOCOL_V31),
                    0);
    CU_ASSERT_EQUAL(mqtt_test_publish_callback_set_count(), 1);
    CU_ASSERT_EQUAL(mqtt_test_publish_v5_callback_set_count(), 0);

    mqtt_test_reset();
    CU_ASSERT_EQUAL(mqtt_register_publish_callbacks(dummy, MQTT_PROTOCOL_V311),
                    0);
    CU_ASSERT_EQUAL(mqtt_test_publish_callback_set_count(), 1);
    CU_ASSERT_EQUAL(mqtt_test_publish_v5_callback_set_count(), 0);

    mqtt_test_reset();
    CU_ASSERT_EQUAL(mqtt_register_publish_callbacks(dummy, MQTT_PROTOCOL_V5),
                    0);
#if defined(LIBMOSQUITTO_VERSION_NUMBER) &&                                    \
    LIBMOSQUITTO_VERSION_NUMBER >= 1006000
    CU_ASSERT_EQUAL(mqtt_test_publish_callback_set_count(), 0);
    CU_ASSERT_EQUAL(mqtt_test_publish_v5_callback_set_count(), 1);
#else
    CU_ASSERT_EQUAL(mqtt_test_publish_callback_set_count(), 1);
    CU_ASSERT_EQUAL(mqtt_test_publish_v5_callback_set_count(), 0);
#endif
}

void
test_mqtt_publish_error_log_visibility(void) {
    silence_logs();
    mqtt_test_reset();

    char log_path[] = "/tmp/openmmg-mqtt-error-XXXXXX";
    int log_fd = mkstemp(log_path);
    CU_ASSERT_NOT_EQUAL_FATAL(log_fd, -1);
    close(log_fd);
    CU_ASSERT_EQUAL(set_logfile(log_path), 0);

    mqtt_logfile_log(MOSQ_ERR_SUCCESS);
    mqtt_logfile_log(MOSQ_ERR_NO_CONN);
    close_logfile();

    CU_ASSERT_TRUE(file_contains_text(log_path, "MQTT publish failed"));
    CU_ASSERT_TRUE(file_contains_text(log_path, "not connected to broker"));

    unlink(log_path);
    silence_logs();
}

void
test_mqtt_hostname_filter_records_resolved_ip(void) {
    silence_logs();
    mqtt_test_reset();

    config_t config;
    serial_gateway_t gateway;
    setup_basic_config(&config, &gateway);

    filter_t *tcp_filter = calloc(1, sizeof(*tcp_filter));
    CU_ASSERT_PTR_NOT_NULL_FATAL(tcp_filter);
    tcp_filter->applies_tcp = 1;
    tcp_filter->has_hostname = 1;
    strncpy(tcp_filter->hostname,
            "device.example.test",
            sizeof(tcp_filter->hostname) - 1);
    tcp_filter->pinned_address_count = 1;
    strncpy(tcp_filter->pinned_addresses[0],
            "192.0.2.55",
            sizeof(tcp_filter->pinned_addresses[0]) - 1);
    tcp_filter->pinned_address_types[0] = IP_TYPE_IPV4;
    tcp_filter->has_port_range = 1;
    tcp_filter->port_min = 502;
    tcp_filter->port_max = 502;
    tcp_filter->slave_id = 7;
    tcp_filter->function_code = 3;
    tcp_filter->register_address_min = 0;
    tcp_filter->register_address_max = 65535;
    filter_add(&config.head, tcp_filter);

    const char *payload = "0 4321 2 DEVICE.EXAMPLE.TEST 502 5 7 3 30 2";
    struct mosquitto_message msg = make_message(payload);
    mqtt_message_callback(NULL, &config, &msg);

    request_t *captured = mqtt_test_captured_request();
    CU_ASSERT_PTR_NOT_NULL_FATAL(captured);
    CU_ASSERT_STRING_EQUAL(captured->ip, "DEVICE.EXAMPLE.TEST");
    CU_ASSERT_STRING_EQUAL(captured->resolved_ip, "192.0.2.55");
    CU_ASSERT_EQUAL(captured->resolved_ip_type, IP_TYPE_IPV4);
    CU_ASSERT_EQUAL(captured->register_addr, 29);
    CU_ASSERT_EQUAL(mqtt_test_publish_count(), 0);

    free(captured);
    mqtt_test_release_captured_request();
    filter_free(&config.head);
}

void
test_log_chown_uses_open_descriptor(void) {
    silence_logs();

    char log_path[] = "/tmp/openmmg-log-chown-XXXXXX";
    int log_fd = mkstemp(log_path);
    CU_ASSERT_NOT_EQUAL_FATAL(log_fd, -1);
    close(log_fd);
    CU_ASSERT_EQUAL_FATAL(set_logfile(log_path), 0);

    int managed_fd = fileno(logfile);
    CU_ASSERT_NOT_EQUAL_FATAL(managed_fd, -1);
    struct stat before;
    CU_ASSERT_EQUAL(fstat(managed_fd, &before), 0);

    // Replace the pathname after opening; ownership transfer must use the open
    // descriptor rather than resolving the path again.
    char moved_path[sizeof(log_path) + 8];
    int written = snprintf(moved_path, sizeof(moved_path), "%s.old", log_path);
    CU_ASSERT_TRUE(written > 0 && (size_t)written < sizeof(moved_path));
    CU_ASSERT_EQUAL(rename(log_path, moved_path), 0);
    int replacement =
        open(log_path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    CU_ASSERT_NOT_EQUAL_FATAL(replacement, -1);
    close(replacement);

    CU_ASSERT_EQUAL(log_chown(geteuid(), getegid()), 0);
    struct stat after_fd;
    struct stat replacement_stat;
    CU_ASSERT_EQUAL(fstat(managed_fd, &after_fd), 0);
    CU_ASSERT_EQUAL(stat(log_path, &replacement_stat), 0);
    CU_ASSERT_EQUAL(after_fd.st_ino, before.st_ino);
    CU_ASSERT_EQUAL(after_fd.st_uid, geteuid());
    CU_ASSERT_EQUAL(after_fd.st_gid, getegid());
    CU_ASSERT_NOT_EQUAL(replacement_stat.st_ino, before.st_ino);

    close_logfile();
    unlink(log_path);
    unlink(moved_path);
    silence_logs();
}

void
test_log_chown_requires_managed_logfile(void) {
    close_logfile();
    errno = 0;
    CU_ASSERT_EQUAL(log_chown(geteuid(), getegid()), -1);
    CU_ASSERT_EQUAL(errno, EINVAL);
    silence_logs();
}

void
test_log_rejects_special_and_linked_files(void) {
    silence_logs();

    char fifo_path[] = "/tmp/openmmg-log-fifo-XXXXXX";
    int fifo_seed = mkstemp(fifo_path);
    CU_ASSERT_NOT_EQUAL_FATAL(fifo_seed, -1);
    close(fifo_seed);
    CU_ASSERT_EQUAL(unlink(fifo_path), 0);
    CU_ASSERT_EQUAL(mkfifo(fifo_path, 0600), 0);
    CU_ASSERT_NOT_EQUAL(set_logfile(fifo_path), 0);
    unlink(fifo_path);

    // Only /dev/null is accepted among character devices.
    CU_ASSERT_NOT_EQUAL(set_logfile("/dev/zero"), 0);
    CU_ASSERT_EQUAL(set_logfile("/dev/null"), 0);
    close_logfile();

    char path[] = "/tmp/openmmg-log-link-XXXXXX";
    int fd = mkstemp(path);
    CU_ASSERT_NOT_EQUAL_FATAL(fd, -1);
    close(fd);
    char link_path[sizeof(path) + 8];
    int written = snprintf(link_path, sizeof(link_path), "%s.link", path);
    CU_ASSERT_TRUE(written > 0 && (size_t)written < sizeof(link_path));
    CU_ASSERT_EQUAL(link(path, link_path), 0);
    CU_ASSERT_NOT_EQUAL(set_logfile(path), 0);
    unlink(path);
    unlink(link_path);

    silence_logs();
}

void
test_log_reopen_after_fd_chown(void) {
    silence_logs();

    char log_path[] = "/tmp/openmmg-log-rotate-chown-XXXXXX";
    int log_fd = mkstemp(log_path);
    CU_ASSERT_NOT_EQUAL_FATAL(log_fd, -1);
    close(log_fd);
    CU_ASSERT_EQUAL_FATAL(set_logfile(log_path), 0);
    CU_ASSERT_EQUAL(log_chown(geteuid(), getegid()), 0);
    flog(logfile, "before chowned rotation\n");

    char rotated_path[sizeof(log_path) + 8];
    int written =
        snprintf(rotated_path, sizeof(rotated_path), "%s.old", log_path);
    CU_ASSERT_TRUE(written > 0 && (size_t)written < sizeof(rotated_path));
    CU_ASSERT_EQUAL(rename(log_path, rotated_path), 0);
    CU_ASSERT_EQUAL(log_reopen(), 0);
    flog(logfile, "after chowned rotation\n");
    close_logfile();

    CU_ASSERT_TRUE(file_contains_text(rotated_path, "before chowned rotation"));
    CU_ASSERT_TRUE(file_contains_text(log_path, "after chowned rotation"));
    unlink(log_path);
    unlink(rotated_path);
    silence_logs();
}

void
test_mqtt_hostname_filter_without_pinned_blocks(void) {
    silence_logs();
    mqtt_test_reset();

    config_t config;
    serial_gateway_t gateway;
    setup_basic_config(&config, &gateway);

    filter_t *tcp_filter = calloc(1, sizeof(*tcp_filter));
    CU_ASSERT_PTR_NOT_NULL_FATAL(tcp_filter);
    tcp_filter->applies_tcp = 1;
    tcp_filter->has_hostname = 1;
    strncpy(tcp_filter->hostname,
            "device.example.test",
            sizeof(tcp_filter->hostname) - 1);
    tcp_filter->has_port_range = 1;
    tcp_filter->port_min = 502;
    tcp_filter->port_max = 502;
    tcp_filter->slave_id = 7;
    tcp_filter->function_code = 3;
    tcp_filter->register_address_min = 0;
    tcp_filter->register_address_max = 65535;
    filter_add(&config.head, tcp_filter);

    const char *payload = "0 4322 2 device.example.test 502 5 7 3 30 2";
    struct mosquitto_message msg = make_message(payload);
    mqtt_message_callback(NULL, &config, &msg);

    CU_ASSERT_PTR_NULL(mqtt_test_captured_request());
    CU_ASSERT_EQUAL(mqtt_test_publish_count(), 1);
    CU_ASSERT_PTR_NOT_NULL(
        strstr(mqtt_test_last_payload(), "4322 ERROR: MESSAGE BLOCKED"));
    filter_free(&config.head);
}
