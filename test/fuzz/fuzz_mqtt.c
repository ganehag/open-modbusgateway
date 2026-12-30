#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "config_parser.h"
#include "filters.h"
#include "iprange.h"
#include "mqtt_client.h"
#include "mqtt_test_helpers.h"

static config_t fuzz_config;
static serial_gateway_t gateway;

static void
add_tcp_filter(uint8_t function) {
    filter_t *filter = filter_new();
    if (filter == NULL) {
        return;
    }
    if (ip_cidr_to_in6("::ffff:127.0.0.1/128", &filter->iprange) !=
        IP_CIDR_OK) {
        free(filter);
        return;
    }
    filter->applies_tcp = 1;
    filter->has_ip_range = 1;
    filter->has_port_range = 1;
    filter->port_min = 502;
    filter->port_max = 502;
    filter->slave_id = 1;
    filter->function_code = function;
    filter->register_address_min = 0;
    filter->register_address_max = 65535;
    filter_add(&fuzz_config.head, filter);
}

int
LLVMFuzzerInitialize(int *argc, char ***argv) {
    (void)argc;
    (void)argv;

    mqtt_test_silence_logs();
    mqtt_test_setup_serial_config(&fuzz_config, &gateway);

    static const uint8_t functions[] = {1, 2, 3, 4, 5, 6, 15, 16};
    for (size_t i = 0; i < sizeof(functions) / sizeof(functions[0]); i++) {
        mqtt_test_add_serial_filter(
            &fuzz_config, "ttyusb0", 1, functions[i], 0, 65535);
        add_tcp_filter(functions[i]);
    }

    return 0;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // The MQTT parser rejects payloads above 2048 bytes; keep a little room
    // to exercise that rejection path without making fuzz inputs large.
    if (size > 4096) {
        return 0;
    }

    mqtt_test_reset();

    struct mosquitto_message message;
    memset(&message, 0, sizeof(message));
    message.topic = "request";
    message.payload = (void *)data;
    message.payloadlen = (int)size;

    mqtt_message_callback(NULL, &fuzz_config, &message);

    request_t *captured = mqtt_test_captured_request();
    if (captured != NULL) {
        free(captured);
        mqtt_test_release_captured_request();
    }

    return 0;
}
