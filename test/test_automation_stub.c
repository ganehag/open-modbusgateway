#include <CUnit/Basic.h>
#include <string.h>

#include "../src/automation.h"
#include "../src/mqtt_client.h"
#include "mqtt_test_helpers.h"

void
test_automation_disabled(void) {
    CU_ASSERT_EQUAL(automation_init(NULL), 0);
    CU_ASSERT_NOT_EQUAL(automation_init("/etc/openmmg/automation.lua"), 0);
    automation_shutdown();
}

void
test_automation_disabled_delivers_results(void) {
    mqtt_test_silence_logs();
    mqtt_test_reset();

    request_t request;
    memset(&request, 0, sizeof(request));
    request.cookie = 1234;
    request.function = 3;
    request.register_count = 2;
    request.data[0] = 10;
    request.data[1] = 20;
    strncpy(
        request.response_topic, "response", sizeof(request.response_topic) - 1);

    automation_queue_modbus_result(&request, 1, NULL);
    CU_ASSERT_EQUAL(mqtt_test_publish_count(), 1);
    CU_ASSERT_STRING_EQUAL(mqtt_test_last_topic(), "response");
    CU_ASSERT_STRING_EQUAL(mqtt_test_last_payload(), "1234 OK 10 20");

    mqtt_test_reset();
    automation_queue_modbus_result(&request, 0, "connection failed");
    CU_ASSERT_EQUAL(mqtt_test_publish_count(), 1);
    CU_ASSERT_PTR_NOT_NULL(
        strstr(mqtt_test_last_payload(), "1234 ERROR: connection failed"));
}

void
test_automation_disabled_retries_failed_publish(void) {
    mqtt_test_silence_logs();
    mqtt_test_reset();
    CU_ASSERT_EQUAL(automation_init(NULL), 0);

    request_t request;
    memset(&request, 0, sizeof(request));
    request.cookie = 4322;
    request.function = 6;
    strncpy(
        request.response_topic, "response", sizeof(request.response_topic) - 1);

    mqtt_test_set_publish_result(MOSQ_ERR_NO_CONN);
    automation_queue_modbus_result(&request, 1, NULL);
    CU_ASSERT_EQUAL(mqtt_test_publish_count(), 1);

    mqtt_client_set_connected(true);
    mqtt_test_set_publish_result(MOSQ_ERR_SUCCESS);
    CU_ASSERT_EQUAL(automation_dispatch_pending(), 0);
    CU_ASSERT_EQUAL(mqtt_test_publish_count(), 2);
    CU_ASSERT_STRING_EQUAL(mqtt_test_last_payload(), "4322 OK");

    automation_shutdown();
    mqtt_test_reset();
}

void
test_automation_disabled_defers_replies_when_disconnected(void) {
    mqtt_test_silence_logs();
    mqtt_test_reset();
    CU_ASSERT_EQUAL(automation_init(NULL), 0);

    request_t request;
    memset(&request, 0, sizeof(request));
    request.cookie = 4321;
    request.function = 6;
    strncpy(
        request.response_topic, "response", sizeof(request.response_topic) - 1);

    mqtt_client_set_connected(false);
    automation_queue_modbus_result(&request, 1, NULL);
    CU_ASSERT_EQUAL(automation_dispatch_pending(), 0);
    CU_ASSERT_EQUAL(mqtt_test_publish_count(), 0);

    mqtt_client_set_connected(true);
    CU_ASSERT_EQUAL(automation_dispatch_pending(), 0);
    CU_ASSERT_EQUAL(mqtt_test_publish_count(), 1);
    CU_ASSERT_STRING_EQUAL(mqtt_test_last_payload(), "4321 OK");

    automation_shutdown();
    mqtt_test_reset();
}
