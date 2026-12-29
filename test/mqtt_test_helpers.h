#ifndef MQTT_TEST_HELPERS_H
#define MQTT_TEST_HELPERS_H

#include <stdbool.h>
#include <stddef.h>

#include <mosquitto.h>

#include "../src/config_parser.h"
#include "../src/request.h"

void mqtt_test_reset(void);

int mqtt_test_publish_count(void);
const char *mqtt_test_last_topic(void);
const char *mqtt_test_last_payload(void);
size_t mqtt_test_last_payload_length(void);
int mqtt_test_last_rc(void);
int mqtt_test_last_qos(void);
bool mqtt_test_last_retain(void);
int mqtt_test_last_subscribe_qos(void);
void mqtt_test_set_subscribe_result(int result);
int mqtt_test_disconnect_count(void);
int mqtt_test_publish_callback_set_count(void);
int mqtt_test_publish_v5_callback_set_count(void);

request_t *mqtt_test_captured_request(void);
void mqtt_test_release_captured_request(void);
request_t *mqtt_test_take_submitted_request(void);
int mqtt_test_submit_count(void);
int mqtt_test_publish_count_at_request_start(void);
void mqtt_test_set_submit_result(int result);
void mqtt_test_set_thread_reserve_result(int result);
void mqtt_test_set_create_result(int result);
void mqtt_test_set_publish_result(int result);
void mqtt_test_silence_logs(void);
void mqtt_test_setup_serial_config(config_t *config, serial_gateway_t *gateway);
void mqtt_test_add_serial_filter(config_t *config,
                                 const char *serial_id,
                                 uint8_t slave_id,
                                 uint8_t function,
                                 uint16_t reg_min,
                                 uint16_t reg_max);
struct mosquitto_message mqtt_test_make_message(const char *payload);

#endif
