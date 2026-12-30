#include "mqtt_test_helpers.h"

#include <mosquitto.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../src/filters.h"
#include "../src/log.h"
#include "../src/mqtt_client.h"
#include "../src/request.h"

static int publish_count = 0;
static char last_topic[256];
static char *last_payload = NULL;
static size_t last_payload_length = 0;
static int last_rc = MOSQ_ERR_SUCCESS;
static int publish_result = MOSQ_ERR_SUCCESS;
static int last_qos = -1;
static bool last_retain = false;
static int last_subscribe_qos = -1;
static int subscribe_result = MOSQ_ERR_SUCCESS;
static int disconnect_count = 0;
static int publish_callback_set_count = 0;
static int publish_v5_callback_set_count = 0;

static request_t *captured_request = NULL;
static request_t *submitted_request = NULL;
static int submit_count = 0;
static int submit_result = 0;
static int thread_reserve_result = 1;
static int create_result = 0;
static int publish_count_at_request_start = -1;

void
mqtt_test_silence_logs(void) {
    set_logfile("/dev/null");
}

void
mqtt_test_setup_serial_config(config_t *config, serial_gateway_t *gateway) {
    memset(config, 0, sizeof(*config));
    memset(gateway, 0, sizeof(*gateway));

    strncpy(
        config->response_topic, "response", sizeof(config->response_topic) - 1);
    config->clean_session = 1;
    config->max_request_timeout = CONFIG_DEFAULT_MAX_REQUEST_TIMEOUT;
    config->serial_head = gateway;
    strncpy(gateway->id, "ttyusb0", sizeof(gateway->id) - 1);
    strncpy(gateway->device, "/dev/ttyUSB0", sizeof(gateway->device) - 1);
    gateway->baudrate = 9600;
    gateway->parity = 'N';
    gateway->data_bits = 8;
    gateway->stop_bits = 1;
}

void
mqtt_test_add_serial_filter(config_t *config,
                            const char *serial_id,
                            uint8_t slave_id,
                            uint8_t function,
                            uint16_t reg_min,
                            uint16_t reg_max) {
    filter_t *filter = calloc(1, sizeof(*filter));
    if (filter == NULL) {
        return;
    }
    filter->applies_serial = 1;
    if (serial_id != NULL) {
        strncpy(filter->serial_id, serial_id, sizeof(filter->serial_id) - 1);
    }
    filter->slave_id = slave_id;
    filter->function_code = function;
    filter->register_address_min = reg_min;
    filter->register_address_max = reg_max;
    filter_add(&config->head, filter);
}

struct mosquitto_message
mqtt_test_make_message(const char *payload) {
    struct mosquitto_message message = {0};
    message.payload = (void *)payload;
    message.payloadlen = (int)strlen(payload);
    message.topic = "request";
    return message;
}

int
request_thread_reserve(void) {
    return thread_reserve_result;
}

void
request_thread_release(void) {}

void
request_begin_shutdown(void) {}

bool
request_is_shutting_down(void) {
    return false;
}

int
request_submit_internal(request_t *request) {
    if (submit_result != 0) {
        return submit_result;
    }
    free(submitted_request);
    submitted_request = request;
    submit_count++;
    return 0;
}

int
request_worker_create(pthread_t *thread, request_t *request) {
#ifdef OPENMMG_FUZZ_HARNESS
    (void)thread;
    if (create_result != 0) {
        captured_request = NULL;
        return create_result;
    }
    captured_request = request;
    publish_count_at_request_start = publish_count;
    return 0;
#else
    return pthread_create(thread, NULL, &handle_request, request);
#endif
}

void
request_transport_lock(const request_t *request) {
    (void)request;
}

int
request_transport_lock_until(const request_t *request,
                             unsigned int timeout_ms) {
    (void)request;
    (void)timeout_ms;
    return 0;
}

void
request_transport_unlock(const request_t *request) {
    (void)request;
}

int
request_validate_modbus(const request_t *request, int one_based_address) {
    if (request == NULL || request->timeout == 0 || request->timeout > 999 ||
        request->slave_id == 0 || request->slave_id > 247 ||
        (one_based_address && request->register_addr == 0) ||
        request->register_addr > (one_based_address ? 65536U : 65535U)) {
        return -1;
    }

    if (request->function != 1 && request->function != 2 &&
        request->function != 3 && request->function != 4 &&
        request->function != 5 && request->function != 6 &&
        request->function != 15 && request->function != 16) {
        return -1;
    }

    if (request->function >= 1 && request->function <= 4) {
        if (request->register_count == 0 || request->register_count > 125) {
            return -1;
        }
    } else if (request->function == 15 || request->function == 16) {
        if (request->register_count == 0 || request->register_count > 123) {
            return -1;
        }
    } else if (request->function == 5 && request->register_count > 1) {
        return -1;
    }

    if (request->function <= 4 || request->function == 15 ||
        request->function == 16) {
        uint32_t last_address =
            request->register_addr + request->register_count - 1;
        if (last_address > (one_based_address ? 65536U : 65535U)) {
            return -1;
        }
    }

    return 0;
}

void
mqtt_test_reset(void) {
    publish_count = 0;
    memset(last_topic, 0, sizeof(last_topic));
    free(last_payload);
    last_payload = NULL;
    last_payload_length = 0;
    last_rc = MOSQ_ERR_SUCCESS;
    publish_result = MOSQ_ERR_SUCCESS;
    last_qos = -1;
    last_retain = false;
    last_subscribe_qos = -1;
    subscribe_result = MOSQ_ERR_SUCCESS;
    disconnect_count = 0;
    publish_callback_set_count = 0;
    publish_v5_callback_set_count = 0;
    captured_request = NULL;
    free(submitted_request);
    submitted_request = NULL;
    submit_count = 0;
    submit_result = 0;
    thread_reserve_result = 1;
    create_result = 0;
    publish_count_at_request_start = -1;
    mqtt_client_reset_connection_state();
    mqtt_client_set_connected(true);
    mqtt_client_reset_rate_limits();
}

int
mqtt_test_publish_count(void) {
    return publish_count;
}

const char *
mqtt_test_last_topic(void) {
    return last_topic;
}

const char *
mqtt_test_last_payload(void) {
    return last_payload != NULL ? last_payload : "";
}

size_t
mqtt_test_last_payload_length(void) {
    return last_payload_length;
}

int
mqtt_test_last_rc(void) {
    return last_rc;
}

int
mqtt_test_last_qos(void) {
    return last_qos;
}

bool
mqtt_test_last_retain(void) {
    return last_retain;
}

int
mqtt_test_last_subscribe_qos(void) {
    return last_subscribe_qos;
}

void
mqtt_test_set_subscribe_result(int result) {
    subscribe_result = result;
}

int
mqtt_test_disconnect_count(void) {
    return disconnect_count;
}

int
mqtt_test_publish_callback_set_count(void) {
    return publish_callback_set_count;
}

int
mqtt_test_publish_v5_callback_set_count(void) {
    return publish_v5_callback_set_count;
}

request_t *
mqtt_test_captured_request(void) {
    return captured_request;
}

void
mqtt_test_release_captured_request(void) {
    captured_request = NULL;
}

request_t *
mqtt_test_take_submitted_request(void) {
    request_t *request = submitted_request;
    submitted_request = NULL;
    return request;
}

int
mqtt_test_submit_count(void) {
    return submit_count;
}

int
mqtt_test_publish_count_at_request_start(void) {
    return publish_count_at_request_start;
}

void
mqtt_test_set_submit_result(int result) {
    submit_result = result;
}

void
mqtt_test_set_thread_reserve_result(int result) {
    thread_reserve_result = result;
}

void
mqtt_test_set_create_result(int result) {
    create_result = result;
}

void
mqtt_test_set_publish_result(int result) {
    publish_result = result;
}

int
mosquitto_subscribe(struct mosquitto *mosq,
                    int *mid,
                    const char *sub,
                    int qos) {
    (void)mosq;
    (void)mid;
    (void)sub;
    last_subscribe_qos = qos;
    return subscribe_result;
}

int
mosquitto_disconnect(struct mosquitto *mosq) {
    (void)mosq;
    disconnect_count++;
    return MOSQ_ERR_SUCCESS;
}

const char *
mosquitto_strerror(int mosq_errno) {
    (void)mosq_errno;
    return "mock MQTT error";
}

const char *
mosquitto_connack_string(int connack_code) {
    (void)connack_code;
    return "mock connection rejected";
}

const char *
mosquitto_reason_string(int reason_code) {
    (void)reason_code;
    return "mock reason";
}

void
mosquitto_publish_callback_set(struct mosquitto *mosq,
                               void (*on_publish)(struct mosquitto *,
                                                  void *,
                                                  int)) {
    (void)mosq;
    (void)on_publish;
    publish_callback_set_count++;
}

#if defined(LIBMOSQUITTO_VERSION_NUMBER) &&                                    \
    LIBMOSQUITTO_VERSION_NUMBER >= 1006000
void
mosquitto_publish_v5_callback_set(
    struct mosquitto *mosq,
    void (*on_publish)(
        struct mosquitto *, void *, int, int, const mosquitto_property *)) {
    (void)mosq;
    (void)on_publish;
    publish_v5_callback_set_count++;
}
#endif

int
mosquitto_publish(struct mosquitto *mosq,
                  int *mid,
                  const char *topic,
                  int payloadlen,
                  const void *payload,
                  int qos,
                  bool retain) {
    (void)mosq;
    (void)mid;
    last_qos = qos;
    last_retain = retain;

    publish_count++;
    if (topic != NULL) {
        strncpy(last_topic, topic, sizeof(last_topic) - 1);
        last_topic[sizeof(last_topic) - 1] = '\0';
    }

    size_t copy_len =
        payload != NULL && payloadlen > 0 ? (size_t)payloadlen : 0;
    char *copy = malloc(copy_len + 1);
    if (copy != NULL) {
        if (copy_len > 0) {
            memcpy(copy, payload, copy_len);
        }
        copy[copy_len] = '\0';
    }
    free(last_payload);
    last_payload = copy;
    last_payload_length = copy != NULL ? copy_len : 0;

    last_rc = publish_result;
    return publish_result;
}

#ifndef OPENMMG_FUZZ_HARNESS
int
pthread_create(pthread_t *thread,
               const pthread_attr_t *attr,
               void *(*start_routine)(void *),
               void *arg) {
    (void)attr;
    (void)start_routine;

    if (create_result != 0) {
        captured_request = NULL;
        return create_result;
    }

    memset(thread, 0, sizeof(*thread));

    captured_request = (request_t *)arg;
    publish_count_at_request_start = publish_count;
    return 0;
}
#endif

char *
join_regs_str(const size_t datalen, const uint16_t *data, const char *sep) {
    if (datalen == 0 || data == NULL || sep == NULL) {
        return NULL;
    }

    size_t lensep = strlen(sep);
    if (datalen > (SIZE_MAX - 1) / 5) {
        return NULL;
    }
    size_t max_len = datalen * 5;
    if (datalen > 1 && lensep > 0) {
        if (datalen - 1 > (SIZE_MAX - 1 - max_len) / lensep) {
            return NULL;
        }
        max_len += (datalen - 1) * lensep;
    }
    max_len += 1;
    if (max_len > 16U * 1024U * 1024U) {
        return NULL;
    }
    char *joined = calloc(max_len, sizeof(char));
    if (joined == NULL) {
        return NULL;
    }

    size_t sz = 0;
    char buff[6];
    for (size_t i = 0; i < datalen; i++) {
        if (i > 0) {
            memcpy(joined + sz, sep, lensep);
            sz += lensep;
        }

        int len = snprintf(buff, sizeof(buff), "%u", data[i]);
        if (len < 0 || (size_t)len >= sizeof(buff)) {
            free(joined);
            return NULL;
        }
        memcpy(joined + sz, buff, (size_t)len);
        sz += (size_t)len;
    }

    joined[sz] = '\0';
    return joined;
}

void *
handle_request(void *arg) {
    if (arg != NULL) {
        free(arg);
    }
    return NULL;
}
