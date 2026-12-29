/*
 * This file is part of Open MQTT Modbus Gateway (ommg)
 * https://github.com/ganehag/open-modbusgateway.
 *
 * Copyright (c) 2023 Mikael Ganehag Brorsson.
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, version 3.
 *
 * This program is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU
 * General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program. If not, see <http://www.gnu.org/licenses/>.
 */

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <mosquitto.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "automation.h"
#include "config_parser.h"
#include "filters.h"
#include "log.h"
#include "mqtt_client.h"
#include "request.h"

#define MQTT_MAX_REQUEST_PAYLOAD 2048
#define MQTT_MAX_BLOCKED_LOG_PAYLOAD 256U
#define MQTT_MAX_RESPONSE_PAYLOAD (16U * 1024U * 1024U)
#define MQTT_REJECTION_REPLY_BURST 256U
#define MQTT_REJECTION_EVENT_BURST 128U
#define MQTT_BLOCKED_LOG_BURST 64U
#define MQTT_REQUEST_ERROR_LOG_BURST 64U
#define MQTT_PUBLISH_ERROR_LOG_BURST 64U
#define MQTT_RATE_LIMIT_WINDOW_MS 1000

// Defaults to connected so unit tests that call the message/reply helpers
// directly without driving the connect callbacks keep their existing behavior.
// The daemon explicitly marks the connection down until SUBACK succeeds.
static bool mqtt_connection_ready = true;
static bool mqtt_reconnect_requested = false;
static bool mqtt_subscribe_pending = false;
static bool mqtt_session_established = false;

typedef struct {
    int ready;
    int64_t window_start_ms;
    unsigned int count;
} mqtt_rate_window_t;

typedef struct {
    mqtt_rate_window_t rejection_reply;
    mqtt_rate_window_t rejection_event;
    mqtt_rate_window_t blocked_log;
    mqtt_rate_window_t request_error_log;
    mqtt_rate_window_t publish_error_log;
} mqtt_rate_windows_t;

static pthread_mutex_t mqtt_rate_limit_mutex = PTHREAD_MUTEX_INITIALIZER;
static mqtt_rate_windows_t mqtt_rate_windows;

void
mqtt_client_reset_rate_limits(void) {
    pthread_mutex_lock(&mqtt_rate_limit_mutex);
    memset(&mqtt_rate_windows, 0, sizeof(mqtt_rate_windows));
    pthread_mutex_unlock(&mqtt_rate_limit_mutex);
}

static int
mqtt_rate_limit_allow(mqtt_rate_window_t *window, unsigned int burst) {
    struct timespec now;
    int have_clock = clock_gettime(CLOCK_MONOTONIC, &now) == 0;
    int64_t now_ms =
        have_clock ? (int64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000 : 0;

    pthread_mutex_lock(&mqtt_rate_limit_mutex);
    if (!have_clock) {
        pthread_mutex_unlock(&mqtt_rate_limit_mutex);
        return 1;
    }
    if (!window->ready || now_ms < window->window_start_ms ||
        now_ms - window->window_start_ms >= MQTT_RATE_LIMIT_WINDOW_MS) {
        window->ready = 1;
        window->window_start_ms = now_ms;
        window->count = 0;
    }
    int allowed = 0;
    if (window->count < burst) {
        window->count++;
        allowed = 1;
    }
    pthread_mutex_unlock(&mqtt_rate_limit_mutex);
    return allowed;
}

static void
mqtt_emit_rejection_event(unsigned long long cookie, int error) {
    if (mqtt_rate_limit_allow(&mqtt_rate_windows.rejection_event,
                              MQTT_REJECTION_EVENT_BURST)) {
        automation_emit_request_rejected(cookie, error);
    }
}

static void
mqtt_log_request_error(const char *format, ...) {
    if (!mqtt_rate_limit_allow(&mqtt_rate_windows.request_error_log,
                               MQTT_REQUEST_ERROR_LOG_BURST)) {
        return;
    }
    char message[512];
    va_list args;
    va_start(args, format);
    vsnprintf(message, sizeof(message), format, args);
    va_end(args);
    flog(NULL, "%s", message);
}

static const char *
mqtt_connack_error_string(const config_t *config, int result) {
#if defined(LIBMOSQUITTO_VERSION_NUMBER) &&                                    \
    LIBMOSQUITTO_VERSION_NUMBER >= 1006000
    if (config != NULL && config->mqtt_protocol_version == MQTT_PROTOCOL_V5) {
        return mosquitto_reason_string(result);
    }
#else
    (void)config;
#endif
    return mosquitto_connack_string(result);
}

bool
mqtt_client_is_connected(void) {
    return __atomic_load_n(&mqtt_connection_ready, __ATOMIC_ACQUIRE);
}

void
mqtt_client_set_connected(bool connected) {
    if (connected) {
        __atomic_store_n(&mqtt_reconnect_requested, false, __ATOMIC_RELEASE);
    } else {
        mqtt_session_established = false;
    }
    __atomic_store_n(&mqtt_connection_ready, connected, __ATOMIC_RELEASE);
}

static void
mqtt_mark_disconnected(void) {
    mqtt_subscribe_pending = false;
    mqtt_client_set_connected(false);
}

void
mqtt_client_request_reconnect(void) {
    __atomic_store_n(&mqtt_reconnect_requested, true, __ATOMIC_RELEASE);
}

bool
mqtt_client_take_reconnect_request(void) {
    return __atomic_exchange_n(
        &mqtt_reconnect_requested, false, __ATOMIC_ACQ_REL);
}

bool
mqtt_client_publish_retryable(int rc) {
    if (rc == MOSQ_ERR_NO_CONN || rc == MOSQ_ERR_CONN_LOST) {
        return true;
    }
    if (rc == MOSQ_ERR_ERRNO) {
        return mqtt_client_errno_is_transient(errno);
    }
    return false;
}

bool
mqtt_client_errno_is_transient(int error) {
    switch (error) {
    case EINTR:
    case EAGAIN:
#if defined(EWOULDBLOCK) && EWOULDBLOCK != EAGAIN
    case EWOULDBLOCK:
#endif
    case ECONNRESET:
    case ECONNABORTED:
    case EPIPE:
    case ENOTCONN:
    case ETIMEDOUT:
    case ENETDOWN:
    case ENETUNREACH:
    case ENETRESET:
    case EHOSTDOWN:
    case EHOSTUNREACH:
        return true;
    default:
        return false;
    }
}

void
mqtt_client_reset_connection_state(void) {
    mqtt_mark_disconnected();
    __atomic_store_n(&mqtt_reconnect_requested, false, __ATOMIC_RELEASE);
}

static int
parse_unsigned_field(const char *field,
                     unsigned long long minimum,
                     unsigned long long maximum,
                     unsigned long long *value) {
    if (field == NULL || field[0] == '\0' ||
        strspn(field, "0123456789") != strlen(field) ||
        (field[0] == '0' && field[1] != '\0')) {
        return -1;
    }

    char *end = NULL;
    errno = 0;
    unsigned long long parsed = strtoull(field, &end, 10);
    if (errno != 0 || end == field || *end != '\0' || parsed < minimum ||
        parsed > maximum) {
        return -1;
    }
    *value = parsed;
    return 0;
}

static int
parse_register_values(char *raw_registers, request_t *req) {
    char *token = raw_registers;
    unsigned long long maximum = req->function == 15 ? 1 : UINT16_MAX;

    for (uint16_t i = 0; i < req->register_count; i++) {
        if (token == NULL || token[0] == '\0') {
            return -1;
        }
        char *comma = strchr(token, ',');
        if (i + 1 < req->register_count) {
            if (comma == NULL) {
                return -1;
            }
            *comma = '\0';
        } else if (comma != NULL) {
            return -1;
        }
        unsigned long long value = 0;
        if (parse_unsigned_field(token, 0, maximum, &value) != 0) {
            return -1;
        }
        req->data[i] = (uint16_t)value;
        token = comma != NULL ? comma + 1 : NULL;
    }
    return 0;
}

static int
is_valid_request_port(const char *port) {
    unsigned long long value = 0;
    return parse_unsigned_field(port, 1, UINT16_MAX, &value) == 0;
}

static void
sanitize_log_text(char *dst, size_t dst_size, const char *src) {
    if (dst == NULL || dst_size == 0) {
        return;
    }
    size_t out = 0;
    if (src != NULL) {
        for (const unsigned char *cursor = (const unsigned char *)src;
             *cursor != '\0' && out + 1 < dst_size;
             cursor++) {
            unsigned char ch = *cursor;
            dst[out++] = (ch >= 0x20 && ch < 0x7f) ? (char)ch : '?';
        }
    }
    dst[out] = '\0';
}

static void
mqtt_copy_string(char *destination,
                 size_t destination_size,
                 const char *source) {
    if (destination == NULL || destination_size == 0) {
        return;
    }
    if (source == NULL) {
        destination[0] = '\0';
        return;
    }
    snprintf(destination, destination_size, "%s", source);
}

static int
parse_modbus_target_fields(char *const *fields,
                           size_t offset,
                           request_t *request,
                           char **raw_registers,
                           bool has_value_block) {
    unsigned long long value = 0;
    if (parse_unsigned_field(fields[offset], 1, REQUEST_MAX_TIMEOUT, &value) !=
        0) {
        return -1;
    }
    request->timeout = (uint16_t)value;
    if (parse_unsigned_field(
            fields[offset + 1], 1, REQUEST_MAX_SLAVE_ID, &value) != 0) {
        return -1;
    }
    request->slave_id = (uint8_t)value;
    if (parse_unsigned_field(fields[offset + 2], 1, UINT8_MAX, &value) != 0) {
        return -1;
    }
    request->function = (uint8_t)value;
    if (parse_unsigned_field(
            fields[offset + 3], 1, REQUEST_MAX_ADDRESS_ONE_BASED, &value) !=
        0) {
        return -1;
    }
    request->register_addr = (uint32_t)value;
    if (parse_unsigned_field(fields[offset + 4], 0, UINT16_MAX, &value) != 0) {
        return -1;
    }
    request->register_count = (uint16_t)value;
    *raw_registers = has_value_block ? fields[offset + 5] : NULL;
    return 0;
}

static int
parse_request_fields(char *buffer,
                     request_t *request,
                     char **serial_token,
                     char **raw_registers,
                     bool *has_value_block) {
    char *fields[12] = {0};
    size_t field_count = 0;
    char *cursor = buffer;

    while (*cursor != '\0') {
        while (isspace((unsigned char)*cursor)) {
            cursor++;
        }
        if (*cursor == '\0') {
            break;
        }
        if (field_count == sizeof(fields) / sizeof(fields[0])) {
            return -1;
        }
        fields[field_count++] = cursor;
        while (*cursor != '\0' && !isspace((unsigned char)*cursor)) {
            cursor++;
        }
        if (*cursor != '\0') {
            *cursor++ = '\0';
        }
    }

    unsigned long long value = 0;
    if (field_count == 0 ||
        parse_unsigned_field(fields[0], 0, UINT8_MAX, &value) != 0) {
        return -1;
    }
    uint8_t format_byte = (uint8_t)value;
    if ((format_byte & REQUEST_FORMAT_RESERVED_MASK) != 0 ||
        (format_byte & REQUEST_FORMAT_TYPE_MASK) > 1) {
        return -1;
    }
    request->format = format_byte & REQUEST_FORMAT_TYPE_MASK;
    request->flags = format_byte & (REQUEST_FLAG_VERIFY | REQUEST_FLAG_VERBOSE);

    if (field_count < 2 ||
        parse_unsigned_field(fields[1], 0, ULLONG_MAX, &request->cookie) != 0) {
        return -1;
    }

    size_t offset = request->format == 0 ? 5U : 3U;
    size_t required_fields = offset + 5U;
    size_t maximum_fields = required_fields + 1U;
    if (field_count < required_fields || field_count > maximum_fields) {
        return -1;
    }
    *has_value_block = field_count == maximum_fields;

    if (request->format == 0) {
        if (parse_unsigned_field(fields[2], 0, 2, &value) != 0) {
            return -1;
        }
        request->ip_type = (uint8_t)value;
        if (strlen(fields[3]) >= sizeof(request->ip) ||
            strlen(fields[4]) >= sizeof(request->port)) {
            return -1;
        }
        strcpy(request->ip, fields[3]);
        strcpy(request->port, fields[4]);
    } else {
        if (strlen(fields[2]) >= sizeof(request->serial_id)) {
            return -1;
        }
        *serial_token = fields[2];
    }

    return parse_modbus_target_fields(
        fields, offset, request, raw_registers, *has_value_block);
}

static void
mqtt_reject_request(struct mosquitto *mosq,
                    const char *topic,
                    request_t *req,
                    int error,
                    const char *reason) {
    if (mqtt_rate_limit_allow(&mqtt_rate_windows.rejection_reply,
                              MQTT_REJECTION_REPLY_BURST)) {
        mqtt_reply_error(
            mosq, topic, req->cookie, error, reason, req->response_qos);
    }
    mqtt_emit_rejection_event(req->cookie, error);
    free(req);
}

void
mqtt_message_callback(struct mosquitto *mosq,
                      void *obj,
                      const struct mosquitto_message *message) {

    // obj is config_t
    config_t *config = (config_t *)obj;

    if (config == NULL) {
        return;
    }

    int error = 0;
    pthread_t ptid;
    request_t *req = calloc(1, sizeof(request_t));
    char *buffer = NULL;
    char safe_payload[MQTT_MAX_BLOCKED_LOG_PAYLOAD + 1] = {0};
    char automation_reason[128] = {0};
    bool reserved = false;
    const char *reject_reason = NULL;
    bool has_value_block = false;

    if (req == NULL) {
        // Allocation failure means we cannot proceed or report meaningfully
        return;
    }
    req->response_qos = config->qos;
    req->response_retain = config->retain;

    if (message == NULL || message->payload == NULL || message->retain ||
        message->payloadlen <= 0 ||
        message->payloadlen > MQTT_MAX_REQUEST_PAYLOAD ||
        memchr(message->payload, '\0', (size_t)message->payloadlen) != NULL) {
        error = MQTT_INVALID_REQUEST;
        goto cleanup;
    }

    buffer = calloc((size_t)message->payloadlen + 1, sizeof(char));
    if (buffer == NULL) {
        error = MQTT_ERROR_MESSAGE;
        goto cleanup;
    }

    memcpy(buffer, message->payload, (size_t)message->payloadlen);
    sanitize_log_text(safe_payload, sizeof(safe_payload), buffer);

    char *raw_registers = NULL;
    char *serial_token = NULL;
    if (parse_request_fields(
            buffer, req, &serial_token, &raw_registers, &has_value_block) !=
        0) {
        error = MQTT_INVALID_REQUEST;
        goto cleanup;
    }

    uint16_t max_request_timeout = config->max_request_timeout;
    if (max_request_timeout == 0) {
        max_request_timeout = CONFIG_DEFAULT_MAX_REQUEST_TIMEOUT;
    }
    if (req->timeout > max_request_timeout) {
        error = MQTT_INVALID_REQUEST;
        goto cleanup;
    }

    if ((req->flags & REQUEST_FLAG_VERIFY) != 0 &&
        !request_function_is_write(req->function)) {
        error = MQTT_INVALID_REQUEST;
        goto cleanup;
    }

#ifdef DEBUG
    char safe_values[MQTT_MAX_REQUEST_PAYLOAD + 1];
    sanitize_log_text(safe_values,
                      sizeof(safe_values),
                      raw_registers != NULL ? raw_registers : "");
    if (req->format == 0) {
        char safe_ip[sizeof(req->ip)];
        char safe_port[sizeof(req->port)];
        sanitize_log_text(safe_ip, sizeof(safe_ip), req->ip);
        sanitize_log_text(safe_port, sizeof(safe_port), req->port);
        mqtt_log_request_error(
            "format 0 parsed: %hhu %llu %hhu %s %s %hu %hhu %hhu %u %hu %s\n",
            req->format,
            req->cookie,
            req->ip_type,
            safe_ip,
            safe_port,
            req->timeout,
            req->slave_id,
            req->function,
            req->register_addr,
            req->register_count,
            safe_values);
    } else {
        char safe_serial[sizeof(req->serial_id)];
        sanitize_log_text(safe_serial, sizeof(safe_serial), serial_token);
        mqtt_log_request_error(
            "format 1 parsed: %hhu %llu %s %hu %hhu %hhu %u %hu %s\n",
            req->format,
            req->cookie,
            safe_serial,
            req->timeout,
            req->slave_id,
            req->function,
            req->register_addr,
            req->register_count,
            safe_values);
    }
#endif

    if (req->format == 1) {
        if (serial_token == NULL || serial_token[0] == '\0') {
            error = MQTT_INVALID_REQUEST;
            goto cleanup;
        }

        // Overrides are unsupported; reject any colon (including empty
        // segments such as ":id", "id:" or "id::override").
        if (strchr(serial_token, ':') != NULL) {
            char safe_token[sizeof(req->serial_id)];
            sanitize_log_text(safe_token, sizeof(safe_token), serial_token);
            mqtt_log_request_error(
                "unexpected serial override in gateway id '%s'\n", safe_token);
            error = MQTT_INVALID_REQUEST;
            goto cleanup;
        }

        mqtt_copy_string(req->serial_id, sizeof(req->serial_id), serial_token);

        serial_gateway_t *gateway =
            serial_gateway_find(config->serial_head, req->serial_id);

        if (gateway == NULL) {
            char safe_id[sizeof(req->serial_id)];
            sanitize_log_text(safe_id, sizeof(safe_id), req->serial_id);
            mqtt_log_request_error("unknown serial gateway id '%s'\n", safe_id);
            error = MQTT_INVALID_REQUEST;
            goto cleanup;
        }

        mqtt_copy_string(
            req->serial_device, sizeof(req->serial_device), gateway->device);
        req->serial_baud = gateway->baudrate;
        req->serial_parity = gateway->parity;
        req->serial_data_bits = gateway->data_bits;
        req->serial_stop_bits = gateway->stop_bits;

        if (gateway->slave_id > 0) {
            req->slave_id = gateway->slave_id;
        }
    }

    if (request_validate_modbus(req, 1) != 0) {
        error = MQTT_INVALID_REQUEST;
        goto cleanup;
    }

    if (req->format == 0 &&
        (!is_valid_request_port(req->port) ||
         (req->ip_type == IP_TYPE_IPV4 &&
          inet_pton(AF_INET, req->ip, &(struct in_addr){0}) != 1) ||
         (req->ip_type == IP_TYPE_IPV6 &&
          inet_pton(AF_INET6, req->ip, &(struct in6_addr){0}) != 1) ||
         (req->ip_type == IP_TYPE_HOSTNAME && !is_valid_hostname(req->ip)))) {
        error = MQTT_INVALID_REQUEST;
        goto cleanup;
    }

    // Parsing of register values
    if (req->function == 15 || req->function == 16) {
        if (!has_value_block) {
            mqtt_log_request_error(
                "missing register payload for write request\n");
            error = MQTT_INVALID_REQUEST;
            goto cleanup;
        }

        if (raw_registers == NULL ||
            parse_register_values(raw_registers, req) != 0) {
            mqtt_log_request_error("invalid register values supplied\n");
            error = MQTT_INVALID_REQUEST;
            goto cleanup;
        }
    } else if (has_value_block) {
        error = MQTT_INVALID_REQUEST;
        mqtt_log_request_error("unexpected payload for read request\n");
        goto cleanup;
    }

    if (filter_match(config->head, req) != 0) {
        error = MQTT_MESSAGE_BLOCKED;
        if (mqtt_rate_limit_allow(&mqtt_rate_windows.blocked_log,
                                  MQTT_BLOCKED_LOG_BURST)) {
            if ((size_t)message->payloadlen > MQTT_MAX_BLOCKED_LOG_PAYLOAD) {
                flog(NULL,
                     "request blocked {%s...} (%d bytes, truncated)\n",
                     safe_payload,
                     message->payloadlen);
            } else {
                flog(NULL, "request blocked {%s}\n", safe_payload);
            }
        }
        goto cleanup;
    }

    // Change from Register Number to Register Address because libmodbus uses
    // zero-based addresses.
    req->register_addr -= 1;

    req->mosq = mosq;

    // Copy response_topic from config to request.
    mqtt_copy_string(req->response_topic,
                     sizeof(req->response_topic),
                     config->response_topic);

    // Reserve a worker slot before running Lua hooks so saturated capacity
    // cannot be used to drive synchronous automation callbacks on every
    // incoming message.
    if (!request_thread_reserve()) {
        reject_reason = "request capacity reached";
        goto reject;
    }
    reserved = true;

    int automation_result = automation_intercept_request(
        config, req, automation_reason, sizeof(automation_reason));
    int automation_ok =
        automation_result == 0 && request_validate_modbus(req, 0) == 0;
    int filter_ok = 0;
    if (automation_ok) {
        // Filter rules use one-based register numbers; filter_match also
        // clears and repopulates the pinned target on the request.
        req->register_addr++;
        filter_ok = filter_match(config->head, req) == 0;
        req->register_addr--;
    }
    if (!automation_ok || !filter_ok) {
        reject_reason = automation_reason[0] != '\0'
                            ? automation_reason
                            : "request rejected by automation";
        goto reject;
    }

    request_t accepted_request = *req;
    if (request_worker_create(&ptid, req) != 0) {
        reject_reason = "Unable to start request";
        goto reject;
    }

    automation_emit_request_accepted(&accepted_request);
    goto done;

reject:
    if (reserved) {
        request_thread_release();
    }
    mqtt_reject_request(
        mosq, config->response_topic, req, MQTT_ERROR_MESSAGE, reject_reason);
    goto done;

cleanup:
    // Never retain replies to rejected/retained/invalid requests: a retained
    // ERROR would be redelivered on every reconnect.
    mqtt_reject_request(mosq, config->response_topic, req, error, NULL);

done:
    free(buffer);
    return;
}

void
mqtt_connect_callback(struct mosquitto *mosq, void *obj, int result) {
    config_t *config = (config_t *)obj;

    if (config == NULL) {
        return;
    }

    if (result != MOSQ_ERR_SUCCESS) {
        mqtt_mark_disconnected();
        // The main loop reports on_mqtt_disconnected once from its error path.
        flog(NULL,
             "MQTT connection rejected: %s\n",
             mqtt_connack_error_string(config, result));
        return;
    }

    if (mqtt_subscribe_pending || mqtt_session_established) {
        // Ignore duplicate CONNACKs while a subscription is already pending or
        // the connection is already established.
        return;
    }
    mqtt_client_set_connected(false);
    int rc =
        mosquitto_subscribe(mosq, NULL, config->request_topic, config->qos);
    if (rc != MOSQ_ERR_SUCCESS) {
        mqtt_mark_disconnected();
        // Disconnecting makes the main loop observe the failure and emit a
        // single on_mqtt_disconnected event.
        flog(NULL, "unable to subscribe: %s\n", mosquitto_strerror(rc));
        mosquitto_disconnect(mosq);
        return;
    }
    mqtt_subscribe_pending = true;
    // Wait for SUBACK before reporting the MQTT connection as usable.
}

void
mqtt_disconnect_callback(struct mosquitto *mosq, void *obj, int rc) {
    (void)mosq;
    (void)obj;
    (void)rc;
    // Clear readiness immediately when libmosquitto processes a broker
    // disconnect; the main loop still owns emitting on_mqtt_disconnected.
    mqtt_mark_disconnected();
}

void
mqtt_subscribe_callback(struct mosquitto *mosq,
                        void *obj,
                        int mid,
                        int qos_count,
                        const int *granted_qos) {
    (void)mid;
    config_t *config = (config_t *)obj;

    if (config == NULL) {
        return;
    }

    if (qos_count <= 0 || granted_qos == NULL) {
        mqtt_mark_disconnected();
        // Disconnect without emitting here; the main loop reports the failed
        // connection attempt exactly once from its error path.
        flog(NULL, "MQTT subscription failed: invalid SUBACK payload\n");
        mosquitto_disconnect(mosq);
        return;
    }

    for (int i = 0; i < qos_count; i++) {
        int granted = granted_qos[i];
        if (granted == 0x80 || granted < 0 || granted > 2) {
            mqtt_mark_disconnected();
            flog(NULL,
                 "MQTT subscription rejected by broker (granted QoS %d)\n",
                 granted);
            mosquitto_disconnect(mosq);
            return;
        }
    }
    if (!mqtt_subscribe_pending || mqtt_session_established) {
        // Ignore unsolicited or duplicate SUBACK packets.
        return;
    }
    mqtt_subscribe_pending = false;
    mqtt_session_established = true;
    mqtt_client_set_connected(true);
    automation_emit_mqtt_connected();
}

void
mqtt_logfile_log(int rc) {
    int saved_errno = errno;
    if (rc == MOSQ_ERR_SUCCESS) {
        return;
    }
    if (!mqtt_rate_limit_allow(&mqtt_rate_windows.publish_error_log,
                               MQTT_PUBLISH_ERROR_LOG_BURST)) {
        errno = saved_errno;
        return;
    }
    switch (rc) {
    case MOSQ_ERR_INVAL:
        flog(NULL, "MQTT publish failed: invalid input parameters\n");
        break;
    case MOSQ_ERR_NOMEM:
        flog(NULL, "MQTT publish failed: out of memory\n");
        break;
    case MOSQ_ERR_NO_CONN:
        flog(NULL, "MQTT publish failed: not connected to broker\n");
        break;
    case MOSQ_ERR_CONN_LOST:
        flog(NULL, "MQTT publish failed: connection lost\n");
        break;
    case MOSQ_ERR_PROTOCOL:
        flog(NULL,
             "MQTT publish failed: protocol error while communicating with "
             "broker\n");
        break;
    case MOSQ_ERR_PAYLOAD_SIZE:
        flog(NULL, "MQTT publish failed: payload is too large\n");
        break;
    case MOSQ_ERR_ERRNO:
        flog(NULL, "MQTT publish failed: network error: %s\n", strerror(errno));
        break;
    default:
        flog(NULL,
             "MQTT publish failed: unknown error while publishing to broker "
             "(%d)\n",
             rc);
        break;
    }
    errno = saved_errno;
}

void
mqtt_publish_callback(struct mosquitto *mosq, void *obj, int mid) {
    (void)mosq;
    (void)obj;
    (void)mid;
    // MQTT v3.1/v3.1.1 PUBACK/PUBCOMP packets carry no failure reason code.
    // libmosquitto only invokes this completion callback after a successful
    // QoS handshake; immediate publish/network errors are logged by
    // mqtt_logfile_log() and the main connection loop.
}

#if defined(LIBMOSQUITTO_VERSION_NUMBER) &&                                    \
    LIBMOSQUITTO_VERSION_NUMBER >= 1006000
void
mqtt_publish_v5_callback(struct mosquitto *mosq,
                         void *obj,
                         int mid,
                         int reason_code,
                         const mosquitto_property *props) {
    (void)mosq;
    (void)obj;
    (void)props;

    if (reason_code >= 0 && reason_code < 0x80) {
        return;
    }
    if (!mqtt_rate_limit_allow(&mqtt_rate_windows.publish_error_log,
                               MQTT_PUBLISH_ERROR_LOG_BURST)) {
        return;
    }

    if (reason_code < 0) {
        flog(NULL,
             "MQTT publish failed: mid=%d network error (%d)\n",
             mid,
             reason_code);
        return;
    }

    char safe_reason[128];
    sanitize_log_text(
        safe_reason, sizeof(safe_reason), mosquitto_reason_string(reason_code));
    flog(NULL,
         "MQTT publish failed: mid=%d reason code 0x%02x (%s)\n",
         mid,
         (unsigned int)reason_code,
         safe_reason);
}
#endif

int
mqtt_register_publish_callbacks(struct mosquitto *mosq, int protocol_version) {
    if (mosq == NULL) {
        return -1;
    }

#if defined(LIBMOSQUITTO_VERSION_NUMBER) &&                                    \
    LIBMOSQUITTO_VERSION_NUMBER >= 1006000
    if (protocol_version == MQTT_PROTOCOL_V5) {
        mosquitto_publish_v5_callback_set(mosq, mqtt_publish_v5_callback);
        return 0;
    }
#else
    if (protocol_version == MQTT_PROTOCOL_V5) {
        flog(NULL,
             "MQTT v5 publish completion callbacks are unavailable in this "
             "libmosquitto build\n");
    }
#endif

    mosquitto_publish_callback_set(mosq, mqtt_publish_callback);
    return 0;
}

static int
mqtt_publish_reply(struct mosquitto *mosq,
                   const char *topic,
                   int payloadlen,
                   const char *payload,
                   int qos,
                   bool retain) {
    int rc =
        mosquitto_publish(mosq, NULL, topic, payloadlen, payload, qos, retain);
    mqtt_logfile_log(rc);
    return rc;
}

static int
mqtt_reply_error_message(struct mosquitto *mosq,
                         const char *topic,
                         unsigned long long int cookie,
                         int qos,
                         const char *message) {
    return mqtt_reply_error(
        mosq, topic, cookie, MQTT_ERROR_MESSAGE, message, qos);
}

int
mqtt_reply_error(struct mosquitto *mosq,
                 const char *topic,
                 unsigned long long int cookie,
                 int error,
                 const char *str_msg,
                 int qos) {
    const char *detail = "UNKNOWN";
    switch (error) {
    case MQTT_INVALID_REQUEST:
        detail = "INVALID REQUEST";
        break;
    case MQTT_MESSAGE_BLOCKED:
        detail = "MESSAGE BLOCKED";
        break;
    case MQTT_ERROR_MESSAGE:
        detail = str_msg != NULL ? str_msg : "REQUEST FAILED";
        break;
    default:
        break;
    }
    char error_msg[256];
    snprintf(error_msg, sizeof(error_msg), "%llu ERROR: %s", cookie, detail);

    // Error replies must never be retained, even when responses are configured
    // as retained, so stale failures are not redelivered on reconnect.
    return mqtt_publish_reply(
        mosq, topic, (int)strlen(error_msg), error_msg, qos, false);
}

int
mqtt_reply_state(struct mosquitto *mosq,
                 const char *topic,
                 unsigned long long int cookie,
                 const char *state,
                 int qos,
                 bool retain) {
    if (state == NULL || state[0] == '\0') {
        return MOSQ_ERR_INVAL;
    }

    char msg[128];
    int written = snprintf(msg, sizeof(msg), "%llu STATE %s", cookie, state);
    if (written < 0 || (size_t)written >= sizeof(msg)) {
        return MOSQ_ERR_INVAL;
    }

    return mqtt_publish_reply(mosq, topic, written, msg, qos, retain);
}

int
mqtt_reply_request_ok(const request_t *request) {
    if (request == NULL) {
        return MOSQ_ERR_INVAL;
    }
    uint32_t data_length = request_function_is_read(request->function)
                               ? request->register_count
                               : 0;
    return mqtt_reply_ok(request->mosq,
                         request->response_topic,
                         request->cookie,
                         data_length,
                         request->data,
                         request->response_qos,
                         request->response_retain);
}

int
mqtt_reply_request_error(const request_t *request, const char *message) {
    if (request == NULL) {
        return MOSQ_ERR_INVAL;
    }
    return mqtt_reply_error(request->mosq,
                            request->response_topic,
                            request->cookie,
                            MQTT_ERROR_MESSAGE,
                            message,
                            request->response_qos);
}

int
mqtt_reply_ok(struct mosquitto *mosq,
              const char *topic,
              unsigned long long int cookie,
              uint32_t datalen,
              const uint16_t *data,
              int qos,
              bool retain) {
    char prefix[32];
    int prefix_len = snprintf(prefix, sizeof(prefix), "%llu OK", cookie);
    if (prefix_len < 0 || (size_t)prefix_len >= sizeof(prefix)) {
        return mqtt_reply_error_message(
            mosq, topic, cookie, qos, "unable to format response");
    }

    if (datalen == 0) {
        return mqtt_publish_reply(mosq, topic, prefix_len, prefix, qos, retain);
    }

    if (data == NULL) {
        return mqtt_reply_error_message(
            mosq, topic, cookie, qos, "missing response data");
    }

    // Each register is at most five digits plus one separator.
    if ((uint64_t)datalen * 6U + (uint64_t)prefix_len + 2U >
        MQTT_MAX_RESPONSE_PAYLOAD) {
        return mqtt_reply_error_message(
            mosq, topic, cookie, qos, "response too large");
    }

    char *data_str = join_regs_str((size_t)datalen, data, " ");
    if (data_str == NULL) {
        return mqtt_reply_error_message(
            mosq, topic, cookie, qos, "out of memory");
    }

    size_t data_len = strlen(data_str);
    if (data_len > SIZE_MAX - (size_t)prefix_len - 2) {
        free(data_str);
        return mqtt_reply_error_message(
            mosq, topic, cookie, qos, "response too large");
    }
    size_t message_len = (size_t)prefix_len + 1 + data_len;
    if (message_len > MQTT_MAX_RESPONSE_PAYLOAD ||
        message_len > (size_t)INT_MAX) {
        free(data_str);
        return mqtt_reply_error_message(
            mosq, topic, cookie, qos, "response too large");
    }

    char *msg = malloc(message_len + 1);
    if (msg == NULL) {
        free(data_str);
        return mqtt_reply_error_message(
            mosq, topic, cookie, qos, "out of memory");
    }
    int written = snprintf(msg, message_len + 1, "%s %s", prefix, data_str);
    free(data_str);
    if (written < 0 || (size_t)written != message_len) {
        free(msg);
        return mqtt_reply_error_message(
            mosq, topic, cookie, qos, "unable to format response");
    }

    int rc =
        mqtt_publish_reply(mosq, topic, (int)message_len, msg, qos, retain);
    free(msg);
    return rc;
}
