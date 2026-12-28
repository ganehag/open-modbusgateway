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
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "automation.h"
#include "config_parser.h"
#include "filters.h"
#include "log.h"
#include "mqtt_client.h"
#include "request.h"

#define MQTT_MAX_REQUEST_PAYLOAD 2048
#define MQTT_MAX_BLOCKED_LOG_PAYLOAD 256U
#define MQTT_MAX_RESPONSE_PAYLOAD (16U * 1024U * 1024U)

static int
parse_register_values(char *raw_registers, request_t *req) {
    char *token = raw_registers;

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

        if (strspn(token, "0123456789") != strlen(token)) {
            return -1;
        }

        char *end = NULL;
        errno = 0;
        unsigned long value = strtoul(token, &end, 10);
        if (errno != 0 || end == token || *end != '\0' || value > UINT16_MAX ||
            (req->function == 15 && value > 1)) {
            return -1;
        }

        req->data[i] = (uint16_t)value;
        token = comma != NULL ? comma + 1 : NULL;
    }

    return 0;
}

static int
parse_unsigned_field(const char *field,
                     unsigned long long minimum,
                     unsigned long long maximum,
                     unsigned long long *value) {
    if (field == NULL || field[0] == '\0' ||
        strspn(field, "0123456789") != strlen(field)) {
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
is_valid_request_port(const char *port) {
    if (port == NULL || port[0] == '0') {
        return 0;
    }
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

    size_t required_fields = request->format == 0 ? 10 : 8;
    size_t maximum_fields = required_fields + 1;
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
            strlen(fields[4]) >= sizeof(request->port) ||
            parse_unsigned_field(fields[5], 1, 999, &value) != 0) {
            return -1;
        }
        strcpy(request->ip, fields[3]);
        strcpy(request->port, fields[4]);
        request->timeout = (uint16_t)value;
        if (parse_unsigned_field(fields[6], 1, 247, &value) != 0) {
            return -1;
        }
        request->slave_id = (uint8_t)value;
        if (parse_unsigned_field(fields[7], 1, UINT8_MAX, &value) != 0) {
            return -1;
        }
        request->function = (uint8_t)value;
        if (parse_unsigned_field(fields[8], 1, 65536, &value) != 0) {
            return -1;
        }
        request->register_addr = (uint32_t)value;
        if (parse_unsigned_field(fields[9], 0, UINT16_MAX, &value) != 0) {
            return -1;
        }
        request->register_count = (uint16_t)value;
        *raw_registers = *has_value_block ? fields[10] : NULL;
    } else {
        if (strlen(fields[2]) >= sizeof(request->serial_id) ||
            parse_unsigned_field(fields[3], 1, 999, &value) != 0) {
            return -1;
        }
        *serial_token = fields[2];
        request->timeout = (uint16_t)value;
        if (parse_unsigned_field(fields[4], 1, 247, &value) != 0) {
            return -1;
        }
        request->slave_id = (uint8_t)value;
        if (parse_unsigned_field(fields[5], 1, UINT8_MAX, &value) != 0) {
            return -1;
        }
        request->function = (uint8_t)value;
        if (parse_unsigned_field(fields[6], 1, 65536, &value) != 0) {
            return -1;
        }
        request->register_addr = (uint32_t)value;
        if (parse_unsigned_field(fields[7], 0, UINT16_MAX, &value) != 0) {
            return -1;
        }
        request->register_count = (uint16_t)value;
        *raw_registers = *has_value_block ? fields[8] : NULL;
    }

    return 0;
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

    if ((req->flags & REQUEST_FLAG_VERIFY) != 0 && req->function != 5 &&
        req->function != 6 && req->function != 15 && req->function != 16) {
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
        flog(logfile,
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
        flog(logfile,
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
            flog(logfile,
                 "unexpected serial override in gateway id '%s'\n",
                 safe_token);
            error = MQTT_INVALID_REQUEST;
            goto cleanup;
        }

        strncpy(req->serial_id, serial_token, sizeof(req->serial_id));
        req->serial_id[sizeof(req->serial_id) - 1] = '\0';

        serial_gateway_t *gateway =
            serial_gateway_find(config->serial_head, req->serial_id);

        if (gateway == NULL) {
            char safe_id[sizeof(req->serial_id)];
            sanitize_log_text(safe_id, sizeof(safe_id), req->serial_id);
            flog(logfile, "unknown serial gateway id '%s'\n", safe_id);
            error = MQTT_INVALID_REQUEST;
            goto cleanup;
        }

        strncpy(
            req->serial_device, gateway->device, sizeof(req->serial_device));
        req->serial_device[sizeof(req->serial_device) - 1] = '\0';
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

    if (req->format == 0 && req->ip_type > 2) {
        error = MQTT_INVALID_REQUEST;
        flog(logfile, "invalid IP type in request\n");
        goto cleanup;
    }

    if (req->format == 0 && !is_valid_request_port(req->port)) {
        error = MQTT_INVALID_REQUEST;
        goto cleanup;
    }

    if (req->format == 0 &&
        ((req->ip_type == IP_TYPE_IPV4 &&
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
            flog(logfile, "missing register payload for write request\n");
            error = MQTT_INVALID_REQUEST;
            goto cleanup;
        }

        if (raw_registers == NULL ||
            parse_register_values(raw_registers, req) != 0) {
            flog(logfile, "invalid register values supplied\n");
            error = MQTT_INVALID_REQUEST;
            goto cleanup;
        }
    } else {
        if (has_value_block && req->format == 0) {
            // format 0 includes a trailing values block only for writes
            error = MQTT_INVALID_REQUEST;
            flog(logfile, "unexpected payload for read request\n");
            goto cleanup;
        }
        if (has_value_block && req->format == 1) {
            error = MQTT_INVALID_REQUEST;
            flog(logfile, "unexpected payload for read request\n");
            goto cleanup;
        }
    }

    if (filter_match(config->head, req) != 0) {
        error = MQTT_MESSAGE_BLOCKED;
        if ((size_t)message->payloadlen > MQTT_MAX_BLOCKED_LOG_PAYLOAD) {
            flog(logfile,
                 "request blocked {%s...} (%d bytes, truncated)\n",
                 safe_payload,
                 message->payloadlen);
        } else {
            flog(logfile, "request blocked {%s}\n", safe_payload);
        }
        goto cleanup;
    }

    // Change from Register Number to Register Address because libmodbus uses
    // zero-based addresses.
    req->register_addr -= 1;

    req->mosq = mosq;

    if (buffer != NULL) {
        free(buffer);
        buffer = NULL;
    }

    // copy request_topic from config to request
    memset(req->response_topic, 0, sizeof(req->response_topic));
    strncpy(req->response_topic,
            config->response_topic,
            sizeof(req->response_topic));

    char automation_reason[128] = {0};
    int automation_result = automation_intercept_request(
        config, req, automation_reason, sizeof(automation_reason));
    request_t filter_request = *req;
    filter_request.register_addr++;
    if (automation_result != 0 || request_validate_modbus(req, 0) != 0 ||
        filter_match(config->head, &filter_request) != 0) {
        error = MQTT_ERROR_MESSAGE;
        const char *reason = automation_reason[0] != '\0'
                                 ? automation_reason
                                 : "request rejected by automation";
        mqtt_reply_error(mosq,
                         config->response_topic,
                         req->cookie,
                         error,
                         reason,
                         req->response_qos,
                         req->response_retain);
        automation_emit_request_rejected(req->cookie, error);
        free(req);
        goto done;
    }

    // Automation hooks may have changed the target hostname; keep the pinned
    // numeric target selected by the post-automation filter match.
    req->resolved_ip_type = filter_request.resolved_ip_type;
    memcpy(
        req->resolved_ip, filter_request.resolved_ip, sizeof(req->resolved_ip));

    if (!request_thread_reserve()) {
        error = MQTT_ERROR_MESSAGE;
        mqtt_reply_error(mosq,
                         config->response_topic,
                         req->cookie,
                         error,
                         "request capacity reached",
                         req->response_qos,
                         req->response_retain);
        automation_emit_request_rejected(req->cookie, error);
        free(req);
        goto done;
    }

    request_t accepted_request = *req;
    if (pthread_create(&ptid, NULL, &handle_request, req) != 0) {
        request_thread_release();
        error = MQTT_ERROR_MESSAGE;
        mqtt_reply_error(mosq,
                         config->response_topic,
                         req->cookie,
                         error,
                         "Unable to start request",
                         req->response_qos,
                         req->response_retain);
        automation_emit_request_rejected(req->cookie, error);
        free(req);
        goto done;
    }

    automation_emit_request_accepted(&accepted_request);

    goto done;

cleanup:
    if (buffer != NULL) {
        free(buffer);
        buffer = NULL;
    }

    // Never retain replies to rejected/retained/invalid requests: a retained
    // ERROR would be redelivered on every reconnect.
    mqtt_reply_error(mosq,
                     config->response_topic,
                     req->cookie,
                     error,
                     NULL,
                     req->response_qos,
                     false);
    automation_emit_request_rejected(req->cookie, error);

    // If something failed along the way
    free(req);

done:
    return;
}

void
mqtt_connect_callback(struct mosquitto *mosq, void *obj, int result) {
    config_t *config = (config_t *)obj;

    if (config == NULL) {
        return;
    }

    if (result != MOSQ_ERR_SUCCESS) {
        // The main loop reports on_mqtt_disconnected once from its error path.
        flog(logfile,
             "MQTT connection rejected: %s\n",
             mosquitto_connack_string(result));
        return;
    }

    int rc =
        mosquitto_subscribe(mosq, NULL, config->request_topic, config->qos);
    if (rc != MOSQ_ERR_SUCCESS) {
        // Disconnecting makes the main loop observe the failure and emit a
        // single on_mqtt_disconnected event.
        flog(logfile, "unable to subscribe: %s\n", mosquitto_strerror(rc));
        mosquitto_disconnect(mosq);
        return;
    }
    // Wait for SUBACK before reporting the MQTT connection as usable.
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
        // Disconnect without emitting here; the main loop reports the failed
        // connection attempt exactly once from its error path.
        flog(logfile, "MQTT subscription failed: invalid SUBACK payload\n");
        mosquitto_disconnect(mosq);
        return;
    }

    for (int i = 0; i < qos_count; i++) {
        int granted = granted_qos[i];
        if (granted == 0x80 || granted < 0 || granted > 2) {
            flog(logfile,
                 "MQTT subscription rejected by broker (granted QoS %d)\n",
                 granted);
            mosquitto_disconnect(mosq);
            return;
        }
    }

    automation_emit_mqtt_connected();
}

void
mqtt_logfile_log(int rc) {
    switch (rc) {
    case MOSQ_ERR_SUCCESS:
        return;
    case MOSQ_ERR_INVAL:
        flog(logfile, "MQTT publish failed: invalid input parameters\n");
        break;
    case MOSQ_ERR_NOMEM:
        flog(logfile, "MQTT publish failed: out of memory\n");
        break;
    case MOSQ_ERR_NO_CONN:
        flog(logfile, "MQTT publish failed: not connected to broker\n");
        break;
    case MOSQ_ERR_CONN_LOST:
        flog(logfile, "MQTT publish failed: connection lost\n");
        break;
    case MOSQ_ERR_PROTOCOL:
        flog(logfile,
             "MQTT publish failed: protocol error while communicating with "
             "broker\n");
        break;
    case MOSQ_ERR_PAYLOAD_SIZE:
        flog(logfile, "MQTT publish failed: payload is too large\n");
        break;
    case MOSQ_ERR_ERRNO:
        flog(logfile,
             "MQTT publish failed: network error: %s\n",
             strerror(errno));
        break;
        /*
                case MOSQ_ERR_MALFORMED_UTF8:
                    flog(logfile, "malformed reply topic\n");
                break;
        */
    default:
        flog(logfile,
             "MQTT publish failed: unknown error while publishing to broker "
             "(%d)\n",
             rc);
        break;
    }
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
    LIBMOSQUITTO_VERSION_NUMBER >= 1060000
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

    if (reason_code < 0) {
        flog(logfile,
             "MQTT publish failed: mid=%d network error (%d)\n",
             mid,
             reason_code);
        return;
    }

    char safe_reason[128];
    sanitize_log_text(
        safe_reason, sizeof(safe_reason), mosquitto_reason_string(reason_code));
    flog(logfile,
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
    LIBMOSQUITTO_VERSION_NUMBER >= 1060000
    if (protocol_version == MQTT_PROTOCOL_V5) {
        mosquitto_publish_v5_callback_set(mosq, mqtt_publish_v5_callback);
        return 0;
    }
#else
    if (protocol_version == MQTT_PROTOCOL_V5) {
        flog(logfile,
             "MQTT v5 publish completion callbacks are unavailable in this "
             "libmosquitto build\n");
    }
#endif

    mosquitto_publish_callback_set(mosq, mqtt_publish_callback);
    return 0;
}

void
mqtt_reply_error(struct mosquitto *mosq,
                 const char *topic,
                 unsigned long long int cookie,
                 int error,
                 const char *str_msg,
                 int qos,
                 bool retain) {
    char error_msg[256];
    memset(error_msg, 0, sizeof(error_msg));

    switch (error) {
    case MQTT_INVALID_REQUEST:
        snprintf(error_msg,
                 sizeof(error_msg),
                 "%llu ERROR: INVALID REQUEST",
                 cookie);
        break;
    case MQTT_MESSAGE_BLOCKED:
        snprintf(error_msg,
                 sizeof(error_msg),
                 "%llu ERROR: MESSAGE BLOCKED",
                 cookie);
        break;
    case MQTT_ERROR_MESSAGE:
        snprintf(error_msg,
                 sizeof(error_msg),
                 "%llu ERROR: %s",
                 cookie,
                 str_msg != NULL ? str_msg : "REQUEST FAILED");
        break;
    default:
        snprintf(error_msg, sizeof(error_msg), "%llu ERROR: UNKNOWN", cookie);
        break;
    }

    // Error replies must never be retained, even when responses are configured
    // as retained, so stale failures are not redelivered on reconnect.
    (void)retain;
    int rc = mosquitto_publish(
        mosq, NULL, topic, (int)strlen(error_msg), error_msg, qos, false);
    mqtt_logfile_log(rc);
}

void
mqtt_reply_state(struct mosquitto *mosq,
                 const char *topic,
                 unsigned long long int cookie,
                 const char *state,
                 int qos,
                 bool retain) {
    if (state == NULL || state[0] == '\0') {
        return;
    }

    char msg[128];
    int written = snprintf(msg, sizeof(msg), "%llu STATE %s", cookie, state);
    if (written < 0 || (size_t)written >= sizeof(msg)) {
        return;
    }

    int rc = mosquitto_publish(
        mosq, NULL, topic, (int)strlen(msg), msg, qos, retain);
    mqtt_logfile_log(rc);
}

void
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
        mqtt_reply_error(mosq,
                         topic,
                         cookie,
                         MQTT_ERROR_MESSAGE,
                         "unable to format response",
                         qos,
                         retain);
        return;
    }

    if (datalen == 0) {
        int rc = mosquitto_publish(
            mosq, NULL, topic, prefix_len, prefix, qos, retain);
        mqtt_logfile_log(rc);
        return;
    }

    if (data == NULL) {
        mqtt_reply_error(mosq,
                         topic,
                         cookie,
                         MQTT_ERROR_MESSAGE,
                         "missing response data",
                         qos,
                         retain);
        return;
    }

    // Each register is at most five digits plus one separator.
    if ((uint64_t)datalen * 6U + (uint64_t)prefix_len + 2U >
        MQTT_MAX_RESPONSE_PAYLOAD) {
        mqtt_reply_error(mosq,
                         topic,
                         cookie,
                         MQTT_ERROR_MESSAGE,
                         "response too large",
                         qos,
                         retain);
        return;
    }

    char *data_str = join_regs_str((size_t)datalen, data, " ");
    if (data_str == NULL) {
        mqtt_reply_error(mosq,
                         topic,
                         cookie,
                         MQTT_ERROR_MESSAGE,
                         "out of memory",
                         qos,
                         retain);
        return;
    }

    size_t data_len = strlen(data_str);
    if (data_len > SIZE_MAX - (size_t)prefix_len - 2) {
        free(data_str);
        mqtt_reply_error(mosq,
                         topic,
                         cookie,
                         MQTT_ERROR_MESSAGE,
                         "response too large",
                         qos,
                         retain);
        return;
    }
    size_t message_len = (size_t)prefix_len + 1 + data_len;
    if (message_len > MQTT_MAX_RESPONSE_PAYLOAD ||
        message_len > (size_t)INT_MAX) {
        free(data_str);
        mqtt_reply_error(mosq,
                         topic,
                         cookie,
                         MQTT_ERROR_MESSAGE,
                         "response too large",
                         qos,
                         retain);
        return;
    }

    char *msg = malloc(message_len + 1);
    if (msg == NULL) {
        free(data_str);
        mqtt_reply_error(mosq,
                         topic,
                         cookie,
                         MQTT_ERROR_MESSAGE,
                         "out of memory",
                         qos,
                         retain);
        return;
    }
    int written = snprintf(msg, message_len + 1, "%s %s", prefix, data_str);
    free(data_str);
    if (written < 0 || (size_t)written != message_len) {
        free(msg);
        mqtt_reply_error(mosq,
                         topic,
                         cookie,
                         MQTT_ERROR_MESSAGE,
                         "unable to format response",
                         qos,
                         retain);
        return;
    }

    int rc = mosquitto_publish(
        mosq, NULL, topic, (int)message_len, msg, qos, retain);
    mqtt_logfile_log(rc);
    free(msg);
}
