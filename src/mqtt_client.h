#ifndef MQTT_CLIENT_H
#define MQTT_CLIENT_H

#include <mosquitto.h>
#include <stdbool.h>
#include <stdint.h>

#define MQTT_INVALID_REQUEST 1
#define MQTT_ERROR_MESSAGE 2
#define MQTT_MESSAGE_BLOCKED 3

void mqtt_reply_error(struct mosquitto *mosq,
                      const char *topic,
                      unsigned long long int cookie,
                      int error,
                      const char *str_msg,
                      int qos,
                      bool retain);
void mqtt_reply_ok(struct mosquitto *mosq,
                   const char *topic,
                   unsigned long long int cookie,
                   uint32_t datalen,
                   const uint16_t *data,
                   int qos,
                   bool retain);
void mqtt_reply_state(struct mosquitto *mosq,
                      const char *topic,
                      unsigned long long int cookie,
                      const char *state,
                      int qos,
                      bool retain);
void mqtt_logfile_log(int rc);
int mqtt_register_publish_callbacks(struct mosquitto *mosq,
                                    int protocol_version);
void mqtt_publish_callback(struct mosquitto *mosq, void *obj, int mid);
#if defined(LIBMOSQUITTO_VERSION_NUMBER) &&                                    \
    LIBMOSQUITTO_VERSION_NUMBER >= 1006000
void mqtt_publish_v5_callback(struct mosquitto *mosq,
                              void *obj,
                              int mid,
                              int reason_code,
                              const mosquitto_property *props);
#endif
void mqtt_connect_callback(struct mosquitto *mosq, void *obj, int result);
void mqtt_subscribe_callback(struct mosquitto *mosq,
                             void *obj,
                             int mid,
                             int qos_count,
                             const int *granted_qos);
void mqtt_message_callback(struct mosquitto *mosq,
                           void *obj,
                           const struct mosquitto_message *message);

#endif
