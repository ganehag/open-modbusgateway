#ifndef CONFIG_PARSER_H
#define CONFIG_PARSER_H

#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>

#include "canonical_uint.h"
#include "filters.h"

#define MAX_LINE_LEN 512
#define MAX_RANGES 8

// Bounds on config-controlled resource usage. These prevent a malformed or
// operator-misconfigured file from exhausting threads or unbounded memory.
#define CONFIG_MAX_INFLIGHT_REQUESTS 256U
#define CONFIG_MAX_RULES 256U
#define CONFIG_MAX_HOSTNAME_CACHE CONFIG_MAX_RULES
#define CONFIG_MAX_SERIAL_GATEWAYS 64U
#define CONFIG_DEFAULT_MAX_REQUEST_TIMEOUT 60U
#define CONFIG_MAX_REQUEST_TIMEOUT 999U

// define some error codes
#define CONFIG_PARSER_OK 0
#define CONFIG_PARSER_ERROR -1
#define CONFIG_PARSER_ERROR_FILE_NOT_FOUND -2
#define CONFIG_PARSER_ERROR_INVALID_IP -3
#define CONFIG_PARSER_ERROR_INVALID_PORT -4
#define CONFIG_PARSER_ERROR_INVALID_SLAVE_ID -5
#define CONFIG_PARSER_ERROR_INVALID_FUNCTION_CODE -6
#define CONFIG_PARSER_ERROR_INVALID_REGISTER_ADDRESS -7
#define CONFIG_PARSER_ERROR_INVALID_TLS_VERSION -8
// Rejected IPv6 CIDR whose network intersects ::ffff:0:0/96 (for example
// ambiguous mapped prefixes such as ::ffff:10.0.0.1/24 or broad IPv6 rules
// such as ::/0, ::/64, ::/80, and overlapping /81-/95 prefixes).
#define CONFIG_PARSER_ERROR_AMBIGUOUS_MAPPED_CIDR -9
#define CONFIG_PARSER_ERROR_INVALID_SERIAL_GATEWAY -10
// A rule's serial_id references a serial_gateway id that was not configured.
#define CONFIG_PARSER_ERROR_UNKNOWN_SERIAL_GATEWAY -11
// Persistent MQTT sessions may replay queued requests after reconnect, so
// clean_session=false is rejected rather than merely warned about.
#define CONFIG_PARSER_ERROR_CLEAN_SESSION_REQUIRED -12
#define CONFIG_PARSER_ERROR_INVALID_MAX_REQUEST_TIMEOUT -13
// A TCP hostname rule could not be resolved to at least one numeric address
// during config validation.
#define CONFIG_PARSER_ERROR_HOSTNAME_RESOLUTION -20

// Config semantic validation error codes. These intentionally keep their
// historical numeric values even where they overlap parser error numbers.
#define CONFIG_VALIDATE_ERROR_HOST -3
#define CONFIG_VALIDATE_ERROR_PORT -4
#define CONFIG_VALIDATE_ERROR_CLIENT_ID -5
#define CONFIG_VALIDATE_ERROR_QOS -6
#define CONFIG_VALIDATE_ERROR_TLS_PATHS -7
#define CONFIG_VALIDATE_ERROR_REQUEST_TOPIC -8
#define CONFIG_VALIDATE_ERROR_RESPONSE_TOPIC -9
#define CONFIG_VALIDATE_ERROR_CREDENTIALS -10
#define CONFIG_VALIDATE_ERROR_TOPIC_COLLISION -11
#define CONFIG_VALIDATE_ERROR_SERIAL_RULE_REF -12
#define CONFIG_VALIDATE_ERROR_DUPLICATE_SERIAL_ID -13
#define CONFIG_VALIDATE_ERROR_KEEPALIVE -14
#define CONFIG_VALIDATE_ERROR_SERIAL_GATEWAY -15
#define CONFIG_VALIDATE_ERROR_FILTER -16
#define CONFIG_VALIDATE_ERROR_CLEAN_SESSION -17
#define CONFIG_VALIDATE_ERROR_MAX_REQUEST_TIMEOUT -18
#define CONFIG_VALIDATE_ERROR_MAX_INFLIGHT -19

// error codes unique to parse_option_range()
// error because too many ranges are defined
#define PARSE_RANGE_ERROR_MAX_RANGES -1
// error because the range is invalid
#define PARSE_RANGE_ERROR_INVALID_RANGE -2
#define PARSE_RANGE_ERROR_INVALID_NUMBER -3
#define PARSE_RANGE_ERROR_OVERFLOW -4

typedef struct {
    uint8_t initialized;
    uint32_t min;
    uint32_t max;
} range_u32_t;

typedef struct serial_gateway {
    char id[64];
    char device[128];
    int baudrate;
    char parity;
    int data_bits;
    int stop_bits;
    uint8_t slave_id;
    struct serial_gateway *next;
} serial_gateway_t;

typedef struct {
    char ip[254];                 // CIDR range or exact hostname
    range_u32_t port[MAX_RANGES]; // Port range,
    uint8_t slave_id; // The max value of a slave id in Modbus is: 247
    uint8_t function; // There are only 17 function codes in Modbus
    char serial_id[64];

    range_u32_t
        register_addr[MAX_RANGES]; // the max value of a modbus register
                                   // address is: 65535, which is 16 bits
                                   // but we use 32 bits to be able to reuse the
                                   // same parser function for both the port and
                                   // register_addr
} rule_t;

// struct to store configuration, i.e. mqtt connection info and filter
typedef struct {
    // MQTT broker connection info
    char host[254]; // ipv4, ipv6 or hostname
    uint16_t port;
    uint16_t keepalive;

    char username[64];
    char password[64];
    char client_id[64];

    uint8_t qos;
    uint8_t retain;
    uint8_t clean_session;

    uint16_t timeout;
    uint16_t reconnect_delay;
    uint16_t max_inflight_requests;
    uint16_t max_request_timeout;

    // tls stuff
    char ca_cert_path[256];
    char cert_path[256];
    char key_path[256];
    uint8_t verify_ca_cert;

    int mqtt_protocol_version;
    char tls_version[12];

    char request_topic[1024];
    char response_topic[1024];

    char automation_script[256];

    // Optional runtime privilege drop identities (resolved by main).
    char run_as_user[64];
    char run_as_group[64];

    // filter
    filter_t *head;
    serial_gateway_t *serial_head;
} config_t;

char *trim_token(char *str, char trim_char, size_t len);
char *trim_left(char *str, size_t len);
char *trim(char *str, size_t len);

// Parse the config file, and call the callback function for each config rule
int config_parse(const char *filename, config_t *config);
int config_parse_file(FILE *file, config_t *config);
int parse_option_range(const char *option_value, range_u32_t *list);

int handle_filter_row(config_t *config, const rule_t *rule);
int handle_serial_gateway_row(config_t *config, serial_gateway_t *gateway);

int validate_config(config_t *config);

int is_valid_hostname(const char *hostname);
int is_valid_ipv4(const char *ip);
int is_valid_ipv6(const char *ip);
// Scoped or link-local IPv6 addresses cannot be represented without a zone
// identifier (or are unusable for pinned connections), so reject them.
int is_usable_pinned_ipv6_address(const struct in6_addr *address,
                                  uint32_t scope_id);

serial_gateway_t *serial_gateway_find(serial_gateway_t *head, const char *id);
void serial_gateway_free(serial_gateway_t **head);

#endif
