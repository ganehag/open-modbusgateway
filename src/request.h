#ifndef REQUEST_H
#define REQUEST_H

#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <mosquitto.h>

// Wire format byte: bits 0-3 select the request type, bits 4-5 are reserved,
// bit 6 requests write read-back verification, and bit 7 requests intermediate
// state replies.
#define REQUEST_FORMAT_TYPE_MASK 0x0FU
#define REQUEST_FORMAT_RESERVED_MASK 0x30U
#define REQUEST_FLAG_VERIFY 0x40U
#define REQUEST_FLAG_VERBOSE 0x80U

// Maximum length of a canonical numeric IPv4/IPv6 string, including NUL.
#define REQUEST_RESOLVED_IP_LEN 46

#define REQUEST_MAX_TIMEOUT 999U
#define REQUEST_MAX_RESPONSE_BYTES (16U * 1024U * 1024U)
#define REQUEST_MAX_SLAVE_ID 247U
#define REQUEST_MAX_READ_REGISTERS 125U
#define REQUEST_MAX_WRITE_REGISTERS 123U
#define REQUEST_MAX_ADDRESS 65535U
#define REQUEST_MAX_ADDRESS_ONE_BASED 65536U

static inline int
request_function_is_read(uint8_t function) {
    return function >= 1 && function <= 4;
}

static inline int
request_function_is_write(uint8_t function) {
    return function == 5 || function == 6 || function == 15 || function == 16;
}

static inline int
request_function_is_multi_write(uint8_t function) {
    return function == 15 || function == 16;
}

static inline int
request_function_uses_block_count(uint8_t function) {
    return request_function_is_read(function) ||
           request_function_is_multi_write(function);
}

typedef struct {
    struct mosquitto *mosq;

    uint8_t format;
    uint8_t flags;
    unsigned long long int cookie;
    uint8_t ip_type;
    char ip[254];
    // Pinned numeric target selected by a matching hostname filter. The
    // original hostname remains in ip for logs/automation; resolved_ip_type is
    // valid only when resolved_ip[0] != '\0'.
    char resolved_ip[REQUEST_RESOLVED_IP_LEN];
    uint8_t resolved_ip_type;
    char port[8];
    uint16_t timeout;
    uint8_t slave_id;
    uint8_t function;
    uint32_t register_addr;
    uint16_t register_count;
    uint16_t data[REQUEST_MAX_READ_REGISTERS];
    char serial_device[128];
    int serial_baud;
    char serial_parity;
    int serial_data_bits;
    int serial_stop_bits;
    char serial_id[64];

    char response_topic[1024];
    uint8_t response_qos;
    uint8_t response_retain;
    bool internal;
    pthread_mutex_t *transport_lock;
} request_t;

#define IP_TYPE_IPV4 0
#define IP_TYPE_IPV6 1
#define IP_TYPE_HOSTNAME 2

#define DEFAULT_MAX_INFLIGHT_REQUESTS 20
#define RTU_DEFAULT_BAUD 9600
#define RTU_DEFAULT_PARITY 'N'
#define RTU_DEFAULT_DATA_BITS 8
#define RTU_DEFAULT_STOP_BITS 1

char *
join_regs_str(const size_t datalen, const uint16_t *data, const char *sep);

void *handle_request(void *arg);
int request_worker_create(pthread_t *thread, request_t *request);
int request_thread_reserve(void);
void request_thread_release(void);
int request_submit_internal(request_t *request);
void request_begin_shutdown(void);
bool request_is_shutting_down(void);
int request_wait_for_completion(unsigned int timeout_ms);
void request_set_inflight_limit(unsigned int limit);
void request_transport_lock(const request_t *request);
int request_transport_lock_until(const request_t *request,
                                 unsigned int timeout_ms);
void request_transport_unlock(const request_t *request);
int request_serial_device_lock(const request_t *request,
                               unsigned int timeout_ms,
                               int *locked_fd,
                               char *failure_reason,
                               size_t failure_reason_size);
int
request_serial_device_locked_path(int locked_fd, char *path, size_t path_size);
void request_serial_device_unlock(int locked_fd);
int request_validate_modbus(const request_t *request, int one_based_address);

#endif
