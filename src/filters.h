#ifndef FILTERS_H
#define FILTERS_H

#include <netinet/in.h>
#include <stdint.h>

#include "iprange.h"
#include "request.h"

#define FILTER_MAX_PINNED_ADDRESSES 4
#define FILTER_PINNED_ADDRESS_LEN REQUEST_RESOLVED_IP_LEN

typedef struct filter {
    uint8_t applies_tcp;
    uint8_t applies_serial;
    uint8_t has_ip_range;
    uint8_t has_hostname;
    // TCP filters require an explicit port range; matching fails closed if
    // unset.
    uint8_t has_port_range;
    iprange_t iprange;
    char hostname[254];
    // Hostname rules are resolved once during config validation. Requests
    // connect only to these pinned numeric addresses (never re-resolved).
    uint8_t pinned_address_count;
    char pinned_addresses[FILTER_MAX_PINNED_ADDRESSES]
                         [FILTER_PINNED_ADDRESS_LEN];
    uint8_t pinned_address_types[FILTER_MAX_PINNED_ADDRESSES];
    char serial_id[64];

    // Port to filter
    uint16_t port_min;
    uint16_t port_max;

    // Slave ID to filter
    uint8_t slave_id;

    // Function Code to filter
    uint8_t function_code;

    // Register Address to filter
    uint32_t register_address_min;
    uint32_t register_address_max;

    // pointer to next filter
    struct filter *next;
} filter_t;

filter_t *filter_new(void);

// function to add filter rules to a dynamic array
void filter_add(filter_t **head, filter_t *filter);

// free the entire filter array
void filter_free(filter_t **head);

// debug print a filter
void filter_print(filter_t *filter);

// function to check if a message matches the content of request_t
int filter_match(filter_t *head, request_t *request);
int filter_match_one(filter_t *filter, request_t *request);

#endif // FILTERS_H
