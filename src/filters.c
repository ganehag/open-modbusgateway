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

#include <arpa/inet.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include "canonical_uint.h"
#include "filters.h"
#include "iprange.h"
#include "request.h"

filter_t *
filter_new(void) {
    // allocate memory for filter_t
    filter_t *filter = calloc(1, sizeof(filter_t));
    if (!filter) {
        return NULL;
    }

    return filter;
}

// add_filter function
void
filter_add(filter_t **head, filter_t *filter) {
    if (head == NULL || filter == NULL) {
        return;
    }
    filter_t *current = *head;

    if (current == NULL) {
        *head = filter;
        return;
    }

    while (current->next != NULL) {
        current = current->next;
    }

    current->next = filter;

    // ensure next is NULL
    filter->next = NULL;
}

// clear filters function
void
filter_free(filter_t **head) {
    if (head == NULL) {
        return;
    }
    filter_t *current = *head;
    filter_t *next;

    while (current != NULL) {
        next = current->next;
        free(current);
        current = next;
    }

    *head = NULL;
}

static int filter_match_tcp(filter_t *filter, request_t *request);
static int filter_match_serial(filter_t *filter, request_t *request);

static void
request_clear_resolved_ip(request_t *request) {
    memset(request->resolved_ip, 0, sizeof(request->resolved_ip));
    request->resolved_ip_type = 0;
}

static int
filter_format_pinned_address(int family,
                             const char *candidate,
                             char *output,
                             size_t output_size) {
    if (family == AF_INET) {
        struct in_addr address;
        if (inet_pton(AF_INET, candidate, &address) != 1) {
            return -1;
        }
        return inet_ntop(AF_INET, &address, output, (socklen_t)output_size) !=
                       NULL
                   ? 0
                   : -1;
    }
    if (family == AF_INET6) {
        struct in6_addr address;
        if (inet_pton(AF_INET6, candidate, &address) != 1) {
            return -1;
        }
        return inet_ntop(AF_INET6, &address, output, (socklen_t)output_size) !=
                       NULL
                   ? 0
                   : -1;
    }
    return -1;
}

static int
filter_select_pinned_address(const filter_t *filter, request_t *request) {
    if (filter->pinned_address_count == 0 ||
        filter->pinned_address_count > FILTER_MAX_PINNED_ADDRESSES) {
        return -1;
    }

    for (size_t i = 0; i < filter->pinned_address_count; i++) {
        const char *candidate = filter->pinned_addresses[i];
        uint8_t type = filter->pinned_address_types[i];
        int family = type == IP_TYPE_IPV4
                         ? AF_INET
                         : (type == IP_TYPE_IPV6 ? AF_INET6 : -1);
        if (family < 0 ||
            memchr(candidate, '\0', FILTER_PINNED_ADDRESS_LEN) == NULL) {
            continue;
        }
        if (filter_format_pinned_address(family,
                                         candidate,
                                         request->resolved_ip,
                                         sizeof(request->resolved_ip)) == 0) {
            request->resolved_ip_type = type;
            return 0;
        }
    }
    return -1;
}

static int
parse_request_port(const char *port, size_t port_size, uint16_t *parsed_port) {
    // Match mqtt_client canonical request-port validation: decimal digits only,
    // no leading zeros or signs, and a value within 1..UINT16_MAX.
    if (parsed_port == NULL || port == NULL || port_size == 0 ||
        memchr(port, '\0', port_size) == NULL) {
        return -1;
    }

    const char *end = NULL;
    errno = 0;
    uint32_t value = strto_uint32(port, &end, 10);
    if (errno != 0 || end == port || *end != '\0' || value == 0 ||
        value > UINT16_MAX) {
        return -1;
    }

    *parsed_port = (uint16_t)value;
    return 0;
}

static int
request_fits_register_range(const filter_t *filter, const request_t *request) {
    uint32_t end = request->register_addr;

    if (request_function_uses_block_count(request->function)) {
        if (request->register_count == 0) {
            return -1;
        }
        if ((uint32_t)request->register_count - 1 >
            UINT32_MAX - request->register_addr) {
            return -1;
        }
        end += (uint32_t)request->register_count - 1;
    }

    return request->register_addr >= filter->register_address_min &&
                   end <= filter->register_address_max
               ? 0
               : -1;
}

int
filter_match(filter_t *head, request_t *request) {
    if (request == NULL) {
        return -1;
    }
    request_clear_resolved_ip(request);
    if (head == NULL) {
        return -1;
    }

    if (request->format == 0) {
        for (filter_t *current = head; current != NULL;
             current = current->next) {
            if (current->applies_tcp &&
                filter_match_tcp(current, request) == 0) {
                return 0;
            }
        }
        return -1;
    }
    if (request->format == 1) {
        for (filter_t *current = head; current != NULL;
             current = current->next) {
            if (current->applies_serial &&
                filter_match_serial(current, request) == 0) {
                return 0;
            }
        }
        return -1;
    }
    return -1;
}

// function to check if a message matches the content of request_t
// return 0 on success, -1 on failure
int
filter_match_one(filter_t *filter, request_t *request) {
    if (request == NULL) {
        return -1;
    }
    request_clear_resolved_ip(request);
    if (filter == NULL) {
        return -1;
    }
    return filter_match_tcp(filter, request);
}

static int
filter_matches_modbus_fields(const filter_t *filter, const request_t *request) {
    return filter->slave_id == request->slave_id &&
                   filter->function_code == request->function &&
                   request_fits_register_range(filter, request) == 0
               ? 0
               : -1;
}

static int
filter_match_tcp(filter_t *filter, request_t *request) {
    char ip[sizeof("::ffff:") + sizeof(request->ip)];
    memset(ip, 0, sizeof(ip));
    int match_hostname = 0;

    if (memchr(request->ip, '\0', sizeof(request->ip)) == NULL ||
        memchr(request->port, '\0', sizeof(request->port)) == NULL) {
        return -1;
    }

    if (filter->has_ip_range) {
        if (request->ip_type == IP_TYPE_IPV4) {
            snprintf(ip, sizeof(ip), "::ffff:%s", request->ip);
        } else if (request->ip_type == IP_TYPE_IPV6) {
            strncpy(ip, request->ip, sizeof(ip));
            ip[sizeof(ip) - 1] = '\0';
        } else {
            return -1;
        }

        if (ip_in_range(ip, &filter->iprange) != 0) {
            return -1;
        }
    } else if (filter->has_hostname) {
        // Compare the requested hostname case-insensitively, but never use it
        // for the connection: the target comes from startup-pinned numeric
        // addresses to prevent DNS rebinding.
        if (request->ip_type != IP_TYPE_HOSTNAME ||
            strcasecmp(filter->hostname, request->ip) != 0 ||
            filter->pinned_address_count == 0) {
            return -1;
        }
        match_hostname = 1;
    } else {
        // A TCP rule without any peer selector must fail closed rather than
        // matching every IP.
        return -1;
    }

    // TCP rules must always include an explicit port range. Fail closed for
    // any manually constructed TCP filter that lacks one.
    if (!filter->has_port_range) {
        return -1;
    }
    uint16_t port = 0;
    if (parse_request_port(request->port, sizeof(request->port), &port) != 0) {
        return -1;
    }
    if (port < filter->port_min || port > filter->port_max) {
        return -1;
    }

    if (filter_matches_modbus_fields(filter, request) != 0) {
        return -1;
    }

    if (match_hostname && filter_select_pinned_address(filter, request) != 0) {
        return -1;
    }

    return 0;
}

static int
filter_match_serial(filter_t *filter, request_t *request) {
    if (memchr(filter->serial_id, '\0', sizeof(filter->serial_id)) == NULL ||
        memchr(request->serial_id, '\0', sizeof(request->serial_id)) == NULL) {
        return -1;
    }
    // Only the explicit "*" selector is a wildcard; empty IDs fail closed.
    if (strcmp(filter->serial_id, "*") != 0) {
        if (filter->serial_id[0] == '\0' ||
            strncmp(filter->serial_id,
                    request->serial_id,
                    sizeof(filter->serial_id)) != 0) {
            return -1;
        }
    }

    return filter_matches_modbus_fields(filter, request);
}
