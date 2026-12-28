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

    // set defaults
    filter->next = NULL;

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
filter_select_pinned_address(const filter_t *filter,
                             char *selected,
                             size_t selected_size,
                             uint8_t *selected_type) {
    if (filter->pinned_address_count == 0 ||
        filter->pinned_address_count > FILTER_MAX_PINNED_ADDRESSES) {
        return -1;
    }

    for (size_t i = 0; i < filter->pinned_address_count; i++) {
        const char *candidate = filter->pinned_addresses[i];
        uint8_t type = filter->pinned_address_types[i];
        struct in_addr ipv4;
        struct in6_addr ipv6;

        if (memchr(candidate, '\0', FILTER_PINNED_ADDRESS_LEN) == NULL) {
            continue;
        }
        if (type == IP_TYPE_IPV4 && inet_pton(AF_INET, candidate, &ipv4) == 1) {
            if (inet_ntop(AF_INET, &ipv4, selected, (socklen_t)selected_size) !=
                NULL) {
                *selected_type = IP_TYPE_IPV4;
                return 0;
            }
        } else if (type == IP_TYPE_IPV6 &&
                   inet_pton(AF_INET6, candidate, &ipv6) == 1) {
            if (inet_ntop(
                    AF_INET6, &ipv6, selected, (socklen_t)selected_size) !=
                NULL) {
                *selected_type = IP_TYPE_IPV6;
                return 0;
            }
        }
    }

    return -1;
}

static int
parse_request_port(const char *port, uint16_t *parsed_port) {
    // Match mqtt_client canonical request-port validation: decimal digits only,
    // no leading zeros or signs, and a value within 1..UINT16_MAX.
    if (parsed_port == NULL || port == NULL || port[0] < '1' || port[0] > '9' ||
        strspn(port, "0123456789") != strlen(port)) {
        return -1;
    }

    char *end = NULL;
    errno = 0;
    unsigned long value = strtoul(port, &end, 10);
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

    if (request->function == 1 || request->function == 2 ||
        request->function == 3 || request->function == 4 ||
        request->function == 15 || request->function == 16) {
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
    filter_t *current = head;

    if (current == NULL) {
        return -1;
    }

    while (current != NULL) {
        if (request->format == 0) {
            if (!current->applies_tcp) {
                current = current->next;
                continue;
            }
            if (filter_match_one(current, request) == 0) {
                return 0;
            }
        } else if (request->format == 1) {
            if (!current->applies_serial) {
                current = current->next;
                continue;
            }
            if (filter_match_serial(current, request) == 0) {
                return 0;
            }
        } else {
            return -1;
        }
        current = current->next;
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
filter_match_tcp(filter_t *filter, request_t *request) {
    char ip[sizeof("::ffff:") + sizeof(request->ip)];
    memset(ip, 0, sizeof(ip));
    int match_hostname = 0;

    request_clear_resolved_ip(request);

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
    if (parse_request_port(request->port, &port) != 0) {
        return -1;
    }
    if (port < filter->port_min || port > filter->port_max) {
        return -1;
    }

    if (filter->slave_id != request->slave_id) {
        return -1;
    }

    if (filter->function_code != request->function) {
        return -1;
    }

    if (request_fits_register_range(filter, request) != 0) {
        return -1;
    }

    if (match_hostname) {
        char selected[REQUEST_RESOLVED_IP_LEN];
        uint8_t selected_type = 0;
        memset(selected, 0, sizeof(selected));
        if (filter_select_pinned_address(
                filter, selected, sizeof(selected), &selected_type) != 0) {
            return -1;
        }
        memcpy(request->resolved_ip, selected, sizeof(request->resolved_ip));
        request->resolved_ip_type = selected_type;
    }

    return 0;
}

static int
filter_match_serial(filter_t *filter, request_t *request) {
    if (filter->serial_id[0] != '\0' && strcmp(filter->serial_id, "*") != 0 &&
        strncmp(filter->serial_id,
                request->serial_id,
                sizeof(filter->serial_id)) != 0) {
        return -1;
    }

    if (filter->slave_id != request->slave_id) {
        return -1;
    }

    if (filter->function_code != request->function) {
        return -1;
    }

    if (request_fits_register_range(filter, request) != 0) {
        return -1;
    }

    return 0;
}

void
filter_print(filter_t *filter) {
    char ipaddr[INET6_ADDRSTRLEN];
    memset(ipaddr, 0, sizeof(ipaddr));

    char netmask[INET6_ADDRSTRLEN];
    memset(netmask, 0, sizeof(netmask));

    if (filter->has_ip_range) {
        inet_ntop(AF_INET6, &filter->iprange.ipaddr, ipaddr, sizeof(ipaddr));
        inet_ntop(AF_INET6, &filter->iprange.netmask, netmask, sizeof(netmask));
    }

    printf("Filter: ");
    if (filter->applies_tcp && filter->has_ip_range) {
        printf("%s/%s:%d-%d ",
               ipaddr,
               netmask,
               filter->port_min,
               filter->port_max);
    } else if (filter->applies_tcp && filter->has_hostname) {
        printf("%s", filter->hostname);
        if (filter->has_port_range) {
            printf(":%d-%d", filter->port_min, filter->port_max);
        }
        printf(" ");
    }
    if (filter->applies_serial) {
        printf("serial_id: %s ",
               filter->serial_id[0] != '\0' ? filter->serial_id : "(any)");
    }
    printf("slave_id: %d, function_code: %d, register_address: %u-%u, "
           "is_last: %d\n",
           filter->slave_id,
           filter->function_code,
           filter->register_address_min,
           filter->register_address_max,
           filter->next == NULL);
}
