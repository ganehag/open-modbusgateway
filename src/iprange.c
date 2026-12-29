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
#include <string.h>

#include "canonical_uint.h"
#include "iprange.h"

/**
 * Function to check if an IP (string) is within the IP range declared by struct
 * in6_addr ip and struct in6_addr netmask.
 */

static int
bytes_masked_equal(const uint8_t *left,
                   const uint8_t *right,
                   const uint8_t *mask,
                   size_t length) {
    for (size_t i = 0; i < length; i++) {
        if ((left[i] & mask[i]) != (right[i] & mask[i])) {
            return 0;
        }
    }
    return 1;
}

// Check if char *ip is inside the range of ipaddr and netmask
// return 0 on success, -1 on failure
int
ip_in_range(const char *ip, const iprange_t *iprange) {
    if (ip == NULL || iprange == NULL) {
        return -1;
    }
    struct in6_addr ipaddr;
    if (inet_pton(AF_INET6, ip, &ipaddr) != 1) {
        return -1;
    }

    return bytes_masked_equal(ipaddr.s6_addr,
                              iprange->ipaddr.s6_addr,
                              iprange->netmask.s6_addr,
                              sizeof(ipaddr.s6_addr))
               ? 0
               : -1;
}

// Parse the CIDR suffix as canonical decimal digits only. Signs, whitespace,
// leading zeros (except the value "0"), and trailing characters are rejected.
static int
parse_canonical_prefix(const char *text, int maximum, int *prefix) {
    if (text == NULL || maximum < 0) {
        return -1;
    }
    const char *end = NULL;
    errno = 0;
    uint32_t value = strto_uint32(text, &end, 10);
    if (errno != 0 || end == text || *end != '\0' ||
        value > (uint32_t)maximum) {
        return -1;
    }
    *prefix = (int)value;
    return 0;
}

static int
range_overlaps_mapped_prefix(const struct in6_addr *address,
                             const struct in6_addr *netmask) {
    static const uint8_t mapped_prefix[16] = {[10] = 0xff, [11] = 0xff};
    return bytes_masked_equal(address->s6_addr,
                              mapped_prefix,
                              netmask->s6_addr,
                              sizeof(address->s6_addr));
}

int
iprange_validate(const iprange_t *range) {
    if (range == NULL) {
        return IP_CIDR_INVALID_INPUT;
    }
    uint8_t prefix = in6_to_cidr_netmask(&range->netmask);
    if (prefix == 0) {
        return IP_CIDR_INVALID_NETMASK;
    }
    struct in6_addr canonical_netmask;
    if (cidr_to_netmask(prefix, &canonical_netmask) != 0 ||
        memcmp(canonical_netmask.s6_addr,
               range->netmask.s6_addr,
               sizeof(canonical_netmask.s6_addr)) != 0) {
        return IP_CIDR_INVALID_NETMASK;
    }
    if (prefix < 96 &&
        range_overlaps_mapped_prefix(&range->ipaddr, &range->netmask)) {
        return IP_CIDR_INVALID_MAPPED_PREFIX;
    }
    return IP_CIDR_OK;
}

int
ip_cidr_to_in6(const char *ip_cidr, iprange_t *range) {
    if (ip_cidr == NULL || range == NULL) {
        return IP_CIDR_INVALID_INPUT;
    }

    char ip[INET6_ADDRSTRLEN + 5];
    if (snprintf(ip, sizeof(ip), "%s", ip_cidr) >= (int)sizeof(ip)) {
        return IP_CIDR_INVALID_INPUT;
    }
    char *slash = strchr(ip, '/'); // find the slash in the string
    if (slash == NULL) {
        return IP_CIDR_INVALID_INPUT;
    }
    *slash = '\0';
    slash++;

    // Accept plain IPv4 CIDR syntax by mapping it into ::ffff:0:0/96, and
    // accept IPv6 (including IPv4-mapped) notation directly.
    int address_is_ipv4 = 0;
    struct in_addr ipv4;
    if (inet_pton(AF_INET6, ip, &(range->ipaddr)) != 1) {
        if (inet_pton(AF_INET, ip, &ipv4) != 1) {
            return IP_CIDR_INVALID_IP;
        }
        memset(&(range->ipaddr), 0, sizeof(range->ipaddr));
        range->ipaddr.s6_addr[10] = 0xff;
        range->ipaddr.s6_addr[11] = 0xff;
        memcpy(&(range->ipaddr.s6_addr[12]), &ipv4, sizeof(ipv4));
        address_is_ipv4 = 1;
    }

    int prefix = 0;
    int max_prefix = address_is_ipv4 ? 32 : 128;
    if (parse_canonical_prefix(slash, max_prefix, &prefix) != 0) {
        return IP_CIDR_INVALID_CIDR;
    }

    int netmask_prefix = prefix;
    if (address_is_ipv4) {
        // IPv4 prefixes map as /96 + IPv4 prefix length (0..32 -> 96..128).
        netmask_prefix = 96 + prefix;
    }

    // create netmask using cidr_to_netmask function
    if (cidr_to_netmask(netmask_prefix, &(range->netmask)) != 0) {
        return IP_CIDR_INVALID_CIDR;
    }

    if (!address_is_ipv4 && prefix < 96 &&
        range_overlaps_mapped_prefix(&range->ipaddr, &range->netmask)) {
        // Reject IPv6 prefixes shorter than /96 whose network intersects the
        // IPv4-mapped block ::ffff:0:0/96.
        return IP_CIDR_INVALID_MAPPED_PREFIX;
    }

    return IP_CIDR_OK;
}

/**
 * CIDR to struct in6_addr netmask
 */
int
cidr_to_netmask(int cidr, struct in6_addr *netmask) {
    if (cidr < 0 || cidr > 128 || netmask == NULL) {
        return -1;
    }

    memset(netmask, 0, sizeof(struct in6_addr));
    for (int bit = 0; bit < cidr; bit++) {
        netmask->s6_addr[bit / 8] |= (uint8_t)(0x80U >> (bit % 8));
    }
    return 0;
}

const char *
ip_cidr_strerror(int error_code) {
    switch (error_code) {
    case IP_CIDR_OK:
        return "IP_CIDR_OK";
    case IP_CIDR_INVALID_INPUT:
        return "IP_CIDR_INVALID_INPUT";
    case IP_CIDR_INVALID_IP:
        return "IP_CIDR_INVALID_IP";
    case IP_CIDR_INVALID_CIDR:
        return "IP_CIDR_INVALID_CIDR";
    case IP_CIDR_INVALID_NETMASK:
        return "IP_CIDR_INVALID_NETMASK";
    case IP_CIDR_INVALID_MAPPED_PREFIX:
        return "IP_CIDR_INVALID_MAPPED_PREFIX";
    default:
        return "IP_CIDR_UNKNOWN_ERROR";
    }
}

uint8_t
in6_to_cidr_netmask(const struct in6_addr *netmask) {
    uint8_t cidr = 0;

    // loop through all bytes in netmask
    for (int i = 0; i < 16; i++) {
        uint8_t byte = netmask->s6_addr[i];

        // loop through all bits in byte
        for (int j = 0; j < 8; j++) {
            // if the bit is 1, increment cidr
            if (byte & (0x80 >> j)) {
                cidr++;
            }
        }
    }

    return cidr;
}
