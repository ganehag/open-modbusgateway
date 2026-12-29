#ifndef IPRANGE_H
#define IPRANGE_H

#include <netinet/in.h>
#include <stdint.h>

typedef struct {
    struct in6_addr ipaddr;
    struct in6_addr netmask;
} iprange_t;

// error codes for ip_cidr_to_in6
#define IP_CIDR_OK 0
#define IP_CIDR_INVALID_INPUT -1
#define IP_CIDR_INVALID_IP -2
#define IP_CIDR_INVALID_CIDR -3
#define IP_CIDR_INVALID_NETMASK -4
// IPv4-mapped destinations are ::ffff:0:0/96. Reject IPv6 CIDRs whose network
// intersects that block: mapped prefixes shorter than /96 are ambiguous, and
// broad or crafted IPv6 prefixes such as ::/0, ::/64, ::/80, or overlapping
// /81-/95 prefixes would otherwise silently match IPv4 requests.
#define IP_CIDR_INVALID_MAPPED_PREFIX -5

int ip_in_range(const char *ip, const iprange_t *range);
int ip_cidr_to_in6(const char *ip_cidr, iprange_t *range);
// Validate a programmatically constructed range: netmask must be a nonzero,
// contiguous prefix and must not ambiguously overlap ::ffff:0:0/96.
int iprange_validate(const iprange_t *range);
int cidr_to_netmask(int cidr, struct in6_addr *netmask);
const char *ip_cidr_strerror(int error_code);

uint8_t in6_to_cidr_netmask(const struct in6_addr *addr);

#endif // IPRANGE_H
