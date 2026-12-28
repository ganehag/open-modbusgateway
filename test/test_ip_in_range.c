#include <arpa/inet.h>

#include "../src/iprange.h"
#include "test.h"

void
test_ip_in_range(void) {
    const char *ip = "::ffff:192.168.1.102";
    iprange_t iprange;

    if (ip_cidr_to_in6("::ffff:192.168.1.1/120", &iprange) != 0) {
        CU_FAIL("ip_cidr_to_in6 failed");
    }

    CU_ASSERT_TRUE(ip_in_range(ip, &iprange) == 0);
    CU_ASSERT_EQUAL(ip_in_range(NULL, &iprange), -1);
    CU_ASSERT_EQUAL(ip_in_range(ip, NULL), -1);
}

void
test_ip_not_in_range(void) {
    const char *ip2 = "::ffff:192.168.1.102";
    const char *ip_filter2 = "::ffff:192.168.1.1/128";
    iprange_t iprange2;

    if (ip_cidr_to_in6(ip_filter2, &iprange2) != 0) {
        CU_FAIL("ip_cidr_to_in6 failed");
    }

    CU_ASSERT_FALSE(ip_in_range(ip2, &iprange2) == 0);
}

void
test_ip_cidr_to_in6(void) {
    const char *ip_cidr = "::ffff:192.168.1.1/120";
    iprange_t iprange;

    CU_ASSERT_TRUE(ip_cidr_to_in6(ip_cidr, &iprange) == 0);

    // ipv6 netmask of /120 as a char array
    uint8_t expected_netmask[] = {0xff,
                                  0xff,
                                  0xff,
                                  0xff,
                                  0xff,
                                  0xff,
                                  0xff,
                                  0xff,
                                  0xff,
                                  0xff,
                                  0xff,
                                  0xff,
                                  0xff,
                                  0xff,
                                  0xff,
                                  0x00};
    const uint8_t *actual_netmask = iprange.netmask.s6_addr;

    CU_ASSERT_TRUE(memcmp(expected_netmask, actual_netmask, 16) == 0);

    // ::ffff:c0a8:101 as a char array
    uint8_t expected_ipaddr[] = {0x00,
                                 0x00,
                                 0x00,
                                 0x00,
                                 0x00,
                                 0x00,
                                 0x00,
                                 0x00,
                                 0x00,
                                 0x00,
                                 0xff,
                                 0xff,
                                 0xc0,
                                 0xa8,
                                 0x01,
                                 0x01};
    CU_ASSERT_TRUE(memcmp(expected_ipaddr, iprange.ipaddr.s6_addr, 16) == 0);

    // test of invalid ip_cidr
    CU_ASSERT_TRUE(ip_cidr_to_in6("", &iprange) != 0);

    // test of invalid ip_cidr
    CU_ASSERT_TRUE(ip_cidr_to_in6(NULL, &iprange) != 0);

    // test of invalid ip_cidr
    CU_ASSERT_TRUE(ip_cidr_to_in6("::ffff:notanip/120", &iprange) != 0);

    // test of invalid ip_cidr withouth netmask
    CU_ASSERT_TRUE(ip_cidr_to_in6("::ffff:192.168.1.1", &iprange) != 0);

    // test of invalid ip_cidr with invalid netmask
    CU_ASSERT_TRUE(ip_cidr_to_in6("::ffff:192.168.1.1/129", &iprange) != 0);

    // test of invalid ip_cidr with invalid netmask
    CU_ASSERT_TRUE(ip_cidr_to_in6("::ffff:192.168.1.1/-1", &iprange) != 0);

    // test of invalid ip_cidr with invalid netmask
    CU_ASSERT_TRUE(ip_cidr_to_in6("::ffff:192.168.1.1/abc", &iprange) != 0);

    // Test that an oversized CIDR value is rejected without integer overflow.
    CU_ASSERT_TRUE(
        ip_cidr_to_in6("::ffff:192.168.1.1/999999999999", &iprange) != 0);
}

void
test_cidr_to_netmask(void) {
    // -- 120 bit netmask

    // Convert a CIDR notation to a netmask
    struct in6_addr netmask;
    CU_ASSERT_TRUE(cidr_to_netmask(120, &netmask) == 0);

    // ipv6 netmask of /120 as a char array
    const uint8_t expected_netmask[] = {0xff,
                                        0xff,
                                        0xff,
                                        0xff,
                                        0xff,
                                        0xff,
                                        0xff,
                                        0xff,
                                        0xff,
                                        0xff,
                                        0xff,
                                        0xff,
                                        0xff,
                                        0xff,
                                        0xff,
                                        0x00};
    CU_ASSERT_TRUE(memcmp(netmask.s6_addr, expected_netmask, 16) == 0);

    // -- 64 bit netmask

    // Convert a CIDR notation to a netmask
    struct in6_addr netmask2;
    CU_ASSERT_TRUE(cidr_to_netmask(64, &netmask2) == 0);

    const uint8_t expected_netmask2[] = {0xff,
                                         0xff,
                                         0xff,
                                         0xff,
                                         0xff,
                                         0xff,
                                         0xff,
                                         0xff,
                                         0x00,
                                         0x00,
                                         0x00,
                                         0x00,
                                         0x00,
                                         0x00,
                                         0x00,
                                         0x00};
    CU_ASSERT_TRUE(memcmp(netmask2.s6_addr, expected_netmask2, 16) == 0);

    // -- 0 bit netmask

    // Convert a CIDR notation to a netmask
    struct in6_addr netmask3;
    CU_ASSERT_TRUE(cidr_to_netmask(0, &netmask3) == 0);

    const uint8_t expected_netmask3[] = {0x00,
                                         0x00,
                                         0x00,
                                         0x00,
                                         0x00,
                                         0x00,
                                         0x00,
                                         0x00,
                                         0x00,
                                         0x00,
                                         0x00,
                                         0x00,
                                         0x00,
                                         0x00,
                                         0x00,
                                         0x00};
    CU_ASSERT_TRUE(memcmp(netmask3.s6_addr, expected_netmask3, 16) == 0);

    // -- 128 bit netmask

    // Convert a CIDR notation to a netmask
    struct in6_addr netmask4;
    CU_ASSERT_TRUE(cidr_to_netmask(128, &netmask4) == 0);

    const uint8_t expected_netmask4[] = {0xff,
                                         0xff,
                                         0xff,
                                         0xff,
                                         0xff,
                                         0xff,
                                         0xff,
                                         0xff,
                                         0xff,
                                         0xff,
                                         0xff,
                                         0xff,
                                         0xff,
                                         0xff,
                                         0xff,
                                         0xff};
    CU_ASSERT_TRUE(memcmp(netmask4.s6_addr, expected_netmask4, 16) == 0);
}

void
test_ip_cidr_mapped_prefix_bounds(void) {
    const char *ambiguous[] = {
        "::ffff:10.0.0.1/0", "::ffff:10.0.0.1/24", "::ffff:10.0.0.1/95"};
    for (size_t i = 0; i < sizeof(ambiguous) / sizeof(ambiguous[0]); i++) {
        iprange_t range;
        CU_ASSERT_EQUAL(ip_cidr_to_in6(ambiguous[i], &range),
                        IP_CIDR_INVALID_MAPPED_PREFIX);
    }

    const char *valid[] = {"::ffff:10.0.0.1/96",
                           "::ffff:10.0.0.1/97",
                           "::ffff:10.0.0.1/120",
                           "::ffff:10.0.0.1/128"};
    for (size_t i = 0; i < sizeof(valid) / sizeof(valid[0]); i++) {
        iprange_t range;
        CU_ASSERT_EQUAL(ip_cidr_to_in6(valid[i], &range), IP_CIDR_OK);
    }

    iprange_t range;
    CU_ASSERT_EQUAL(ip_cidr_to_in6("::ffff:10.0.0.1/96", &range), IP_CIDR_OK);
    CU_ASSERT_EQUAL(ip_in_range("::ffff:203.0.113.5", &range), 0);
    CU_ASSERT_EQUAL(ip_in_range("2001:db8::1", &range), -1);
    CU_ASSERT_STRING_EQUAL(ip_cidr_strerror(IP_CIDR_INVALID_MAPPED_PREFIX),
                           "IP_CIDR_INVALID_MAPPED_PREFIX");
}

void
test_ip_cidr_canonical_netmask(void) {
    const char *invalid[] = {"::1/+64",
                             "::1/ 64",
                             "::1/64 ",
                             "::1/064",
                             "::1/00",
                             "::1/-1",
                             "::1/",
                             "::1/128a",
                             "::ffff:10.0.0.1/096",
                             "::ffff:10.0.0.1/+120"};
    for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
        iprange_t range;
        CU_ASSERT_EQUAL(ip_cidr_to_in6(invalid[i], &range),
                        IP_CIDR_INVALID_CIDR);
    }

    iprange_t range;
    CU_ASSERT_EQUAL(ip_cidr_to_in6("::1/0", &range),
                    IP_CIDR_INVALID_MAPPED_PREFIX);
    CU_ASSERT_EQUAL(ip_cidr_to_in6("::1/128", &range), IP_CIDR_OK);
}

void
test_ip_cidr_ipv4_syntax(void) {
    iprange_t range;
    CU_ASSERT_EQUAL(ip_cidr_to_in6("192.168.1.1/24", &range), IP_CIDR_OK);
    CU_ASSERT_EQUAL(in6_to_cidr_netmask(&range.netmask), 120);
    CU_ASSERT_EQUAL(ip_in_range("::ffff:192.168.1.42", &range), 0);
    CU_ASSERT_EQUAL(ip_in_range("::ffff:192.168.2.42", &range), -1);

    CU_ASSERT_EQUAL(ip_cidr_to_in6("192.168.1.1/32", &range), IP_CIDR_OK);
    CU_ASSERT_EQUAL(in6_to_cidr_netmask(&range.netmask), 128);
    CU_ASSERT_EQUAL(ip_in_range("::ffff:192.168.1.1", &range), 0);
    CU_ASSERT_EQUAL(ip_in_range("::ffff:192.168.1.2", &range), -1);

    CU_ASSERT_EQUAL(ip_cidr_to_in6("192.168.1.1/0", &range), IP_CIDR_OK);
    CU_ASSERT_EQUAL(in6_to_cidr_netmask(&range.netmask), 96);
    CU_ASSERT_EQUAL(ip_in_range("::ffff:203.0.113.9", &range), 0);

    CU_ASSERT_EQUAL(ip_cidr_to_in6("192.168.1.1/33", &range),
                    IP_CIDR_INVALID_CIDR);
    CU_ASSERT_EQUAL(ip_cidr_to_in6("192.168.1.1/+24", &range),
                    IP_CIDR_INVALID_CIDR);
    CU_ASSERT_EQUAL(ip_cidr_to_in6("192.168.1.1/024", &range),
                    IP_CIDR_INVALID_CIDR);
}

void
test_ip_cidr_rejects_mapped_overlap(void) {
    const char *overlapping[] = {
        "::/64", "::/0", "::/80", "::ff80:0:0/81", "::fffe:0:0/95"};
    for (size_t i = 0; i < sizeof(overlapping) / sizeof(overlapping[0]); i++) {
        iprange_t range;
        CU_ASSERT_EQUAL(ip_cidr_to_in6(overlapping[i], &range),
                        IP_CIDR_INVALID_MAPPED_PREFIX);
    }

    iprange_t range;
    CU_ASSERT_EQUAL(ip_cidr_to_in6("fe80::/64", &range), IP_CIDR_OK);
    CU_ASSERT_EQUAL(ip_in_range("fe80::1234", &range), 0);
    CU_ASSERT_EQUAL(ip_in_range("::ffff:192.168.1.1", &range), -1);

    CU_ASSERT_EQUAL(ip_cidr_to_in6("::1/128", &range), IP_CIDR_OK);
    CU_ASSERT_EQUAL(ip_in_range("::1", &range), 0);
    CU_ASSERT_EQUAL(ip_in_range("::ffff:127.0.0.1", &range), -1);

    CU_ASSERT_EQUAL(ip_cidr_to_in6("2001:db8::1/64", &range), IP_CIDR_OK);
    CU_ASSERT_EQUAL(ip_in_range("2001:db8::42", &range), 0);
    CU_ASSERT_EQUAL(ip_in_range("::ffff:192.168.1.1", &range), -1);

    CU_ASSERT_EQUAL(ip_cidr_to_in6("192.168.1.0/24", &range), IP_CIDR_OK);
    CU_ASSERT_EQUAL(ip_in_range("::ffff:192.168.1.42", &range), 0);
    CU_ASSERT_EQUAL(ip_in_range("::ffff:192.168.2.42", &range), -1);

    CU_ASSERT_EQUAL(ip_cidr_to_in6("::ffff:192.168.1.0/120", &range),
                    IP_CIDR_OK);
    CU_ASSERT_EQUAL(ip_in_range("::ffff:192.168.1.42", &range), 0);
    CU_ASSERT_EQUAL(ip_in_range("fe80::1", &range), -1);
}
