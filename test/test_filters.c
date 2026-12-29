#include <stdlib.h>
#include <string.h>

#include "../src/filters.h"
#include "../src/iprange.h"
#include "test.h"

void
test_filter_add(void) {
    // allocate the first filter
    filter_t *filters_head = NULL;
    filter_t *current = filters_head;

    // loop through the filters and add them to the list
    for (int i = 0; i < 20; i++) {
        // allocate the new filter
        filter_t *new_filter = calloc(1, sizeof(filter_t));
        CU_ASSERT_PTR_NOT_NULL_FATAL(new_filter);
        new_filter->next = NULL;

        // assign values to the filter
        CU_ASSERT_EQUAL(
            ip_cidr_to_in6("::ffff:192.168.1.1/120", &new_filter->iprange), 0);

        new_filter->applies_tcp = 1;
        new_filter->has_ip_range = 1;
        new_filter->has_port_range = 1;
        new_filter->port_min = 502;
        new_filter->port_max = 502;
        new_filter->slave_id = 1;
        new_filter->function_code = 3; // read holding registers
        new_filter->register_address_min = 0;
        new_filter->register_address_max = 1000;

        filter_add(&filters_head, new_filter);
    }

    // check that the filters are added to the list
    current = filters_head;
    for (int i = 0; i < 20; i++) {
        CU_ASSERT_PTR_NOT_NULL(current);
        current = current->next;
    }

    // cleanup
    filter_free(&filters_head);

    CU_ASSERT_PTR_NULL(filters_head);
}

void
test_filter_match(void) {
    filter_t *filter = calloc(1, sizeof(filter_t));
    CU_ASSERT_PTR_NOT_NULL_FATAL(filter);

    CU_ASSERT_EQUAL(ip_cidr_to_in6("::ffff:192.168.1.1/120", &filter->iprange),
                    0);

    filter->applies_tcp = 1;
    filter->has_ip_range = 1;
    filter->has_port_range = 1;
    filter->port_min = 502;
    filter->port_max = 505;
    filter->slave_id = 1;
    filter->function_code = 3; // Read Holding Registers
    filter->register_address_min = 0;
    filter->register_address_max = 10;

    filter_add(&filter, filter);

    request_t request = {.ip_type = IP_TYPE_IPV6,
                         .ip = "::ffff:192.168.1.102",
                         .port = "502",
                         .slave_id = 1,
                         .function = 3,
                         .register_addr = 0,
                         .register_count = 1};

    // loop through all modbus addresses and check if they match the filter
    for (uint16_t i = 0; i <= 10; i++) {
        request.register_addr = i;
        CU_ASSERT_EQUAL(filter_match(filter, &request), 0);
    }

    // now test outside the range
    for (uint16_t i = 11; i <= 20; i++) {
        request.register_addr = i;
        CU_ASSERT_EQUAL(filter_match(filter, &request), -1);
    }

    // reset register address to inside the range
    request.register_addr = 0;

    // test wrong slave id
    request.slave_id = 2;

    for (uint16_t i = 0; i <= 10; i++) {
        request.register_addr = i;
        CU_ASSERT_EQUAL(filter_match(filter, &request), -1);
    }

    // reset slave id
    request.slave_id = 1;

    // test wrong function code
    request.function = 4;

    for (uint16_t i = 0; i <= 10; i++) {
        request.register_addr = i;
        CU_ASSERT_EQUAL(filter_match(filter, &request), -1);
    }

    // reset function code
    request.function = 3;

    // test wrong port
    memset(request.port, 0, sizeof(request.port));
    strcpy(request.port, "5020");

    for (uint16_t i = 0; i <= 10; i++) {
        request.register_addr = i;
        CU_ASSERT_EQUAL(filter_match(filter, &request), -1);
    }

    // cleanup
    free(filter);
}

void
test_filter_match_tcp_port_canonical(void) {
    filter_t *filter = calloc(1, sizeof(filter_t));
    CU_ASSERT_PTR_NOT_NULL_FATAL(filter);

    CU_ASSERT_EQUAL(ip_cidr_to_in6("::ffff:192.168.1.1/128", &filter->iprange),
                    0);
    filter->applies_tcp = 1;
    filter->has_ip_range = 1;
    filter->has_port_range = 1;
    filter->port_min = 502;
    filter->port_max = 505;
    filter->slave_id = 1;
    filter->function_code = 3;
    filter->register_address_min = 0;
    filter->register_address_max = 10;

    request_t request;
    memset(&request, 0, sizeof(request));
    request.format = 0;
    request.ip_type = IP_TYPE_IPV6;
    strncpy(request.ip, "::ffff:192.168.1.1", sizeof(request.ip) - 1);
    request.slave_id = 1;
    request.function = 3;
    request.register_addr = 0;
    request.register_count = 1;

    const char *valid_ports[] = {"502", "503", "505"};
    for (size_t i = 0; i < sizeof(valid_ports) / sizeof(valid_ports[0]); i++) {
        memset(request.port, 0, sizeof(request.port));
        strncpy(request.port, valid_ports[i], sizeof(request.port) - 1);
        CU_ASSERT_EQUAL(filter_match(filter, &request), 0);
    }

    const char *invalid_ports[] = {"",
                                   "0",
                                   "000",
                                   "0502",
                                   "00502",
                                   "+502",
                                   "-502",
                                   " 502",
                                   "502 ",
                                   "50 2",
                                   "502x",
                                   "502.0",
                                   "\t502",
                                   "502\n"};
    for (size_t i = 0; i < sizeof(invalid_ports) / sizeof(invalid_ports[0]);
         i++) {
        memset(request.port, 0, sizeof(request.port));
        strncpy(request.port, invalid_ports[i], sizeof(request.port) - 1);
        CU_ASSERT_EQUAL(filter_match(filter, &request), -1);
    }

    filter_free(&filter);
}

void
test_filter_match_tcp_port_range_edges(void) {
    filter_t *filter = calloc(1, sizeof(filter_t));
    CU_ASSERT_PTR_NOT_NULL_FATAL(filter);

    CU_ASSERT_EQUAL(ip_cidr_to_in6("::ffff:192.168.1.1/128", &filter->iprange),
                    0);
    filter->applies_tcp = 1;
    filter->has_ip_range = 1;
    filter->has_port_range = 1;
    filter->slave_id = 1;
    filter->function_code = 3;
    filter->register_address_min = 0;
    filter->register_address_max = 10;

    request_t request;
    memset(&request, 0, sizeof(request));
    request.format = 0;
    request.ip_type = IP_TYPE_IPV6;
    strncpy(request.ip, "::ffff:192.168.1.1", sizeof(request.ip) - 1);
    request.slave_id = 1;
    request.function = 3;
    request.register_addr = 0;
    request.register_count = 1;

    // Exact low-boundary port.
    filter->port_min = 1;
    filter->port_max = 1;
    strncpy(request.port, "1", sizeof(request.port) - 1);
    CU_ASSERT_EQUAL(filter_match(filter, &request), 0);
    memset(request.port, 0, sizeof(request.port));
    strncpy(request.port, "0", sizeof(request.port) - 1);
    CU_ASSERT_EQUAL(filter_match(filter, &request), -1);
    memset(request.port, 0, sizeof(request.port));
    strncpy(request.port, "2", sizeof(request.port) - 1);
    CU_ASSERT_EQUAL(filter_match(filter, &request), -1);
    memset(request.port, 0, sizeof(request.port));
    strncpy(request.port, "01", sizeof(request.port) - 1);
    CU_ASSERT_EQUAL(filter_match(filter, &request), -1);

    // Inclusive/exclusive edges around an interior range.
    filter->port_min = 502;
    filter->port_max = 505;
    const struct {
        const char *port;
        int expected;
    } range_cases[] = {
        {"501", -1}, {"502", 0}, {"503", 0}, {"505", 0}, {"506", -1}};
    for (size_t i = 0; i < sizeof(range_cases) / sizeof(range_cases[0]); i++) {
        memset(request.port, 0, sizeof(request.port));
        strncpy(request.port, range_cases[i].port, sizeof(request.port) - 1);
        CU_ASSERT_EQUAL(filter_match(filter, &request),
                        range_cases[i].expected);
    }

    // Upper uint16_t boundary.
    filter->port_min = UINT16_MAX;
    filter->port_max = UINT16_MAX;
    memset(request.port, 0, sizeof(request.port));
    strncpy(request.port, "65535", sizeof(request.port) - 1);
    CU_ASSERT_EQUAL(filter_match(filter, &request), 0);
    memset(request.port, 0, sizeof(request.port));
    strncpy(request.port, "65534", sizeof(request.port) - 1);
    CU_ASSERT_EQUAL(filter_match(filter, &request), -1);
    memset(request.port, 0, sizeof(request.port));
    strncpy(request.port, "65536", sizeof(request.port) - 1);
    CU_ASSERT_EQUAL(filter_match(filter, &request), -1);

    // Full valid port span.
    filter->port_min = 1;
    filter->port_max = UINT16_MAX;
    memset(request.port, 0, sizeof(request.port));
    strncpy(request.port, "65535", sizeof(request.port) - 1);
    CU_ASSERT_EQUAL(filter_match(filter, &request), 0);
    memset(request.port, 0, sizeof(request.port));
    strncpy(request.port, "1", sizeof(request.port) - 1);
    CU_ASSERT_EQUAL(filter_match(filter, &request), 0);
    memset(request.port, 0, sizeof(request.port));
    strncpy(request.port, "65536", sizeof(request.port) - 1);
    CU_ASSERT_EQUAL(filter_match(filter, &request), -1);

    filter_free(&filter);
}

void
test_filter_match_without_filters(void) {
    request_t request;
    memset(&request, 0, sizeof(request));

    request.format = 0;
    request.ip_type = IP_TYPE_IPV4;
    strncpy(request.ip, "192.168.1.10", sizeof(request.ip) - 1);
    strncpy(request.port, "502", sizeof(request.port) - 1);
    request.slave_id = 1;
    request.function = 3;
    request.register_addr = 1;
    request.register_count = 1;

    CU_ASSERT_EQUAL(filter_match(NULL, &request), -1);
    CU_ASSERT_EQUAL(filter_match(NULL, NULL), -1);
    CU_ASSERT_EQUAL(filter_match_one(NULL, &request), -1);
    filter_add(NULL, NULL);
    filter_free(NULL);
}

void
test_filter_match_rejects_range_overrun(void) {
    filter_t *filter = calloc(1, sizeof(filter_t));
    CU_ASSERT_PTR_NOT_NULL_FATAL(filter);

    filter->applies_serial = 1;
    strncpy(filter->serial_id, "ttyusb0", sizeof(filter->serial_id) - 1);
    filter->slave_id = 1;
    filter->function_code = 16;
    filter->register_address_min = 10;
    filter->register_address_max = 12;

    request_t request;
    memset(&request, 0, sizeof(request));
    request.format = 1;
    strncpy(request.serial_id, "ttyusb0", sizeof(request.serial_id) - 1);
    request.slave_id = 1;
    request.function = 16;
    request.register_addr = 12;
    request.register_count = 2;

    CU_ASSERT_EQUAL(filter_match(filter, &request), -1);

    request.register_count = 1;
    CU_ASSERT_EQUAL(filter_match(filter, &request), 0);

    request.register_addr = UINT32_MAX;
    request.register_count = 2;
    CU_ASSERT_EQUAL(filter_match(filter, &request), -1);

    filter_free(&filter);
}

void
test_filter_match_serial(void) {
    filter_t *filters_head = NULL;

    filter_t *serial_filter = calloc(1, sizeof(filter_t));
    CU_ASSERT_PTR_NOT_NULL_FATAL(serial_filter);
    serial_filter->applies_serial = 1;
    strncpy(serial_filter->serial_id,
            "ttyusb0",
            sizeof(serial_filter->serial_id) - 1);
    serial_filter->slave_id = 3;
    serial_filter->function_code = 3;
    serial_filter->register_address_min = 0;
    serial_filter->register_address_max = 10;

    filter_add(&filters_head, serial_filter);

    request_t request;
    memset(&request, 0, sizeof(request));
    request.format = 1;
    strncpy(request.serial_id, "ttyusb0", sizeof(request.serial_id) - 1);
    request.slave_id = 3;
    request.function = 3;
    request.register_addr = 5;
    request.register_count = 1;

    CU_ASSERT_EQUAL(filter_match(filters_head, &request), 0);

    strncpy(request.serial_id, "ttyusb1", sizeof(request.serial_id) - 1);
    CU_ASSERT_EQUAL(filter_match(filters_head, &request), -1);

    strncpy(request.serial_id, "ttyusb0", sizeof(request.serial_id) - 1);
    request.register_addr = 20;
    CU_ASSERT_EQUAL(filter_match(filters_head, &request), -1);

    // An empty serial_id is not a wildcard; only "*" matches every gateway.
    request.register_addr = 5;
    serial_filter->serial_id[0] = '\0';
    CU_ASSERT_EQUAL(filter_match(filters_head, &request), -1);
    strcpy(serial_filter->serial_id, "*");
    CU_ASSERT_EQUAL(filter_match(filters_head, &request), 0);
    memset(serial_filter->serial_id, 'x', sizeof(serial_filter->serial_id));
    CU_ASSERT_EQUAL(filter_match(filters_head, &request), -1);

    filter_free(&filters_head);
}

void
test_multiple_filters_match(void) {
    filter_t *filters_head = NULL;
    filter_t *current = filters_head;

    // allocate the new filter
    filter_t *filter1 = calloc(1, sizeof(filter_t));
    CU_ASSERT_PTR_NOT_NULL_FATAL(filter1);
    filter1->next = NULL;

    // assign values to the filter
    CU_ASSERT_EQUAL(ip_cidr_to_in6("::ffff:192.168.1.1/128", &filter1->iprange),
                    0);

    filter1->applies_tcp = 1;
    filter1->has_ip_range = 1;
    filter1->has_port_range = 1;
    filter1->port_min = 502;
    filter1->port_max = 502;
    filter1->slave_id = 1;
    filter1->function_code = 3; // read holding registers
    filter1->register_address_min = 0;
    filter1->register_address_max = 10;

    filter_add(&filters_head, filter1);

    // allocate the new filter
    filter_t *filter2 = calloc(1, sizeof(filter_t));
    CU_ASSERT_PTR_NOT_NULL_FATAL(filter2);
    filter2->next = NULL;

    // assign values to the filter
    CU_ASSERT_EQUAL(ip_cidr_to_in6("::ffff:192.168.1.2/128", &filter2->iprange),
                    0);

    filter2->applies_tcp = 1;
    filter2->has_ip_range = 1;
    filter2->has_port_range = 1;
    filter2->port_min = 502;
    filter2->port_max = 502;
    filter2->slave_id = 1;
    filter2->function_code = 3; // read holding registers
    filter2->register_address_min = 0;
    filter2->register_address_max = 10;

    filter_add(&filters_head, filter2);

    // allocate the new filter
    filter_t *filter3 = calloc(1, sizeof(filter_t));
    CU_ASSERT_PTR_NOT_NULL_FATAL(filter3);
    filter3->next = NULL;

    // assign values to the filter
    CU_ASSERT_EQUAL(
        ip_cidr_to_in6("::ffff:192.168.1.100/128", &filter3->iprange), 0);

    filter3->applies_tcp = 1;
    filter3->has_ip_range = 1;
    filter3->has_port_range = 1;
    filter3->port_min = 502;
    filter3->port_max = 502;
    filter3->slave_id = 1;
    filter3->function_code = 3; // read holding registers
    filter3->register_address_min = 0;
    filter3->register_address_max = 10;

    filter_add(&filters_head, filter3);

    // check that the filters are added to the list
    current = filters_head;

    CU_ASSERT_PTR_NOT_NULL(current); // filter1
    current = current->next;

    CU_ASSERT_PTR_NOT_NULL(current); // filter2
    current = current->next;

    CU_ASSERT_PTR_NOT_NULL(current); // filter3
    current = current->next;

    CU_ASSERT_PTR_NULL(current); // end of list

    // check that the filters match a couple of requests

    // request 1
    request_t request1 = {.ip_type = IP_TYPE_IPV4,
                          .ip = "192.168.1.1",
                          .port = "502",
                          .slave_id = 1,
                          .function = 3,
                          .register_addr = 0,
                          .register_count = 1};

    // request 2
    request_t request2 = {.ip_type = IP_TYPE_IPV4,
                          .ip = "192.168.1.2",
                          .port = "502",
                          .slave_id = 1,
                          .function = 3,
                          .register_addr = 0,
                          .register_count = 1};

    // request 3
    request_t request3 = {.ip_type = IP_TYPE_IPV4,
                          .ip = "192.168.1.100",
                          .port = "502",
                          .slave_id = 1,
                          .function = 3,
                          .register_addr = 0,
                          .register_count = 1};

    // check that the requests match the filters
    CU_ASSERT_EQUAL(filter_match(filters_head, &request1), 0);
    CU_ASSERT_EQUAL(filter_match(filters_head, &request2), 0);
    CU_ASSERT_EQUAL(filter_match(filters_head, &request3), 0);

    // cleanup
    filter_free(&filters_head);
}

void
test_filter_match_ipv4_mapped_strict(void) {
    filter_t *filter = calloc(1, sizeof(filter_t));
    CU_ASSERT_PTR_NOT_NULL_FATAL(filter);

    CU_ASSERT_EQUAL(ip_cidr_to_in6("::ffff:192.168.1.0/120", &filter->iprange),
                    0);
    filter->applies_tcp = 1;
    filter->has_ip_range = 1;
    filter->has_port_range = 1;
    filter->port_min = 502;
    filter->port_max = 502;
    filter->slave_id = 1;
    filter->function_code = 3;
    filter->register_address_min = 0;
    filter->register_address_max = 10;

    request_t request;
    memset(&request, 0, sizeof(request));
    request.format = 0;
    request.ip_type = IP_TYPE_IPV4;
    strncpy(request.ip, "192.168.1.42", sizeof(request.ip) - 1);
    strncpy(request.port, "502", sizeof(request.port) - 1);
    request.slave_id = 1;
    request.function = 3;
    request.register_addr = 1;
    request.register_count = 1;
    CU_ASSERT_EQUAL(filter_match(filter, &request), 0);

    memset(request.ip, 0, sizeof(request.ip));
    strncpy(request.ip, "192.168.2.42", sizeof(request.ip) - 1);
    CU_ASSERT_EQUAL(filter_match(filter, &request), -1);

    memset(request.ip, 0, sizeof(request.ip));
    request.ip_type = IP_TYPE_IPV6;
    strncpy(request.ip, "::ffff:192.168.1.42", sizeof(request.ip) - 1);
    CU_ASSERT_EQUAL(filter_match(filter, &request), 0);

    memset(request.ip, 0, sizeof(request.ip));
    strncpy(request.ip, "2001:db8::1", sizeof(request.ip) - 1);
    CU_ASSERT_EQUAL(filter_match(filter, &request), -1);

    CU_ASSERT_EQUAL(ip_cidr_to_in6("::ffff:0.0.0.0/96", &filter->iprange), 0);
    memset(request.ip, 0, sizeof(request.ip));
    request.ip_type = IP_TYPE_IPV4;
    strncpy(request.ip, "203.0.113.9", sizeof(request.ip) - 1);
    CU_ASSERT_EQUAL(filter_match(filter, &request), 0);

    // Non-NUL-terminated programmatic request fields must fail closed.
    request_t bad_ip = request;
    memset(bad_ip.ip, '1', sizeof(bad_ip.ip));
    CU_ASSERT_EQUAL(filter_match(filter, &bad_ip), -1);
    request_t bad_port = request;
    memset(bad_port.port, '5', sizeof(bad_port.port));
    CU_ASSERT_EQUAL(filter_match(filter, &bad_port), -1);

    memset(request.ip, 0, sizeof(request.ip));
    request.ip_type = IP_TYPE_IPV6;
    strncpy(request.ip, "2001:db8::1", sizeof(request.ip) - 1);
    CU_ASSERT_EQUAL(filter_match(filter, &request), -1);

    filter_free(&filter);
}

void
test_filter_match_tcp_requires_port_range(void) {
    filter_t *filter = calloc(1, sizeof(filter_t));
    CU_ASSERT_PTR_NOT_NULL_FATAL(filter);

    CU_ASSERT_EQUAL(ip_cidr_to_in6("::ffff:192.168.1.0/120", &filter->iprange),
                    0);
    filter->applies_tcp = 1;
    filter->has_ip_range = 1;
    filter->has_port_range = 0;
    filter->slave_id = 1;
    filter->function_code = 3;
    filter->register_address_min = 0;
    filter->register_address_max = 10;

    request_t request;
    memset(&request, 0, sizeof(request));
    request.format = 0;
    request.ip_type = IP_TYPE_IPV4;
    strncpy(request.ip, "192.168.1.42", sizeof(request.ip) - 1);
    strncpy(request.port, "502", sizeof(request.port) - 1);
    request.slave_id = 1;
    request.function = 3;
    request.register_addr = 1;
    request.register_count = 1;
    CU_ASSERT_EQUAL(filter_match(filter, &request), -1);
    CU_ASSERT_EQUAL(filter_match_one(filter, &request), -1);

    filter->has_port_range = 1;
    filter->port_min = 502;
    filter->port_max = 502;
    CU_ASSERT_EQUAL(filter_match(filter, &request), 0);
    filter_free(&filter);

    filter = calloc(1, sizeof(filter_t));
    CU_ASSERT_PTR_NOT_NULL_FATAL(filter);
    filter->applies_tcp = 1;
    filter->has_hostname = 1;
    filter->has_port_range = 0;
    strncpy(filter->hostname, "example.com", sizeof(filter->hostname) - 1);
    filter->pinned_address_count = 1;
    strncpy(filter->pinned_addresses[0],
            "192.0.2.10",
            sizeof(filter->pinned_addresses[0]) - 1);
    filter->pinned_address_types[0] = IP_TYPE_IPV4;
    filter->slave_id = 1;
    filter->function_code = 3;
    filter->register_address_min = 0;
    filter->register_address_max = 10;

    memset(&request, 0, sizeof(request));
    request.format = 0;
    request.ip_type = IP_TYPE_HOSTNAME;
    strncpy(request.ip, "example.com", sizeof(request.ip) - 1);
    strncpy(request.port, "502", sizeof(request.port) - 1);
    request.slave_id = 1;
    request.function = 3;
    request.register_addr = 1;
    request.register_count = 1;
    CU_ASSERT_EQUAL(filter_match(filter, &request), -1);

    filter->has_port_range = 1;
    filter->port_min = 502;
    filter->port_max = 502;
    CU_ASSERT_EQUAL(filter_match(filter, &request), 0);
    CU_ASSERT_STRING_EQUAL(request.resolved_ip, "192.0.2.10");
    CU_ASSERT_EQUAL(request.resolved_ip_type, IP_TYPE_IPV4);
    filter_free(&filter);
}

void
test_filter_match_tcp_fail_closed_without_selector(void) {
    filter_t *filter = calloc(1, sizeof(filter_t));
    CU_ASSERT_PTR_NOT_NULL_FATAL(filter);

    filter->applies_tcp = 1;
    filter->has_ip_range = 0;
    filter->has_hostname = 0;
    filter->has_port_range = 1;
    filter->port_min = 502;
    filter->port_max = 502;
    filter->slave_id = 1;
    filter->function_code = 3;
    filter->register_address_min = 0;
    filter->register_address_max = 10;

    request_t request;
    memset(&request, 0, sizeof(request));
    request.format = 0;
    request.ip_type = IP_TYPE_IPV4;
    strncpy(request.ip, "192.168.1.42", sizeof(request.ip) - 1);
    strncpy(request.port, "502", sizeof(request.port) - 1);
    request.slave_id = 1;
    request.function = 3;
    request.register_addr = 1;
    request.register_count = 1;

    CU_ASSERT_EQUAL(filter_match(filter, &request), -1);
    CU_ASSERT_EQUAL(filter_match_one(filter, &request), -1);

    memset(request.ip, 0, sizeof(request.ip));
    request.ip_type = IP_TYPE_IPV6;
    strncpy(request.ip, "::1", sizeof(request.ip) - 1);
    CU_ASSERT_EQUAL(filter_match(filter, &request), -1);

    memset(request.ip, 0, sizeof(request.ip));
    request.ip_type = IP_TYPE_HOSTNAME;
    strncpy(request.ip, "example.com", sizeof(request.ip) - 1);
    CU_ASSERT_EQUAL(filter_match(filter, &request), -1);

    filter->has_port_range = 0;
    memset(request.ip, 0, sizeof(request.ip));
    request.ip_type = IP_TYPE_IPV4;
    strncpy(request.ip, "192.168.1.42", sizeof(request.ip) - 1);
    CU_ASSERT_EQUAL(filter_match(filter, &request), -1);

    filter_free(&filter);
}

void
test_filter_match_hostname_pinned_selection(void) {
    filter_t *filter = calloc(1, sizeof(filter_t));
    CU_ASSERT_PTR_NOT_NULL_FATAL(filter);

    filter->applies_tcp = 1;
    filter->has_hostname = 1;
    strncpy(
        filter->hostname, "Device.Example.Test", sizeof(filter->hostname) - 1);
    filter->has_port_range = 1;
    filter->port_min = 502;
    filter->port_max = 502;
    filter->slave_id = 1;
    filter->function_code = 3;
    filter->register_address_min = 0;
    filter->register_address_max = 10;
    filter->pinned_address_count = 2;
    strncpy(filter->pinned_addresses[0],
            "2001:0db8:0000:0000:0000:0000:0000:0020",
            sizeof(filter->pinned_addresses[0]) - 1);
    filter->pinned_address_types[0] = IP_TYPE_IPV6;
    strncpy(filter->pinned_addresses[1],
            "192.0.2.20",
            sizeof(filter->pinned_addresses[1]) - 1);
    filter->pinned_address_types[1] = IP_TYPE_IPV4;

    request_t request;
    memset(&request, 0, sizeof(request));
    request.format = 0;
    request.ip_type = IP_TYPE_HOSTNAME;
    strncpy(request.ip, "device.example.test", sizeof(request.ip) - 1);
    strncpy(request.port, "502", sizeof(request.port) - 1);
    request.slave_id = 1;
    request.function = 3;
    request.register_addr = 1;
    request.register_count = 1;

    CU_ASSERT_EQUAL(filter_match(filter, &request), 0);
    CU_ASSERT_STRING_EQUAL(request.resolved_ip, "2001:db8::20");
    CU_ASSERT_EQUAL(request.resolved_ip_type, IP_TYPE_IPV6);
    CU_ASSERT_STRING_EQUAL(request.ip, "device.example.test");

    // Repeated matching picks the same first pinned entry and keeps the
    // original hostname visible to automation/logging.
    CU_ASSERT_EQUAL(filter_match(filter, &request), 0);
    CU_ASSERT_STRING_EQUAL(request.resolved_ip, "2001:db8::20");
    CU_ASSERT_STRING_EQUAL(request.ip, "device.example.test");

    // With an IPv4 entry first, IPv4 is selected and canonicalized.
    strncpy(filter->pinned_addresses[0],
            "192.0.2.20",
            sizeof(filter->pinned_addresses[0]) - 1);
    filter->pinned_address_types[0] = IP_TYPE_IPV4;
    CU_ASSERT_EQUAL(filter_match(filter, &request), 0);
    CU_ASSERT_STRING_EQUAL(request.resolved_ip, "192.0.2.20");
    CU_ASSERT_EQUAL(request.resolved_ip_type, IP_TYPE_IPV4);

    // A hostname mismatch fails closed and clears stale resolved target state.
    strncpy(request.ip, "other.example.test", sizeof(request.ip) - 1);
    CU_ASSERT_EQUAL(filter_match(filter, &request), -1);
    CU_ASSERT_EQUAL(request.resolved_ip[0], '\0');

    filter_free(&filter);
}

void
test_filter_match_hostname_requires_pinned_address(void) {
    filter_t *filter = calloc(1, sizeof(filter_t));
    CU_ASSERT_PTR_NOT_NULL_FATAL(filter);

    filter->applies_tcp = 1;
    filter->has_hostname = 1;
    strncpy(
        filter->hostname, "device.example.test", sizeof(filter->hostname) - 1);
    filter->has_port_range = 1;
    filter->port_min = 502;
    filter->port_max = 502;
    filter->slave_id = 1;
    filter->function_code = 3;
    filter->register_address_min = 0;
    filter->register_address_max = 10;

    request_t request;
    memset(&request, 0, sizeof(request));
    request.format = 0;
    request.ip_type = IP_TYPE_HOSTNAME;
    strncpy(request.ip, "device.example.test", sizeof(request.ip) - 1);
    strncpy(
        request.resolved_ip, "203.0.113.9", sizeof(request.resolved_ip) - 1);
    request.resolved_ip_type = IP_TYPE_IPV4;
    strncpy(request.port, "502", sizeof(request.port) - 1);
    request.slave_id = 1;
    request.function = 3;
    request.register_addr = 1;
    request.register_count = 1;

    CU_ASSERT_EQUAL(filter_match(filter, &request), -1);
    CU_ASSERT_EQUAL(request.resolved_ip[0], '\0');

    filter->pinned_address_count = 1;
    strncpy(filter->pinned_addresses[0],
            "not-an-ip",
            sizeof(filter->pinned_addresses[0]) - 1);
    filter->pinned_address_types[0] = IP_TYPE_IPV4;
    CU_ASSERT_EQUAL(filter_match(filter, &request), -1);

    strncpy(filter->pinned_addresses[0],
            "192.0.2.20",
            sizeof(filter->pinned_addresses[0]) - 1);
    filter->pinned_address_types[0] = IP_TYPE_HOSTNAME;
    CU_ASSERT_EQUAL(filter_match(filter, &request), -1);

    filter->pinned_address_types[0] = IP_TYPE_IPV4;
    CU_ASSERT_EQUAL(filter_match(filter, &request), 0);
    CU_ASSERT_STRING_EQUAL(request.resolved_ip, "192.0.2.20");

    filter->pinned_address_count = FILTER_MAX_PINNED_ADDRESSES + 1;
    CU_ASSERT_EQUAL(filter_match(filter, &request), -1);
    CU_ASSERT_EQUAL(request.resolved_ip[0], '\0');

    filter_free(&filter);
}

void
test_filter_match_clears_resolved_ip_unconditionally(void) {
    filter_t *serial_filter = filter_new();
    CU_ASSERT_PTR_NOT_NULL_FATAL(serial_filter);
    serial_filter->applies_serial = 1;
    strncpy(serial_filter->serial_id,
            "ttyusb0",
            sizeof(serial_filter->serial_id) - 1);
    serial_filter->slave_id = 3;
    serial_filter->function_code = 3;
    serial_filter->register_address_min = 0;
    serial_filter->register_address_max = 10;

    request_t request;
    memset(&request, 0, sizeof(request));
    request.format = 1;
    strncpy(request.serial_id, "ttyusb0", sizeof(request.serial_id) - 1);
    request.slave_id = 3;
    request.function = 3;
    request.register_addr = 5;
    request.register_count = 1;
    strncpy(
        request.resolved_ip, "203.0.113.9", sizeof(request.resolved_ip) - 1);
    request.resolved_ip_type = IP_TYPE_IPV4;

    CU_ASSERT_EQUAL(filter_match(serial_filter, &request), 0);
    CU_ASSERT_EQUAL(request.resolved_ip[0], '\0');
    CU_ASSERT_EQUAL(request.resolved_ip_type, 0);

    strncpy(
        request.resolved_ip, "203.0.113.9", sizeof(request.resolved_ip) - 1);
    request.resolved_ip_type = IP_TYPE_IPV4;
    strncpy(request.serial_id, "ttyusb1", sizeof(request.serial_id) - 1);
    CU_ASSERT_EQUAL(filter_match(serial_filter, &request), -1);
    CU_ASSERT_EQUAL(request.resolved_ip[0], '\0');
    CU_ASSERT_EQUAL(request.resolved_ip_type, 0);

    strncpy(request.serial_id, "ttyusb0", sizeof(request.serial_id) - 1);
    strncpy(
        request.resolved_ip, "203.0.113.9", sizeof(request.resolved_ip) - 1);
    request.resolved_ip_type = IP_TYPE_IPV6;
    request.format = 2;
    CU_ASSERT_EQUAL(filter_match(serial_filter, &request), -1);
    CU_ASSERT_EQUAL(request.resolved_ip[0], '\0');
    CU_ASSERT_EQUAL(request.resolved_ip_type, 0);

    strncpy(
        request.resolved_ip, "203.0.113.9", sizeof(request.resolved_ip) - 1);
    request.resolved_ip_type = IP_TYPE_IPV4;
    CU_ASSERT_EQUAL(filter_match(NULL, &request), -1);
    CU_ASSERT_EQUAL(request.resolved_ip[0], '\0');
    CU_ASSERT_EQUAL(request.resolved_ip_type, 0);

    strncpy(
        request.resolved_ip, "203.0.113.9", sizeof(request.resolved_ip) - 1);
    request.resolved_ip_type = IP_TYPE_IPV4;
    CU_ASSERT_EQUAL(filter_match_one(NULL, &request), -1);
    CU_ASSERT_EQUAL(request.resolved_ip[0], '\0');
    CU_ASSERT_EQUAL(request.resolved_ip_type, 0);

    filter_t *tcp_filter = filter_new();
    CU_ASSERT_PTR_NOT_NULL_FATAL(tcp_filter);
    CU_ASSERT_EQUAL(
        ip_cidr_to_in6("::ffff:192.168.1.0/120", &tcp_filter->iprange), 0);
    tcp_filter->applies_tcp = 1;
    tcp_filter->has_ip_range = 1;
    tcp_filter->has_port_range = 1;
    tcp_filter->port_min = 502;
    tcp_filter->port_max = 502;
    tcp_filter->slave_id = 1;
    tcp_filter->function_code = 3;
    tcp_filter->register_address_min = 0;
    tcp_filter->register_address_max = 10;

    memset(&request, 0, sizeof(request));
    request.format = 0;
    request.ip_type = IP_TYPE_IPV4;
    strncpy(request.ip, "192.168.1.42", sizeof(request.ip) - 1);
    strncpy(request.port, "502", sizeof(request.port) - 1);
    request.slave_id = 1;
    request.function = 3;
    request.register_addr = 1;
    request.register_count = 1;
    strncpy(
        request.resolved_ip, "203.0.113.9", sizeof(request.resolved_ip) - 1);
    request.resolved_ip_type = IP_TYPE_IPV4;
    CU_ASSERT_EQUAL(filter_match_one(tcp_filter, &request), 0);
    CU_ASSERT_EQUAL(request.resolved_ip[0], '\0');
    CU_ASSERT_EQUAL(request.resolved_ip_type, 0);

    filter_free(&tcp_filter);
    filter_free(&serial_filter);
}
