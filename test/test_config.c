#include <errno.h>
#include <stdlib.h>
#include <string.h>

#include "../src/config_parser.h"
#include "../src/filters.h"
#include "test.h"

// struct to handle expected port and register values
typedef struct {
    range_u32_t port;
    range_u32_t register_addr;
} expected_port_reg_t;

const char file_content[] = "config rule\n"
                            "    option ip '::ffff:192.168.1.1/120'\n"
                            "    option port '502, 5020-5025'\n"
                            "    option slave_id '1'\n"
                            "    option function '3'\n"
                            "    option register_address '1-100'\n\n"
                            "config rule\n"
                            "    option ip '::ffff:192.168.2.1/120'\n"
                            "    option port '502, 5020-5025'\n"
                            "    option slave_id '1'\n"
                            "    option function '3'\n"
                            "    option register_address '1-100'\n\n"
                            "config rule\n"
                            "    option ip '::ffff:172.16.0.1/120'\n"
                            "    option port '5020'\n"
                            "    option slave_id '1'\n"
                            "    option function '3'\n"
                            "    option register_address '100-200'\n";

// file with single working rule
const char file_content_single[] =
    "config rule\n"
    "    option ip '::ffff:192.168.100.1/120'\n"
    "\t\t\r\voption port '502, 5020-5025'\n"
    "    option slave_id\t\t\t\t    '1'\n"
    "    option function '4'\n"
    "    option register_address '1-100,    50-200'\n";

// config file content with too many port, ranges > 8
const char file_content_too_many_port_ranges[] =
    "config rule\n"
    "    option ip '::ffff:192.168.1.1/120'\n"
    "    option port '502, 5020-5025, 5026-5030, 5031-5035, 5036-5040, "
    "5041-5045, 5046-5050, 5051-5055, 5056-5060'\n"
    "    option slave_id '1'\n"
    "    option function '3'\n"
    "    option register_address '1-100'\n\n";

const char file_content_serial_gateway[] = "config serial_gateway\n"
                                           "    option id 'ttyusb0'\n"
                                           "    option device '/dev/ttyUSB0'\n"
                                           "    option baudrate '115200'\n"
                                           "    option parity 'even'\n"
                                           "    option data_bits '8'\n"
                                           "    option stop_bits '1'\n"
                                           "    option slave_id '3'\n";

const char file_content_serial_rule[] = "config serial_gateway\n"
                                        "    option id 'ttyusb0'\n"
                                        "    option device '/dev/ttyUSB0'\n"
                                        "config rule\n"
                                        "    option serial_id 'ttyusb0'\n"
                                        "    option slave_id '3'\n"
                                        "    option function '3'\n"
                                        "    option register_address '1-10'\n";

const char file_content_automation[] =
    "config automation\n"
    "    option script '/etc/openmmg/automation.lua'\n";

static void
config_free_lists(config_t *config) {
    filter_free(&config->head);
    serial_gateway_free(&config->serial_head);
}

static int
parse_config_bytes(const char *data, size_t length, config_t *config) {
    FILE *file = tmpfile();
    if (file == NULL) {
        return CONFIG_PARSER_ERROR;
    }
    if (length > 0 && fwrite(data, 1, length, file) != length) {
        fclose(file);
        return CONFIG_PARSER_ERROR;
    }
    rewind(file);
    int error = config_parse_file(file, config);
    fclose(file);
    return error;
}

static int
parse_config_text(const char *text, config_t *config) {
    return parse_config_bytes(text, strlen(text), config);
}

static void
init_minimal_valid_config(config_t *config) {
    memset(config, 0, sizeof(*config));
    strncpy(config->host, "127.0.0.1", sizeof(config->host) - 1);
    config->port = 1883;
    config->clean_session = 1;
    config->reconnect_delay = 5;
    config->max_inflight_requests = 20;
    strncpy(config->client_id, "test-client", sizeof(config->client_id) - 1);
    strncpy(
        config->request_topic, "request", sizeof(config->request_topic) - 1);
    strncpy(
        config->response_topic, "response", sizeof(config->response_topic) - 1);
}

static int
parse_serial_gateway_option(const char *option_name, const char *option_value) {
    char text[512];
    int written = snprintf(text,
                           sizeof(text),
                           "config serial_gateway\n"
                           "    option id 'ttyusb0'\n"
                           "    option device '/dev/ttyUSB0'\n"
                           "    option %s '%s'\n",
                           option_name,
                           option_value);
    if (written < 0 || (size_t)written >= sizeof(text)) {
        return CONFIG_PARSER_ERROR;
    }

    config_t config;
    memset(&config, 0, sizeof(config));
    int error = parse_config_text(text, &config);
    config_free_lists(&config);
    return error;
}

void
test_config_parse_file(void) {
    // create a temporary file
    FILE *file = tmpfile();
    CU_ASSERT_PTR_NOT_NULL_FATAL(file);

    // write some lines to the file
    fprintf(file, "%s", file_content);

    // rewind the file
    rewind(file);

    config_t config;
    memset(&config, 0, sizeof(config));

    CU_ASSERT_EQUAL(config_parse_file(file, &config), 0);
    CU_ASSERT_PTR_NOT_NULL(config.head);

    config_free_lists(&config);

    // remove the file
    fclose(file); // not needed, but good practice
}

void
test_config_parse_single_rule(void) {
    // create a temporary file
    FILE *file = tmpfile();
    CU_ASSERT_PTR_NOT_NULL_FATAL(file);

    // filter head to store the rules
    // write some lines to the file
    fprintf(file, "%s", file_content_single);

    // rewind the file
    rewind(file);

    config_t config;
    memset(&config, 0, sizeof(config));

    CU_ASSERT_EQUAL(config_parse_file(file, &config), 0);

    // check the config
    CU_ASSERT_PTR_NOT_NULL(config.head);

    iprange_t expected_cidr = {// ::ffff:192.168.100.1
                               .ipaddr = {.s6_addr = {0x00,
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
                                                      0x64,
                                                      0x01}},
                               .netmask = {.s6_addr = {0xff,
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
                                                       0x00}}};

    // expected port and register address results
    expected_port_reg_t exp_port_reg[] = {{
                                              {1, 502, 502},
                                              {1, 1, 100},
                                          },
                                          {
                                              {1, 502, 502},
                                              {1, 50, 200},
                                          },
                                          {
                                              {1, 5020, 5025},
                                              {1, 1, 100},
                                          },
                                          {
                                              {1, 5020, 5025},
                                              {1, 50, 200},
                                          }};

    // loop all the rules
    filter_t *current = config.head;
    int i = 0;
    while (current != NULL) {
        CU_ASSERT_EQUAL(memcmp(&current->iprange.ipaddr,
                               &expected_cidr.ipaddr,
                               sizeof(expected_cidr.ipaddr)),
                        0);
        CU_ASSERT_EQUAL(memcmp(&current->iprange.netmask,
                               &expected_cidr.netmask,
                               sizeof(expected_cidr.netmask)),
                        0);

        // check slave id
        CU_ASSERT_EQUAL(current->slave_id, 1);

        // check function code
        CU_ASSERT_EQUAL(current->function_code, 4);

        CU_ASSERT_EQUAL(current->applies_tcp, 1);
        CU_ASSERT_EQUAL(current->has_ip_range, 1);
        CU_ASSERT_EQUAL(current->has_port_range, 1);
        CU_ASSERT_EQUAL(current->applies_serial, 0);

        // compare current and expected
        CU_ASSERT_EQUAL(current->port_min, exp_port_reg[i].port.min);
        CU_ASSERT_EQUAL(current->port_max, exp_port_reg[i].port.max);
        CU_ASSERT_EQUAL(current->register_address_min,
                        exp_port_reg[i].register_addr.min);
        CU_ASSERT_EQUAL(current->register_address_max,
                        exp_port_reg[i].register_addr.max);

        current = current->next;
        i++;
    }

    // free the filter list
    config_free_lists(&config);

    // remove the file
    fclose(file); // not needed, but good practice
}

void
test_validate_config_without_rules(void) {
    config_t config;
    memset(&config, 0, sizeof(config));

    strncpy(config.host, "127.0.0.1", sizeof(config.host) - 1);
    config.port = 1883;
    config.qos = 0;
    config.clean_session = 1;
    config.max_inflight_requests = 20;
    strncpy(config.client_id, "test-client", sizeof(config.client_id) - 1);
    strncpy(config.request_topic, "request", sizeof(config.request_topic) - 1);
    strncpy(
        config.response_topic, "response", sizeof(config.response_topic) - 1);

    CU_ASSERT_EQUAL(validate_config(&config), 0);

    strncpy(
        config.response_topic, "request", sizeof(config.response_topic) - 1);
    CU_ASSERT_EQUAL(validate_config(&config), -11);

    strncpy(
        config.request_topic, "commands/#", sizeof(config.request_topic) - 1);
    strncpy(
        config.response_topic, "responses", sizeof(config.response_topic) - 1);
    CU_ASSERT_EQUAL(validate_config(&config), 0);

    strncpy(config.response_topic,
            "commands/results",
            sizeof(config.response_topic) - 1);
    CU_ASSERT_EQUAL(validate_config(&config), -11);

    strncpy(config.request_topic,
            "commands/#/invalid",
            sizeof(config.request_topic) - 1);
    CU_ASSERT_EQUAL(validate_config(&config), -8);

    strncpy(
        config.request_topic, "commands/+", sizeof(config.request_topic) - 1);
    strncpy(config.response_topic,
            "commands/result",
            sizeof(config.response_topic) - 1);
    CU_ASSERT_EQUAL(validate_config(&config), -11);

    strncpy(config.response_topic,
            "commands/result/detail",
            sizeof(config.response_topic) - 1);
    CU_ASSERT_EQUAL(validate_config(&config), 0);

    strncpy(config.request_topic, "#", sizeof(config.request_topic) - 1);
    strncpy(config.response_topic,
            "$SYS/openmmg",
            sizeof(config.response_topic) - 1);
    CU_ASSERT_EQUAL(validate_config(&config), 0);

    strncpy(config.request_topic, "$SYS/#", sizeof(config.request_topic) - 1);
    CU_ASSERT_EQUAL(validate_config(&config), -11);

    strncpy(config.request_topic,
            "$share/workers/commands/#",
            sizeof(config.request_topic) - 1);
    strncpy(config.response_topic,
            "commands/result",
            sizeof(config.response_topic) - 1);
    CU_ASSERT_EQUAL(validate_config(&config), -11);

    strncpy(config.request_topic,
            "$share/+/commands",
            sizeof(config.request_topic) - 1);
    CU_ASSERT_EQUAL(validate_config(&config), -8);

    strncpy(config.request_topic, "commands", sizeof(config.request_topic) - 1);
    strncpy(config.response_topic,
            "responses/+",
            sizeof(config.response_topic) - 1);
    CU_ASSERT_EQUAL(validate_config(&config), -9);

    const char invalid_utf8[] = {'b', 'a', 'd', '/', (char)0xc0, (char)0xaf, 0};
    memcpy(config.request_topic, invalid_utf8, sizeof(invalid_utf8));
    strncpy(
        config.response_topic, "response", sizeof(config.response_topic) - 1);
    CU_ASSERT_EQUAL(validate_config(&config), -8);

    const char valid_utf8[] = {'s',
                               'e',
                               'n',
                               's',
                               'o',
                               'r',
                               's',
                               '/',
                               (char)0xe2,
                               (char)0x82,
                               (char)0xac,
                               0};
    memcpy(config.request_topic, valid_utf8, sizeof(valid_utf8));
    CU_ASSERT_EQUAL(validate_config(&config), 0);

    const char control_utf8[] = {
        'r', 'e', 's', 'p', '/', (char)0xc2, (char)0x80, 0};
    memcpy(config.response_topic, control_utf8, sizeof(control_utf8));
    CU_ASSERT_EQUAL(validate_config(&config), -9);
}

void
test_validate_config_tls_options(void) {
    config_t config;
    memset(&config, 0, sizeof(config));

    strncpy(config.host, "127.0.0.1", sizeof(config.host) - 1);
    config.port = 1883;
    config.clean_session = 1;
    config.max_inflight_requests = 20;
    strncpy(config.client_id, "test-client", sizeof(config.client_id) - 1);
    strncpy(config.request_topic, "request", sizeof(config.request_topic) - 1);
    strncpy(
        config.response_topic, "response", sizeof(config.response_topic) - 1);

    strncpy(config.ca_cert_path, "ca.crt", sizeof(config.ca_cert_path) - 1);
    CU_ASSERT_EQUAL(validate_config(&config), 0);

    memset(config.ca_cert_path, 0, sizeof(config.ca_cert_path));
    strncpy(config.cert_path, "client.crt", sizeof(config.cert_path) - 1);
    CU_ASSERT_EQUAL(validate_config(&config), -7);

    strncpy(config.ca_cert_path, "ca.crt", sizeof(config.ca_cert_path) - 1);
    CU_ASSERT_EQUAL(validate_config(&config), -7);

    strncpy(config.key_path, "client.key", sizeof(config.key_path) - 1);
    CU_ASSERT_EQUAL(validate_config(&config), 0);

    strncpy(config.password, "secret", sizeof(config.password) - 1);
    CU_ASSERT_EQUAL(validate_config(&config), -10);
    strncpy(config.username, "gateway", sizeof(config.username) - 1);
    CU_ASSERT_EQUAL(validate_config(&config), 0);
}

void
test_config_rejects_legacy_tls(void) {
    FILE *file = tmpfile();
    CU_ASSERT_PTR_NOT_NULL_FATAL(file);

    fprintf(file,
            "config mqtt\n"
            "\toption tls_version 'tlsv1.1'\n");
    rewind(file);

    config_t config;
    memset(&config, 0, sizeof(config));
    CU_ASSERT_EQUAL(config_parse_file(file, &config),
                    CONFIG_PARSER_ERROR_INVALID_TLS_VERSION);
    fclose(file);
}

void
test_config_parses_request_limit(void) {
    FILE *file = tmpfile();
    CU_ASSERT_PTR_NOT_NULL_FATAL(file);

    fprintf(file,
            "config mqtt\n"
            "\toption max_inflight_requests '7'\n"
            "\toption reconnect_delay '3'\n");
    rewind(file);

    config_t config;
    memset(&config, 0, sizeof(config));
    CU_ASSERT_EQUAL(config_parse_file(file, &config), 0);
    CU_ASSERT_EQUAL(config.max_inflight_requests, 7);
    CU_ASSERT_EQUAL(config.reconnect_delay, 3);
    fclose(file);
}

void
test_config_max_inflight_requests_bounds(void) {
    const char *good_values[] = {"1", "7", "20", "256"};
    for (size_t i = 0; i < sizeof(good_values) / sizeof(good_values[0]); i++) {
        char text[128];
        int written = snprintf(text,
                               sizeof(text),
                               "config mqtt\n"
                               "\toption max_inflight_requests '%s'\n",
                               good_values[i]);
        CU_ASSERT_TRUE(written > 0 && (size_t)written < sizeof(text));

        config_t config;
        memset(&config, 0, sizeof(config));
        CU_ASSERT_EQUAL(parse_config_text(text, &config), 0);
        CU_ASSERT_EQUAL(config.max_inflight_requests,
                        (uint16_t)strtoul(good_values[i], NULL, 10));
        config_free_lists(&config);
    }

    config_t config;
    memset(&config, 0, sizeof(config));
    config.max_inflight_requests = 20;
    CU_ASSERT_EQUAL(
        parse_config_text("config mqtt\n\toption port '1883'\n", &config), 0);
    CU_ASSERT_EQUAL(config.max_inflight_requests, 20);
    config_free_lists(&config);

    const char *bad_values[] = {"0",
                                "257",
                                "65535",
                                "65536",
                                "07",
                                "+7",
                                "7x",
                                "",
                                " 7",
                                "256oops",
                                "00256"};
    for (size_t i = 0; i < sizeof(bad_values) / sizeof(bad_values[0]); i++) {
        char text[128];
        int written = snprintf(text,
                               sizeof(text),
                               "config mqtt\n"
                               "\toption max_inflight_requests '%s'\n",
                               bad_values[i]);
        CU_ASSERT_TRUE(written > 0 && (size_t)written < sizeof(text));

        memset(&config, 0, sizeof(config));
        config.max_inflight_requests = 20;
        CU_ASSERT_EQUAL(parse_config_text(text, &config), CONFIG_PARSER_ERROR);
        CU_ASSERT_EQUAL(config.max_inflight_requests, 20);
        config_free_lists(&config);
    }
}

void
test_config_rule_count_bound(void) {
    const char rule_text[] = "config rule\n"
                             "    option serial_id '*'\n"
                             "    option slave_id '1'\n"
                             "    option function '3'\n"
                             "    option register_address '1'\n";

    FILE *file = tmpfile();
    CU_ASSERT_PTR_NOT_NULL_FATAL(file);
    for (size_t i = 0; i < CONFIG_MAX_RULES; i++) {
        fprintf(file, "%s", rule_text);
    }
    rewind(file);

    config_t config;
    memset(&config, 0, sizeof(config));
    CU_ASSERT_EQUAL(config_parse_file(file, &config), CONFIG_PARSER_OK);
    size_t filter_count = 0;
    for (filter_t *current = config.head; current != NULL;
         current = current->next) {
        filter_count++;
    }
    CU_ASSERT_EQUAL(filter_count, CONFIG_MAX_RULES);
    config_free_lists(&config);
    fclose(file);

    file = tmpfile();
    CU_ASSERT_PTR_NOT_NULL_FATAL(file);
    for (size_t i = 0; i <= CONFIG_MAX_RULES; i++) {
        fprintf(file, "%s", rule_text);
    }
    rewind(file);

    memset(&config, 0, sizeof(config));
    CU_ASSERT_EQUAL(config_parse_file(file, &config), CONFIG_PARSER_ERROR);
    filter_count = 0;
    for (filter_t *current = config.head; current != NULL;
         current = current->next) {
        filter_count++;
    }
    CU_ASSERT_EQUAL(filter_count, CONFIG_MAX_RULES);
    config_free_lists(&config);
    fclose(file);
}

void
test_config_serial_gateway_count_bound(void) {
    FILE *file = tmpfile();
    CU_ASSERT_PTR_NOT_NULL_FATAL(file);
    for (size_t i = 0; i < CONFIG_MAX_SERIAL_GATEWAYS; i++) {
        fprintf(file,
                "config serial_gateway\n"
                "    option id 'gw%u'\n"
                "    option device '/dev/ttyUSB%u'\n",
                (unsigned int)i,
                (unsigned int)i);
    }
    rewind(file);

    config_t config;
    memset(&config, 0, sizeof(config));
    CU_ASSERT_EQUAL(config_parse_file(file, &config), CONFIG_PARSER_OK);
    size_t gateway_count = 0;
    for (serial_gateway_t *current = config.serial_head; current != NULL;
         current = current->next) {
        gateway_count++;
    }
    CU_ASSERT_EQUAL(gateway_count, CONFIG_MAX_SERIAL_GATEWAYS);
    config_free_lists(&config);
    fclose(file);

    file = tmpfile();
    CU_ASSERT_PTR_NOT_NULL_FATAL(file);
    for (size_t i = 0; i <= CONFIG_MAX_SERIAL_GATEWAYS; i++) {
        fprintf(file,
                "config serial_gateway\n"
                "    option id 'gw%u'\n"
                "    option device '/dev/ttyUSB%u'\n",
                (unsigned int)i,
                (unsigned int)i);
    }
    rewind(file);

    memset(&config, 0, sizeof(config));
    CU_ASSERT_EQUAL(config_parse_file(file, &config), CONFIG_PARSER_ERROR);
    gateway_count = 0;
    for (serial_gateway_t *current = config.serial_head; current != NULL;
         current = current->next) {
        gateway_count++;
    }
    CU_ASSERT_EQUAL(gateway_count, CONFIG_MAX_SERIAL_GATEWAYS);
    config_free_lists(&config);
    fclose(file);

    serial_gateway_t extra;
    memset(&extra, 0, sizeof(extra));
    strcpy(extra.id, "overflow");
    strcpy(extra.device, "/dev/ttyUSBoverflow");
    extra.baudrate = 9600;
    extra.parity = 'N';
    extra.data_bits = 8;
    extra.stop_bits = 1;
    extra.slave_id = 1;
    memset(&config, 0, sizeof(config));
    for (size_t i = 0; i < CONFIG_MAX_SERIAL_GATEWAYS; i++) {
        serial_gateway_t gateway;
        memset(&gateway, 0, sizeof(gateway));
        snprintf(gateway.id, sizeof(gateway.id), "gw%u", (unsigned int)i);
        snprintf(gateway.device,
                 sizeof(gateway.device),
                 "/dev/ttyUSB%u",
                 (unsigned int)i);
        gateway.baudrate = 9600;
        gateway.parity = 'N';
        gateway.data_bits = 8;
        gateway.stop_bits = 1;
        gateway.slave_id = 1;
        CU_ASSERT_EQUAL(handle_serial_gateway_row(&config, &gateway), 0);
    }
    CU_ASSERT_EQUAL(handle_serial_gateway_row(&config, &extra),
                    CONFIG_PARSER_ERROR);
    config_free_lists(&config);
}

void
test_config_rejects_unknown_or_malformed_options(void) {
    FILE *file = tmpfile();
    CU_ASSERT_PTR_NOT_NULL_FATAL(file);

    fprintf(file,
            "config mqtt\n"
            "\toption port_extra '1883'\n");
    rewind(file);

    config_t config;
    memset(&config, 0, sizeof(config));
    CU_ASSERT_EQUAL(config_parse_file(file, &config), CONFIG_PARSER_ERROR);
    fclose(file);

    file = tmpfile();
    CU_ASSERT_PTR_NOT_NULL_FATAL(file);
    fprintf(file,
            "config mqtt\n"
            "\toption port '1883oops'\n");
    rewind(file);
    memset(&config, 0, sizeof(config));
    CU_ASSERT_EQUAL(config_parse_file(file, &config),
                    CONFIG_PARSER_ERROR_INVALID_PORT);
    fclose(file);

    file = tmpfile();
    CU_ASSERT_PTR_NOT_NULL_FATAL(file);
    fprintf(file,
            "config mqtt\n"
            "\toption reconnect_delay '0'\n");
    rewind(file);
    memset(&config, 0, sizeof(config));
    CU_ASSERT_EQUAL(config_parse_file(file, &config), CONFIG_PARSER_ERROR);
    fclose(file);

    file = tmpfile();
    CU_ASSERT_PTR_NOT_NULL_FATAL(file);
    fprintf(file, "option host 'localhost'\n");
    rewind(file);
    memset(&config, 0, sizeof(config));
    CU_ASSERT_EQUAL(config_parse_file(file, &config), CONFIG_PARSER_ERROR);
    fclose(file);
}

void
test_config_rejects_oversized_values_and_ranges(void) {
    FILE *file = tmpfile();
    CU_ASSERT_PTR_NOT_NULL_FATAL(file);

    fprintf(file,
            "config mqtt\n"
            "\toption host '%0254d'\n",
            0);
    rewind(file);

    config_t config;
    memset(&config, 0, sizeof(config));
    CU_ASSERT_EQUAL(config_parse_file(file, &config), CONFIG_PARSER_ERROR);
    fclose(file);

    file = tmpfile();
    CU_ASSERT_PTR_NOT_NULL_FATAL(file);
    fprintf(file,
            "config rule\n"
            "\toption ip '::ffff:127.0.0.1/128'\n"
            "\toption port '65536'\n"
            "\toption slave_id '1'\n"
            "\toption function '3'\n"
            "\toption register_address '1'\n");
    rewind(file);
    memset(&config, 0, sizeof(config));
    CU_ASSERT_EQUAL(config_parse_file(file, &config),
                    CONFIG_PARSER_ERROR_INVALID_PORT);
    config_free_lists(&config);
    fclose(file);

    file = tmpfile();
    CU_ASSERT_PTR_NOT_NULL_FATAL(file);
    fprintf(file,
            "config serial_gateway\n"
            "\toption id 'ttyusb0'\n"
            "\toption device '/dev/ttyUSB0'\n"
            "config rule\n"
            "\toption serial_id 'ttyusb0'\n"
            "\toption slave_id '1'\n"
            "\toption function '3'\n"
            "\toption register_address '65536'\n");
    rewind(file);
    memset(&config, 0, sizeof(config));
    CU_ASSERT_EQUAL(config_parse_file(file, &config), 0);
    CU_ASSERT_PTR_NOT_NULL_FATAL(config.head);
    CU_ASSERT_EQUAL(config.head->register_address_min, 65536U);
    CU_ASSERT_EQUAL(config.head->register_address_max, 65536U);
    config_free_lists(&config);
    fclose(file);
}

void
test_config_rejects_noncanonical_port_ranges(void) {
    const char *noncanonical_ports[] = {"0502",
                                        "+502",
                                        " 502",
                                        "502 ",
                                        "502-0505",
                                        "0502-505",
                                        "502 - 505",
                                        "502- 505",
                                        "502 -505",
                                        "502,+503",
                                        "00-502",
                                        "502-+505",
                                        "0"};

    for (size_t i = 0;
         i < sizeof(noncanonical_ports) / sizeof(noncanonical_ports[0]);
         i++) {
        FILE *file = tmpfile();
        CU_ASSERT_PTR_NOT_NULL_FATAL(file);
        fprintf(file,
                "config rule\n"
                "\toption ip '::ffff:127.0.0.1/128'\n"
                "\toption port '%s'\n"
                "\toption slave_id '1'\n"
                "\toption function '3'\n"
                "\toption register_address '1'\n",
                noncanonical_ports[i]);
        rewind(file);

        config_t config;
        memset(&config, 0, sizeof(config));
        CU_ASSERT_EQUAL(config_parse_file(file, &config),
                        CONFIG_PARSER_ERROR_INVALID_PORT);
        CU_ASSERT_PTR_NULL(config.head);
        config_free_lists(&config);
        fclose(file);
    }
}

void
test_config_rejects_invalid_or_incomplete_rules(void) {
    FILE *file = tmpfile();
    CU_ASSERT_PTR_NOT_NULL_FATAL(file);
    fprintf(file,
            "config rule\n"
            "\toption ip 'not_a_cidr'\n"
            "\toption port '502'\n"
            "\toption slave_id '1'\n"
            "\toption function '3'\n"
            "\toption register_address '1'\n");
    rewind(file);

    config_t config;
    memset(&config, 0, sizeof(config));
    CU_ASSERT_EQUAL(config_parse_file(file, &config),
                    CONFIG_PARSER_ERROR_INVALID_IP);
    CU_ASSERT_PTR_NULL(config.head);
    fclose(file);

    file = tmpfile();
    CU_ASSERT_PTR_NOT_NULL_FATAL(file);
    fprintf(file,
            "config rule\n"
            "\toption serial_id 'ttyusb0'\n"
            "\toption slave_id '1'\n"
            "\toption function '3'\n"
            "\toption register_address '0-10'\n");
    rewind(file);
    memset(&config, 0, sizeof(config));
    CU_ASSERT_EQUAL(config_parse_file(file, &config),
                    CONFIG_PARSER_ERROR_INVALID_REGISTER_ADDRESS);
    CU_ASSERT_PTR_NULL(config.head);
    fclose(file);

    file = tmpfile();
    CU_ASSERT_PTR_NOT_NULL_FATAL(file);
    fprintf(file,
            "config serial_gateway\n"
            "\toption id 'ttyusb0'\n"
            "\toption device '/dev/ttyUSB0'\n"
            "\toption ip '127.0.0.1'\n");
    rewind(file);
    memset(&config, 0, sizeof(config));
    CU_ASSERT_EQUAL(config_parse_file(file, &config), CONFIG_PARSER_ERROR);
    fclose(file);

    file = tmpfile();
    CU_ASSERT_PTR_NOT_NULL_FATAL(file);
    fprintf(file,
            "config rule\n"
            "\toption serial_id 'ttyusb0'\n"
            "\toption function '3'\n"
            "\toption register_address '1'\n");
    rewind(file);
    memset(&config, 0, sizeof(config));
    CU_ASSERT_EQUAL(config_parse_file(file, &config),
                    CONFIG_PARSER_ERROR_INVALID_SLAVE_ID);
    CU_ASSERT_PTR_NULL(config.head);
    fclose(file);

    file = tmpfile();
    CU_ASSERT_PTR_NOT_NULL_FATAL(file);
    fprintf(file,
            "config rule\n"
            "\toption serial_id 'ttyusb0'\n"
            "\toption slave_id '1'\n"
            "\toption function '99'\n"
            "\toption register_address '1'\n");
    rewind(file);
    memset(&config, 0, sizeof(config));
    CU_ASSERT_EQUAL(config_parse_file(file, &config),
                    CONFIG_PARSER_ERROR_INVALID_FUNCTION_CODE);
    CU_ASSERT_PTR_NULL(config.head);
    fclose(file);

    file = tmpfile();
    CU_ASSERT_PTR_NOT_NULL_FATAL(file);
    fprintf(file,
            "config rule\n"
            "\toption ip '::1/128'\n"
            "\toption serial_id 'ttyusb0'\n"
            "\toption slave_id '1'\n"
            "\toption function '3'\n"
            "\toption register_address '1'\n");
    rewind(file);
    memset(&config, 0, sizeof(config));
    CU_ASSERT_EQUAL(config_parse_file(file, &config), CONFIG_PARSER_ERROR);
    CU_ASSERT_PTR_NULL(config.head);
    fclose(file);

    file = tmpfile();
    CU_ASSERT_PTR_NOT_NULL_FATAL(file);
    fprintf(file,
            "config rule\n"
            "\toption ip '::1/128'\n"
            "\toption port '0-502'\n"
            "\toption slave_id '1'\n"
            "\toption function '3'\n"
            "\toption register_address '1'\n");
    rewind(file);
    memset(&config, 0, sizeof(config));
    CU_ASSERT_EQUAL(config_parse_file(file, &config),
                    CONFIG_PARSER_ERROR_INVALID_PORT);
    CU_ASSERT_PTR_NULL(config.head);
    fclose(file);
}

void
test_config_allows_adjacent_sections(void) {
    FILE *file = tmpfile();
    CU_ASSERT_PTR_NOT_NULL_FATAL(file);
    fprintf(file,
            "config mqtt\n"
            "\toption host 'localhost'\n"
            "\n"
            "\t# Comments and blank lines may appear inside a section.\n"
            "\toption port '1883'\n"
            "config serial_gateway\n"
            "\toption id 'ttyusb0'\n"
            "\t# Keep the device option visually separate.\n"
            "\toption device '/dev/ttyUSB0'\n"
            "config rule\n"
            "\toption serial_id 'ttyusb0'\n"
            "\toption slave_id '1'\n"
            "\toption function '3'\n"
            "\toption register_address '1-10'\n");
    rewind(file);

    config_t config;
    memset(&config, 0, sizeof(config));
    CU_ASSERT_EQUAL(config_parse_file(file, &config), 0);
    CU_ASSERT_STRING_EQUAL(config.host, "localhost");
    CU_ASSERT_PTR_NOT_NULL(config.serial_head);
    CU_ASSERT_PTR_NOT_NULL(config.head);
    config_free_lists(&config);
    fclose(file);
}

void
test_config_preserves_hashes_and_rejects_bad_quotes(void) {
    FILE *file = tmpfile();
    CU_ASSERT_PTR_NOT_NULL_FATAL(file);
    fprintf(file,
            "config mqtt\n"
            "\toption password 'abc#123' # comment\n");
    rewind(file);

    config_t config;
    memset(&config, 0, sizeof(config));
    CU_ASSERT_EQUAL(config_parse_file(file, &config), 0);
    CU_ASSERT_STRING_EQUAL(config.password, "abc#123");
    fclose(file);

    file = tmpfile();
    CU_ASSERT_PTR_NOT_NULL_FATAL(file);
    fprintf(file,
            "config mqtt\n"
            "\toption host 'unterminated\n");
    rewind(file);
    memset(&config, 0, sizeof(config));
    CU_ASSERT_EQUAL(config_parse_file(file, &config), CONFIG_PARSER_ERROR);
    fclose(file);
}

void
test_hostname_validation_and_storage(void) {
    const char *long_hostname =
        "gateway-with-a-long-but-valid-label.example.internal.example.com";
    CU_ASSERT_TRUE(is_valid_hostname(long_hostname));
    CU_ASSERT_FALSE(is_valid_hostname("-gateway.example.com"));
    CU_ASSERT_FALSE(is_valid_hostname("gateway-.example.com"));
    CU_ASSERT_FALSE(is_valid_ipv4(NULL));
    CU_ASSERT_FALSE(is_valid_ipv6(NULL));
    CU_ASSERT_FALSE(is_valid_hostname("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                                      "aaaaaaaaaaaaaaaaaaaaaaaa.com"));

    FILE *file = tmpfile();
    CU_ASSERT_PTR_NOT_NULL_FATAL(file);
    fprintf(file,
            "config mqtt\n"
            "\toption host '%s'\n",
            long_hostname);
    rewind(file);
    config_t config;
    memset(&config, 0, sizeof(config));
    CU_ASSERT_EQUAL(config_parse_file(file, &config), 0);
    CU_ASSERT_STRING_EQUAL(config.host, long_hostname);
    fclose(file);

    file = tmpfile();
    CU_ASSERT_PTR_NOT_NULL_FATAL(file);
    fprintf(file,
            "config rule\n"
            "\toption ip '%s'\n"
            "\toption port '502'\n"
            "\toption slave_id '1'\n"
            "\toption function '3'\n"
            "\toption register_address '1-10'\n",
            long_hostname);
    rewind(file);
    memset(&config, 0, sizeof(config));
    CU_ASSERT_EQUAL(config_parse_file(file, &config), 0);
    CU_ASSERT_PTR_NOT_NULL_FATAL(config.head);
    CU_ASSERT_TRUE(config.head->has_hostname);
    CU_ASSERT_STRING_EQUAL(config.head->hostname, long_hostname);
    config.head->pinned_address_count = 1;
    strncpy(config.head->pinned_addresses[0],
            "192.0.2.10",
            sizeof(config.head->pinned_addresses[0]) - 1);
    config.head->pinned_address_types[0] = IP_TYPE_IPV4;

    request_t request;
    memset(&request, 0, sizeof(request));
    request.format = 0;
    request.ip_type = IP_TYPE_HOSTNAME;
    strncpy(request.ip, long_hostname, sizeof(request.ip) - 1);
    strncpy(request.port, "502", sizeof(request.port) - 1);
    request.slave_id = 1;
    request.function = 3;
    request.register_addr = 1;
    request.register_count = 1;
    CU_ASSERT_EQUAL(filter_match(config.head, &request), 0);
    CU_ASSERT_STRING_EQUAL(request.resolved_ip, "192.0.2.10");
    CU_ASSERT_STRING_EQUAL(request.ip, long_hostname);
    strncpy(request.ip, "other.example.com", sizeof(request.ip) - 1);
    CU_ASSERT_EQUAL(filter_match(config.head, &request), -1);
    config_free_lists(&config);
    fclose(file);
}

void
test_config_parser_malformed_input_smoke(void) {
    unsigned int state = 0x12345678U;
    char input[96];

    for (size_t iteration = 0; iteration < 128; iteration++) {
        for (size_t i = 0; i < sizeof(input) - 1; i++) {
            state = state * 1103515245U + 12345U;
            input[i] = (char)(32 + (state % 95));
        }
        input[sizeof(input) - 1] = '\0';

        FILE *file = tmpfile();
        CU_ASSERT_PTR_NOT_NULL_FATAL(file);
        fputs(input, file);
        rewind(file);

        config_t config;
        memset(&config, 0, sizeof(config));
        (void)config_parse_file(file, &config);
        config_free_lists(&config);
        fclose(file);
    }
}

void
test_config_file_parser_errors(void) {
    // create a temporary file
    FILE *file = tmpfile();
    CU_ASSERT_PTR_NOT_NULL_FATAL(file);

    // write some lines to the file
    fprintf(file, "%s", file_content_too_many_port_ranges);

    // rewind the file
    rewind(file);

    config_t config;
    memset(&config, 0, sizeof(config));

    int error = config_parse_file(file, &config);

    CU_ASSERT_NOT_EQUAL(error, 0);

    config_free_lists(&config);

    // remove the file
    fclose(file); // not needed, but good practice
}

void
test_config_parse_serial_gateway(void) {
    FILE *file = tmpfile();
    CU_ASSERT_PTR_NOT_NULL_FATAL(file);

    fprintf(file, "%s", file_content_serial_gateway);
    rewind(file);

    config_t config;
    memset(&config, 0, sizeof(config));

    CU_ASSERT_EQUAL(config_parse_file(file, &config), 0);

    serial_gateway_t *gateway = config.serial_head;
    CU_ASSERT_PTR_NOT_NULL(gateway);
    CU_ASSERT_STRING_EQUAL(gateway->id, "ttyusb0");
    CU_ASSERT_STRING_EQUAL(gateway->device, "/dev/ttyUSB0");
    CU_ASSERT_EQUAL(gateway->baudrate, 115200);
    CU_ASSERT_EQUAL(gateway->parity, 'E');
    CU_ASSERT_EQUAL(gateway->data_bits, 8);
    CU_ASSERT_EQUAL(gateway->stop_bits, 1);
    CU_ASSERT_EQUAL(gateway->slave_id, 3);

    CU_ASSERT_PTR_NULL(gateway->next);

    config_free_lists(&config);
    fclose(file);
}

void
test_config_serial_gateway_parity_exact_values(void) {
    CU_ASSERT_EQUAL(parse_serial_gateway_option("parity", "none"), 0);
    CU_ASSERT_EQUAL(parse_serial_gateway_option("parity", "even"), 0);
    CU_ASSERT_EQUAL(parse_serial_gateway_option("parity", "odd"), 0);

    CU_ASSERT_EQUAL(parse_serial_gateway_option("parity", "N"),
                    CONFIG_PARSER_ERROR_INVALID_SERIAL_GATEWAY);
    CU_ASSERT_EQUAL(parse_serial_gateway_option("parity", "E"),
                    CONFIG_PARSER_ERROR_INVALID_SERIAL_GATEWAY);
    CU_ASSERT_EQUAL(parse_serial_gateway_option("parity", "O"),
                    CONFIG_PARSER_ERROR_INVALID_SERIAL_GATEWAY);
    CU_ASSERT_EQUAL(parse_serial_gateway_option("parity", "evenx"),
                    CONFIG_PARSER_ERROR_INVALID_SERIAL_GATEWAY);
    CU_ASSERT_EQUAL(parse_serial_gateway_option("parity", "nonsense"),
                    CONFIG_PARSER_ERROR_INVALID_SERIAL_GATEWAY);
    CU_ASSERT_EQUAL(parse_serial_gateway_option("parity", "oddity"),
                    CONFIG_PARSER_ERROR_INVALID_SERIAL_GATEWAY);
    CU_ASSERT_EQUAL(parse_serial_gateway_option("parity", "Even"),
                    CONFIG_PARSER_ERROR_INVALID_SERIAL_GATEWAY);
    CU_ASSERT_EQUAL(parse_serial_gateway_option("parity", ""),
                    CONFIG_PARSER_ERROR_INVALID_SERIAL_GATEWAY);

    const char parity_config[] = "config serial_gateway\n"
                                 "    option id 'ttyusb0'\n"
                                 "    option device '/dev/ttyUSB0'\n"
                                 "    option parity 'none'\n"
                                 "config serial_gateway\n"
                                 "    option id 'ttyusb1'\n"
                                 "    option device '/dev/ttyUSB1'\n"
                                 "    option parity 'odd'\n";
    config_t config;
    memset(&config, 0, sizeof(config));
    CU_ASSERT_EQUAL(parse_config_text(parity_config, &config), 0);
    CU_ASSERT_PTR_NOT_NULL_FATAL(config.serial_head);
    CU_ASSERT_EQUAL(config.serial_head->parity, 'N');
    CU_ASSERT_PTR_NOT_NULL_FATAL(config.serial_head->next);
    CU_ASSERT_EQUAL(config.serial_head->next->parity, 'O');
    config_free_lists(&config);
}

void
test_config_serial_gateway_id_charset(void) {
    CU_ASSERT_EQUAL(parse_serial_gateway_option("id", "ttyUSB0"), 0);
    CU_ASSERT_EQUAL(parse_serial_gateway_option("id", "bus_1-a.b"), 0);
    CU_ASSERT_EQUAL(parse_serial_gateway_option("id", "A"), 0);

    CU_ASSERT_EQUAL(parse_serial_gateway_option("id", ""),
                    CONFIG_PARSER_ERROR_INVALID_SERIAL_GATEWAY);
    CU_ASSERT_EQUAL(parse_serial_gateway_option("id", "tty usb0"),
                    CONFIG_PARSER_ERROR_INVALID_SERIAL_GATEWAY);
    CU_ASSERT_EQUAL(parse_serial_gateway_option("id", "tty:usb0"),
                    CONFIG_PARSER_ERROR_INVALID_SERIAL_GATEWAY);
    CU_ASSERT_EQUAL(parse_serial_gateway_option("id", "tty\tusb0"),
                    CONFIG_PARSER_ERROR_INVALID_SERIAL_GATEWAY);
    CU_ASSERT_EQUAL(parse_serial_gateway_option("id", "tty\x01usb0"),
                    CONFIG_PARSER_ERROR);
    config_t control_config;
    memset(&control_config, 0, sizeof(control_config));
    CU_ASSERT_EQUAL(parse_config_text("config serial_gateway\n"
                                      "    option id 'ttyusb0'\n"
                                      "    option device '/dev/tty\x1busb0'\n",
                                      &control_config),
                    CONFIG_PARSER_ERROR);
    config_free_lists(&control_config);

    config_t unicode_config;
    memset(&unicode_config, 0, sizeof(unicode_config));
    CU_ASSERT_EQUAL(parse_config_text("config mqtt\n"
                                      "    option client_id "
                                      "'gateway-\xe6\x97\xa5'\n",
                                      &unicode_config),
                    0);
    CU_ASSERT_STRING_EQUAL(unicode_config.client_id, "gateway-\xe6\x97\xa5");
    config_free_lists(&unicode_config);

    memset(&control_config, 0, sizeof(control_config));
    CU_ASSERT_EQUAL(parse_config_text("config mqtt\n"
                                      "    option client_id 'bad-\xc2\x9b'\n",
                                      &control_config),
                    CONFIG_PARSER_ERROR);
    config_free_lists(&control_config);

    CU_ASSERT_EQUAL(parse_serial_gateway_option("id", "tty/usb0"),
                    CONFIG_PARSER_ERROR_INVALID_SERIAL_GATEWAY);
    CU_ASSERT_EQUAL(parse_serial_gateway_option("id", "tty*"),
                    CONFIG_PARSER_ERROR_INVALID_SERIAL_GATEWAY);
    CU_ASSERT_EQUAL(parse_serial_gateway_option("id", "tty@0"),
                    CONFIG_PARSER_ERROR_INVALID_SERIAL_GATEWAY);

    char valid_max_id[64];
    memset(valid_max_id, 'a', sizeof(valid_max_id) - 1);
    valid_max_id[sizeof(valid_max_id) - 1] = '\0';
    CU_ASSERT_EQUAL(parse_serial_gateway_option("id", valid_max_id), 0);

    char oversized_id[65];
    memset(oversized_id, 'a', sizeof(oversized_id) - 1);
    oversized_id[sizeof(oversized_id) - 1] = '\0';
    CU_ASSERT_EQUAL(parse_serial_gateway_option("id", oversized_id),
                    CONFIG_PARSER_ERROR_INVALID_SERIAL_GATEWAY);

    const char invalid_rule_serial[] = "config rule\n"
                                       "    option serial_id 'tty:usb0'\n"
                                       "    option slave_id '1'\n"
                                       "    option function '3'\n"
                                       "    option register_address '1-10'\n";
    config_t config;
    memset(&config, 0, sizeof(config));
    CU_ASSERT_EQUAL(parse_config_text(invalid_rule_serial, &config),
                    CONFIG_PARSER_ERROR);
    config_free_lists(&config);

    const char wildcard_rule_serial[] = "config rule\n"
                                        "    option serial_id '*'\n"
                                        "    option slave_id '1'\n"
                                        "    option function '3'\n"
                                        "    option register_address '1-10'\n";
    memset(&config, 0, sizeof(config));
    CU_ASSERT_EQUAL(parse_config_text(wildcard_rule_serial, &config), 0);
    CU_ASSERT_PTR_NOT_NULL_FATAL(config.head);
    CU_ASSERT_STRING_EQUAL(config.head->serial_id, "*");
    config_free_lists(&config);
}

void
test_config_serial_gateway_baudrate_bounds(void) {
    CU_ASSERT_EQUAL(parse_serial_gateway_option("baudrate", "300"), 0);
    CU_ASSERT_EQUAL(parse_serial_gateway_option("baudrate", "9600"), 0);
    CU_ASSERT_EQUAL(parse_serial_gateway_option("baudrate", "115200"), 0);
    CU_ASSERT_EQUAL(parse_serial_gateway_option("baudrate", "4000000"), 0);

    CU_ASSERT_EQUAL(parse_serial_gateway_option("baudrate", "0"),
                    CONFIG_PARSER_ERROR_INVALID_SERIAL_GATEWAY);
    CU_ASSERT_EQUAL(parse_serial_gateway_option("baudrate", "1"),
                    CONFIG_PARSER_ERROR_INVALID_SERIAL_GATEWAY);
    CU_ASSERT_EQUAL(parse_serial_gateway_option("baudrate", "299"),
                    CONFIG_PARSER_ERROR_INVALID_SERIAL_GATEWAY);
    CU_ASSERT_EQUAL(parse_serial_gateway_option("baudrate", "4000001"),
                    CONFIG_PARSER_ERROR_INVALID_SERIAL_GATEWAY);
    CU_ASSERT_EQUAL(parse_serial_gateway_option("baudrate", "2147483647"),
                    CONFIG_PARSER_ERROR_INVALID_SERIAL_GATEWAY);
    CU_ASSERT_EQUAL(parse_serial_gateway_option("baudrate", "-9600"),
                    CONFIG_PARSER_ERROR_INVALID_SERIAL_GATEWAY);
    CU_ASSERT_EQUAL(parse_serial_gateway_option("baudrate", "9600x"),
                    CONFIG_PARSER_ERROR_INVALID_SERIAL_GATEWAY);
    CU_ASSERT_EQUAL(parse_serial_gateway_option("baudrate", ""),
                    CONFIG_PARSER_ERROR_INVALID_SERIAL_GATEWAY);
}

void
test_config_serial_gateway_line_settings(void) {
    CU_ASSERT_EQUAL(parse_serial_gateway_option("data_bits", "5"), 0);
    CU_ASSERT_EQUAL(parse_serial_gateway_option("data_bits", "6"), 0);
    CU_ASSERT_EQUAL(parse_serial_gateway_option("data_bits", "7"), 0);
    CU_ASSERT_EQUAL(parse_serial_gateway_option("data_bits", "8"), 0);
    CU_ASSERT_EQUAL(parse_serial_gateway_option("data_bits", "4"),
                    CONFIG_PARSER_ERROR_INVALID_SERIAL_GATEWAY);
    CU_ASSERT_EQUAL(parse_serial_gateway_option("data_bits", "9"),
                    CONFIG_PARSER_ERROR_INVALID_SERIAL_GATEWAY);

    CU_ASSERT_EQUAL(parse_serial_gateway_option("stop_bits", "1"), 0);
    CU_ASSERT_EQUAL(parse_serial_gateway_option("stop_bits", "2"), 0);
    CU_ASSERT_EQUAL(parse_serial_gateway_option("stop_bits", "0"),
                    CONFIG_PARSER_ERROR_INVALID_SERIAL_GATEWAY);
    CU_ASSERT_EQUAL(parse_serial_gateway_option("stop_bits", "3"),
                    CONFIG_PARSER_ERROR_INVALID_SERIAL_GATEWAY);

    serial_gateway_t gateway;
    memset(&gateway, 0, sizeof(gateway));
    strcpy(gateway.id, "ttyusb0");
    strcpy(gateway.device, "/dev/ttyUSB0");
    gateway.baudrate = 9600;
    gateway.parity = 'N';
    gateway.data_bits = 8;
    gateway.stop_bits = 1;

    config_t config;
    memset(&config, 0, sizeof(config));
    CU_ASSERT_EQUAL(handle_serial_gateway_row(&config, &gateway), 0);
    config_free_lists(&config);

    strcpy(gateway.id, "bad:id");
    memset(&config, 0, sizeof(config));
    CU_ASSERT_EQUAL(handle_serial_gateway_row(&config, &gateway),
                    CONFIG_PARSER_ERROR_INVALID_SERIAL_GATEWAY);
    strcpy(gateway.id, "ttyusb0");

    gateway.baudrate = 299;
    CU_ASSERT_EQUAL(handle_serial_gateway_row(&config, &gateway),
                    CONFIG_PARSER_ERROR_INVALID_SERIAL_GATEWAY);
    gateway.baudrate = 4000001;
    CU_ASSERT_EQUAL(handle_serial_gateway_row(&config, &gateway),
                    CONFIG_PARSER_ERROR_INVALID_SERIAL_GATEWAY);
    gateway.baudrate = 9600;

    gateway.parity = 'X';
    CU_ASSERT_EQUAL(handle_serial_gateway_row(&config, &gateway),
                    CONFIG_PARSER_ERROR_INVALID_SERIAL_GATEWAY);
    gateway.parity = 'N';

    gateway.data_bits = 4;
    CU_ASSERT_EQUAL(handle_serial_gateway_row(&config, &gateway),
                    CONFIG_PARSER_ERROR_INVALID_SERIAL_GATEWAY);
    gateway.data_bits = 9;
    CU_ASSERT_EQUAL(handle_serial_gateway_row(&config, &gateway),
                    CONFIG_PARSER_ERROR_INVALID_SERIAL_GATEWAY);
    gateway.data_bits = 8;

    gateway.stop_bits = 0;
    CU_ASSERT_EQUAL(handle_serial_gateway_row(&config, &gateway),
                    CONFIG_PARSER_ERROR_INVALID_SERIAL_GATEWAY);
    gateway.stop_bits = 3;
    CU_ASSERT_EQUAL(handle_serial_gateway_row(&config, &gateway),
                    CONFIG_PARSER_ERROR_INVALID_SERIAL_GATEWAY);
    config_free_lists(&config);
}

void
test_config_parse_automation(void) {
    FILE *file = tmpfile();
    CU_ASSERT_PTR_NOT_NULL_FATAL(file);

    fprintf(file, "%s", file_content_automation);
    rewind(file);

    config_t config;
    memset(&config, 0, sizeof(config));

    CU_ASSERT_EQUAL(config_parse_file(file, &config), 0);
    CU_ASSERT_STRING_EQUAL(config.automation_script,
                           "/etc/openmmg/automation.lua");

    fclose(file);
}

void
test_config_parse_serial_rule(void) {
    FILE *file = tmpfile();
    CU_ASSERT_PTR_NOT_NULL_FATAL(file);

    fprintf(file, "%s", file_content_serial_rule);
    rewind(file);

    config_t config;
    memset(&config, 0, sizeof(config));

    CU_ASSERT_EQUAL(config_parse_file(file, &config), 0);

    filter_t *rule = config.head;
    CU_ASSERT_PTR_NOT_NULL(rule);
    CU_ASSERT_EQUAL(rule->applies_serial, 1);
    CU_ASSERT_STRING_EQUAL(rule->serial_id, "ttyusb0");
    CU_ASSERT_EQUAL(rule->applies_tcp, 0);
    CU_ASSERT_EQUAL(rule->has_port_range, 0);
    CU_ASSERT_EQUAL(rule->register_address_min, 1);
    CU_ASSERT_EQUAL(rule->register_address_max, 10);

    config_free_lists(&config);
    fclose(file);
}

void
test_parse_option_range_ok(void) {
    char *range_1 = "1-100";
    range_u32_t list[MAX_RANGES];
    memset(list, 0, sizeof(list));

    int error = 0;
    error = parse_option_range(range_1, list);
    CU_ASSERT_EQUAL(error, 0);

    CU_ASSERT_EQUAL(list[0].min, 1);
    CU_ASSERT_EQUAL(list[0].max, 100);

    char *range_8 = "0-100, 200-300, 400-500, 600-700, 800-900, 1000-1100, "
                    "1200-1300, 1400-1500";
    memset(list, 0, sizeof(list));
    error = parse_option_range(range_8, list);
    CU_ASSERT_EQUAL(error, 0);

    CU_ASSERT_EQUAL(list[0].min, 0);
    CU_ASSERT_EQUAL(list[0].max, 100);
    CU_ASSERT_EQUAL(list[1].min, 200);
    CU_ASSERT_EQUAL(list[1].max, 300);
    CU_ASSERT_EQUAL(list[2].min, 400);
    CU_ASSERT_EQUAL(list[2].max, 500);
    CU_ASSERT_EQUAL(list[3].min, 600);
    CU_ASSERT_EQUAL(list[3].max, 700);
    CU_ASSERT_EQUAL(list[4].min, 800);
    CU_ASSERT_EQUAL(list[4].max, 900);
    CU_ASSERT_EQUAL(list[5].min, 1000);
    CU_ASSERT_EQUAL(list[5].max, 1100);
    CU_ASSERT_EQUAL(list[6].min, 1200);
    CU_ASSERT_EQUAL(list[6].max, 1300);
    CU_ASSERT_EQUAL(list[7].min, 1400);
    CU_ASSERT_EQUAL(list[7].max, 1500);

    // test a range value larger than 32 bits
    char *range_32bit_overflow = "0-4294967296";
    memset(list, 0, sizeof(list));
    error = parse_option_range(range_32bit_overflow, list);
    CU_ASSERT_EQUAL(error, PARSE_RANGE_ERROR_OVERFLOW);
}

void
test_parse_option_range_errors(void) {
    // parse_option_range(const char *option_value, range_u32_t *list)
    range_u32_t list[MAX_RANGES];
    config_t config;
    memset(&config, 0, sizeof(config));

    char *options_too_many_ranges =
        "1, 2, 3, 4, 5, 6, 7, 8, 9"; // 502, 5020-5025, 5026-5030, 5031-5035,
                                     // 5036-5040, 5041-5045, 5046-5050,
                                     // 5051-5055, 5056-5060

    int error = 0;

    error = parse_option_range(options_too_many_ranges, list);

    // ensure we get an error of PARSE_RANGE_ERROR_MAX_RANGES
    CU_ASSERT_EQUAL(error, PARSE_RANGE_ERROR_MAX_RANGES);

    char options_missing_endpoint[] = "1-";
    CU_ASSERT_EQUAL(parse_option_range(options_missing_endpoint, list),
                    PARSE_RANGE_ERROR_INVALID_RANGE);

    char options_extra_endpoint[] = "1-2-3";
    CU_ASSERT_EQUAL(parse_option_range(options_extra_endpoint, list),
                    PARSE_RANGE_ERROR_INVALID_RANGE);

    char options_invalid_number[] = "12abc";
    CU_ASSERT_EQUAL(parse_option_range(options_invalid_number, list),
                    PARSE_RANGE_ERROR_INVALID_NUMBER);
    char options_leading_comma[] = ",1";
    CU_ASSERT_EQUAL(parse_option_range(options_leading_comma, list),
                    PARSE_RANGE_ERROR_INVALID_RANGE);
    char options_trailing_comma[] = "1,";
    CU_ASSERT_EQUAL(parse_option_range(options_trailing_comma, list),
                    PARSE_RANGE_ERROR_INVALID_RANGE);
    char options_empty_range[] = "1, ,2";
    CU_ASSERT_EQUAL(parse_option_range(options_empty_range, list),
                    PARSE_RANGE_ERROR_INVALID_RANGE);
    CU_ASSERT_EQUAL(parse_option_range(NULL, list),
                    PARSE_RANGE_ERROR_INVALID_RANGE);
    CU_ASSERT_EQUAL(parse_option_range(options_invalid_number, NULL),
                    PARSE_RANGE_ERROR_INVALID_RANGE);
    CU_ASSERT_EQUAL(config_parse_file(NULL, NULL), CONFIG_PARSER_ERROR);
    CU_ASSERT_EQUAL(config_parse(NULL, NULL), CONFIG_PARSER_ERROR);
    CU_ASSERT_EQUAL(config_parse("/nonexistent/openmmg/config", &config),
                    CONFIG_PARSER_ERROR_FILE_NOT_FOUND);
    CU_ASSERT_EQUAL(config_parse("/", &config), CONFIG_PARSER_ERROR);
}

void
test_trim_functions(void) {
    /*
    functions to test:
    char *trim_token(char *str, char trim_char, size_t len);
    char *trim_left(char *str, size_t len);
    char *trim(char *str, size_t len);
    */

    // a couple of test strings, followed be a couple of expected results
    char str[] = "  hello world  ";
    char *expected = "hello world";

    char str2[] = "  hello world  ";
    char *expected2 = "hello world  ";

    char str4[] = "''hello world''";
    char *expected4 = "hello world";

    char str5[] = " \t\r\vhello world\t\r\v ";
    char *expected5 = "hello world";

    // run the tests, start by executing the trim function on all the test
    // strings the calls will modify the strings, so we need to copy the test
    // strings first
    char str_copy[100];

    // test for str
    memset(str_copy, 0, sizeof(str_copy));
    strcpy(str_copy, str);
    char *result = trim(str_copy, strlen(str_copy));
    CU_ASSERT_STRING_EQUAL(result, expected);

    // test for str2
    memset(str_copy, 0, sizeof(str_copy));
    strcpy(str_copy, str2);
    result = trim_left(str_copy, strlen(str_copy));
    CU_ASSERT_STRING_EQUAL(result, expected2);

    // test for str4
    memset(str_copy, 0, sizeof(str_copy));
    strcpy(str_copy, str4);
    result = trim_token(str_copy, '\'', strlen(str_copy));
    CU_ASSERT_STRING_EQUAL(result, expected4);

    // test for str5
    memset(str_copy, 0, sizeof(str_copy));
    strcpy(str_copy, str5);
    result = trim(str_copy, strlen(str_copy));
    CU_ASSERT_STRING_EQUAL(result, expected5);
}

void
test_config_rejects_ambiguous_mapped_cidr(void) {
    const char *ambiguous[] = {
        "::ffff:10.0.0.1/24", "::ffff:10.0.0.1/95", "::ffff:10.0.0.1/0"};
    for (size_t i = 0; i < sizeof(ambiguous) / sizeof(ambiguous[0]); i++) {
        char text[512];
        snprintf(text,
                 sizeof(text),
                 "config rule\n"
                 "    option ip '%s'\n"
                 "    option port '502'\n"
                 "    option slave_id '1'\n"
                 "    option function '3'\n"
                 "    option register_address '1'\n",
                 ambiguous[i]);
        config_t config;
        memset(&config, 0, sizeof(config));
        CU_ASSERT_EQUAL(parse_config_text(text, &config),
                        CONFIG_PARSER_ERROR_AMBIGUOUS_MAPPED_CIDR);
        CU_ASSERT_PTR_NULL(config.head);
        config_free_lists(&config);
    }

    const char valid_mapped[] = "config rule\n"
                                "    option ip '::ffff:10.0.0.1/96'\n"
                                "    option port '502'\n"
                                "    option slave_id '1'\n"
                                "    option function '3'\n"
                                "    option register_address '1'\n";
    config_t config;
    memset(&config, 0, sizeof(config));
    CU_ASSERT_EQUAL(parse_config_text(valid_mapped, &config), 0);
    CU_ASSERT_PTR_NOT_NULL_FATAL(config.head);
    CU_ASSERT_TRUE(config.head->has_ip_range);

    request_t request;
    memset(&request, 0, sizeof(request));
    request.format = 0;
    request.ip_type = IP_TYPE_IPV4;
    strncpy(request.ip, "203.0.113.9", sizeof(request.ip) - 1);
    strncpy(request.port, "502", sizeof(request.port) - 1);
    request.slave_id = 1;
    request.function = 3;
    request.register_addr = 1;
    request.register_count = 1;
    CU_ASSERT_EQUAL(filter_match(config.head, &request), 0);
    config_free_lists(&config);

    const char non_mapped_ipv6[] = "config rule\n"
                                   "    option ip '2001:db8::1/24'\n"
                                   "    option port '502'\n"
                                   "    option slave_id '1'\n"
                                   "    option function '3'\n"
                                   "    option register_address '1'\n";
    memset(&config, 0, sizeof(config));
    CU_ASSERT_EQUAL(parse_config_text(non_mapped_ipv6, &config), 0);
    CU_ASSERT_PTR_NOT_NULL_FATAL(config.head);
    config_free_lists(&config);
}

void
test_config_accepts_ipv4_cidr_syntax(void) {
    const char valid_ipv4_cidr[] = "config rule\n"
                                   "    option ip '10.0.0.1/24'\n"
                                   "    option port '502'\n"
                                   "    option slave_id '1'\n"
                                   "    option function '3'\n"
                                   "    option register_address '1'\n";
    config_t config;
    memset(&config, 0, sizeof(config));
    CU_ASSERT_EQUAL(parse_config_text(valid_ipv4_cidr, &config), 0);
    CU_ASSERT_PTR_NOT_NULL_FATAL(config.head);
    CU_ASSERT_TRUE(config.head->has_ip_range);

    request_t request;
    memset(&request, 0, sizeof(request));
    request.format = 0;
    request.ip_type = IP_TYPE_IPV4;
    strncpy(request.ip, "10.0.0.55", sizeof(request.ip) - 1);
    strncpy(request.port, "502", sizeof(request.port) - 1);
    request.slave_id = 1;
    request.function = 3;
    request.register_addr = 1;
    request.register_count = 1;
    CU_ASSERT_EQUAL(filter_match(config.head, &request), 0);

    memset(request.ip, 0, sizeof(request.ip));
    strncpy(request.ip, "10.0.1.1", sizeof(request.ip) - 1);
    CU_ASSERT_EQUAL(filter_match(config.head, &request), -1);

    memset(request.ip, 0, sizeof(request.ip));
    request.ip_type = IP_TYPE_IPV6;
    strncpy(request.ip, "::ffff:10.0.0.55", sizeof(request.ip) - 1);
    CU_ASSERT_EQUAL(filter_match(config.head, &request), 0);
    config_free_lists(&config);

    const char bad_ipv4_prefix[] = "config rule\n"
                                   "    option ip '10.0.0.1/33'\n"
                                   "    option port '502'\n"
                                   "    option slave_id '1'\n"
                                   "    option function '3'\n"
                                   "    option register_address '1'\n";
    memset(&config, 0, sizeof(config));
    CU_ASSERT_EQUAL(parse_config_text(bad_ipv4_prefix, &config),
                    CONFIG_PARSER_ERROR_INVALID_IP);
    CU_ASSERT_PTR_NULL(config.head);
    config_free_lists(&config);
}

void
test_config_requires_tcp_port(void) {
    const char missing_port[] = "config rule\n"
                                "    option ip '::ffff:127.0.0.1/128'\n"
                                "    option slave_id '1'\n"
                                "    option function '3'\n"
                                "    option register_address '1'\n";
    config_t config;
    memset(&config, 0, sizeof(config));
    CU_ASSERT_EQUAL(parse_config_text(missing_port, &config),
                    CONFIG_PARSER_ERROR_INVALID_PORT);
    CU_ASSERT_PTR_NULL(config.head);
    config_free_lists(&config);

    const char serial_without_port[] = "config serial_gateway\n"
                                       "    option id 'ttyusb0'\n"
                                       "    option device '/dev/ttyUSB0'\n"
                                       "config rule\n"
                                       "    option serial_id 'ttyusb0'\n"
                                       "    option slave_id '1'\n"
                                       "    option function '3'\n"
                                       "    option register_address '1'\n";
    memset(&config, 0, sizeof(config));
    CU_ASSERT_EQUAL(parse_config_text(serial_without_port, &config), 0);
    CU_ASSERT_PTR_NOT_NULL_FATAL(config.head);
    CU_ASSERT_EQUAL(config.head->applies_serial, 1);
    CU_ASSERT_EQUAL(config.head->has_port_range, 0);
    config_free_lists(&config);
}

void
test_config_rejects_numeric_hostname_rules(void) {
    CU_ASSERT_FALSE(is_valid_hostname("192.168.1.55"));
    CU_ASSERT_FALSE(is_valid_hostname("999.999.999.999"));
    CU_ASSERT_FALSE(is_valid_hostname("12345"));
    CU_ASSERT_FALSE(is_valid_hostname("0x7f000001"));
    CU_ASSERT_FALSE(is_valid_hostname("0x7f.0.0.1"));
    CU_ASSERT_FALSE(is_valid_hostname("0x7f.1"));
    CU_ASSERT_FALSE(is_valid_hostname("0177.0.0.1"));
    CU_ASSERT_FALSE(is_valid_hostname("127.1"));
    CU_ASSERT_TRUE(is_valid_hostname("localhost"));
    CU_ASSERT_TRUE(is_valid_hostname("123.example.com"));
    CU_ASSERT_TRUE(is_valid_hostname("host-1.example.com"));

    const char *bad_hosts[] = {
        "192.168.1.55", "999.999.999.999", "10.0.0.1", "0x7f000001", "0x7f.1"};
    for (size_t i = 0; i < sizeof(bad_hosts) / sizeof(bad_hosts[0]); i++) {
        char text[512];
        snprintf(text,
                 sizeof(text),
                 "config rule\n"
                 "    option ip '%s'\n"
                 "    option port '502'\n"
                 "    option slave_id '1'\n"
                 "    option function '3'\n"
                 "    option register_address '1'\n",
                 bad_hosts[i]);
        config_t config;
        memset(&config, 0, sizeof(config));
        CU_ASSERT_EQUAL(parse_config_text(text, &config),
                        CONFIG_PARSER_ERROR_INVALID_IP);
        CU_ASSERT_PTR_NULL(config.head);
        config_free_lists(&config);
    }

    config_t config;
    init_minimal_valid_config(&config);
    strncpy(config.host, "192.168.1.55", sizeof(config.host) - 1);
    CU_ASSERT_EQUAL(validate_config(&config), 0);
    strncpy(config.host, "999.999.999.999", sizeof(config.host) - 1);
    CU_ASSERT_EQUAL(validate_config(&config), -3);
}

void
test_config_rejects_duplicate_serial_gateway_ids(void) {
    const char duplicate_ids[] = "config serial_gateway\n"
                                 "    option id 'ttyusb0'\n"
                                 "    option device '/dev/ttyUSB0'\n"
                                 "config serial_gateway\n"
                                 "    option id 'ttyusb0'\n"
                                 "    option device '/dev/ttyUSB1'\n";
    config_t config;
    memset(&config, 0, sizeof(config));
    CU_ASSERT_EQUAL(parse_config_text(duplicate_ids, &config),
                    CONFIG_PARSER_ERROR_INVALID_SERIAL_GATEWAY);
    config_free_lists(&config);

    const char distinct_ids[] = "config serial_gateway\n"
                                "    option id 'ttyusb0'\n"
                                "    option device '/dev/ttyUSB0'\n"
                                "config serial_gateway\n"
                                "    option id 'ttyusb1'\n"
                                "    option device '/dev/ttyUSB1'\n";
    memset(&config, 0, sizeof(config));
    CU_ASSERT_EQUAL(parse_config_text(distinct_ids, &config), 0);
    CU_ASSERT_PTR_NOT_NULL_FATAL(config.serial_head);
    CU_ASSERT_PTR_NOT_NULL(config.serial_head->next);
    config_free_lists(&config);

    serial_gateway_t gateway;
    memset(&gateway, 0, sizeof(gateway));
    strcpy(gateway.id, "ttyusb0");
    strcpy(gateway.device, "/dev/ttyUSB0");
    gateway.baudrate = 9600;
    gateway.parity = 'N';
    gateway.data_bits = 8;
    gateway.stop_bits = 1;
    memset(&config, 0, sizeof(config));
    CU_ASSERT_EQUAL(handle_serial_gateway_row(&config, &gateway), 0);
    CU_ASSERT_EQUAL(handle_serial_gateway_row(&config, &gateway),
                    CONFIG_PARSER_ERROR_INVALID_SERIAL_GATEWAY);
    config_free_lists(&config);

    init_minimal_valid_config(&config);
    serial_gateway_t first_gateway;
    serial_gateway_t second_gateway;
    memset(&first_gateway, 0, sizeof(first_gateway));
    memset(&second_gateway, 0, sizeof(second_gateway));
    strcpy(first_gateway.id, "dup");
    strcpy(second_gateway.id, "dup");
    first_gateway.next = &second_gateway;
    config.serial_head = &first_gateway;
    CU_ASSERT_EQUAL(validate_config(&config), -13);
}

void
test_config_validates_serial_rule_references(void) {
    const char unknown_reference[] = "config rule\n"
                                     "    option serial_id 'missing'\n"
                                     "    option slave_id '1'\n"
                                     "    option function '3'\n"
                                     "    option register_address '1-10'\n";
    config_t config;
    memset(&config, 0, sizeof(config));
    CU_ASSERT_EQUAL(parse_config_text(unknown_reference, &config),
                    CONFIG_PARSER_ERROR_UNKNOWN_SERIAL_GATEWAY);
    config_free_lists(&config);

    const char wildcard_reference[] = "config rule\n"
                                      "    option serial_id '*'\n"
                                      "    option slave_id '1'\n"
                                      "    option function '3'\n"
                                      "    option register_address '1-10'\n";
    memset(&config, 0, sizeof(config));
    CU_ASSERT_EQUAL(parse_config_text(wildcard_reference, &config), 0);
    CU_ASSERT_PTR_NOT_NULL_FATAL(config.head);
    CU_ASSERT_STRING_EQUAL(config.head->serial_id, "*");
    config_free_lists(&config);

    const char rule_before_gateway[] = "config rule\n"
                                       "    option serial_id 'ttyusb0'\n"
                                       "    option slave_id '1'\n"
                                       "    option function '3'\n"
                                       "    option register_address '1-10'\n"
                                       "config serial_gateway\n"
                                       "    option id 'ttyusb0'\n"
                                       "    option device '/dev/ttyUSB0'\n";
    memset(&config, 0, sizeof(config));
    CU_ASSERT_EQUAL(parse_config_text(rule_before_gateway, &config), 0);
    CU_ASSERT_PTR_NOT_NULL_FATAL(config.head);
    CU_ASSERT_PTR_NOT_NULL_FATAL(config.serial_head);
    config_free_lists(&config);

    const char rule_after_gateway[] = "config serial_gateway\n"
                                      "    option id 'ttyusb0'\n"
                                      "    option device '/dev/ttyUSB0'\n"
                                      "config rule\n"
                                      "    option serial_id 'ttyusb0'\n"
                                      "    option slave_id '1'\n"
                                      "    option function '3'\n"
                                      "    option register_address '1-10'\n";
    memset(&config, 0, sizeof(config));
    CU_ASSERT_EQUAL(parse_config_text(rule_after_gateway, &config), 0);
    CU_ASSERT_PTR_NOT_NULL_FATAL(config.head);
    config_free_lists(&config);

    init_minimal_valid_config(&config);
    filter_t *unknown_filter = filter_new();
    CU_ASSERT_PTR_NOT_NULL_FATAL(unknown_filter);
    unknown_filter->applies_serial = 1;
    unknown_filter->slave_id = 1;
    unknown_filter->function_code = 3;
    unknown_filter->register_address_min = 1;
    unknown_filter->register_address_max = 10;
    strcpy(unknown_filter->serial_id, "missing");
    config.head = unknown_filter;
    CU_ASSERT_EQUAL(validate_config(&config), -12);
    strcpy(unknown_filter->serial_id, "*");
    CU_ASSERT_EQUAL(validate_config(&config), 0);
    filter_free(&config.head);
}

void
test_config_rejects_embedded_nul_bytes(void) {
    const char middle_nul[] = "config mqtt\n"
                              "\toption host 'local\0host'\n"
                              "\toption port '1883'\n";
    config_t config;
    memset(&config, 0, sizeof(config));
    CU_ASSERT_EQUAL(
        parse_config_bytes(middle_nul, sizeof(middle_nul) - 1, &config),
        CONFIG_PARSER_ERROR);
    CU_ASSERT_EQUAL(config.host[0], '\0');
    config_free_lists(&config);

    const char final_nul[] = "config mqtt\n"
                             "\toption host 'localhost'\0hidden";
    memset(&config, 0, sizeof(config));
    CU_ASSERT_EQUAL(
        parse_config_bytes(final_nul, sizeof(final_nul) - 1, &config),
        CONFIG_PARSER_ERROR);
    CU_ASSERT_EQUAL(config.host[0], '\0');
    config_free_lists(&config);

    const char final_nul_with_newline[] = "config mqtt\n"
                                          "\toption host 'localhost'\0hidden\n";
    memset(&config, 0, sizeof(config));
    CU_ASSERT_EQUAL(parse_config_bytes(final_nul_with_newline,
                                       sizeof(final_nul_with_newline) - 1,
                                       &config),
                    CONFIG_PARSER_ERROR);
    config_free_lists(&config);

    char oversized[MAX_LINE_LEN + 8];
    memset(oversized, 'a', sizeof(oversized) - 1);
    oversized[sizeof(oversized) - 1] = '\0';
    memset(&config, 0, sizeof(config));
    CU_ASSERT_EQUAL(
        parse_config_bytes(oversized, sizeof(oversized) - 1, &config),
        CONFIG_PARSER_ERROR);
    config_free_lists(&config);
}

void
test_config_canonical_numeric_options(void) {
    range_u32_t list[MAX_RANGES];
    memset(list, 0, sizeof(list));
    CU_ASSERT_EQUAL(parse_option_range("0", list), 0);
    CU_ASSERT_EQUAL(list[0].min, 0);
    CU_ASSERT_EQUAL(list[0].max, 0);

    const char *bad_numbers[] = {"01", "+1", "1a"};
    for (size_t i = 0; i < sizeof(bad_numbers) / sizeof(bad_numbers[0]); i++) {
        CU_ASSERT_EQUAL(parse_option_range(bad_numbers[i], list),
                        PARSE_RANGE_ERROR_INVALID_NUMBER);
    }
    CU_ASSERT_EQUAL(parse_option_range(" 1", list),
                    PARSE_RANGE_ERROR_INVALID_RANGE);
    CU_ASSERT_EQUAL(parse_option_range("1 ", list),
                    PARSE_RANGE_ERROR_INVALID_RANGE);
    CU_ASSERT_EQUAL(parse_option_range("-1", list),
                    PARSE_RANGE_ERROR_INVALID_RANGE);
    CU_ASSERT_EQUAL(parse_option_range("01-2", list),
                    PARSE_RANGE_ERROR_INVALID_RANGE);
    CU_ASSERT_EQUAL(parse_option_range("1-02", list),
                    PARSE_RANGE_ERROR_INVALID_RANGE);
    CU_ASSERT_EQUAL(parse_option_range("+1-2", list),
                    PARSE_RANGE_ERROR_INVALID_RANGE);
    CU_ASSERT_EQUAL(parse_option_range("1 - 2", list),
                    PARSE_RANGE_ERROR_INVALID_RANGE);
    CU_ASSERT_EQUAL(parse_option_range("1- 2", list),
                    PARSE_RANGE_ERROR_INVALID_RANGE);
    CU_ASSERT_EQUAL(parse_option_range("1 -2", list),
                    PARSE_RANGE_ERROR_INVALID_RANGE);
    CU_ASSERT_EQUAL(parse_option_range("1, 2", list), 0);
    CU_ASSERT_EQUAL(parse_option_range(" 1,2", list),
                    PARSE_RANGE_ERROR_INVALID_RANGE);

    const char *end = NULL;
    errno = 0;
    CU_ASSERT_EQUAL(strto_uint32("0", &end, 10), 0);
    CU_ASSERT_EQUAL(errno, 0);
    errno = 0;
    CU_ASSERT_EQUAL(strto_uint32("01", &end, 10), UINT32_MAX);
    CU_ASSERT_EQUAL(errno, EINVAL);
    errno = 0;
    CU_ASSERT_EQUAL(strto_uint32("+1", &end, 10), UINT32_MAX);
    CU_ASSERT_EQUAL(errno, EINVAL);
    errno = 0;
    CU_ASSERT_EQUAL(strto_uint32(" 1", &end, 10), UINT32_MAX);
    CU_ASSERT_EQUAL(errno, EINVAL);
    errno = 0;
    CU_ASSERT_EQUAL(strto_uint32("4294967296", &end, 10), UINT32_MAX);
    CU_ASSERT_EQUAL(errno, ERANGE);

    const char *bad_mqtt_ports[] = {"+1883", "01883", " 1883"};
    for (size_t i = 0; i < sizeof(bad_mqtt_ports) / sizeof(bad_mqtt_ports[0]);
         i++) {
        char text[256];
        snprintf(text,
                 sizeof(text),
                 "config mqtt\n"
                 "\toption port '%s'\n",
                 bad_mqtt_ports[i]);
        config_t config;
        memset(&config, 0, sizeof(config));
        CU_ASSERT_EQUAL(parse_config_text(text, &config),
                        CONFIG_PARSER_ERROR_INVALID_PORT);
        config_free_lists(&config);
    }

    const char *bad_slave_ids[] = {"+1", "01", " 1"};
    for (size_t i = 0; i < sizeof(bad_slave_ids) / sizeof(bad_slave_ids[0]);
         i++) {
        char text[512];
        snprintf(text,
                 sizeof(text),
                 "config rule\n"
                 "    option ip '::ffff:127.0.0.1/128'\n"
                 "    option port '502'\n"
                 "    option slave_id '%s'\n"
                 "    option function '3'\n"
                 "    option register_address '1'\n",
                 bad_slave_ids[i]);
        config_t config;
        memset(&config, 0, sizeof(config));
        CU_ASSERT_EQUAL(parse_config_text(text, &config),
                        CONFIG_PARSER_ERROR_INVALID_SLAVE_ID);
        config_free_lists(&config);
    }

    const char bad_function[] = "config rule\n"
                                "    option ip '::ffff:127.0.0.1/128'\n"
                                "    option port '502'\n"
                                "    option slave_id '1'\n"
                                "    option function '03'\n"
                                "    option register_address '1'\n";
    config_t config;
    memset(&config, 0, sizeof(config));
    CU_ASSERT_EQUAL(parse_config_text(bad_function, &config),
                    CONFIG_PARSER_ERROR_INVALID_FUNCTION_CODE);
    config_free_lists(&config);

    const char bad_register[] = "config rule\n"
                                "    option ip '::ffff:127.0.0.1/128'\n"
                                "    option port '502'\n"
                                "    option slave_id '1'\n"
                                "    option function '3'\n"
                                "    option register_address '01'\n";
    memset(&config, 0, sizeof(config));
    CU_ASSERT_EQUAL(parse_config_text(bad_register, &config),
                    CONFIG_PARSER_ERROR_INVALID_REGISTER_ADDRESS);
    config_free_lists(&config);

    CU_ASSERT_EQUAL(parse_serial_gateway_option("baudrate", "+9600"),
                    CONFIG_PARSER_ERROR_INVALID_SERIAL_GATEWAY);
    CU_ASSERT_EQUAL(parse_serial_gateway_option("baudrate", "09600"),
                    CONFIG_PARSER_ERROR_INVALID_SERIAL_GATEWAY);

    const char *bad_keepalives[] = {"060", "+60", " 60"};
    for (size_t i = 0; i < sizeof(bad_keepalives) / sizeof(bad_keepalives[0]);
         i++) {
        char text[256];
        snprintf(text,
                 sizeof(text),
                 "config mqtt\n"
                 "\toption keepalive '%s'\n",
                 bad_keepalives[i]);
        memset(&config, 0, sizeof(config));
        CU_ASSERT_EQUAL(parse_config_text(text, &config), CONFIG_PARSER_ERROR);
        config_free_lists(&config);
    }

    const char bad_inflight[] = "config mqtt\n"
                                "\toption max_inflight_requests '07'\n";
    memset(&config, 0, sizeof(config));
    CU_ASSERT_EQUAL(parse_config_text(bad_inflight, &config),
                    CONFIG_PARSER_ERROR);
    config_free_lists(&config);
}

void
test_config_rejects_mapped_overlap_cidrs(void) {
    const char *overlapping[] = {
        "::/64", "::/0", "::/80", "::ff80:0:0/81", "::fffe:0:0/95"};
    for (size_t i = 0; i < sizeof(overlapping) / sizeof(overlapping[0]); i++) {
        char text[512];
        snprintf(text,
                 sizeof(text),
                 "config rule\n"
                 "    option ip '%s'\n"
                 "    option port '502'\n"
                 "    option slave_id '1'\n"
                 "    option function '3'\n"
                 "    option register_address '1'\n",
                 overlapping[i]);
        config_t config;
        memset(&config, 0, sizeof(config));
        CU_ASSERT_EQUAL(parse_config_text(text, &config),
                        CONFIG_PARSER_ERROR_AMBIGUOUS_MAPPED_CIDR);
        CU_ASSERT_PTR_NULL(config.head);
        config_free_lists(&config);
    }

    const char *allowed[] = {"fe80::/64", "::1/128", "2001:db8::/64"};
    for (size_t i = 0; i < sizeof(allowed) / sizeof(allowed[0]); i++) {
        char text[512];
        snprintf(text,
                 sizeof(text),
                 "config rule\n"
                 "    option ip '%s'\n"
                 "    option port '502'\n"
                 "    option slave_id '1'\n"
                 "    option function '3'\n"
                 "    option register_address '1'\n",
                 allowed[i]);
        config_t config;
        memset(&config, 0, sizeof(config));
        CU_ASSERT_EQUAL(parse_config_text(text, &config), 0);
        CU_ASSERT_PTR_NOT_NULL_FATAL(config.head);
        CU_ASSERT_TRUE(config.head->has_ip_range);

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
        CU_ASSERT_EQUAL(filter_match(config.head, &request), -1);
        config_free_lists(&config);
    }

    const char link_local_rule[] = "config rule\n"
                                   "    option ip 'fe80::/64'\n"
                                   "    option port '502'\n"
                                   "    option slave_id '1'\n"
                                   "    option function '3'\n"
                                   "    option register_address '1'\n";
    config_t config;
    memset(&config, 0, sizeof(config));
    CU_ASSERT_EQUAL(parse_config_text(link_local_rule, &config), 0);
    CU_ASSERT_PTR_NOT_NULL_FATAL(config.head);
    request_t request;
    memset(&request, 0, sizeof(request));
    request.format = 0;
    request.ip_type = IP_TYPE_IPV6;
    strncpy(request.ip, "fe80::1234", sizeof(request.ip) - 1);
    strncpy(request.port, "502", sizeof(request.port) - 1);
    request.slave_id = 1;
    request.function = 3;
    request.register_addr = 1;
    request.register_count = 1;
    CU_ASSERT_EQUAL(filter_match(config.head, &request), 0);
    config_free_lists(&config);
}

void
test_config_keepalive_bounds(void) {
    const char *bad_keepalives[] = {"1", "2", "3", "4"};
    for (size_t i = 0; i < sizeof(bad_keepalives) / sizeof(bad_keepalives[0]);
         i++) {
        char text[256];
        snprintf(text,
                 sizeof(text),
                 "config mqtt\n"
                 "\toption keepalive '%s'\n",
                 bad_keepalives[i]);
        config_t config;
        memset(&config, 0, sizeof(config));
        CU_ASSERT_EQUAL(parse_config_text(text, &config), CONFIG_PARSER_ERROR);
        config_free_lists(&config);
    }

    const char *good_keepalives[] = {"0", "5", "65535"};
    for (size_t i = 0; i < sizeof(good_keepalives) / sizeof(good_keepalives[0]);
         i++) {
        char text[256];
        snprintf(text,
                 sizeof(text),
                 "config mqtt\n"
                 "\toption keepalive '%s'\n",
                 good_keepalives[i]);
        config_t config;
        memset(&config, 0, sizeof(config));
        CU_ASSERT_EQUAL(parse_config_text(text, &config), 0);
        CU_ASSERT_EQUAL(config.keepalive,
                        (uint16_t)strtoul(good_keepalives[i], NULL, 10));
        config_free_lists(&config);
    }

    const char overflow_keepalive[] = "config mqtt\n"
                                      "\toption keepalive '65536'\n";
    config_t config;
    memset(&config, 0, sizeof(config));
    CU_ASSERT_EQUAL(parse_config_text(overflow_keepalive, &config),
                    CONFIG_PARSER_ERROR);
    config_free_lists(&config);

    init_minimal_valid_config(&config);
    for (uint16_t keepalive = 1; keepalive <= 4; keepalive++) {
        config.keepalive = keepalive;
        CU_ASSERT_NOT_EQUAL(validate_config(&config), 0);
    }
    config.keepalive = 0;
    CU_ASSERT_EQUAL(validate_config(&config), 0);
    config.keepalive = 5;
    CU_ASSERT_EQUAL(validate_config(&config), 0);
    config.keepalive = 65535;
    CU_ASSERT_EQUAL(validate_config(&config), 0);
    config.keepalive = 1;
    CU_ASSERT_EQUAL(validate_config(&config), -14);
}

void
test_config_rejects_overlong_line_bounded(void) {
    const size_t payload_length = 128U * 1024U;
    char *payload = malloc(payload_length + 1);
    CU_ASSERT_PTR_NOT_NULL_FATAL(payload);
    memset(payload, 'a', payload_length);
    payload[payload_length] = '\0';

    const char prefix[] = "config mqtt\n\toption host '";
    const char suffix[] = "'\n";
    size_t total = sizeof(prefix) - 1 + payload_length + sizeof(suffix) - 1 + 1;
    char *input = malloc(total);
    CU_ASSERT_PTR_NOT_NULL_FATAL(input);
    int written = snprintf(input, total, "%s%s%s", prefix, payload, suffix);
    CU_ASSERT_TRUE(written > 0 && (size_t)written < total);

    config_t config;
    memset(&config, 0, sizeof(config));
    CU_ASSERT_EQUAL(parse_config_text(input, &config), CONFIG_PARSER_ERROR);
    CU_ASSERT_EQUAL(config.host[0], '\0');
    config_free_lists(&config);
    free(input);

    const char comment_prefix[] = "config mqtt\n\toption host 'localhost'\n#";
    total = sizeof(comment_prefix) - 1 + payload_length + 2;
    input = malloc(total);
    CU_ASSERT_PTR_NOT_NULL_FATAL(input);
    written = snprintf(input, total, "%s%s\n", comment_prefix, payload);
    CU_ASSERT_TRUE(written > 0 && (size_t)written < total);
    memset(&config, 0, sizeof(config));
    CU_ASSERT_EQUAL(parse_config_text(input, &config), CONFIG_PARSER_ERROR);
    CU_ASSERT_STRING_EQUAL(config.host, "localhost");
    config_free_lists(&config);
    free(input);
    free(payload);

    memset(&config, 0, sizeof(config));
    CU_ASSERT_EQUAL(
        parse_config_text("config mqtt\n\toption host 'localhost'", &config),
        0);
    CU_ASSERT_STRING_EQUAL(config.host, "localhost");
    config_free_lists(&config);

    memset(&config, 0, sizeof(config));
    CU_ASSERT_EQUAL(
        parse_config_text("config mqtt\r\n\toption host 'localhost'\r\n",
                          &config),
        0);
    CU_ASSERT_STRING_EQUAL(config.host, "localhost");
    config_free_lists(&config);
}

static void
init_valid_serial_gateway(serial_gateway_t *gateway) {
    memset(gateway, 0, sizeof(*gateway));
    strcpy(gateway->id, "ttyusb0");
    strcpy(gateway->device, "/dev/ttyUSB0");
    gateway->baudrate = 9600;
    gateway->parity = 'N';
    gateway->data_bits = 8;
    gateway->stop_bits = 1;
    gateway->slave_id = 1;
}

void
test_validate_config_serial_gateway_fields(void) {
    config_t config;
    init_minimal_valid_config(&config);
    serial_gateway_t gateway;
    init_valid_serial_gateway(&gateway);
    config.serial_head = &gateway;
    CU_ASSERT_EQUAL(validate_config(&config), 0);

    gateway.id[0] = '\0';
    CU_ASSERT_NOT_EQUAL(validate_config(&config), 0);
    strcpy(gateway.id, "bad:id");
    CU_ASSERT_NOT_EQUAL(validate_config(&config), 0);
    memset(gateway.id, 'a', sizeof(gateway.id));
    CU_ASSERT_NOT_EQUAL(validate_config(&config), 0);
    strcpy(gateway.id, "ttyusb0");

    gateway.device[0] = '\0';
    CU_ASSERT_NOT_EQUAL(validate_config(&config), 0);
    memset(gateway.device, 'd', sizeof(gateway.device));
    CU_ASSERT_NOT_EQUAL(validate_config(&config), 0);
    strcpy(gateway.device, "ttyUSB0");
    CU_ASSERT_NOT_EQUAL(validate_config(&config), 0);
    strcpy(gateway.device, "/dev/ttyUSB0");

    gateway.baudrate = 299;
    CU_ASSERT_NOT_EQUAL(validate_config(&config), 0);
    gateway.baudrate = 4000001;
    CU_ASSERT_NOT_EQUAL(validate_config(&config), 0);
    gateway.baudrate = 9600;

    gateway.parity = 'X';
    CU_ASSERT_NOT_EQUAL(validate_config(&config), 0);
    gateway.parity = 'N';

    gateway.data_bits = 4;
    CU_ASSERT_NOT_EQUAL(validate_config(&config), 0);
    gateway.data_bits = 9;
    CU_ASSERT_NOT_EQUAL(validate_config(&config), 0);
    gateway.data_bits = 8;

    gateway.stop_bits = 0;
    CU_ASSERT_NOT_EQUAL(validate_config(&config), 0);
    gateway.stop_bits = 3;
    CU_ASSERT_NOT_EQUAL(validate_config(&config), 0);
    gateway.stop_bits = 1;

    gateway.slave_id = 248;
    CU_ASSERT_NOT_EQUAL(validate_config(&config), 0);
    gateway.slave_id = 1;

    CU_ASSERT_EQUAL(validate_config(&config), 0);
    config.serial_head = NULL;
}

void
test_config_programmatic_rule_validation(void) {
    config_t config;
    memset(&config, 0, sizeof(config));

    rule_t rule;
    memset(&rule, 0, sizeof(rule));
    strcpy(rule.ip, "::ffff:127.0.0.1/128");
    rule.port[0].initialized = 1;
    rule.port[0].min = 502;
    rule.port[0].max = 502;
    rule.slave_id = 1;
    rule.function = 3;
    rule.register_addr[0].initialized = 1;
    rule.register_addr[0].min = 1;
    rule.register_addr[0].max = 1;
    CU_ASSERT_EQUAL(handle_filter_row(&config, &rule), 0);
    filter_free(&config.head);

    memset(&rule, 0, sizeof(rule));
    strcpy(rule.serial_id, "bad:id");
    rule.slave_id = 1;
    rule.function = 3;
    rule.register_addr[0].initialized = 1;
    rule.register_addr[0].min = 1;
    rule.register_addr[0].max = 1;
    CU_ASSERT_EQUAL(handle_filter_row(&config, &rule), CONFIG_PARSER_ERROR);
    CU_ASSERT_PTR_NULL(config.head);

    memset(&rule, 0, sizeof(rule));
    strcpy(rule.serial_id, "*");
    rule.slave_id = 1;
    rule.function = 3;
    rule.register_addr[0].initialized = 1;
    rule.register_addr[0].min = 1;
    rule.register_addr[0].max = 1;
    CU_ASSERT_EQUAL(handle_filter_row(&config, &rule), 0);
    CU_ASSERT_PTR_NOT_NULL_FATAL(config.head);
    CU_ASSERT_EQUAL(config.head->applies_serial, 1);
    CU_ASSERT_STRING_EQUAL(config.head->serial_id, "*");
    filter_free(&config.head);

    memset(&rule, 0, sizeof(rule));
    strcpy(rule.ip, "::ffff:127.0.0.1/128");
    rule.port[0].initialized = 1;
    rule.port[0].min = 502;
    rule.port[0].max = 502;
    rule.slave_id = 248;
    rule.function = 3;
    rule.register_addr[0].initialized = 1;
    rule.register_addr[0].min = 1;
    rule.register_addr[0].max = 1;
    CU_ASSERT_EQUAL(handle_filter_row(&config, &rule),
                    CONFIG_PARSER_ERROR_INVALID_SLAVE_ID);
    CU_ASSERT_PTR_NULL(config.head);

    rule.slave_id = 1;
    strcpy(rule.serial_id, "ttyusb0");
    CU_ASSERT_EQUAL(handle_filter_row(&config, &rule), CONFIG_PARSER_ERROR);
    CU_ASSERT_PTR_NULL(config.head);

    memset(&rule.serial_id, 0, sizeof(rule.serial_id));
    memset(rule.ip, 'i', sizeof(rule.ip));
    CU_ASSERT_EQUAL(handle_filter_row(&config, &rule),
                    CONFIG_PARSER_ERROR_INVALID_IP);
    CU_ASSERT_PTR_NULL(config.head);
}

void
test_validate_config_filter_selectors(void) {
    config_t config;
    init_minimal_valid_config(&config);

    filter_t *filter = filter_new();
    CU_ASSERT_PTR_NOT_NULL_FATAL(filter);
    config.head = filter;
    filter->applies_serial = 1;
    filter->slave_id = 1;
    filter->function_code = 3;
    filter->register_address_min = 1;
    filter->register_address_max = 10;

    strcpy(filter->serial_id, "");
    CU_ASSERT_EQUAL(validate_config(&config), -12);
    strcpy(filter->serial_id, "bad:id");
    CU_ASSERT_EQUAL(validate_config(&config), -12);
    strcpy(filter->serial_id, "missing");
    CU_ASSERT_EQUAL(validate_config(&config), -12);
    strcpy(filter->serial_id, "*");
    CU_ASSERT_EQUAL(validate_config(&config), 0);

    serial_gateway_t gateway;
    init_valid_serial_gateway(&gateway);
    config.serial_head = &gateway;
    strcpy(filter->serial_id, "ttyusb0");
    CU_ASSERT_EQUAL(validate_config(&config), 0);
    filter_free(&config.head);
    config.serial_head = NULL;

    filter = filter_new();
    CU_ASSERT_PTR_NOT_NULL_FATAL(filter);
    config.head = filter;
    filter->applies_tcp = 1;
    filter->has_port_range = 1;
    filter->port_min = 502;
    filter->port_max = 502;
    filter->slave_id = 1;
    filter->function_code = 3;
    filter->register_address_min = 1;
    filter->register_address_max = 10;
    CU_ASSERT_EQUAL(validate_config(&config), -16);

    filter->has_ip_range = 1;
    CU_ASSERT_EQUAL(ip_cidr_to_in6("::ffff:192.168.1.0/120", &filter->iprange),
                    0);
    CU_ASSERT_EQUAL(validate_config(&config), 0);

    filter->has_hostname = 1;
    strcpy(filter->hostname, "localhost");
    CU_ASSERT_EQUAL(validate_config(&config), -16);
    filter->has_hostname = 0;

    filter->has_port_range = 0;
    CU_ASSERT_EQUAL(validate_config(&config), -16);
    filter->has_port_range = 1;
    filter->port_min = 0;
    CU_ASSERT_EQUAL(validate_config(&config), -16);
    filter->port_min = 502;
    filter->port_max = 501;
    CU_ASSERT_EQUAL(validate_config(&config), -16);
    filter->port_max = 65535;
    CU_ASSERT_EQUAL(validate_config(&config), 0);

    filter->has_ip_range = 0;
    filter->has_hostname = 1;
    filter->hostname[0] = '\0';
    CU_ASSERT_EQUAL(validate_config(&config), -16);
    strcpy(filter->hostname, "bad host");
    CU_ASSERT_EQUAL(validate_config(&config), -16);
    strcpy(filter->hostname, "localhost");
    CU_ASSERT_EQUAL(validate_config(&config), 0);
    CU_ASSERT_TRUE(filter->pinned_address_count > 0);

    filter_free(&config.head);

    config.head = NULL;
    CU_ASSERT_EQUAL(validate_config(&config), 0);
}

void
test_config_max_request_timeout_default_and_bounds(void) {
    config_t config;
    memset(&config, 0, sizeof(config));
    CU_ASSERT_EQUAL(
        parse_config_text("config mqtt\n\toption host 'localhost'\n", &config),
        0);
    CU_ASSERT_EQUAL(config.max_request_timeout, 60);
    config_free_lists(&config);

    config_t preserved;
    memset(&preserved, 0, sizeof(preserved));
    preserved.max_request_timeout = 42;
    CU_ASSERT_EQUAL(parse_config_text(
                        "config mqtt\n\toption host 'localhost'\n", &preserved),
                    0);
    CU_ASSERT_EQUAL(preserved.max_request_timeout, 42);
    config_free_lists(&preserved);

    const char *good_values[] = {"1", "60", "999"};
    for (size_t i = 0; i < sizeof(good_values) / sizeof(good_values[0]); i++) {
        char text[160];
        int written = snprintf(text,
                               sizeof(text),
                               "config mqtt\n"
                               "\toption max_request_timeout '%s'\n",
                               good_values[i]);
        CU_ASSERT_TRUE(written > 0 && (size_t)written < sizeof(text));

        memset(&config, 0, sizeof(config));
        CU_ASSERT_EQUAL(parse_config_text(text, &config), 0);
        CU_ASSERT_EQUAL(config.max_request_timeout,
                        (uint16_t)strtoul(good_values[i], NULL, 10));
        config_free_lists(&config);
    }

    const char *bad_values[] = {"0",
                                "1000",
                                "65535",
                                "65536",
                                "060",
                                "+60",
                                " 60",
                                "60 ",
                                "60x",
                                "",
                                "00000000060"};
    for (size_t i = 0; i < sizeof(bad_values) / sizeof(bad_values[0]); i++) {
        char text[160];
        int written = snprintf(text,
                               sizeof(text),
                               "config mqtt\n"
                               "\toption max_request_timeout '%s'\n",
                               bad_values[i]);
        CU_ASSERT_TRUE(written > 0 && (size_t)written < sizeof(text));

        memset(&config, 0, sizeof(config));
        CU_ASSERT_EQUAL(parse_config_text(text, &config),
                        CONFIG_PARSER_ERROR_INVALID_MAX_REQUEST_TIMEOUT);
        CU_ASSERT_EQUAL(config.max_request_timeout, 60);
        config_free_lists(&config);
    }

    init_minimal_valid_config(&config);
    CU_ASSERT_EQUAL(config.max_request_timeout, 0);
    CU_ASSERT_EQUAL(validate_config(&config), 0);
    CU_ASSERT_EQUAL(config.max_request_timeout, 60);
    config.max_request_timeout = 1000;
    CU_ASSERT_EQUAL(validate_config(&config), -18);
    config.max_request_timeout = 999;
    CU_ASSERT_EQUAL(validate_config(&config), 0);
}

void
test_config_clean_session_requires_true(void) {
    const char *true_values[] = {"true", "1"};
    for (size_t i = 0; i < sizeof(true_values) / sizeof(true_values[0]); i++) {
        char text[160];
        int written = snprintf(text,
                               sizeof(text),
                               "config mqtt\n"
                               "\toption clean_session '%s'\n",
                               true_values[i]);
        CU_ASSERT_TRUE(written > 0 && (size_t)written < sizeof(text));

        config_t config;
        memset(&config, 0, sizeof(config));
        CU_ASSERT_EQUAL(parse_config_text(text, &config), 0);
        CU_ASSERT_EQUAL(config.clean_session, 1);
        config_free_lists(&config);
    }

    const char *false_values[] = {"false", "0"};
    for (size_t i = 0; i < sizeof(false_values) / sizeof(false_values[0]);
         i++) {
        char text[160];
        int written = snprintf(text,
                               sizeof(text),
                               "config mqtt\n"
                               "\toption clean_session '%s'\n",
                               false_values[i]);
        CU_ASSERT_TRUE(written > 0 && (size_t)written < sizeof(text));

        config_t config;
        memset(&config, 0, sizeof(config));
        config.clean_session = 1;
        CU_ASSERT_EQUAL(parse_config_text(text, &config),
                        CONFIG_PARSER_ERROR_CLEAN_SESSION_REQUIRED);
        CU_ASSERT_EQUAL(config.clean_session, 1);
        config_free_lists(&config);
    }

    config_t config;
    memset(&config, 0, sizeof(config));
    CU_ASSERT_EQUAL(
        parse_config_text("config mqtt\n\toption host 'localhost'\n", &config),
        0);
    CU_ASSERT_EQUAL(config.clean_session, 1);
    config_free_lists(&config);

    memset(&config, 0, sizeof(config));
    CU_ASSERT_EQUAL(parse_config_text("config mqtt\n"
                                      "\toption clean_session 'maybe'\n",
                                      &config),
                    CONFIG_PARSER_ERROR);
    config_free_lists(&config);

    init_minimal_valid_config(&config);
    config.clean_session = 0;
    CU_ASSERT_EQUAL(validate_config(&config), -17);
    config.clean_session = 1;
    CU_ASSERT_EQUAL(validate_config(&config), 0);
}

void
test_validate_config_max_inflight_requests_bounds(void) {
    config_t config;
    init_minimal_valid_config(&config);

    config.max_inflight_requests = 0;
    CU_ASSERT_EQUAL(validate_config(&config), -19);
    config.max_inflight_requests = 1;
    CU_ASSERT_EQUAL(validate_config(&config), 0);
    config.max_inflight_requests = 20;
    CU_ASSERT_EQUAL(validate_config(&config), 0);
    config.max_inflight_requests = CONFIG_MAX_INFLIGHT_REQUESTS;
    CU_ASSERT_EQUAL(validate_config(&config), 0);
    config.max_inflight_requests = CONFIG_MAX_INFLIGHT_REQUESTS + 1;
    CU_ASSERT_EQUAL(validate_config(&config), -19);
    config.max_inflight_requests = UINT16_MAX;
    CU_ASSERT_EQUAL(validate_config(&config), -19);
    config.max_inflight_requests = 20;
    config.reconnect_delay = 0;
    CU_ASSERT_EQUAL(validate_config(&config), 0);
    CU_ASSERT_EQUAL(config.reconnect_delay, 5);

    config_t parsed;
    memset(&parsed, 0, sizeof(parsed));
    CU_ASSERT_EQUAL(
        parse_config_text("config mqtt\n\toption host 'localhost'\n", &parsed),
        0);
    CU_ASSERT_EQUAL(parsed.max_inflight_requests, 20);
    config_free_lists(&parsed);
}

void
test_validate_config_filter_fields(void) {
    config_t config;
    init_minimal_valid_config(&config);

    filter_t *filter = filter_new();
    CU_ASSERT_PTR_NOT_NULL_FATAL(filter);
    config.head = filter;
    filter->applies_tcp = 1;
    filter->has_ip_range = 1;
    CU_ASSERT_EQUAL(ip_cidr_to_in6("::ffff:192.168.1.0/120", &filter->iprange),
                    0);
    filter->has_port_range = 1;
    filter->port_min = 502;
    filter->port_max = 502;
    filter->slave_id = 1;
    filter->function_code = 3;
    filter->register_address_min = 1;
    filter->register_address_max = 10;
    CU_ASSERT_EQUAL(validate_config(&config), 0);

    // Programmatically constructed ranges must have a nonzero, contiguous
    // prefix and must not ambiguously overlap the IPv4-mapped block.
    iprange_t saved_range = filter->iprange;
    memset(&filter->iprange, 0, sizeof(filter->iprange));
    CU_ASSERT_EQUAL(validate_config(&config), -16);
    filter->iprange = saved_range;
    filter->iprange.netmask.s6_addr[5] = 0;
    CU_ASSERT_EQUAL(validate_config(&config), -16);
    filter->iprange = saved_range;
    memset(&filter->iprange.ipaddr, 0, sizeof(filter->iprange.ipaddr));
    CU_ASSERT_EQUAL(cidr_to_netmask(64, &filter->iprange.netmask), 0);
    CU_ASSERT_EQUAL(validate_config(&config), -16);
    filter->iprange = saved_range;
    CU_ASSERT_EQUAL(validate_config(&config), 0);

    filter->slave_id = 0;
    CU_ASSERT_EQUAL(validate_config(&config), -16);
    filter->slave_id = 248;
    CU_ASSERT_EQUAL(validate_config(&config), -16);
    filter->slave_id = 247;
    CU_ASSERT_EQUAL(validate_config(&config), 0);
    filter->slave_id = 1;

    const uint8_t supported_functions[] = {1, 2, 3, 4, 5, 6, 15, 16};
    for (size_t i = 0;
         i < sizeof(supported_functions) / sizeof(supported_functions[0]);
         i++) {
        filter->function_code = supported_functions[i];
        CU_ASSERT_EQUAL(validate_config(&config), 0);
    }
    const uint8_t unsupported_functions[] = {
        0, 7, 8, 9, 10, 11, 12, 13, 14, 17, 255};
    for (size_t i = 0;
         i < sizeof(unsupported_functions) / sizeof(unsupported_functions[0]);
         i++) {
        filter->function_code = unsupported_functions[i];
        CU_ASSERT_EQUAL(validate_config(&config), -16);
    }
    filter->function_code = 3;

    filter->register_address_min = 0;
    CU_ASSERT_EQUAL(validate_config(&config), -16);
    filter->register_address_min = 11;
    filter->register_address_max = 10;
    CU_ASSERT_EQUAL(validate_config(&config), -16);
    filter->register_address_min = 1;
    filter->register_address_max = 65537;
    CU_ASSERT_EQUAL(validate_config(&config), -16);
    filter->register_address_min = 65537;
    filter->register_address_max = 65537;
    CU_ASSERT_EQUAL(validate_config(&config), -16);
    filter->register_address_min = 1;
    filter->register_address_max = 65536;
    CU_ASSERT_EQUAL(validate_config(&config), 0);
    filter->register_address_min = 1;
    filter->register_address_max = 10;

    filter->port_min = 0;
    CU_ASSERT_EQUAL(validate_config(&config), -16);
    filter->port_min = 503;
    filter->port_max = 502;
    CU_ASSERT_EQUAL(validate_config(&config), -16);
    filter->port_min = 1;
    filter->port_max = 65535;
    CU_ASSERT_EQUAL(validate_config(&config), 0);
    filter->port_min = 502;
    filter->port_max = 502;

    filter->has_port_range = 0;
    CU_ASSERT_EQUAL(validate_config(&config), -16);
    filter->has_port_range = 2;
    CU_ASSERT_EQUAL(validate_config(&config), -16);
    filter->has_port_range = 1;
    CU_ASSERT_EQUAL(validate_config(&config), 0);

    filter_free(&config.head);
}

void
test_validate_config_filter_programmatic_targets(void) {
    config_t config;
    init_minimal_valid_config(&config);

    filter_t *filter = filter_new();
    CU_ASSERT_PTR_NOT_NULL_FATAL(filter);
    config.head = filter;
    filter->slave_id = 1;
    filter->function_code = 3;
    filter->register_address_min = 1;
    filter->register_address_max = 10;

    CU_ASSERT_EQUAL(validate_config(&config), -16);
    filter->applies_serial = 1;
    CU_ASSERT_EQUAL(validate_config(&config), -12);
    strcpy(filter->serial_id, "*");
    CU_ASSERT_EQUAL(validate_config(&config), 0);

    filter->has_ip_range = 1;
    CU_ASSERT_EQUAL(ip_cidr_to_in6("::ffff:192.168.1.0/120", &filter->iprange),
                    0);
    CU_ASSERT_EQUAL(validate_config(&config), -16);
    filter->has_ip_range = 0;
    filter->has_port_range = 1;
    filter->port_min = 502;
    filter->port_max = 502;
    CU_ASSERT_EQUAL(validate_config(&config), -16);
    filter->has_port_range = 0;

    filter->applies_tcp = 1;
    CU_ASSERT_EQUAL(validate_config(&config), -16);
    filter->applies_tcp = 0;

    strcpy(filter->serial_id, "");
    CU_ASSERT_EQUAL(validate_config(&config), -12);
    strcpy(filter->serial_id, "bad:id");
    CU_ASSERT_EQUAL(validate_config(&config), -12);
    strcpy(filter->serial_id, "missing");
    CU_ASSERT_EQUAL(validate_config(&config), -12);
    serial_gateway_t gateway;
    init_valid_serial_gateway(&gateway);
    config.serial_head = &gateway;
    strcpy(filter->serial_id, "ttyusb0");
    CU_ASSERT_EQUAL(validate_config(&config), 0);
    strcpy(filter->serial_id, "*");
    CU_ASSERT_EQUAL(validate_config(&config), 0);
    config.serial_head = NULL;

    filter->applies_serial = 0;
    filter->applies_tcp = 1;
    filter->has_port_range = 1;
    filter->port_min = 502;
    filter->port_max = 502;
    CU_ASSERT_EQUAL(validate_config(&config), -16);

    filter->has_ip_range = 1;
    CU_ASSERT_EQUAL(ip_cidr_to_in6("::ffff:192.168.1.0/120", &filter->iprange),
                    0);
    CU_ASSERT_EQUAL(validate_config(&config), 0);

    filter->has_hostname = 1;
    strcpy(filter->hostname, "localhost");
    CU_ASSERT_EQUAL(validate_config(&config), -16);
    filter->has_ip_range = 0;
    CU_ASSERT_EQUAL(validate_config(&config), 0);
    CU_ASSERT_TRUE(filter->pinned_address_count > 0);

    filter->hostname[0] = '\0';
    CU_ASSERT_EQUAL(validate_config(&config), -16);
    strcpy(filter->hostname, "bad host");
    CU_ASSERT_EQUAL(validate_config(&config), -16);
    memset(filter->hostname, 'a', sizeof(filter->hostname));
    CU_ASSERT_EQUAL(validate_config(&config), -16);
    strcpy(filter->hostname, "localhost");
    CU_ASSERT_EQUAL(validate_config(&config), 0);
    CU_ASSERT_TRUE(filter->pinned_address_count > 0);

    filter->has_hostname = 0;
    CU_ASSERT_EQUAL(validate_config(&config), -16);
    filter->has_hostname = 1;
    filter->has_ip_range = 2;
    CU_ASSERT_EQUAL(validate_config(&config), -16);
    filter->has_hostname = 0;
    filter->has_ip_range = 1;
    CU_ASSERT_EQUAL(ip_cidr_to_in6("::ffff:192.168.1.0/120", &filter->iprange),
                    0);
    CU_ASSERT_EQUAL(validate_config(&config), 0);

    filter_free(&config.head);
}

void
test_config_tls_version_options(void) {
    const char *valid_versions[] = {"tlsv1.2", "tlsv1.3"};
    for (size_t i = 0; i < sizeof(valid_versions) / sizeof(valid_versions[0]);
         i++) {
        char text[128];
        int written = snprintf(text,
                               sizeof(text),
                               "config mqtt\n"
                               "\toption tls_version '%s'\n",
                               valid_versions[i]);
        CU_ASSERT_TRUE(written > 0 && (size_t)written < sizeof(text));
        config_t config;
        memset(&config, 0, sizeof(config));
        CU_ASSERT_EQUAL(parse_config_text(text, &config), 0);
        CU_ASSERT_STRING_EQUAL(config.tls_version, valid_versions[i]);
        config_free_lists(&config);
    }

    const char *invalid_versions[] = {
        "", "tlsv1", "tlsv1.0", "tlsv1.1", "sslv2", "sslv3", "tlsv1.4"};
    for (size_t i = 0;
         i < sizeof(invalid_versions) / sizeof(invalid_versions[0]);
         i++) {
        char text[128];
        int written = snprintf(text,
                               sizeof(text),
                               "config mqtt\n"
                               "\toption tls_version '%s'\n",
                               invalid_versions[i]);
        CU_ASSERT_TRUE(written > 0 && (size_t)written < sizeof(text));
        config_t config;
        memset(&config, 0, sizeof(config));
        CU_ASSERT_EQUAL(parse_config_text(text, &config),
                        CONFIG_PARSER_ERROR_INVALID_TLS_VERSION);
        config_free_lists(&config);
    }
}

void
test_validate_config_hostname_pinning(void) {
    config_t config;
    init_minimal_valid_config(&config);
    CU_ASSERT_EQUAL(parse_config_text("config rule\n"
                                      "    option ip 'localhost'\n"
                                      "    option port '502'\n"
                                      "    option slave_id '1'\n"
                                      "    option function '3'\n"
                                      "    option register_address '1-10'\n",
                                      &config),
                    0);
    CU_ASSERT_PTR_NOT_NULL_FATAL(config.head);
    CU_ASSERT_TRUE(config.head->has_hostname);
    CU_ASSERT_EQUAL(config.head->pinned_address_count, 0);
    CU_ASSERT_EQUAL(validate_config(&config), 0);
    CU_ASSERT_TRUE(config.head->pinned_address_count > 0);
    CU_ASSERT_TRUE(config.head->pinned_address_count <=
                   FILTER_MAX_PINNED_ADDRESSES);

    for (size_t i = 0; i < config.head->pinned_address_count; i++) {
        const char *address = config.head->pinned_addresses[i];
        uint8_t type = config.head->pinned_address_types[i];
        CU_ASSERT_NOT_EQUAL(
            memchr(address, '\0', sizeof(config.head->pinned_addresses[i])),
            NULL);
        CU_ASSERT_TRUE(type == IP_TYPE_IPV4 || type == IP_TYPE_IPV6);
        if (type == IP_TYPE_IPV4) {
            struct in_addr parsed;
            CU_ASSERT_EQUAL(inet_pton(AF_INET, address, &parsed), 1);
        } else if (type == IP_TYPE_IPV6) {
            struct in6_addr parsed;
            CU_ASSERT_EQUAL(inet_pton(AF_INET6, address, &parsed), 1);
        }
        for (size_t j = i + 1; j < config.head->pinned_address_count; j++) {
            CU_ASSERT_TRUE(strcmp(address, config.head->pinned_addresses[j]) !=
                           0);
        }
    }

    request_t request;
    memset(&request, 0, sizeof(request));
    request.format = 0;
    request.ip_type = IP_TYPE_HOSTNAME;
    strncpy(request.ip, "localhost", sizeof(request.ip) - 1);
    strncpy(request.port, "502", sizeof(request.port) - 1);
    request.slave_id = 1;
    request.function = 3;
    request.register_addr = 1;
    request.register_count = 1;
    CU_ASSERT_EQUAL(filter_match(config.head, &request), 0);
    CU_ASSERT_STRING_EQUAL(request.resolved_ip,
                           config.head->pinned_addresses[0]);
    CU_ASSERT_EQUAL(request.resolved_ip_type,
                    config.head->pinned_address_types[0]);
    CU_ASSERT_STRING_EQUAL(request.ip, "localhost");
    config_free_lists(&config);
}

void
test_validate_config_rejects_unresolvable_hostname(void) {
    config_t config;
    init_minimal_valid_config(&config);
    CU_ASSERT_EQUAL(parse_config_text("config rule\n"
                                      "    option ip "
                                      "'does-not-resolve.invalid'\n"
                                      "    option port '502'\n"
                                      "    option slave_id '1'\n"
                                      "    option function '3'\n"
                                      "    option register_address '1-10'\n",
                                      &config),
                    0);
    CU_ASSERT_PTR_NOT_NULL_FATAL(config.head);
    CU_ASSERT_TRUE(config.head->has_hostname);
    CU_ASSERT_EQUAL(validate_config(&config),
                    CONFIG_PARSER_ERROR_HOSTNAME_RESOLUTION);
    CU_ASSERT_EQUAL(config.head->pinned_address_count, 0);

    request_t request;
    memset(&request, 0, sizeof(request));
    request.format = 0;
    request.ip_type = IP_TYPE_HOSTNAME;
    strncpy(request.ip, "does-not-resolve.invalid", sizeof(request.ip) - 1);
    strncpy(request.port, "502", sizeof(request.port) - 1);
    request.slave_id = 1;
    request.function = 3;
    request.register_addr = 1;
    request.register_count = 1;
    CU_ASSERT_EQUAL(filter_match(config.head, &request), -1);
    CU_ASSERT_EQUAL(request.resolved_ip[0], '\0');
    config_free_lists(&config);
}

void
test_validate_config_hostname_resolution_cache_slices(void) {
    config_t config;
    init_minimal_valid_config(&config);
    CU_ASSERT_EQUAL(parse_config_text("config rule\n"
                                      "    option ip 'localhost'\n"
                                      "    option port '502,503'\n"
                                      "    option slave_id '1'\n"
                                      "    option function '3'\n"
                                      "    option register_address '1-2,3-4'\n"
                                      "config rule\n"
                                      "    option ip 'LOCALHOST'\n"
                                      "    option port '504'\n"
                                      "    option slave_id '1'\n"
                                      "    option function '3'\n"
                                      "    option register_address '1-2'\n",
                                      &config),
                    0);
    CU_ASSERT_PTR_NOT_NULL_FATAL(config.head);
    CU_ASSERT_PTR_NOT_NULL_FATAL(config.head->next);

    for (filter_t *filter = config.head->next; filter != NULL;
         filter = filter->next) {
        filter->pinned_address_count = 1;
        memset(filter->pinned_addresses, 0, sizeof(filter->pinned_addresses));
        strncpy(filter->pinned_addresses[0],
                "203.0.113.99",
                sizeof(filter->pinned_addresses[0]) - 1);
        memset(filter->pinned_address_types,
               0,
               sizeof(filter->pinned_address_types));
        filter->pinned_address_types[0] = IP_TYPE_IPV4;
    }

    CU_ASSERT_EQUAL(validate_config(&config), 0);
    filter_t *first = config.head;
    CU_ASSERT_TRUE(first->pinned_address_count > 0);
    CU_ASSERT_TRUE(first->pinned_address_count <= FILTER_MAX_PINNED_ADDRESSES);

    for (filter_t *filter = config.head->next; filter != NULL;
         filter = filter->next) {
        CU_ASSERT_EQUAL(filter->pinned_address_count,
                        first->pinned_address_count);
        CU_ASSERT_EQUAL(memcmp(filter->pinned_addresses,
                               first->pinned_addresses,
                               sizeof(first->pinned_addresses)),
                        0);
        CU_ASSERT_EQUAL(memcmp(filter->pinned_address_types,
                               first->pinned_address_types,
                               sizeof(first->pinned_address_types)),
                        0);
    }

    filter_t *port_504 = first;
    while (port_504 != NULL && port_504->port_min != 504) {
        port_504 = port_504->next;
    }
    CU_ASSERT_PTR_NOT_NULL_FATAL(port_504);

    request_t request;
    memset(&request, 0, sizeof(request));
    request.format = 0;
    request.ip_type = IP_TYPE_HOSTNAME;
    strncpy(request.ip, "localhost", sizeof(request.ip) - 1);
    strncpy(request.port, "504", sizeof(request.port) - 1);
    request.slave_id = 1;
    request.function = 3;
    request.register_addr = 2;
    request.register_count = 1;
    CU_ASSERT_EQUAL(filter_match(port_504, &request), 0);
    CU_ASSERT_STRING_EQUAL(request.resolved_ip, first->pinned_addresses[0]);
    CU_ASSERT_EQUAL(request.resolved_ip_type, first->pinned_address_types[0]);
    config_free_lists(&config);
}

void
test_validate_config_rejects_unresolvable_hostname_slices(void) {
    config_t config;
    init_minimal_valid_config(&config);
    CU_ASSERT_EQUAL(
        parse_config_text("config rule\n"
                          "    option ip 'does-not-resolve.invalid'\n"
                          "    option port '502,503'\n"
                          "    option slave_id '1'\n"
                          "    option function '3'\n"
                          "    option register_address '1-2,3-4'\n",
                          &config),
        0);
    CU_ASSERT_PTR_NOT_NULL_FATAL(config.head);
    CU_ASSERT_PTR_NOT_NULL_FATAL(config.head->next);

    CU_ASSERT_EQUAL(validate_config(&config),
                    CONFIG_PARSER_ERROR_HOSTNAME_RESOLUTION);
    for (filter_t *filter = config.head; filter != NULL;
         filter = filter->next) {
        CU_ASSERT_EQUAL(filter->pinned_address_count, 0);
    }
    config_free_lists(&config);
}

void
test_validate_config_programmatic_tls_version(void) {
    config_t config;
    init_minimal_valid_config(&config);
    CU_ASSERT_EQUAL(validate_config(&config), 0);

    strncpy(config.tls_version, "tlsv1.2", sizeof(config.tls_version) - 1);
    CU_ASSERT_EQUAL(validate_config(&config), 0);
    memset(config.tls_version, 0, sizeof(config.tls_version));
    strncpy(config.tls_version, "tlsv1.3", sizeof(config.tls_version) - 1);
    CU_ASSERT_EQUAL(validate_config(&config), 0);

    const char *invalid_versions[] = {
        "tlsv1.0", "tlsv1.1", "sslv3", "TLSv1.2", "tlsv1.2x"};
    for (size_t i = 0;
         i < sizeof(invalid_versions) / sizeof(invalid_versions[0]);
         i++) {
        memset(config.tls_version, 0, sizeof(config.tls_version));
        strncpy(config.tls_version,
                invalid_versions[i],
                sizeof(config.tls_version) - 1);
        CU_ASSERT_EQUAL(validate_config(&config),
                        CONFIG_PARSER_ERROR_INVALID_TLS_VERSION);
    }

    memset(config.tls_version, 't', sizeof(config.tls_version));
    CU_ASSERT_EQUAL(validate_config(&config),
                    CONFIG_PARSER_ERROR_INVALID_TLS_VERSION);
}

void
test_validate_config_rejects_nonterminated_strings(void) {
    config_t config;
    init_minimal_valid_config(&config);
    CU_ASSERT_EQUAL(validate_config(&config), 0);

    memset(config.host, 'h', sizeof(config.host));
    CU_ASSERT_EQUAL(validate_config(&config), -3);
    init_minimal_valid_config(&config);

    memset(config.client_id, 'c', sizeof(config.client_id));
    CU_ASSERT_EQUAL(validate_config(&config), -5);
    init_minimal_valid_config(&config);

    memset(config.username, 'u', sizeof(config.username));
    CU_ASSERT_EQUAL(validate_config(&config), -10);
    init_minimal_valid_config(&config);

    memset(config.password, 'p', sizeof(config.password));
    CU_ASSERT_EQUAL(validate_config(&config), -10);
    init_minimal_valid_config(&config);

    memset(config.ca_cert_path, 'c', sizeof(config.ca_cert_path));
    CU_ASSERT_EQUAL(validate_config(&config), -7);
    init_minimal_valid_config(&config);

    memset(config.cert_path, 'c', sizeof(config.cert_path));
    CU_ASSERT_EQUAL(validate_config(&config), -7);
    init_minimal_valid_config(&config);

    memset(config.key_path, 'k', sizeof(config.key_path));
    CU_ASSERT_EQUAL(validate_config(&config), -7);
    init_minimal_valid_config(&config);

    memset(config.request_topic, 'r', sizeof(config.request_topic));
    CU_ASSERT_EQUAL(validate_config(&config), -8);
    init_minimal_valid_config(&config);

    memset(config.response_topic, 'r', sizeof(config.response_topic));
    CU_ASSERT_EQUAL(validate_config(&config), -9);
    init_minimal_valid_config(&config);

    memset(config.automation_script, 'a', sizeof(config.automation_script));
    CU_ASSERT_EQUAL(validate_config(&config), CONFIG_PARSER_ERROR);
    init_minimal_valid_config(&config);

    memset(config.run_as_user, 'u', sizeof(config.run_as_user));
    CU_ASSERT_EQUAL(validate_config(&config), CONFIG_PARSER_ERROR);
    init_minimal_valid_config(&config);

    memset(config.run_as_group, 'g', sizeof(config.run_as_group));
    CU_ASSERT_EQUAL(validate_config(&config), CONFIG_PARSER_ERROR);
}

void
test_config_rejects_scoped_or_linklocal_ipv6_pinned(void) {
    struct in6_addr address;
    CU_ASSERT_FALSE(is_usable_pinned_ipv6_address(NULL, 0));

    CU_ASSERT_EQUAL(inet_pton(AF_INET6, "fe80::1", &address), 1);
    CU_ASSERT_FALSE(is_usable_pinned_ipv6_address(&address, 0));
    CU_ASSERT_FALSE(is_usable_pinned_ipv6_address(&address, 2));

    CU_ASSERT_EQUAL(inet_pton(AF_INET6, "febf::1", &address), 1);
    CU_ASSERT_FALSE(is_usable_pinned_ipv6_address(&address, 0));

    CU_ASSERT_EQUAL(inet_pton(AF_INET6, "fec0::1", &address), 1);
    CU_ASSERT_TRUE(is_usable_pinned_ipv6_address(&address, 0));

    CU_ASSERT_EQUAL(inet_pton(AF_INET6, "2001:db8::1", &address), 1);
    CU_ASSERT_TRUE(is_usable_pinned_ipv6_address(&address, 0));
    CU_ASSERT_FALSE(is_usable_pinned_ipv6_address(&address, 3));

    CU_ASSERT_EQUAL(inet_pton(AF_INET6, "::1", &address), 1);
    CU_ASSERT_TRUE(is_usable_pinned_ipv6_address(&address, 0));
    CU_ASSERT_FALSE(is_usable_pinned_ipv6_address(&address, 1));
}
