#include "config.h"

#include "../src/log.h"
#include "test.h"

int
main(void) {
    // Initialize the CUnit test registry
    if (CUE_SUCCESS != CU_initialize_registry()) {
        return CU_get_error();
    }

    // disable display of errors from stderr
    CU_set_output_filename("cunit_test.log");

    // CU_set_error_action(CUEA_IGNORE);

    CU_pSuite suite1 = CU_add_suite("IP functions", NULL, NULL);

    CU_add_test(suite1, "test_ip_in_range", test_ip_in_range);
    CU_add_test(suite1, "test_ip_not_in_range", test_ip_not_in_range);
    CU_add_test(suite1, "test_ip_cidr_to_in6", test_ip_cidr_to_in6);
    CU_add_test(suite1, "test_cidr_to_netmask", test_cidr_to_netmask);
    CU_add_test(suite1,
                "test_ip_cidr_mapped_prefix_bounds",
                test_ip_cidr_mapped_prefix_bounds);
    CU_add_test(suite1,
                "test_ip_cidr_canonical_netmask",
                test_ip_cidr_canonical_netmask);
    CU_add_test(suite1, "test_ip_cidr_ipv4_syntax", test_ip_cidr_ipv4_syntax);
    CU_add_test(suite1,
                "test_ip_cidr_rejects_mapped_overlap",
                test_ip_cidr_rejects_mapped_overlap);

    CU_pSuite suite2 = CU_add_suite("Filter functions", NULL, NULL);
    CU_add_test(suite2, "test_filter_add", test_filter_add);
    CU_add_test(suite2, "test_filter_match", test_filter_match);
    CU_add_test(suite2,
                "test_filter_match_without_filters",
                test_filter_match_without_filters);
    CU_add_test(suite2,
                "test_filter_match_rejects_range_overrun",
                test_filter_match_rejects_range_overrun);
    CU_add_test(suite2, "test_filter_match_serial", test_filter_match_serial);
    CU_add_test(suite2,
                "test_filter_match_tcp_port_canonical",
                test_filter_match_tcp_port_canonical);
    CU_add_test(suite2,
                "test_filter_match_tcp_port_range_edges",
                test_filter_match_tcp_port_range_edges);
    CU_add_test(suite2,
                "test_filter_match_ipv4_mapped_strict",
                test_filter_match_ipv4_mapped_strict);
    CU_add_test(suite2,
                "test_filter_match_tcp_requires_port_range",
                test_filter_match_tcp_requires_port_range);
    CU_add_test(suite2,
                "test_filter_match_tcp_fail_closed_without_selector",
                test_filter_match_tcp_fail_closed_without_selector);
    CU_add_test(suite2,
                "test_filter_match_hostname_pinned_selection",
                test_filter_match_hostname_pinned_selection);
    CU_add_test(suite2,
                "test_filter_match_hostname_requires_pinned_address",
                test_filter_match_hostname_requires_pinned_address);
    CU_add_test(suite2,
                "test_filter_match_clears_resolved_ip_unconditionally",
                test_filter_match_clears_resolved_ip_unconditionally);
    CU_add_test(
        suite2, "test_multiple_filters_match", test_multiple_filters_match);

    CU_pSuite suite3 = CU_add_suite("Config functions", NULL, NULL);
    CU_add_test(suite3, "test_config_parse_file", test_config_parse_file);
    CU_add_test(
        suite3, "test_parse_option_range_ok", test_parse_option_range_ok);
    CU_add_test(suite3,
                "test_parse_option_range_errors",
                test_parse_option_range_errors);
    CU_add_test(suite3,
                "test_config_file_parser_errors",
                test_config_file_parser_errors);
    CU_add_test(
        suite3, "test_config_parse_single_rule", test_config_parse_single_rule);
    CU_add_test(suite3,
                "test_config_parse_serial_gateway",
                test_config_parse_serial_gateway);
    CU_add_test(
        suite3, "test_config_parse_serial_rule", test_config_parse_serial_rule);
    CU_add_test(
        suite3, "test_config_parse_automation", test_config_parse_automation);
    CU_add_test(suite3,
                "test_validate_config_without_rules",
                test_validate_config_without_rules);
    CU_add_test(suite3,
                "test_validate_config_tls_options",
                test_validate_config_tls_options);
    CU_add_test(suite3,
                "test_config_rejects_legacy_tls",
                test_config_rejects_legacy_tls);
    CU_add_test(suite3,
                "test_config_parses_request_limit",
                test_config_parses_request_limit);
    CU_add_test(suite3,
                "test_config_rejects_unknown_or_malformed_options",
                test_config_rejects_unknown_or_malformed_options);
    CU_add_test(suite3,
                "test_config_rejects_oversized_values_and_ranges",
                test_config_rejects_oversized_values_and_ranges);
    CU_add_test(suite3,
                "test_config_rejects_invalid_or_incomplete_rules",
                test_config_rejects_invalid_or_incomplete_rules);
    CU_add_test(suite3,
                "test_config_allows_adjacent_sections",
                test_config_allows_adjacent_sections);
    CU_add_test(suite3,
                "test_config_preserves_hashes_and_rejects_bad_quotes",
                test_config_preserves_hashes_and_rejects_bad_quotes);
    CU_add_test(suite3,
                "test_hostname_validation_and_storage",
                test_hostname_validation_and_storage);
    CU_add_test(suite3,
                "test_config_parser_malformed_input_smoke",
                test_config_parser_malformed_input_smoke);
    CU_add_test(suite3,
                "test_config_serial_gateway_parity_exact_values",
                test_config_serial_gateway_parity_exact_values);
    CU_add_test(suite3,
                "test_config_serial_gateway_id_charset",
                test_config_serial_gateway_id_charset);
    CU_add_test(suite3,
                "test_config_serial_gateway_baudrate_bounds",
                test_config_serial_gateway_baudrate_bounds);
    CU_add_test(suite3,
                "test_config_serial_gateway_line_settings",
                test_config_serial_gateway_line_settings);
    CU_add_test(suite3,
                "test_config_rejects_noncanonical_port_ranges",
                test_config_rejects_noncanonical_port_ranges);
    CU_add_test(suite3,
                "test_config_rejects_ambiguous_mapped_cidr",
                test_config_rejects_ambiguous_mapped_cidr);
    CU_add_test(suite3,
                "test_config_accepts_ipv4_cidr_syntax",
                test_config_accepts_ipv4_cidr_syntax);
    CU_add_test(
        suite3, "test_config_requires_tcp_port", test_config_requires_tcp_port);
    CU_add_test(suite3,
                "test_config_rejects_numeric_hostname_rules",
                test_config_rejects_numeric_hostname_rules);
    CU_add_test(suite3,
                "test_config_rejects_duplicate_serial_gateway_ids",
                test_config_rejects_duplicate_serial_gateway_ids);
    CU_add_test(suite3,
                "test_config_validates_serial_rule_references",
                test_config_validates_serial_rule_references);
    CU_add_test(suite3,
                "test_config_rejects_embedded_nul_bytes",
                test_config_rejects_embedded_nul_bytes);
    CU_add_test(suite3,
                "test_config_canonical_numeric_options",
                test_config_canonical_numeric_options);
    CU_add_test(suite3,
                "test_config_rejects_mapped_overlap_cidrs",
                test_config_rejects_mapped_overlap_cidrs);
    CU_add_test(
        suite3, "test_config_keepalive_bounds", test_config_keepalive_bounds);
    CU_add_test(suite3,
                "test_config_rejects_overlong_line_bounded",
                test_config_rejects_overlong_line_bounded);
    CU_add_test(suite3,
                "test_validate_config_serial_gateway_fields",
                test_validate_config_serial_gateway_fields);
    CU_add_test(suite3,
                "test_config_programmatic_rule_validation",
                test_config_programmatic_rule_validation);
    CU_add_test(suite3,
                "test_validate_config_filter_selectors",
                test_validate_config_filter_selectors);
    CU_add_test(suite3,
                "test_config_max_inflight_requests_bounds",
                test_config_max_inflight_requests_bounds);
    CU_add_test(
        suite3, "test_config_rule_count_bound", test_config_rule_count_bound);
    CU_add_test(suite3,
                "test_config_serial_gateway_count_bound",
                test_config_serial_gateway_count_bound);
    CU_add_test(suite3,
                "test_config_max_request_timeout_default_and_bounds",
                test_config_max_request_timeout_default_and_bounds);
    CU_add_test(suite3,
                "test_config_clean_session_requires_true",
                test_config_clean_session_requires_true);
    CU_add_test(suite3,
                "test_validate_config_max_inflight_requests_bounds",
                test_validate_config_max_inflight_requests_bounds);
    CU_add_test(suite3,
                "test_validate_config_filter_fields",
                test_validate_config_filter_fields);
    CU_add_test(suite3,
                "test_validate_config_filter_programmatic_targets",
                test_validate_config_filter_programmatic_targets);
    CU_add_test(suite3,
                "test_config_tls_version_options",
                test_config_tls_version_options);
    CU_add_test(suite3,
                "test_validate_config_hostname_pinning",
                test_validate_config_hostname_pinning);
    CU_add_test(suite3,
                "test_validate_config_rejects_unresolvable_hostname",
                test_validate_config_rejects_unresolvable_hostname);
    CU_add_test(suite3,
                "test_validate_config_hostname_resolution_cache_slices",
                test_validate_config_hostname_resolution_cache_slices);
    CU_add_test(suite3,
                "test_validate_config_rejects_unresolvable_hostname_slices",
                test_validate_config_rejects_unresolvable_hostname_slices);
    CU_add_test(suite3,
                "test_validate_config_programmatic_tls_version",
                test_validate_config_programmatic_tls_version);
    CU_add_test(suite3,
                "test_validate_config_rejects_nonterminated_strings",
                test_validate_config_rejects_nonterminated_strings);
    CU_add_test(suite3,
                "test_config_rejects_scoped_or_linklocal_ipv6_pinned",
                test_config_rejects_scoped_or_linklocal_ipv6_pinned);

    CU_pSuite suite4 = CU_add_suite("Trim functions", NULL, NULL);
    CU_add_test(suite4, "test_trim_functions", test_trim_functions);

    CU_pSuite suite5 = CU_add_suite("MQTT parser", NULL, NULL);
    CU_add_test(suite5,
                "test_mqtt_format1_slave_override",
                test_mqtt_format1_slave_override);
    CU_add_test(
        suite5, "test_mqtt_format1_no_override", test_mqtt_format1_no_override);
    CU_add_test(suite5,
                "test_mqtt_format1_reject_extra_token",
                test_mqtt_format1_reject_extra_token);
    CU_add_test(suite5,
                "test_mqtt_format1_missing_write_payload",
                test_mqtt_format1_missing_write_payload);
    CU_add_test(suite5,
                "test_mqtt_format1_serial_filter_blocks",
                test_mqtt_format1_serial_filter_blocks);
    CU_add_test(suite5,
                "test_mqtt_format1_serial_filter_allows",
                test_mqtt_format1_serial_filter_allows);
    CU_add_test(suite5,
                "test_mqtt_rejects_invalid_write_values",
                test_mqtt_rejects_invalid_write_values);
    CU_add_test(suite5,
                "test_mqtt_accepts_non_terminated_payload",
                test_mqtt_accepts_non_terminated_payload);
    CU_add_test(suite5,
                "test_mqtt_rejects_invalid_tcp_address",
                test_mqtt_rejects_invalid_tcp_address);
    CU_add_test(suite5,
                "test_mqtt_rejects_malformed_numeric_fields",
                test_mqtt_rejects_malformed_numeric_fields);
    CU_add_test(suite5,
                "test_mqtt_parser_malformed_input_smoke",
                test_mqtt_parser_malformed_input_smoke);
    CU_add_test(suite5,
                "test_mqtt_rejects_binary_or_oversized_payload",
                test_mqtt_rejects_binary_or_oversized_payload);
    CU_add_test(suite5,
                "test_mqtt_verbose_request_state_ack",
                test_mqtt_verbose_request_state_ack);
    CU_add_test(suite5,
                "test_mqtt_verify_request_flags",
                test_mqtt_verify_request_flags);
    CU_add_test(suite5,
                "test_mqtt_rejects_invalid_format_flags",
                test_mqtt_rejects_invalid_format_flags);
    CU_add_test(suite5,
                "test_mqtt_honors_qos_and_retain",
                test_mqtt_honors_qos_and_retain);
    CU_add_test(suite5,
                "test_mqtt_format1_rejects_invalid_serial_tokens",
                test_mqtt_format1_rejects_invalid_serial_tokens);
    CU_add_test(suite5,
                "test_mqtt_rejects_noncanonical_tcp_ports",
                test_mqtt_rejects_noncanonical_tcp_ports);
    CU_add_test(suite5,
                "test_mqtt_rejected_errors_are_not_retained",
                test_mqtt_rejected_errors_are_not_retained);
    CU_add_test(suite5,
                "test_mqtt_reply_ok_handles_large_datalen",
                test_mqtt_reply_ok_handles_large_datalen);
    CU_add_test(suite5, "test_mqtt_suback_handling", test_mqtt_suback_handling);
    CU_add_test(suite5,
                "test_mqtt_validate_modbus_boundaries",
                test_mqtt_validate_modbus_boundaries);
    CU_add_test(suite5,
                "test_mqtt_rejection_paths_ignore_retain",
                test_mqtt_rejection_paths_ignore_retain);
    CU_add_test(suite5,
                "test_mqtt_blocked_log_preserves_sanitized_payload",
                test_mqtt_blocked_log_preserves_sanitized_payload);
    CU_add_test(suite5,
                "test_mqtt_blocked_log_truncates_long_payload",
                test_mqtt_blocked_log_truncates_long_payload);
    CU_add_test(suite5,
                "test_mqtt_transport_lock_until_api",
                test_mqtt_transport_lock_until_api);
    CU_add_test(
        suite5, "test_log_reopen_rotates_file", test_log_reopen_rotates_file);
    CU_add_test(suite5,
                "test_log_reopen_failure_keeps_current_log",
                test_log_reopen_failure_keeps_current_log);
    CU_add_test(suite5,
                "test_log_reopen_rejects_symlink_path",
                test_log_reopen_rejects_symlink_path);
    CU_add_test(suite5,
                "test_mqtt_publish_callbacks_log_failures",
                test_mqtt_publish_callbacks_log_failures);
    CU_add_test(suite5,
                "test_mqtt_register_publish_callbacks_selects_version",
                test_mqtt_register_publish_callbacks_selects_version);
    CU_add_test(suite5,
                "test_mqtt_publish_error_log_visibility",
                test_mqtt_publish_error_log_visibility);
    CU_add_test(suite5,
                "test_mqtt_request_timeout_limit",
                test_mqtt_request_timeout_limit);
    CU_add_test(suite5,
                "test_log_reopen_stale_stream_after_many_rotations",
                test_log_reopen_stale_stream_after_many_rotations);
    CU_add_test(suite5,
                "test_log_reopen_pointer_reuse_does_not_misroute",
                test_log_reopen_pointer_reuse_does_not_misroute);
    CU_add_test(suite5,
                "test_mqtt_single_disconnect_event_per_failure",
                test_mqtt_single_disconnect_event_per_failure);
    CU_add_test(suite5,
                "test_mqtt_hostname_filter_records_resolved_ip",
                test_mqtt_hostname_filter_records_resolved_ip);
    CU_add_test(suite5,
                "test_mqtt_hostname_filter_without_pinned_blocks",
                test_mqtt_hostname_filter_without_pinned_blocks);
    CU_add_test(suite5,
                "test_log_chown_uses_open_descriptor",
                test_log_chown_uses_open_descriptor);
    CU_add_test(suite5,
                "test_log_chown_requires_managed_logfile",
                test_log_chown_requires_managed_logfile);
    CU_add_test(suite5,
                "test_log_rejects_special_and_linked_files",
                test_log_rejects_special_and_linked_files);
    CU_add_test(suite5,
                "test_log_reopen_after_fd_chown",
                test_log_reopen_after_fd_chown);

#ifdef HAVE_LUA_AUTOMATION
    CU_pSuite suite6 = CU_add_suite("Automation", NULL, NULL);
    CU_add_test(suite6, "test_automation_callbacks", test_automation_callbacks);
    CU_add_test(suite6,
                "test_automation_instruction_limit",
                test_automation_instruction_limit);
    CU_add_test(
        suite6, "test_automation_memory_limit", test_automation_memory_limit);
    CU_add_test(
        suite6, "test_automation_request_hooks", test_automation_request_hooks);
    CU_add_test(suite6,
                "test_automation_submit_write_to",
                test_automation_submit_write_to);
    CU_add_test(suite6,
                "test_automation_result_queue_growth",
                test_automation_result_queue_growth);
    CU_add_test(suite6,
                "test_automation_rejects_invalid_edits_and_reinitializes",
                test_automation_rejects_invalid_edits_and_reinitializes);
    CU_add_test(suite6,
                "test_automation_pcall_budget_bypass",
                test_automation_pcall_budget_bypass);
    CU_add_test(suite6,
                "test_automation_sandbox_restrictions",
                test_automation_sandbox_restrictions);
    CU_add_test(suite6,
                "test_automation_hardened_lua_access",
                test_automation_hardened_lua_access);
    CU_add_test(suite6,
                "test_automation_request_fields_and_cookie_text",
                test_automation_request_fields_and_cookie_text);
    CU_add_test(suite6,
                "test_automation_rejected_event_and_after_hook_context",
                test_automation_rejected_event_and_after_hook_context);
    CU_add_test(suite6,
                "test_automation_internal_write_event",
                test_automation_internal_write_event);
    CU_add_test(suite6,
                "test_automation_xpcall_handler_budget",
                test_automation_xpcall_handler_budget);
    CU_add_test(suite6,
                "test_automation_sandbox_disabled_globals",
                test_automation_sandbox_disabled_globals);
    CU_add_test(suite6,
                "test_automation_shutdown_finalizer_bounded",
                test_automation_shutdown_finalizer_bounded);
    CU_add_test(suite6,
                "test_automation_internal_queue_full",
                test_automation_internal_queue_full);
    CU_add_test(suite6,
                "test_automation_internal_queue_isolated",
                test_automation_internal_queue_isolated);
    CU_add_test(suite6,
                "test_automation_after_hook_failure_event",
                test_automation_after_hook_failure_event);
    CU_add_test(suite6,
                "test_automation_integer_coercion",
                test_automation_integer_coercion);
    CU_add_test(suite6,
                "test_automation_gateway_log_quota_and_sanitization",
                test_automation_gateway_log_quota_and_sanitization);
    CU_add_test(suite6,
                "test_automation_error_and_reason_sanitization",
                test_automation_error_and_reason_sanitization);
    CU_add_test(suite6,
                "test_automation_submit_write_quota",
                test_automation_submit_write_quota);
    CU_add_test(suite6,
                "test_automation_rejects_bytecode_script",
                test_automation_rejects_bytecode_script);
    CU_add_test(suite6,
                "test_automation_string_gfind_and_rep_safety",
                test_automation_string_gfind_and_rep_safety);
    CU_add_test(suite6,
                "test_automation_table_function_safety",
                test_automation_table_function_safety);
    CU_add_test(suite6,
                "test_automation_collectgarbage_disabled_and_recovery",
                test_automation_collectgarbage_disabled_and_recovery);
    CU_add_test(suite6,
                "test_automation_legacy_operation_quota",
                test_automation_legacy_operation_quota);
    CU_add_test(suite6,
                "test_automation_internal_submission_backpressure",
                test_automation_internal_submission_backpressure);
    CU_add_test(suite6,
                "test_automation_internal_write_resubmission_blocked",
                test_automation_internal_write_resubmission_blocked);
    CU_add_test(suite6,
                "test_automation_rejects_huge_and_shebang_scripts",
                test_automation_rejects_huge_and_shebang_scripts);
    CU_add_test(suite6,
                "test_automation_chain_aggregate_log_quota",
                test_automation_chain_aggregate_log_quota);
    CU_add_test(suite6,
                "test_automation_chain_aggregate_submission_quota",
                test_automation_chain_aggregate_submission_quota);
    CU_add_test(suite6,
                "test_automation_legacy_strict_integer_parsing",
                test_automation_legacy_strict_integer_parsing);
    CU_add_test(suite6,
                "test_automation_chain_aggregate_deadline",
                test_automation_chain_aggregate_deadline);
    CU_add_test(suite6,
                "test_automation_rejects_fifo_script",
                test_automation_rejects_fifo_script);
    CU_add_test(suite6,
                "test_automation_script_size_limit_boundary",
                test_automation_script_size_limit_boundary);
    CU_add_test(suite6,
                "test_automation_submit_write_timeout_bounded",
                test_automation_submit_write_timeout_bounded);
    CU_add_test(suite6,
                "test_automation_table_concat_instruction_budget",
                test_automation_table_concat_instruction_budget);
    CU_add_test(suite6,
                "test_automation_internal_log_flood_bounded",
                test_automation_internal_log_flood_bounded);
    CU_add_test(suite6,
                "test_automation_helper_uses_pinned_address",
                test_automation_helper_uses_pinned_address);
    CU_add_test(suite6,
                "test_automation_tcp_target_pins_resolved_ip",
                test_automation_tcp_target_pins_resolved_ip);
    CU_add_test(suite6,
                "test_automation_lua_deadline_exhaustion",
                test_automation_lua_deadline_exhaustion);
#else
    CU_pSuite suite6 = CU_add_suite("Automation disabled", NULL, NULL);
    CU_add_test(suite6, "test_automation_disabled", test_automation_disabled);
    CU_add_test(suite6,
                "test_automation_disabled_delivers_results",
                test_automation_disabled_delivers_results);
#endif

    CU_basic_set_mode(CU_BRM_VERBOSE);
    CU_basic_run_tests();
    unsigned int failures = CU_get_number_of_failures();
    CU_cleanup_registry();
    close_logfile();

    return failures == 0 ? 0 : 1;
}
