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

    ADD_TEST(suite1, test_ip_in_range);
    ADD_TEST(suite1, test_ip_not_in_range);
    ADD_TEST(suite1, test_ip_cidr_to_in6);
    ADD_TEST(suite1, test_cidr_to_netmask);
    ADD_TEST(suite1, test_ip_cidr_mapped_prefix_bounds);
    ADD_TEST(suite1, test_ip_cidr_canonical_netmask);
    ADD_TEST(suite1, test_ip_cidr_ipv4_syntax);
    ADD_TEST(suite1, test_ip_cidr_rejects_mapped_overlap);

    CU_pSuite suite2 = CU_add_suite("Filter functions", NULL, NULL);
    ADD_TEST(suite2, test_filter_add);
    ADD_TEST(suite2, test_filter_match);
    ADD_TEST(suite2, test_filter_match_without_filters);
    ADD_TEST(suite2, test_filter_match_rejects_range_overrun);
    ADD_TEST(suite2, test_filter_match_serial);
    ADD_TEST(suite2, test_filter_match_tcp_port_canonical);
    ADD_TEST(suite2, test_filter_match_tcp_port_range_edges);
    ADD_TEST(suite2, test_filter_match_ipv4_mapped_strict);
    ADD_TEST(suite2, test_filter_match_tcp_requires_port_range);
    ADD_TEST(suite2, test_filter_match_tcp_fail_closed_without_selector);
    ADD_TEST(suite2, test_filter_match_hostname_pinned_selection);
    ADD_TEST(suite2, test_filter_match_hostname_requires_pinned_address);
    ADD_TEST(suite2, test_filter_match_clears_resolved_ip_unconditionally);
    ADD_TEST(suite2, test_multiple_filters_match);

    CU_pSuite suite3 = CU_add_suite("Config functions", NULL, NULL);
    ADD_TEST(suite3, test_config_parse_file);
    ADD_TEST(suite3, test_parse_option_range_ok);
    ADD_TEST(suite3, test_parse_option_range_errors);
    ADD_TEST(suite3, test_config_file_parser_errors);
    ADD_TEST(suite3, test_config_parse_single_rule);
    ADD_TEST(suite3, test_config_parse_serial_gateway);
    ADD_TEST(suite3, test_config_parse_serial_rule);
    ADD_TEST(suite3, test_config_parse_automation);
    ADD_TEST(suite3, test_validate_config_without_rules);
    ADD_TEST(suite3, test_validate_config_tls_options);
    ADD_TEST(suite3, test_config_rejects_legacy_tls);
    ADD_TEST(suite3, test_config_parses_request_limit);
    ADD_TEST(suite3, test_config_rejects_unknown_or_malformed_options);
    ADD_TEST(suite3, test_config_rejects_oversized_values_and_ranges);
    ADD_TEST(suite3, test_config_rejects_invalid_or_incomplete_rules);
    ADD_TEST(suite3, test_config_allows_adjacent_sections);
    ADD_TEST(suite3, test_config_preserves_hashes_and_rejects_bad_quotes);
    ADD_TEST(suite3, test_hostname_validation_and_storage);
    ADD_TEST(suite3, test_config_parser_malformed_input_smoke);
    ADD_TEST(suite3, test_config_serial_gateway_parity_exact_values);
    ADD_TEST(suite3, test_config_serial_gateway_id_charset);
    ADD_TEST(suite3, test_config_serial_gateway_baudrate_bounds);
    ADD_TEST(suite3, test_config_serial_gateway_line_settings);
    ADD_TEST(suite3, test_config_rejects_noncanonical_port_ranges);
    ADD_TEST(suite3, test_config_rejects_ambiguous_mapped_cidr);
    ADD_TEST(suite3, test_config_accepts_ipv4_cidr_syntax);
    ADD_TEST(suite3, test_config_requires_tcp_port);
    ADD_TEST(suite3, test_config_rejects_numeric_hostname_rules);
    ADD_TEST(suite3, test_config_rejects_duplicate_serial_gateway_ids);
    ADD_TEST(suite3, test_config_validates_serial_rule_references);
    ADD_TEST(suite3, test_config_rejects_embedded_nul_bytes);
    ADD_TEST(suite3, test_config_canonical_numeric_options);
    ADD_TEST(suite3, test_config_rejects_mapped_overlap_cidrs);
    ADD_TEST(suite3, test_config_keepalive_bounds);
    ADD_TEST(suite3, test_config_rejects_overlong_line_bounded);
    ADD_TEST(suite3, test_validate_config_serial_gateway_fields);
    ADD_TEST(suite3, test_config_programmatic_rule_validation);
    ADD_TEST(suite3, test_validate_config_filter_selectors);
    ADD_TEST(suite3, test_config_max_inflight_requests_bounds);
    ADD_TEST(suite3, test_config_rule_count_bound);
    ADD_TEST(suite3, test_config_serial_gateway_count_bound);
    ADD_TEST(suite3, test_config_max_request_timeout_default_and_bounds);
    ADD_TEST(suite3, test_config_clean_session_requires_true);
    ADD_TEST(suite3, test_validate_config_max_inflight_requests_bounds);
    ADD_TEST(suite3, test_validate_config_filter_fields);
    ADD_TEST(suite3, test_validate_config_filter_programmatic_targets);
    ADD_TEST(suite3, test_config_tls_version_options);
    ADD_TEST(suite3, test_validate_config_hostname_pinning);
    ADD_TEST(suite3, test_validate_config_rejects_unresolvable_hostname);
    ADD_TEST(suite3, test_validate_config_hostname_resolution_cache_slices);
    ADD_TEST(suite3, test_validate_config_rejects_unresolvable_hostname_slices);
    ADD_TEST(suite3, test_validate_config_programmatic_tls_version);
    ADD_TEST(suite3, test_validate_config_rejects_nonterminated_strings);
    ADD_TEST(suite3, test_config_rejects_scoped_or_linklocal_ipv6_pinned);

    CU_pSuite suite4 = CU_add_suite("Trim functions", NULL, NULL);
    ADD_TEST(suite4, test_trim_functions);

    CU_pSuite suite5 = CU_add_suite("MQTT parser", NULL, NULL);
    ADD_TEST(suite5, test_mqtt_format1_slave_override);
    ADD_TEST(suite5, test_mqtt_format1_no_override);
    ADD_TEST(suite5, test_mqtt_format1_reject_extra_token);
    ADD_TEST(suite5, test_mqtt_format1_missing_write_payload);
    ADD_TEST(suite5, test_mqtt_format1_serial_filter_blocks);
    ADD_TEST(suite5, test_mqtt_format1_serial_filter_allows);
    ADD_TEST(suite5, test_mqtt_rejects_invalid_write_values);
    ADD_TEST(suite5, test_mqtt_accepts_non_terminated_payload);
    ADD_TEST(suite5, test_mqtt_rejects_invalid_tcp_address);
    ADD_TEST(suite5, test_mqtt_rejects_malformed_numeric_fields);
    ADD_TEST(suite5, test_mqtt_parser_malformed_input_smoke);
    ADD_TEST(suite5, test_mqtt_rejected_reply_rate_limited);
    ADD_TEST(suite5, test_mqtt_disconnect_callback_clears_readiness);
    ADD_TEST(suite5, test_mqtt_rejects_binary_or_oversized_payload);
    ADD_TEST(suite5, test_mqtt_verbose_request_state_ack);
    ADD_TEST(suite5, test_mqtt_verify_request_flags);
    ADD_TEST(suite5, test_mqtt_rejects_invalid_format_flags);
    ADD_TEST(suite5, test_mqtt_honors_qos_and_retain);
    ADD_TEST(suite5, test_mqtt_format1_rejects_invalid_serial_tokens);
    ADD_TEST(suite5, test_mqtt_rejects_noncanonical_tcp_ports);
    ADD_TEST(suite5, test_mqtt_rejected_errors_are_not_retained);
    ADD_TEST(suite5, test_mqtt_reply_ok_handles_large_datalen);
    ADD_TEST(suite5, test_mqtt_suback_handling);
    ADD_TEST(suite5, test_mqtt_validate_modbus_boundaries);
    ADD_TEST(suite5, test_mqtt_rejection_paths_ignore_retain);
    ADD_TEST(suite5, test_mqtt_blocked_log_preserves_sanitized_payload);
    ADD_TEST(suite5, test_mqtt_blocked_log_truncates_long_payload);
    ADD_TEST(suite5, test_mqtt_transport_lock_until_api);
    ADD_TEST(suite5, test_log_reopen_rotates_file);
    ADD_TEST(suite5, test_log_reopen_failure_keeps_current_log);
    ADD_TEST(suite5, test_log_reopen_rejects_symlink_path);
    ADD_TEST(suite5, test_mqtt_publish_callbacks_log_failures);
    ADD_TEST(suite5, test_mqtt_register_publish_callbacks_selects_version);
    ADD_TEST(suite5, test_mqtt_publish_error_log_visibility);
    ADD_TEST(suite5, test_mqtt_request_timeout_limit);
    ADD_TEST(suite5, test_log_reopen_stale_stream_after_many_rotations);
    ADD_TEST(suite5, test_log_reopen_pointer_reuse_does_not_misroute);
    ADD_TEST(suite5, test_mqtt_single_disconnect_event_per_failure);
    ADD_TEST(suite5, test_mqtt_hostname_filter_records_resolved_ip);
    ADD_TEST(suite5, test_mqtt_hostname_filter_without_pinned_blocks);
    ADD_TEST(suite5, test_log_chown_uses_open_descriptor);
    ADD_TEST(suite5, test_log_chown_requires_managed_logfile);
    ADD_TEST(suite5, test_log_rejects_special_and_linked_files);
    ADD_TEST(suite5, test_log_reopen_after_fd_chown);

#ifdef HAVE_LUA_AUTOMATION
    CU_pSuite suite6 = CU_add_suite("Automation", NULL, NULL);
    ADD_TEST(suite6, test_automation_callbacks);
    ADD_TEST(suite6, test_automation_instruction_limit);
    ADD_TEST(suite6, test_automation_memory_limit);
    ADD_TEST(suite6, test_automation_request_hooks);
    ADD_TEST(suite6, test_automation_submit_write_to);
    ADD_TEST(suite6, test_automation_result_queue_growth);
    ADD_TEST(suite6, test_automation_rejects_invalid_edits_and_reinitializes);
    ADD_TEST(suite6, test_automation_pcall_budget_bypass);
    ADD_TEST(suite6, test_automation_sandbox_restrictions);
    ADD_TEST(suite6, test_automation_hardened_lua_access);
    ADD_TEST(suite6, test_automation_request_fields_and_cookie_text);
    ADD_TEST(suite6, test_automation_rejected_event_and_after_hook_context);
    ADD_TEST(suite6, test_automation_internal_write_event);
    ADD_TEST(suite6, test_automation_xpcall_handler_budget);
    ADD_TEST(suite6, test_automation_sandbox_disabled_globals);
    ADD_TEST(suite6, test_automation_shutdown_finalizer_bounded);
    ADD_TEST(suite6, test_automation_internal_queue_full);
    ADD_TEST(suite6, test_automation_internal_queue_isolated);
    ADD_TEST(suite6, test_automation_after_hook_failure_event);
    ADD_TEST(suite6, test_automation_integer_coercion);
    ADD_TEST(suite6, test_automation_gateway_log_quota_and_sanitization);
    ADD_TEST(suite6, test_automation_error_and_reason_sanitization);
    ADD_TEST(suite6, test_automation_submit_write_quota);
    ADD_TEST(suite6, test_automation_rejects_bytecode_script);
    ADD_TEST(suite6, test_automation_string_gfind_and_rep_safety);
    ADD_TEST(suite6, test_automation_table_function_safety);
    ADD_TEST(suite6, test_automation_collectgarbage_disabled_and_recovery);
    ADD_TEST(suite6, test_automation_legacy_operation_quota);
    ADD_TEST(suite6, test_automation_internal_submission_backpressure);
    ADD_TEST(suite6, test_automation_internal_write_resubmission_blocked);
    ADD_TEST(suite6, test_automation_rejects_huge_and_shebang_scripts);
    ADD_TEST(suite6, test_automation_chain_aggregate_log_quota);
    ADD_TEST(suite6, test_automation_chain_aggregate_submission_quota);
    ADD_TEST(suite6, test_automation_legacy_strict_integer_parsing);
    ADD_TEST(suite6, test_automation_chain_aggregate_deadline);
    ADD_TEST(suite6, test_automation_rejects_fifo_script);
    ADD_TEST(suite6, test_automation_script_size_limit_boundary);
    ADD_TEST(suite6, test_automation_submit_write_timeout_bounded);
    ADD_TEST(suite6, test_automation_string_rep_instruction_budget);
    ADD_TEST(suite6, test_automation_table_concat_instruction_budget);
    ADD_TEST(suite6, test_automation_internal_log_flood_bounded);
    ADD_TEST(suite6, test_automation_helper_uses_pinned_address);
    ADD_TEST(suite6, test_automation_tcp_target_pins_resolved_ip);
    ADD_TEST(suite6, test_automation_lua_deadline_exhaustion);
    ADD_TEST(suite6, test_automation_retries_failed_publish);
    ADD_TEST(suite6, test_automation_sort_mutation_guard);
    ADD_TEST(suite6, test_automation_publish_retry_does_not_retransform);
    ADD_TEST(suite6, test_automation_table_sort_budget);
    ADD_TEST(suite6, test_automation_after_hook_chain_aborts);
    ADD_TEST(suite6, test_automation_defers_replies_when_disconnected);
#else
    CU_pSuite suite6 = CU_add_suite("Automation disabled", NULL, NULL);
    ADD_TEST(suite6, test_automation_disabled);
    ADD_TEST(suite6, test_automation_disabled_delivers_results);
    ADD_TEST(suite6, test_automation_disabled_defers_replies_when_disconnected);
    ADD_TEST(suite6, test_automation_disabled_retries_failed_publish);
#endif

    CU_basic_set_mode(CU_BRM_VERBOSE);
    CU_basic_run_tests();
    unsigned int failures = CU_get_number_of_failures();
    CU_cleanup_registry();
    close_logfile();

    return failures == 0 ? 0 : 1;
}
