# Source test names grouped into each runnable unit suite.

core_unit_suite-t := \
	admin_bootstrap_users_unit-t admin_disk_upgrade_unit-t admin_global_sql_lock_unit-t \
	admin_sqliteserver_flush_startup_unit-t auth_unit-t aws_iam_connection_config_unit-t \
	aws_iam_policy_unit-t aws_locality_config_unit-t aws_locality_selection_unit-t \
	backend_sync_unit-t cacert_load_and_verify_duration_parser_unit-t charset_find_unit-t \
	cluster_admin_lock_order_unit-t cluster_plugin_set_hash_unit-t cluster_sync_unit-t \
	config_validation_unit-t config_write_unit-t connection_max_age_unit-t \
	connection_pool_unit-t connection_unhealthy_unit-t ed25519_unit-t \
	embedded_mysql_prepared_unit-t embedded_mysql_result_unit-t embedded_pgsql_frontend_unit-t \
	embedded_plugin_service_unit-t free_connections_pct_unit-t gen_utils_unit-t glovars_unit-t \
	hgc_attribute_strings_unit-t hgm_mapping_commit_sentinel_unit-t hgm_servers_table_race_unit-t \
	hostgroup_routing_unit-t \
	hostgroups_unit-t http_server_unit-t latency_awareness_selection_unit-t \
	listen_validator_unit-t listeners_manager_identity_unit-t log_filename_variables_unit-t \
	log_utils_unit-t managed_configuration_contract_unit-t managed_engine_projection_txn_unit-t \
	monitor_dns_cache_restart_unit-t monitor_health_unit-t pcre1_query_rule_limits_unit-t \
	protocol_unit-t \
	proxy_protocol_unit-t proxysql_utils_unit-t restapi_server_unit-t \
	server_selection_unit-t sqlite3db_unit-t startup_gate_admin_lock_unit-t \
	startup_gate_unit-t startup_permissions_layout_unit-t statistics_unit-t \
	str_ends_with_unit-t transaction_state_unit-t worker_load_unit-t \
	worker_timeout_unit-t

mysql_unit_suite-t := \
	ffto_protocol_unit-t ffto_state_machine_unit-t gtid_parse_unit-t gtid_reader_keepalive_unit-t \
	gtid_server_data_unit-t gtid_session_track_overflow_unit-t gtid_set_separator_unit-t \
	gtid_set_unit-t gtid_sparse_bootstrap_unit-t gtid_trxid_interval_unit-t gtid_wire_contract_unit-t \
	gtid_writer_fallback_route_unit-t mysql_backend_auth_in_use_unit-t mysql_client_packet_size_unit-t \
	mysql_compressed_output_ring_unit-t mysql_decompress_payload_unit-t mysql_encode_unit-t \
	mysql_error_classifier_unit-t mysql_logger_circular_buffer_unit-t mysql_output_span_unit-t \
	mysql_query_attributes_unit-t \
	mysql_replication_pipeline_unit-t \
	mysql_resultset_add_row2_unit-t mysql_resultset_framer_traffic_unit-t mysql_resultset_framer_unit-t \
	mysql_server_version_by_interface_unit-t mysql_set_parser_jdbc_unit-t mysql_set_transaction_characteristics_unit-t \
	mysql_set_variable_tracking_unit-t mysql_tls_write_retry_unit-t mysql_user_variables_unit-t \
	mysql_users_rejected_attributes_unit-t mysql_variables_unit-t stmt_execute_shared_decoder_unit-t \
	stmt_long_data_param_type_unit-t stmt_prepare_shared_response_unit-t

pgsql_unit_suite-t := \
	pgsql_alpn_unit-t pgsql_command_complete_unit-t pgsql_conn_liveness_unit-t \
	pgsql_conninfo_credentials_unit-t pgsql_dns_cache_all_ips_unit-t pgsql_error_classifier_unit-t \
	pgsql_error_helper_unit-t pgsql_extq_batch_unit-t pgsql_init_connect_unit-t \
	pgsql_listen_pin_unit-t pgsql_local_error_txn_state_unit-t pgsql_login_refusal_shun_unit-t \
	pgsql_midbatch_reset_refused_unit-t pgsql_monitor_unit-t pgsql_named_portal_teardown_unit-t \
	pgsql_output_span_unit-t pgsql_parser_command_type_unit-t pgsql_poison_rollback_cancel_unit-t \
	pgsql_query_processor_unit-t pgsql_reconcile_unit-t pgsql_response_framer_traffic_unit-t \
	pgsql_response_framer_unit-t pgsql_sasl_initial_response_unit-t pgsql_scheduler_contract_unit-t \
	pgsql_scram_client_final_unit-t pgsql_servers_ssl_params_unit-t pgsql_set_tracked_vars_regexp_unit-t \
	pgsql_set_transaction_regexp_unit-t pgsql_stable_io_unit-t pgsql_start_client_tls_unit-t \
	pgsql_startup_options_escape_unit-t pgsql_tokenizer_unit-t pgsql_txn_end_classifier_unit-t \
	pgsql_txn_state_unit-t pgsql_variables_validator_unit-t

pgsql_backend_unit_suite-t := \
	pgsql_backend_auth-t pgsql_backend_extq-t pgsql_backend_framing-t \
	pgsql_native_affected_rows_unit-t pgsql_native_cancel_endpoint_unit-t pgsql_native_connect_fallback_unit-t \
	pgsql_native_params_unit-t pgsql_native_read_burst_unit-t pgsql_native_scram_order_unit-t \
	pgsql_native_send_failure_unit-t pgsql_native_startup_params_reset_unit-t pgsql_native_teardown_state_unit-t \
	pgsql_native_tier_policy_unit-t pgsql_native_tls_handover_unit-t pgsql_native_tls_verify_modes_unit-t \
	pgsql_native_unix_endpoint_unit-t pgsql_native_unread_reply_unit-t

query_unit_suite-t := \
	c_tokenizer_unit-t digest_memory_size_unit-t digest_stats_unit-t \
	parsersql_command_type_unit-t parsersql_digest_fallback_unit-t parsersql_first_comment_unit-t \
	parsersql_in_values_digest_unit-t parsersql_set_transaction_digest_unit-t parsersql_unit-t \
	query_cache_unit-t query_digest_parser_parity_unit-t query_processor_firewall_unit-t \
	query_processor_regex_default_unit-t query_processor_unit-t rule_matching_missing_digest_unit-t \
	rule_matching_unit-t

mysqlx_session_unit_suite-t := \
	mysqlx_session_unit-t mysqlx_thread_unit-t mysqlx_message_dispatch_unit-t \
	mysqlx_concurrent_unit-t mysqlx_frontend_tls_unit-t mysqlx_compression_unit-t

duckdb_engine_unit_suite-t := \
	duckdb_engine_unit-t duckdb_result_unit-t duckdb_session_unit-t \
	duckdb_replica_storage_unit-t \
	duckdb_listener_unit-t duckdb_admin_schema_unit-t

genai_g1_unit_suite-t := \
	genai_config_query_unit-t genai_discovery_schema_unit-t genai_fts_string_unit-t \
	genai_llm_clients_unit-t genai_mcp_endpoint_unit-t genai_mcp_thread_unit-t

genai_g2_unit_suite-t := \
	genai_mysql_catalog_unit-t genai_query_handler_unit-t genai_rag_fetch_from_source_unit-t \
	genai_stats_parsing_unit-t
