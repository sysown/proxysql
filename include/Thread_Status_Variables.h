#ifndef __CLASS_THREAD_STATUS_VARIABLES_H
#define __CLASS_THREAD_STATUS_VARIABLES_H
#include "Backend_Pipeline.h"

// Both protocol workers already use these indices in status_variables.stvar.
enum MySQL_Thread_status_variable {
	st_var_backend_stmt_prepare,
	st_var_backend_stmt_execute,
	st_var_backend_stmt_close,
	st_var_frontend_stmt_prepare,
	st_var_frontend_stmt_execute,
	st_var_frontend_stmt_close,
	st_var_frontend_ping,
	st_var_queries,
	st_var_queries_slow,
	st_var_queries_gtid,
	st_var_queries_with_max_lag_ms,
	st_var_queries_with_max_lag_ms__delayed,
	st_var_queries_with_max_lag_ms__total_wait_time_us,
	st_var_queries_backends_bytes_sent,
	st_var_queries_backends_bytes_recv,
	st_var_queries_frontends_bytes_sent,
	st_var_queries_frontends_bytes_recv,
	st_var_query_processor_time,
	st_var_backend_query_time,
	st_var_mysql_backend_buffers_bytes,
	st_var_mysql_frontend_buffers_bytes,
	st_var_mysql_session_internal_bytes,
	st_var_ConnPool_get_conn_immediate,
	st_var_ConnPool_get_conn_success,
	st_var_ConnPool_get_conn_failure,
	st_var_ConnPool_get_conn_latency_awareness,
	st_var_gtid_binlog_collected,
	st_var_gtid_session_collected,
	st_var_generated_pkt_err,
	st_var_max_connect_timeout_err,
	st_var_backend_lagging_during_query,
	st_var_backend_offline_during_query,
	st_var_unexpected_com_quit,
	st_var_unexpected_com_ping,
	st_var_unexpected_packet,
	st_var_killed_connections,
	st_var_killed_queries,
	st_var_hostgroup_locked,
	st_var_hostgroup_locked_set_cmds,
	st_var_hostgroup_locked_queries,
	st_var_aws_aurora_replicas_skipped_during_query,
	st_var_automatic_detected_sqli,
	st_var_mysql_whitelisted_sqli_fingerprint,
	// st_var_ai_detected_anomalies / st_var_ai_blocked_queries removed
	// in Step 3 of the GenAI plugin carve-out -- the genai plugin now
	// owns the equivalent counters as Prometheus metrics
	// (proxysql_genai_detected_anomalies_total /
	//  proxysql_genai_blocked_queries_total).
	st_var_client_host_error_killed_connections,
	st_var_set_wait_timeout_commands,
	st_var_timeout_terminated_connections,
	st_var_user_variable_assignments_tracked,
	st_var_user_variable_replay_commands,
	st_var_user_variable_replay_failures,
	st_var_user_variable_fallback_unsupported,
	st_var_user_variable_fallback_limits,
#ifdef PROXYSQL40
#ifdef PROXYSQL_PIPELINE_BENCHMARK
	st_var_warning_predictions,
	st_var_warning_hits,
	st_var_warning_reactive,
	st_var_direct_text_rows,
	st_var_direct_text_metadata,
#endif
#define PIPELINE_STATUS(name) st_var_pipeline_##name,
	BACKEND_PIPELINE_COUNTERS(PIPELINE_STATUS)
	BACKEND_PIPELINE_BENCH_COUNTERS(PIPELINE_STATUS)
#undef PIPELINE_STATUS
#endif
	MY_st_var_END
};

#endif // __CLASS_THREAD_STATUS_VARIABLES_H
