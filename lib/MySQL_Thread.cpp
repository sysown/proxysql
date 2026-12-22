#include "../deps/json/json.hpp"
#include <atomic>
using json = nlohmann::json;
#define PROXYJSON

//#define __CLASS_STANDARD_MYSQL_THREAD_H

#include <functional>
#include <algorithm>
#include <cerrno>
#include <cctype>
#include <cinttypes>
#include <vector>

#include "proxysql_utils.h"
#include "MySQL_HostGroups_Manager.h"
#include "prometheus_helpers.h"
#define MYSQL_THREAD_IMPLEMENTATION
#include "proxysql.h"
#include "cpp.h"
#include "MySQL_Thread.h"
#include "Worker_Engine.h"
#include "Worker_Epoll_Set.h"
#include "Worker_Epoll_State.h"

#ifdef PROXYSQL40
int glo_mysql_worker_event_engine = WORKER_EVENT_ENGINE_DEFAULT;
#endif // PROXYSQL40
#include "proxysql_find_charset.h"
#include <dirent.h>
#include <libgen.h>
#include "re2/re2.h"
#include "re2/regexp.h"

#include "MySQL_Data_Stream.h"
#include "MySQL_Query_Processor.h"
#include "StatCounters.h"
#include "MySQL_PreparedStatement.h"
#include "MySQL_Logger.hpp"
#include "MySQL_Resolution.h"
#ifdef PROXYSQL31
#include "MySQL_Caching_Sha2_RSA.h"
#include "MySQL_Server_Version_By_Interface.h"
#endif

#include <fcntl.h>
#include <zstd.h>

using std::vector;
using std::function;

#ifdef DEBUG
static MySQL_Session *sess_stopat;
#endif

#ifdef epoll_create1
	#define EPOLL_CREATE epoll_create1(0)
#else
	#define EPOLL_CREATE epoll_create(1)
#endif

#define PROXYSQL_LISTEN_LEN 1024
#define MIN_THREADS_FOR_MAINTENANCE 8

/**
 * @brief Helper macro to stringify a macro argument.
 * 
 * This macro takes a single argument 'x' and converts it into a string literal.
 * It is a helper macro used by the STRINGIFY macro.
 * 
 * @param x The macro argument to be converted into a string.
 * @return The string representation of the macro argument.
 */
#define STRINGIFY_HELPER(x) #x

/**
 * @brief Macro to stringify a macro argument.
 * 
 * This macro takes a single argument 'x' and converts it into a string literal
 * using the STRINGIFY_HELPER macro.
 * 
 * @param x The macro argument to be converted into a string.
 * @return The string representation of the macro argument.
 */
#define STRINGIFY(x) STRINGIFY_HELPER(x)

/**
 * @brief Refreshes a boolean variable from the MySQL thread.
 * 
 * This macro updates the value of a boolean variable named 'name' from
 * the MySQL thread. It retrieves the value using the 'get_variable_int' function
 * from the 'GloMTH' object and assigns it to the variable 'mysql_thread___name'.
 * The retrieved integer value is cast to a boolean before assignment.
 * 
 * @param name The name of the boolean variable to be refreshed.
 */
#define REFRESH_VARIABLE_BOOL(name) \
	mysql_thread___ ## name = (bool)GloMTH->get_variable_int((char *)STRINGIFY(name))

/**
 * @brief Refreshes an integer variable from the MySQL thread.
 * 
 * This macro updates the value of an integer variable named 'name' from
 * the MySQL thread. It retrieves the value using the 'get_variable_int' function
 * from the 'GloMTH' object and assigns it to the variable 'mysql_thread___name'.
 * 
 * @param name The name of the integer variable to be refreshed.
 */
#define REFRESH_VARIABLE_INT(name) \
	mysql_thread___ ## name = GloMTH->get_variable_int((char *)STRINGIFY(name))

/**
 * @brief Refreshes a character variable from the MySQL thread.
 * 
 * This macro updates the value of a character variable named 'name' from
 * the MySQL thread. It retrieves the value using the 'get_variable_string' function
 * from the 'GloMTH' object and assigns it to the variable 'mysql_thread___name'.
 * If the variable 'mysql_thread___name' was previously allocated memory,
 * it frees that memory before assigning the new value.
 * 
 * @param name The name of the character variable to be refreshed.
 */
#define REFRESH_VARIABLE_CHAR(name) \
	do { \
		if (mysql_thread___ ## name) free(mysql_thread___ ## name); \
		mysql_thread___ ## name =       GloMTH->get_variable_string((char *)STRINGIFY(name)); \
	} while (0)

extern MySQL_Query_Processor* GloMyQPro;
extern MySQL_Authentication *GloMyAuth;
extern MySQL_Threads_Handler *GloMTH;
extern MySQL_Monitor *GloMyMon;
extern MySQL_Logger *GloMyLogger;

#ifdef PROXYSQL40
static char mysql_thread_aws_locality_awareness_variable[] = "aws_locality_awareness";
#endif /* PROXYSQL40 */

#include "Worker_Scheduler.h"

typedef struct mythr_st_vars {
	enum MySQL_Thread_status_variable v_idx;
	p_th_counter::metric m_idx;
	char * name;
	uint32_t conv;
} mythr_st_vars_t;

typedef struct mythr_g_st_vars {
	enum MySQL_Thread_status_variable v_idx;
	p_th_gauge::metric m_idx;
	char * name;
	uint32_t conv;
} mythr_g_st_vars_t;

// Note: the order here is not important. 
mythr_st_vars_t MySQL_Thread_status_variables_counter_array[] {
	{ st_var_backend_stmt_prepare, p_th_counter::com_backend_stmt_prepare, (char *)"Com_backend_stmt_prepare" },
	{ st_var_backend_stmt_execute, p_th_counter::com_backend_stmt_execute, (char *)"Com_backend_stmt_execute" },
	{ st_var_backend_stmt_close,   p_th_counter::com_backend_stmt_close,   (char *)"Com_backend_stmt_close" },
	{ st_var_frontend_stmt_prepare, p_th_counter::com_frontend_stmt_prepare, (char *)"Com_frontend_stmt_prepare" },
	{ st_var_frontend_stmt_execute, p_th_counter::com_frontend_stmt_execute, (char *)"Com_frontend_stmt_execute" },
	{ st_var_frontend_stmt_close,   p_th_counter::com_frontend_stmt_close,   (char *)"Com_frontend_stmt_close" },
	{ st_var_frontend_ping,         p_th_counter::com_frontend_ping,         (char *)"Com_frontend_ping" },
	{ st_var_queries,               p_th_counter::questions,               (char *)"Questions" },
	{ st_var_queries_slow,          p_th_counter::slow_queries,            (char *)"Slow_queries" },
	{ st_var_queries_gtid,          p_th_counter::gtid_consistent_queries, (char *)"GTID_consistent_queries" },
	{ st_var_gtid_session_collected,p_th_counter::gtid_session_collected,  (char *)"GTID_session_collected" },
	{ st_var_queries_backends_bytes_recv,  p_th_counter::queries_backends_bytes_recv,  (char *)"Queries_backends_bytes_recv" },
	{ st_var_queries_backends_bytes_sent,  p_th_counter::queries_backends_bytes_sent,  (char *)"Queries_backends_bytes_sent" },
	{ st_var_queries_frontends_bytes_recv, p_th_counter::queries_frontends_bytes_recv, (char *)"Queries_frontends_bytes_recv" },
	{ st_var_queries_frontends_bytes_sent, p_th_counter::queries_frontends_bytes_sent, (char *)"Queries_frontends_bytes_sent" },
	{ st_var_query_processor_time , p_th_counter::query_processor_time_nsec,  (char *)"Query_Processor_time_nsec", 1000*1000*1000 },
	{ st_var_backend_query_time ,   p_th_counter::backend_query_time_nsec,  (char *)"Backend_query_time_nsec", 1000*1000*1000 },
	{ st_var_ConnPool_get_conn_latency_awareness , p_th_counter::connpool_get_conn_latency_awareness, (char *)"ConnPool_get_conn_latency_awareness" },
	{ st_var_ConnPool_get_conn_immediate, p_th_counter::connpool_get_conn_immediate,      (char *)"ConnPool_get_conn_immediate" },
	{ st_var_ConnPool_get_conn_success,   p_th_counter::connpool_get_conn_success,        (char *)"ConnPool_get_conn_success" },
	{ st_var_ConnPool_get_conn_failure,   p_th_counter::connpool_get_conn_failure,        (char *)"ConnPool_get_conn_failure" },
	{ st_var_killed_connections,          p_th_counter::mysql_killed_backend_connections, (char *)"mysql_killed_backend_connections" },
	{ st_var_killed_queries,              p_th_counter::mysql_killed_backend_queries,     (char *)"mysql_killed_backend_queries" },
	{ st_var_hostgroup_locked_set_cmds,   p_th_counter::hostgroup_locked_set_cmds,        (char *)"hostgroup_locked_set_cmds" },
	{ st_var_hostgroup_locked_queries,    p_th_counter::hostgroup_locked_queries,         (char *)"hostgroup_locked_queries" },
	{ st_var_unexpected_com_quit,         p_th_counter::mysql_unexpected_frontend_com_quit,(char *)"mysql_unexpected_frontend_com_quit" },
	{ st_var_unexpected_com_ping,         p_th_counter::mysql_unexpected_frontend_com_ping,(char *)"mysql_unexpected_frontend_com_ping" },
	{ st_var_unexpected_packet,           p_th_counter::mysql_unexpected_frontend_packets,(char *)"mysql_unexpected_frontend_packets" },
	{ st_var_queries_with_max_lag_ms__total_wait_time_us , p_th_counter::queries_with_max_lag_ms__total_wait_time_us,  (char *)"queries_with_max_lag_ms__total_wait_time_us" },
	{ st_var_queries_with_max_lag_ms__delayed , p_th_counter::queries_with_max_lag_ms__delayed,  (char *)"queries_with_max_lag_ms__delayed" },
	{ st_var_queries_with_max_lag_ms,     p_th_counter::queries_with_max_lag_ms,          (char *)"queries_with_max_lag_ms" },
	{ st_var_backend_lagging_during_query,p_th_counter::backend_lagging_during_query,     (char *)"backend_lagging_during_query" },
	{ st_var_backend_offline_during_query,p_th_counter::backend_offline_during_query,     (char *)"backend_offline_during_query" },
	{ st_var_aws_aurora_replicas_skipped_during_query , p_th_counter::aws_aurora_replicas_skipped_during_query,  (char *)"get_aws_aurora_replicas_skipped_during_query" },
	{ st_var_automatic_detected_sqli,     p_th_counter::automatic_detected_sql_injection,  (char *)"automatic_detected_sql_injection" },
	{ st_var_mysql_whitelisted_sqli_fingerprint,p_th_counter::mysql_whitelisted_sqli_fingerprint,     (char *)"mysql_whitelisted_sqli_fingerprint" },
	// st_var_ai_detected_anomalies / st_var_ai_blocked_queries entries
	// removed in Step 3 of the GenAI plugin carve-out; the equivalent
	// counters are exposed by the genai plugin as Prometheus metrics
	// (proxysql_genai_detected_anomalies_total /
	//  proxysql_genai_blocked_queries_total).
	{ st_var_max_connect_timeout_err,     p_th_counter::max_connect_timeouts,             (char *)"max_connect_timeouts" },
	{ st_var_generated_pkt_err,           p_th_counter::generated_error_packets,          (char *)"generated_error_packets" },
	{ st_var_client_host_error_killed_connections, p_th_counter::client_host_error_killed_connections, (char *)"client_host_error_killed_connections" },
	{ st_var_set_wait_timeout_commands,    p_th_counter::mysql_set_wait_timeout_commands,  (char *)"mysql_set_wait_timeout_commands" },
	{ st_var_timeout_terminated_connections, p_th_counter::mysql_timeout_terminated_connections, (char *)"mysql_timeout_terminated_connections" },
	{ st_var_user_variable_assignments_tracked, p_th_counter::mysql_user_variable_assignments_tracked, (char *)"User_variable_assignments_tracked" },
	{ st_var_user_variable_replay_commands, p_th_counter::mysql_user_variable_replay_commands, (char *)"User_variable_replay_commands" },
	{ st_var_user_variable_replay_failures, p_th_counter::mysql_user_variable_replay_failures, (char *)"User_variable_replay_failures" },
	{ st_var_user_variable_fallback_unsupported, p_th_counter::mysql_user_variable_fallback_unsupported, (char *)"User_variable_fallback_unsupported" },
	{ st_var_user_variable_fallback_limits, p_th_counter::mysql_user_variable_fallback_limits, (char *)"User_variable_fallback_limits" },
};

mythr_g_st_vars_t MySQL_Thread_status_variables_gauge_array[] {
	{ st_var_hostgroup_locked,            p_th_gauge::client_connections_hostgroup_locked,  (char *)"Client_Connections_hostgroup_locked" }
};

extern mysql_variable_st mysql_tracked_variables[];

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

#ifdef __cplusplus
}
#endif /* __cplusplus */


#ifdef DEBUG
#define DEB "_DEBUG"
#else
#define DEB ""
#endif /* DEBUG */
#define MYSQL_THREAD_VERSION "0.2.0902" DEB


#define DEFAULT_NUM_THREADS	4
#define DEFAULT_STACK_SIZE	1024*1024

#define SESSIONS_FOR_CONNECTIONS_HANDLER	64

__thread unsigned int __thread_MySQL_Thread_Variables_version;

volatile static unsigned int __global_MySQL_Thread_Variables_version;


MySQL_Listeners_Manager::MySQL_Listeners_Manager() {
	ifaces=new PtrArray();
}
MySQL_Listeners_Manager::~MySQL_Listeners_Manager() {
	while (ifaces->len) {
		iface_info *ifi=(iface_info *)ifaces->remove_index_fast(0);
		shutdown(ifi->fd,SHUT_RDWR);
		close(ifi->fd);
		if (ifi->port==0) {
			unlink(ifi->address);
		}
		delete ifi;
	}
	delete ifaces;
	ifaces=NULL;
}

int MySQL_Listeners_Manager::add(const char *iface, unsigned int num_threads, int **perthrsocks) {
	const std::string original_iface { iface };
	for (unsigned int i=0; i<ifaces->len; i++) {
		iface_info *ifi=(iface_info *)ifaces->index(i);
		if (strcmp(ifi->iface,iface)==0) {
			return -1;
		}
	}

	char *address=NULL; char *port=NULL;
	int s = -1;
	char *h = NULL;
	bool is_ipv6 = false;

	if (*(char *)iface == '[') {
		is_ipv6 = true;
		char *p = strchr((char *)iface, ']');
		if (p == NULL) {
			proxy_error("Invalid IPv6 address: %s\n", iface);
			return -1;
		}
		h = (char *)++iface; // remove first '['
		*p = '\0';
		iface = p++; // remove last ']'
		address = h;
		port = ++p; // remove ':'
	} else {
		c_split_2(iface, ":" , &address, &port);
	}

#ifdef SO_REUSEPORT
	if (GloVars.global.reuseport==false) {
		s = ( atoi(port) ? listen_on_port(address, atoi(port), PROXYSQL_LISTEN_LEN) : listen_on_unix(address, PROXYSQL_LISTEN_LEN));
	} else {
		if (atoi(port)==0) {
			s = listen_on_unix(address, PROXYSQL_LISTEN_LEN);
		} else {
			// for TCP we will use SO_REUSEPORT
			int *l_perthrsocks=(int *)malloc(sizeof(int)*num_threads);
			unsigned int i;
			for (i=0;i<num_threads;i++) {
				s=listen_on_port(address, atoi(port), PROXYSQL_LISTEN_LEN, true);
				ioctl_FIONBIO(s,1);
				iface_info *ifi=new iface_info((char *)original_iface.c_str(), address, atoi(port), s);
				ifaces->add(ifi);
				l_perthrsocks[i]=s;
			}
			*perthrsocks=l_perthrsocks;
			s=0;
		}
	}
#else
	s = ( atoi(port) ? listen_on_port(address, atoi(port), PROXYSQL_LISTEN_LEN) : listen_on_unix(address, PROXYSQL_LISTEN_LEN));
#endif /* SO_REUSEPORT */
	if (s==-1) {
		if (is_ipv6 == false) {
			free(address);
			free(port);
		}

		return s;
	}
	if (s>0) {
		ioctl_FIONBIO(s,1);
		iface_info *ifi=new iface_info((char *)original_iface.c_str(), address, atoi(port), s);
		ifaces->add(ifi);
	}
	if (is_ipv6 == false) {
		free(address);
		free(port);
	}

	return s;
}

int MySQL_Listeners_Manager::find_idx(const char *iface) {
	for (unsigned int i=0; i<ifaces->len; i++) {
		iface_info *ifi=(iface_info *)ifaces->index(i);
		if (strcmp(ifi->iface,iface)==0) {
			return i;
		}
	}
	return -1;
}

iface_info * MySQL_Listeners_Manager::find_iface_from_fd(int fd) {
	for (unsigned int i=0; i<ifaces->len; i++) {
		iface_info *ifi=(iface_info *)ifaces->index(i);
		if (ifi->fd==fd) {
			return ifi;
		}
	}
	return NULL;
}

int MySQL_Listeners_Manager::find_idx(const char *address, int port) {
	for (unsigned int i=0; i<ifaces->len; i++) {
		iface_info *ifi=(iface_info *)ifaces->index(i);
		if (strcmp(ifi->address,address)==0 && ifi->port==port) {
			return i;
		}
	}
	return -1;
}

int MySQL_Listeners_Manager::get_fd(unsigned int idx) {
	iface_info *ifi=(iface_info *)ifaces->index(idx);
	return ifi->fd;
}

void MySQL_Listeners_Manager::del(unsigned int idx) {
	iface_info *ifi=(iface_info *)ifaces->remove_index_fast(idx);
	if (ifi->port==0) {
		unlink(ifi->address);
	}
	delete ifi;
}

static char mysql_thread_update_gtid_from_ok_name[] = "update_gtid_from_ok";

static char * mysql_thread_variables_names[]= {
	(char *)"shun_on_failures",
	(char *)"shun_recovery_time_sec",
	(char *)"unshun_algorithm",
	(char *)"query_retries_on_failure",
	(char *)"client_host_cache_size",
	(char *)"client_host_error_counts",
	(char *)"connect_retries_on_failure",
	(char *)"connect_retries_delay",
	(char *)"connection_delay_multiplex_ms",
	(char *)"connection_max_age_ms",
	(char *)"connect_timeout_client",
	(char *)"connect_timeout_server",
	(char *)"connect_timeout_server_max",
	(char *)"enable_client_deprecate_eof",
	(char *)"enable_server_deprecate_eof",
#ifdef PROXYSQL31
	(char *)"enable_client_query_attributes",
	(char *)"enable_server_query_attributes",
#endif
	(char *)"enable_load_data_local_infile",
	(char *)"eventslog_filename",
	(char *)"eventslog_filesize",
	(char *)"eventslog_buffer_history_size",
	(char *)"eventslog_table_memory_size",
	(char *)"eventslog_buffer_max_query_length",
	(char *)"eventslog_default_log",
	(char *)"eventslog_format",
	(char *)"eventslog_stmt_parameters",
	(char *)"eventslog_flush_timeout",
 	(char *)"eventslog_flush_size",
 	(char *)"eventslog_rate_limit",
	(char *)"auditlog_filename",
	(char *)"auditlog_filesize",
	(char *)"auditlog_flush_timeout",
 	(char *)"auditlog_flush_size",
	//(char *)"default_charset", // removed in 2.0.13 . Obsoleted previously using MySQL_Variables instead
	(char *)"handle_unknown_charset",
	(char *)"free_connections_pct",
#ifdef PROXYSQL31
	(char *)"local_cache_starvation_factor",
#endif // PROXYSQL31
	(char *)"connection_warming",
#ifdef IDLE_THREADS
	(char *)"session_idle_ms",
#endif // IDLE_THREADS
	(char *)"have_ssl",
	(char *)"have_compress",
	(char *)"interfaces",
	(char *)"log_mysql_warnings_enabled",
	(char *)"monitor_enabled",
	(char *)"monitor_history",
	(char *)"monitor_connect_interval",
	(char *)"monitor_connect_timeout",
	(char *)"monitor_ping_interval",
	(char *)"monitor_ping_max_failures",
	(char *)"monitor_ping_timeout",
	(char *)"monitor_aws_rds_topology_discovery_interval",
	(char *)"aws_blue_green_deployment_auto_discovery",
	(char *)"monitor_read_only_interval",
	(char *)"monitor_read_only_timeout",
	(char *)"monitor_read_only_max_timeout_count",
	(char *)"monitor_replication_lag_group_by_host",
	(char *)"monitor_replication_lag_interval",
	(char *)"monitor_replication_lag_timeout",
	(char *)"monitor_replication_lag_count",
	(char *)"monitor_groupreplication_healthcheck_interval",
	(char *)"monitor_groupreplication_healthcheck_timeout",
	(char *)"monitor_groupreplication_healthcheck_max_timeout_count",
	(char *)"monitor_groupreplication_max_transactions_behind_count",
	(char *)"monitor_groupreplication_max_transactions_behind_for_read_only",
	(char *)"monitor_galera_healthcheck_interval",
	(char *)"monitor_galera_healthcheck_timeout",
	(char *)"monitor_galera_healthcheck_max_timeout_count",
	(char *)"monitor_username",
	(char *)"monitor_password",
	(char *)"monitor_replication_lag_use_percona_heartbeat",
	(char *)"monitor_query_interval",
	(char *)"monitor_query_timeout",
	(char *)"monitor_slave_lag_when_null",
	(char *)"monitor_threads_min",
	(char *)"monitor_threads_max",
	(char *)"monitor_threads_queue_maxsize",
	(char *)"monitor_local_dns_cache_ttl",
	(char *)"monitor_local_dns_cache_refresh_interval",
	(char *)"monitor_local_dns_resolver_queue_maxsize",
	(char *)"resolution_family",
	(char *)"monitor_wait_timeout",
	(char *)"monitor_writer_is_also_reader",
#ifdef PROXYSQL31
	(char *)"monitor_unshun_on_ping_success",
#endif
	(char *)"max_allowed_packet",
	(char *)"tcp_keepalive_time",
	(char *)"use_tcp_keepalive",
	(char *)"automatic_detect_sqli",
	(char *)"firewall_whitelist_enabled",
	(char *)"firewall_whitelist_errormsg",
	(char *)"throttle_connections_per_sec_to_hostgroup",
	(char *)"max_transaction_idle_time",
	(char *)"max_transaction_time",
	(char *)"multiplexing",
	(char *)"log_unhealthy_connections",
	(char *)"enforce_autocommit_on_reads",
	(char *)"autocommit_false_not_reusable",
	(char *)"autocommit_false_is_transaction",
	(char *)"verbose_query_error",
	(char *)"hostgroup_manager_verbose",
	(char *)"binlog_reader_connect_retry_msec",
	(char *)"threshold_query_length",
	(char *)"threshold_resultset_size",
	(char *)"query_digests_max_digest_length",
	(char *)"query_digests_max_query_length",
	(char *)"query_digests_grouping_limit",
	(char *)"query_digests_groups_grouping_limit",
	(char *)"query_rules_fast_routing_algorithm",
	(char *)"wait_timeout",
	(char *)"throttle_max_bytes_per_second_to_client",
	(char *)"throttle_ratio_server_to_client",
	(char *)"max_connections",
	(char *)"max_stmts_per_connection",
	(char *)"max_stmts_cache",
	(char *)"mirror_max_concurrency",
	(char *)"mirror_max_queue_length",
	(char *)"default_max_latency_ms",
	(char *)"default_query_delay",
	(char *)"default_query_timeout",
	(char *)"query_processor_iterations",
	(char *)"query_processor_first_comment_parsing",
	(char *)"query_processor_regex",
	(char *)"query_processor_parser", // NOSONAR: matches array pattern
	(char *)"set_query_lock_on_hostgroup",
	(char *)"set_parser_algorithm",
	(char *)"user_variable_tracking",
	(char *)"reset_connection_algorithm",
	(char *)"auto_increment_delay_multiplex",
	(char *)"auto_increment_delay_multiplex_timeout_ms",
	(char *)"long_query_time",
	(char *)"query_cache_size_MB",
	(char *)"query_cache_soft_ttl_pct",
	(char *)"query_cache_handle_warnings",
	(char *)"ping_interval_server_msec",
	(char *)"ping_timeout_server",
	(char *)"default_schema",
	(char *)"poll_timeout",
	(char *)"poll_timeout_on_failure",
	(char *)"server_capabilities",
	(char *)"server_version",
#ifdef PROXYSQL31
	(char *)"server_version_by_interface",
#endif
	(char *)"select_version_forwarding",
	(char *)"keep_multiplexing_variables",
	(char *)"default_authentication_plugin",
#ifdef PROXYSQL31
	(char *)"caching_sha2_password_auto_generate_rsa_keys",
	(char *)"caching_sha2_password_private_key_path",
	(char *)"caching_sha2_password_public_key_path",
#endif
	(char *)"passthrough_auth_enabled",
	(char *)"passthrough_auth_empty_password",
	(char *)"passthrough_auth_unknown_users",
	(char *)"passthrough_auth_require_tls",
#ifdef PROXYSQL40
		mysql_thread_aws_locality_awareness_variable,
#endif
	(char *)"passthrough_default_hg",
	(char *)"passthrough_default_schema",
	(char *)"passthrough_auth_cache_ttl_s",
	(char *)"passthrough_auth_max_inflight_probes",
	(char *)"passthrough_auth_username_pattern",
	(char *)"passthrough_auth_max_failures_per_user",
	(char *)"passthrough_auth_max_failures_per_ip",
	(char *)"passthrough_auth_failure_window_s",
	(char *)"passthrough_auth_failure_map_cap",
	(char *)"kill_backend_connection_when_disconnect",
	(char *)"client_session_track_gtid",
	mysql_thread_update_gtid_from_ok_name,
	(char *)"sessions_sort",
#ifdef IDLE_THREADS
	(char *)"session_idle_show_processlist",
#endif // IDLE_THREADS
	(char *)"show_processlist_extended",
	(char *)"processlist_max_query_length",
	(char *)"commands_stats",
	(char *)"query_digests",
	(char *)"query_digests_lowercase",
	(char *)"query_digests_replace_null",
	(char *)"query_digests_no_digits",
	(char *)"query_digests_normalize_digest_text",
	(char *)"query_digests_track_hostname",
	(char *)"query_digests_keep_comment",
	(char *)"parse_failure_logs_digest",
	(char *)"servers_stats",
	(char *)"default_reconnect",
#ifdef DEBUG
	(char *)"session_debug",
#endif /* DEBUG */
	(char *)"ssl_p2s_ca",
	(char *)"ssl_p2s_capath",
	(char *)"ssl_p2s_cert",
	(char *)"ssl_p2s_key",
	(char *)"ssl_p2s_cipher",
	(char *)"ssl_p2s_crl",
	(char *)"ssl_p2s_crlpath",
	(char *)"stacksize",
	(char *)"threads",
	(char *)"init_connect",
	(char *)"ldap_user_variable",
	(char *)"add_ldap_user_comment",
	(char *)"default_session_track_gtids",
	(char *)"connpoll_reset_queue_length",
	(char *)"min_num_servers_lantency_awareness",
	(char *)"aurora_max_lag_ms_only_read_from_replicas",
	(char *)"stats_time_backend_query",
	(char *)"stats_time_query_processor",
	(char *)"query_cache_stores_empty_result",
	(char *)"data_packets_history_size",
	(char *)"handle_warnings",
	(char *)"evaluate_replication_lag_on_servers_load",
	(char *)"proxy_protocol_networks",
	(char *)"protocol_compression_level",
	(char *)"zstd_compression_level",
	(char *)"ignore_min_gtid_annotations",
	(char *)"fast_forward_grace_close_ms",
	(char *)"session_track_variables",
#ifdef PROXYSQLFFTO
	(char *)"ffto_enabled",
	(char *)"ffto_max_buffer_size",
#endif
#ifdef PROXYSQL40
	(char *)"worker_event_engine",
	(char *)"worker_epoll_client_threshold",
	(char *)"worker_epoll_switch_interval_ms",
#endif // PROXYSQL40
	NULL
};

using metric_name = std::string;
using metric_help = std::string;
using metric_tags = std::map<std::string, std::string>;

using th_counter_tuple =
	std::tuple<
		p_th_counter::metric,
		metric_name,
		metric_help,
		metric_tags
	>;

using th_gauge_tuple =
	std::tuple<
		p_th_gauge::metric,
		metric_name,
		metric_help,
		metric_tags
	>;

using th_counter_vector = std::vector<th_counter_tuple>;
using th_gauge_vector = std::vector<th_gauge_tuple>;

/**
 * @brief Metrics map holding the metrics for the MySQL_Thread module.
 *
 * @note Many metrics in this map, share a common "id name", because
 *  they differ only by label, because of this, HELP is shared between
 *  them. For better visual identification of this groups they are
 *  separated using a line separator comment.
 */
const std::tuple<th_counter_vector, th_gauge_vector>
th_metrics_map = std::make_tuple(
	th_counter_vector {
		// ====================================================================
		std::make_tuple (
			p_th_counter::queries_backends_bytes_sent,
			"proxysql_queries_backends_bytes_total",
			"Total number of bytes (sent|received) in backend connections.",
			metric_tags {
				{ "protocol", "mysql" },
				{ "traffic_flow", "sent" }
			}
		),
		std::make_tuple (
			p_th_counter::queries_backends_bytes_recv,
			"proxysql_queries_backends_bytes_total",
			"Total number of bytes (sent|received) in backend connections.",
			metric_tags {
				{ "protocol", "mysql" },
				{ "traffic_flow", "received" }
			}
		),
		// ====================================================================

		// ====================================================================
		std::make_tuple (
			p_th_counter::queries_frontends_bytes_sent,
			"proxysql_queries_frontends_bytes_total",
			"Total number of bytes (sent|received) in frontend connections.",
			metric_tags {
				{ "protocol", "mysql" },
				{ "traffic_flow", "sent" }
			}
		),
		std::make_tuple (
			p_th_counter::queries_frontends_bytes_recv,
			"proxysql_queries_frontends_bytes_total",
			"Total number of bytes (sent|received) in frontend connections.",
			metric_tags {
				{ "protocol", "mysql" },
				{ "traffic_flow", "received" }
			}
		),
		// ====================================================================

		std::make_tuple (
			p_th_counter::query_processor_time_nsec,
			"proxysql_query_processor_time_seconds_total",
			"The time spent inside the \"Query Processor\" to determine what action needs to be taken with the query (internal module).",
			metric_tags {

				{ "protocol", "mysql" }

			}
		),
		std::make_tuple (
			p_th_counter::backend_query_time_nsec,
			"proxysql_backend_query_time_seconds_total",
			"Time spent making network calls to communicate with the backends.",
			metric_tags {

				{ "protocol", "mysql" }

			}
		),

		// ====================================================================
		std::make_tuple (
			p_th_counter::com_backend_stmt_prepare,
			"proxysql_com_backend_stmt_total",
			"Represents the number of statements (PREPARE|EXECUTE|CLOSE) executed by ProxySQL against the backends.",
			metric_tags {
				{ "protocol", "mysql" },
				{ "op", "prepare" }
			}
		),
		std::make_tuple (
			p_th_counter::com_backend_stmt_execute,
			"proxysql_com_backend_stmt_total",
			"Represents the number of statements (PREPARE|EXECUTE|CLOSE) executed by ProxySQL against the backends.",
			metric_tags {
				{ "protocol", "mysql" },
				{ "op", "execute" }
			}
		),
		std::make_tuple (
			p_th_counter::com_backend_stmt_close,
			"proxysql_com_backend_stmt_total",
			"Represents the number of statements (PREPARE|EXECUTE|CLOSE) executed by ProxySQL against the backends.",
			metric_tags {
				{ "protocol", "mysql" },
				{ "op", "close" }
			}
		),
		// ====================================================================

		// ====================================================================
		std::make_tuple (
			p_th_counter::com_frontend_stmt_prepare,
			"proxysql_com_frontend_stmt_total",
			"Represents the number of statements (PREPARE|EXECUTE|CLOSE) executed by clients.",
			metric_tags {
				{ "protocol", "mysql" },
				{ "op", "prepare" }
			}
		),
		std::make_tuple (
			p_th_counter::com_frontend_stmt_execute,
			"proxysql_com_frontend_stmt_total",
			"Represents the number of statements (PREPARE|EXECUTE|CLOSE) executed by clients.",
			metric_tags {
				{ "protocol", "mysql" },
				{ "op", "execute" }
			}
		),
		std::make_tuple (
			p_th_counter::com_frontend_stmt_close,
			"proxysql_com_frontend_stmt_total",
			"Represents the number of statements (PREPARE|EXECUTE|CLOSE) executed by clients.",
			metric_tags {
				{ "protocol", "mysql" },
				{ "op", "close" }
			}
		),
		std::make_tuple (
			p_th_counter::com_frontend_ping,
			"proxysql_com_frontend_ping_total",
			"'COM_PING' received from the client.",
			metric_tags {
				{ "protocol", "mysql" }
			}
		),
		// ====================================================================

		std::make_tuple (
			p_th_counter::questions,
			"proxysql_questions_total",
			"The total number of client requests / statements executed.",
			metric_tags {

				{ "protocol", "mysql" }

			}
		),
		std::make_tuple (
			p_th_counter::slow_queries,
			"proxysql_slow_queries_total",
			"The total number of queries with an execution time greater than \"mysql-long_query_time\" milliseconds.",
			metric_tags {

				{ "protocol", "mysql" }

			}
		),
		std::make_tuple (
			p_th_counter::gtid_consistent_queries,
			"proxysql_gtid_consistent_queries_total",
			"Total queries with GTID consistent read.",
			metric_tags {

				{ "protocol", "mysql" }

			}
		),
		std::make_tuple (
			p_th_counter::gtid_session_collected,
			"proxysql_gtid_session_collected_total",
			"Total queries with GTID session state.",
			metric_tags {

				{ "protocol", "mysql" }

			}
		),

		// ====================================================================
		std::make_tuple (
			p_th_counter::connpool_get_conn_latency_awareness,
			"proxysql_connpool_get_conn_success_latency_awareness_total",
			"The connection was picked using the latency awareness algorithm.",
			metric_tags {

				{ "protocol", "mysql" }

			}
		),
		std::make_tuple (
			p_th_counter::connpool_get_conn_immediate,
			"proxysql_connpool_get_conn_success_immediate_total",
			"The connection is provided from per-thread cache.",
			metric_tags {

				{ "protocol", "mysql" }

			}
		),
		std::make_tuple (
			p_th_counter::connpool_get_conn_success,
			"proxysql_connpool_get_conn_success_total",
			"The session is able to get a connection, either from per-thread cache or connection pool.",
			metric_tags {

				{ "protocol", "mysql" }

			}
		),
		std::make_tuple (
			p_th_counter::connpool_get_conn_failure,
			"proxysql_connpool_get_conn_failure_total",
			"The connection pool cannot provide any connection.",
			metric_tags {

				{ "protocol", "mysql" }

			}
		),
		// ====================================================================

		std::make_tuple (
			p_th_counter::generated_error_packets,
			"proxysql_generated_error_packets_total",
			"Total generated error packets.",
			metric_tags {

				{ "protocol", "mysql" }

			}
		),
		std::make_tuple (
			p_th_counter::max_connect_timeouts,
			"proxysql_max_connect_timeouts_total",
			"Maximum connection timeout reached when trying to connect to backend sever.",
			metric_tags {

				{ "protocol", "mysql" }

			}
		),
		std::make_tuple (
			p_th_counter::backend_lagging_during_query,
			"proxysql_backend_lagging_during_query_total",
			"Query failed because server was shunned due to lag.",
			metric_tags {

				{ "protocol", "mysql" }

			}
		),
		std::make_tuple (
			p_th_counter::backend_offline_during_query,
			"proxysql_backend_offline_during_query_total",
			"Query failed because server was offline.",
			metric_tags {

				{ "protocol", "mysql" }

			}
		),
		std::make_tuple (
			p_th_counter::queries_with_max_lag_ms,
			"proxysql_queries_with_max_lag_total",
			"Received queries that have a 'max_lag' attribute.",
			metric_tags {

				{ "protocol", "mysql" }

			}
		),
		std::make_tuple (
			p_th_counter::queries_with_max_lag_ms__delayed,
			"proxysql_queries_with_max_lag__delayed_total",
			"Query delayed because no connection was selected due to 'max_lag' annotation.",
			metric_tags {

				{ "protocol", "mysql" }

			}
		),
		std::make_tuple (
			p_th_counter::queries_with_max_lag_ms__total_wait_time_us,
			"proxysql_queries_with_max_lag__total_wait_time_total",
			"Total waited time due to connection selection because of 'max_lag' annotation.",
			metric_tags {

				{ "protocol", "mysql" }

			}
		),
		std::make_tuple (
			p_th_counter::mysql_unexpected_frontend_com_ping,
			"proxysql_mysql_unexpected_frontend_com_ping_total",
			"Unexpected 'COM_PING' received from the client.",
			metric_tags {

				{ "protocol", "mysql" }

			}
		),
		std::make_tuple (
			p_th_counter::mysql_unexpected_frontend_com_quit,
			"proxysql_mysql_unexpected_frontend_com_quit_total",
			"Unexpected 'COM_QUIT' received from the client.",
			metric_tags {

				{ "protocol", "mysql" }

			}
		),
		std::make_tuple (
			p_th_counter::hostgroup_locked_set_cmds,
			"proxysql_hostgroup_locked_set_cmds_total",
			"Total number of connections that have been locked in a hostgroup.",
			metric_tags {

				{ "protocol", "mysql" }

			}
		),
		std::make_tuple (
			p_th_counter::hostgroup_locked_queries,
			"proxysql_hostgroup_locked_queries_total",
			"Query blocked because connection is locked into some hostgroup but is trying to reach other.",
			metric_tags {

				{ "protocol", "mysql" }

			}
		),
		std::make_tuple (
			p_th_counter::mysql_unexpected_frontend_packets,
			"proxysql_mysql_unexpected_frontend_packets_total",
			"Unexpected packet received from client.",
			metric_tags {

				{ "protocol", "mysql" }

			}
		),
		std::make_tuple (
			p_th_counter::aws_aurora_replicas_skipped_during_query,
			"proxysql_aws_aurora_replicas_skipped_during_query_total",
			"Replicas skipped due to current lag being higher than 'max_lag' annotation.",
			metric_tags {

				{ "protocol", "mysql" }

			}
		),
		std::make_tuple (
			p_th_counter::automatic_detected_sql_injection,
			"proxysql_automatic_detected_sql_injection_total",
			"Blocked a detected 'sql injection' attempt.",
			metric_tags {

				{ "protocol", "mysql" }

			}
		),
		std::make_tuple (
			p_th_counter::mysql_whitelisted_sqli_fingerprint,
			"proxysql_mysql_whitelisted_sqli_fingerprint_total",
			"Detected a whitelisted 'sql injection' fingerprint.",
			metric_tags {

				{ "protocol", "mysql" }

			}
		),
		// proxysql_ai_detected_anomalies_total /
		// proxysql_ai_blocked_queries_total were removed in Step 3 of
		// the GenAI plugin carve-out -- the genai plugin owns the
		// equivalent metrics now (proxysql_genai_detected_anomalies_total /
		// proxysql_genai_blocked_queries_total).
		std::make_tuple (
			p_th_counter::mysql_killed_backend_connections,
			"proxysql_mysql_killed_backend_connections_total",
			"Number of backend connection killed.",
			metric_tags {

				{ "protocol", "mysql" }

			}
		),
		std::make_tuple (
			p_th_counter::mysql_killed_backend_queries,
			"proxysql_mysql_killed_backend_queries_total",
			"Killed backend queries.",
			metric_tags {

				{ "protocol", "mysql" }

			}
		),
		std::make_tuple (
			p_th_counter::client_host_error_killed_connections,
			"proxysql_client_host_error_killed_connections",
			"Killed client connections because address exceeded 'client_host_error_counts'.",
			metric_tags {

				{ "protocol", "mysql" }

			}
		),
		std::make_tuple (
			p_th_counter::mysql_set_wait_timeout_commands,
			"proxysql_mysql_set_wait_timeout_commands_total",
			"Number of SET wait_timeout commands received from clients.",
			metric_tags {

				{ "protocol", "mysql" }

			}
		),
		std::make_tuple (
			p_th_counter::mysql_timeout_terminated_connections,
			"proxysql_mysql_timeout_terminated_connections_total",
			"Number of client connections terminated due to wait_timeout.",
			metric_tags {

				{ "protocol", "mysql" }

			}
		),
		std::make_tuple (
			p_th_counter::mysql_user_variable_assignments_tracked,
			"proxysql_mysql_user_variable_assignments_tracked_total",
			"Number of supported MySQL user-variable assignment targets tracked.",
			metric_tags {

				{ "protocol", "mysql" }

			}
		),
		std::make_tuple (
			p_th_counter::mysql_user_variable_replay_commands,
			"proxysql_mysql_user_variable_replay_commands_total",
			"Number of internal MySQL user-variable replay SET batches executed.",
			metric_tags {

				{ "protocol", "mysql" }

			}
		),
		std::make_tuple (
			p_th_counter::mysql_user_variable_replay_failures,
			"proxysql_mysql_user_variable_replay_failures_total",
			"Number of failed MySQL user-variable replay SET batches.",
			metric_tags {

				{ "protocol", "mysql" }

			}
		),
		std::make_tuple (
			p_th_counter::mysql_user_variable_fallback_unsupported,
			"proxysql_mysql_user_variable_fallback_unsupported_total",
			"Number of MySQL user-variable SET statements falling back because they are unsupported.",
			metric_tags {

				{ "protocol", "mysql" }

			}
		),
		std::make_tuple (
			p_th_counter::mysql_user_variable_fallback_limits,
			"proxysql_mysql_user_variable_fallback_limits_total",
			"Number of MySQL user-variable SET statements falling back due to tracking limits.",
			metric_tags {

				{ "protocol", "mysql" }

			}
		)
	},
	th_gauge_vector {
		std::make_tuple (
			p_th_gauge::active_transactions,
			"proxysql_active_transactions",
			"Provides a count of how many client connection are currently processing a transaction.",
			metric_tags {

				{ "protocol", "mysql" }

			}
		),
		std::make_tuple (
			p_th_gauge::client_connections_non_idle,
			"proxysql_client_connections_non_idle",
			"Number of client connections that are currently handled by the main worker threads.",
			metric_tags {

				{ "protocol", "mysql" }

			}
		),
		std::make_tuple (
			p_th_gauge::client_connections_hostgroup_locked,
			"proxysql_client_connections_hostgroup_locked",
			"Number of client connection locked to a specific hostgroup.",
			metric_tags {

				{ "protocol", "mysql" }

			}
		),
		std::make_tuple (
			p_th_gauge::mysql_backend_buffers_bytes,
			"proxysql_mysql_backend_buffers_bytes",
			"Buffers related to backend connections if \"fast_forward\" is used (0 means fast_forward is not used).",
			metric_tags {

				{ "protocol", "mysql" }

			}
		),
		std::make_tuple (
			p_th_gauge::mysql_frontend_buffers_bytes,
			"proxysql_mysql_frontend_buffers_bytes",
			"Buffers related to frontend connections (read/write buffers and other queues).",
			metric_tags {

				{ "protocol", "mysql" }

			}
		),
		std::make_tuple (
			p_th_gauge::mysql_session_internal_bytes,
			"proxysql_mysql_session_internal_bytes",
			"Other memory used by ProxySQL to handle MySQL Sessions.",
			metric_tags {

				{ "protocol", "mysql" }

			}
		),
		std::make_tuple (
			p_th_gauge::mirror_concurrency,
			"proxysql_mirror_concurrency",
			"Mirror current concurrency",
			metric_tags {

				{ "protocol", "mysql" }

			}
		),
		std::make_tuple (
			p_th_gauge::mirror_queue_lengths,
			"proxysql_mirror_queue_lengths",
			"Mirror queue length",
			metric_tags {

				{ "protocol", "mysql" }

			}
		),
		std::make_tuple (
			p_th_gauge::mysql_thread_workers,
			"proxysql_mysql_thread_workers",
			"Number of MySQL Thread workers i.e. 'mysql-threads'",
			metric_tags {

				{ "protocol", "mysql" }

			}
		),
		// global_variables
		std::make_tuple (
			p_th_gauge::mysql_wait_timeout,
			"proxysql_mysql_wait_timeout",
			"If a proxy session has been idle for more than this threshold, the proxy will kill the session.",
			metric_tags {

				{ "protocol", "mysql" }

			}
		),
		std::make_tuple (
			p_th_gauge::mysql_max_connections,
			"proxysql_mysql_max_connections",
			"The maximum number of client connections that the proxy can handle.",
			metric_tags {

				{ "protocol", "mysql" }

			}
		),
		std::make_tuple (
			p_th_gauge::mysql_monitor_enabled,
			"proxysql_mysql_monitor_enabled",
			"Enables or disables MySQL Monitor.",
			metric_tags {

				{ "protocol", "mysql" }

			}
		),
		std::make_tuple (
			p_th_gauge::mysql_monitor_ping_interval,
			"proxysql_mysql_monitor_ping_interval",
			"How frequently a ping check is performed, in seconds.",
			metric_tags {

				{ "protocol", "mysql" }

			}
		),
		std::make_tuple (
			p_th_gauge::mysql_monitor_ping_timeout,
			"proxysql_mysql_monitor_ping_timeout_seconds",
			"Ping timeout in seconds.",
			metric_tags {

				{ "protocol", "mysql" }

			}
		),
		std::make_tuple (
			p_th_gauge::mysql_monitor_ping_max_failures,
			"proxysql_mysql_monitor_ping_max_failures",
			"Reached maximum ping attempts from monitor.",
			metric_tags {

				{ "protocol", "mysql" }

			}
		),
		std::make_tuple (
			p_th_gauge::mysql_monitor_aws_rds_topology_discovery_interval,
			"proxysql_mysql_monitor_aws_rds_topology_discovery_interval",
			"How frequently a topology discovery is performed, e.g. a value of 500 means one topology discovery every 500 read-only checks ",
			metric_tags {

				{ "protocol", "mysql" }

			}
		),
		std::make_tuple (
			p_th_gauge::mysql_monitor_read_only_interval,
			"proxysql_mysql_monitor_read_only_interval_seconds",
			"How frequently a read only check is performed, in seconds.",
			metric_tags {

				{ "protocol", "mysql" }

			}
		),
		std::make_tuple (
			p_th_gauge::mysql_monitor_read_only_timeout,
			"proxysql_mysql_monitor_read_only_timeout_seconds",
			"Read only check timeout in seconds.",
			metric_tags {

				{ "protocol", "mysql" }

			}
		),
		std::make_tuple (
			p_th_gauge::mysql_monitor_writer_is_also_reader,
			"proxysql_mysql_monitor_writer_is_also_reader",
			"Encodes different behaviors for nodes depending on their 'READ_ONLY' flag value.",
			metric_tags {

				{ "protocol", "mysql" }

			}
		),
		std::make_tuple (
			p_th_gauge::mysql_monitor_replication_lag_group_by_host,
			"proxysql_monitor_replication_lag_group_by_host",
			"Encodes different replication lag check if the same server is in multiple hostgroups.",
			metric_tags {

				{ "protocol", "mysql" }

			}
		),
		std::make_tuple (
			p_th_gauge::mysql_monitor_replication_lag_interval,
			"proxysql_mysql_monitor_replication_lag_interval_seconds",
			"How frequently a replication lag check is performed, in seconds.",
			metric_tags {

				{ "protocol", "mysql" }

			}
		),
		std::make_tuple (
			p_th_gauge::mysql_monitor_replication_lag_timeout,
			"proxysql_mysql_monitor_replication_lag_timeout_seconds",
			"Replication lag check timeout in seconds.",
			metric_tags {

				{ "protocol", "mysql" }

			}
		),
		std::make_tuple (
			p_th_gauge::mysql_monitor_history,
			"proxysql_mysql_monitor_history_timeout_seconds",
			"The duration for which the events for the checks made by the Monitor module are kept, in seconds.",
			metric_tags {

				{ "protocol", "mysql" }

			}
		)
	}
);

MySQL_Threads_Handler::MySQL_Threads_Handler() {
#ifdef DEBUG
	if (glovars.has_debug==false) {
#else
	if (glovars.has_debug==true) {
#endif /* DEBUG */
		// LCOV_EXCL_START
		perror("Incompatible debugging version");
		exit(EXIT_FAILURE);
		// LCOV_EXCL_STOP
	}
	num_threads=0;
	mysql_threads=NULL;
#ifdef IDLE_THREADS
	mysql_threads_idles=NULL;
#endif // IDLE_THREADS
	stacksize=0;
	shutdown_=0;
	threads_registered.store(0, std::memory_order_relaxed); // NOSONAR(cpp:S8417): the constructor runs before any worker/idle thread exists; no publication ordering is needed
	threads_exited_run_loop.store(0, std::memory_order_relaxed); // NOSONAR(cpp:S8417): the constructor runs before any worker/idle thread exists; no publication ordering is needed
	bootstrapping_listeners = true;
	pthread_rwlock_init(&rwlock,NULL);
	pthread_attr_init(&attr);
	// Zero initialize all variables
	memset(&variables, 0, sizeof(variables));
	variables.shun_on_failures=5;
	variables.shun_recovery_time_sec=10;
	variables.unshun_algorithm=0;
	variables.query_retries_on_failure=1;
	variables.client_host_cache_size=0;
	variables.client_host_error_counts=0;
	variables.handle_warnings=1;
	variables.evaluate_replication_lag_on_servers_load=1;
	variables.connect_retries_on_failure=10;
	variables.connection_delay_multiplex_ms=0;
	variables.connection_max_age_ms=0;
	variables.connect_timeout_client=10000;
	variables.connect_timeout_server=1000;
	variables.connect_timeout_server_max=10000;
	variables.free_connections_pct=10;
#ifdef PROXYSQL31
	variables.local_cache_starvation_factor = 0;
#endif // PROXYSQL31
	variables.connect_retries_delay=1;
	variables.monitor_enabled=true;
	variables.monitor_history=7200000; // changed in 2.6.0 : was 600000
	variables.monitor_connect_interval=120000;
	variables.monitor_connect_timeout=600;
	variables.monitor_ping_interval=8000;
	variables.monitor_ping_max_failures=3;
	variables.monitor_ping_timeout=1000;
	variables.monitor_aws_rds_topology_discovery_interval=0;
	variables.aws_blue_green_deployment_auto_discovery=1;
	variables.monitor_read_only_interval=1000;
	variables.monitor_read_only_timeout=800;
	variables.monitor_read_only_max_timeout_count=3;
	variables.monitor_replication_lag_group_by_host=false;
	variables.monitor_replication_lag_interval=10000;
	variables.monitor_replication_lag_timeout=1000;
	variables.monitor_replication_lag_count=1;
	variables.monitor_groupreplication_healthcheck_interval=5000;
	variables.monitor_groupreplication_healthcheck_timeout=800;
	variables.monitor_groupreplication_healthcheck_max_timeout_count=3;
	variables.monitor_groupreplication_max_transactions_behind_count=3;
	variables.monitor_groupreplication_max_transactions_behind_for_read_only=1;
	variables.monitor_galera_healthcheck_interval=5000;
	variables.monitor_galera_healthcheck_timeout=800;
	variables.monitor_galera_healthcheck_max_timeout_count=3;
	variables.monitor_query_interval=60000;
	variables.monitor_query_timeout=100;
	variables.monitor_slave_lag_when_null=60;
	variables.monitor_threads_min = 8;
	variables.monitor_threads_max = 128;
	variables.monitor_threads_queue_maxsize = 128;
	variables.monitor_local_dns_cache_ttl = 300000;
	variables.monitor_local_dns_cache_refresh_interval = 60000;
	variables.monitor_local_dns_resolver_queue_maxsize = 128;
	variables.resolution_family = strdup((char *)"system");
	variables.monitor_username=strdup((char *)"monitor");
	variables.monitor_password=strdup((char *)"monitor");
	variables.monitor_replication_lag_use_percona_heartbeat=strdup((char *)"");
	variables.monitor_wait_timeout=true;
	variables.monitor_writer_is_also_reader=true;
#ifdef PROXYSQL31
	// On by default in 4.0, opt-in in 3.1.
#ifdef PROXYSQL40
	variables.monitor_unshun_on_ping_success = true;
#else
	variables.monitor_unshun_on_ping_success = false;
#endif
#endif
	variables.max_allowed_packet=64*1024*1024;
	variables.automatic_detect_sqli=false;
	variables.firewall_whitelist_enabled=false;
	variables.firewall_whitelist_errormsg = strdup((char *)"Firewall blocked this query");
	variables.use_tcp_keepalive=true; // changed in 2.6.0 , was false
	variables.tcp_keepalive_time=120; // changed in 2.6.0 , was 0
	variables.throttle_connections_per_sec_to_hostgroup=1000000;
	variables.max_transaction_idle_time=4*3600*1000;
	variables.max_transaction_time=4*3600*1000;
	variables.hostgroup_manager_verbose=1;
	variables.binlog_reader_connect_retry_msec=3000;
	variables.threshold_query_length=512*1024;
	variables.threshold_resultset_size=4*1024*1024;
	variables.query_digests_max_digest_length=2*1024;
	variables.query_digests_max_query_length=65000; // legacy default
	variables.query_rules_fast_routing_algorithm=1;
	variables.wait_timeout=8*3600*1000;
	variables.throttle_max_bytes_per_second_to_client=0;
	variables.throttle_ratio_server_to_client=0;
	variables.connection_warming=false;
	variables.max_connections=10*1000;
	variables.max_stmts_per_connection=20;
	variables.max_stmts_cache=10000;
	variables.mirror_max_concurrency=16;
	variables.mirror_max_queue_length=32000;
	variables.default_max_latency_ms=1*1000; // by default, the maximum allowed latency for a host is 1000ms
	variables.default_query_delay=0;
	variables.default_query_timeout=24*3600*1000;
	variables.query_processor_iterations=0;
	variables.query_processor_first_comment_parsing=2;
	// Regex engine for query rules (issue #6411): PCRE (1) everywhere, except
	// v4.0, which defaults to PCRE2 (3). v3.1 keeps 1 for upgrade compatibility.
#ifdef PROXYSQL40
	variables.query_processor_regex=3;
#else
	variables.query_processor_regex=1;
#endif
	variables.query_processor_parser=0;
	variables.set_query_lock_on_hostgroup=1;
	variables.set_parser_algorithm=2; // before 2.6.0 this was 1
	variables.user_variable_tracking=0;
	variables.reset_connection_algorithm=2;
	variables.auto_increment_delay_multiplex=5;
	variables.auto_increment_delay_multiplex_timeout_ms=10000;
	variables.long_query_time=1000;
	variables.query_cache_size_MB=256;
	variables.query_cache_soft_ttl_pct=0;
	variables.query_cache_handle_warnings=0;
	variables.init_connect=NULL;
	variables.ldap_user_variable=NULL;
	variables.add_ldap_user_comment=NULL;
	for (int i=0; i<SQL_NAME_LAST_LOW_WM; i++) {
		variables.default_variables[i]=strdup(mysql_tracked_variables[i].default_value);
	}
	variables.default_session_track_gtids=strdup((char *)MYSQL_DEFAULT_SESSION_TRACK_GTIDS);
    // fast_forward_grace_close_ms: Configurable timeout (in milliseconds) for the "fast forward grace close" feature.
    // This feature prevents data loss in fast forward mode by deferring session closure when the backend
    // connection closes unexpectedly, allowing time for pending client output to drain.
	variables.ping_interval_server_msec=10000;
	variables.ping_timeout_server=200;
	variables.fast_forward_grace_close_ms=5000;
#ifdef PROXYSQLFFTO
	// Step 7 of the GenAI plugin carve-out: PROXYSQLGENAI used to
	// flip this default to true.  With the macro gone, ffto_enabled
	// defaults to false; operators can opt in via admin SQL.
	variables.ffto_enabled=false;
	variables.ffto_max_buffer_size=1048576;
#endif
	variables.default_schema=strdup((char *)"information_schema");
	variables.handle_unknown_charset=1;
	variables.interfaces=strdup((char *)"");
	variables.server_version=strdup((char *)"8.0.11"); // changed in 2.6.0 , was 5.5.30
#ifdef PROXYSQL31
	variables.server_version_by_interface=strdup((char *)"{}");
#endif
	variables.select_version_forwarding=3;  // 0=never, 1=always, 2=smart(fallback to 0), 3=smart(fallback to 1, default)
	variables.eventslog_filename=strdup((char *)""); // proxysql-mysql-eventslog is recommended
	variables.eventslog_filesize=100*1024*1024;
	variables.eventslog_buffer_history_size=0;
	variables.eventslog_table_memory_size=10000;
	variables.eventslog_buffer_max_query_length = 32*1024;
	variables.eventslog_default_log=0;
	variables.eventslog_format=1;
	variables.eventslog_stmt_parameters=0;
	variables.eventslog_flush_timeout=1000;
 	variables.eventslog_flush_size=4096;
 	variables.eventslog_rate_limit=1;
	variables.auditlog_filename=strdup((char *)"");
	variables.auditlog_filesize=100*1024*1024;
	variables.auditlog_flush_timeout=1000;
 	variables.auditlog_flush_size=4096;
	//variables.server_capabilities=CLIENT_FOUND_ROWS | CLIENT_PROTOCOL_41 | CLIENT_IGNORE_SIGPIPE | CLIENT_TRANSACTIONS | CLIENT_SECURE_CONNECTION | CLIENT_CONNECT_WITH_DB;
	// major upgrade in 2.0.0
	variables.server_capabilities = CLIENT_MYSQL | CLIENT_FOUND_ROWS | CLIENT_PROTOCOL_41 | CLIENT_IGNORE_SIGPIPE | CLIENT_TRANSACTIONS | CLIENT_SECURE_CONNECTION | CLIENT_CONNECT_WITH_DB | CLIENT_PLUGIN_AUTH;;
	variables.poll_timeout=2000;
	variables.poll_timeout_on_failure=100;
	variables.have_compress=true;
	variables.have_ssl = true; // changed in 2.6.0 , was false by default for performance reason
	variables.commands_stats=true;
	variables.multiplexing=true;
	variables.log_unhealthy_connections=true;
	variables.enforce_autocommit_on_reads=false;
	variables.autocommit_false_not_reusable=false;
	variables.autocommit_false_is_transaction=false;
	variables.verbose_query_error = false;
	variables.query_digests=true;
	variables.query_digests_lowercase=false;
	variables.query_digests_replace_null=false;
	variables.query_digests_no_digits=false;
	variables.query_digests_normalize_digest_text=false;
	variables.query_digests_track_hostname=false;
	variables.query_digests_keep_comment=false;
	variables.parse_failure_logs_digest=false;
	variables.connpoll_reset_queue_length = 50;
	variables.min_num_servers_lantency_awareness = 1000;
	variables.aurora_max_lag_ms_only_read_from_replicas = 2;
	variables.stats_time_backend_query=false;
	variables.stats_time_query_processor=false;
	variables.query_cache_stores_empty_result=true;
	variables.kill_backend_connection_when_disconnect=true;
	variables.client_session_track_gtid=true;
	variables.update_gtid_from_ok=false;
	variables.sessions_sort=true;
#ifdef PROXYSQL40
	variables.worker_epoll_client_threshold=1000;
	variables.worker_epoll_switch_interval_ms=1000;
#endif // PROXYSQL40
#ifdef IDLE_THREADS
	variables.session_idle_ms=1;
	variables.session_idle_show_processlist=true;
#endif // IDLE_THREADS
	variables.show_processlist_extended = 0;
	variables.processlist_max_query_length = PROCESSLIST_MAX_QUERY_LEN_DEFAULT;
	variables.servers_stats=true;
	variables.default_reconnect=true;
	variables.ssl_p2s_ca=NULL;
	variables.ssl_p2s_capath=NULL;
	variables.ssl_p2s_cert=NULL;
	variables.ssl_p2s_key=NULL;
	variables.ssl_p2s_cipher=NULL;
	variables.ssl_p2s_crl=NULL;
	variables.ssl_p2s_crlpath=NULL;
	variables.keep_multiplexing_variables=strdup((char *)"tx_isolation,transaction_isolation,version");
	variables.proxy_protocol_networks = strdup((char *)"");
	variables.default_authentication_plugin=strdup((char *)"mysql_native_password");
	variables.default_authentication_plugin_int = 0; // mysql_native_password
#ifdef PROXYSQL31
	variables.caching_sha2_password_auto_generate_rsa_keys = true;
	variables.caching_sha2_password_private_key_path = strdup("proxysql-caching-sha2-private-key.pem");
	variables.caching_sha2_password_public_key_path = strdup("proxysql-caching-sha2-public-key.pem");
	caching_sha2_rsa_accepted_private_path_ = variables.caching_sha2_password_private_key_path;
	caching_sha2_rsa_accepted_public_path_ = variables.caching_sha2_password_public_key_path;
	caching_sha2_rsa_manager_ = std::make_unique<MySQL_Caching_Sha2_RSA>();
#endif
	variables.passthrough_auth_enabled = false;
	variables.passthrough_auth_empty_password = true;
	variables.passthrough_auth_unknown_users = false;
	variables.passthrough_auth_require_tls = true;
#ifdef PROXYSQL40
	variables.aws_locality_awareness = false;
#endif
	variables.passthrough_default_hg = 0;
	variables.passthrough_default_schema = strdup((char *)"");
	variables.passthrough_auth_cache_ttl_s = 0;
	variables.passthrough_auth_max_inflight_probes = 100;
	variables.passthrough_auth_username_pattern = strdup((char *)"");
	variables.passthrough_auth_max_failures_per_user = 3;
	variables.passthrough_auth_max_failures_per_ip = 10;
	variables.passthrough_auth_failure_window_s = 60;
	variables.passthrough_auth_failure_map_cap = 100000;
#ifdef DEBUG
	variables.session_debug=true;
#endif /*debug */
	variables.query_digests_grouping_limit = 3;
	variables.query_digests_groups_grouping_limit= 10; // changed in 2.6.0 , was 0
	variables.enable_client_deprecate_eof=true;
	variables.enable_server_deprecate_eof=true;
#ifdef PROXYSQL31
	// Query attributes (#6762) are opt-in: enabling them changes the COM_QUERY and
	// COM_STMT_EXECUTE layout used with every client and backend that supports them.
	variables.enable_client_query_attributes=false;
	variables.enable_server_query_attributes=false;
#endif
	variables.enable_load_data_local_infile=false;
	variables.log_mysql_warnings_enabled=false;
	variables.data_packets_history_size=0;
	variables.protocol_compression_level=3;
	variables.zstd_compression_level=3;
	variables.ignore_min_gtid_annotations=false;
	variables.session_track_variables=session_track_variables::DISABLED;

	// status variables
	status_variables.mirror_sessions_current=0;
	__global_MySQL_Thread_Variables_version=1;
	MLM = new MySQL_Listeners_Manager();

	// Initialize prometheus metrics
	init_prometheus_counter_array<th_metrics_map_idx, p_th_counter>(th_metrics_map, this->status_variables.p_counter_array);
	init_prometheus_gauge_array<th_metrics_map_idx, p_th_gauge>(th_metrics_map, this->status_variables.p_gauge_array);

	// Init client_host_cache mutex
	pthread_mutex_init(&mutex_client_host_cache, NULL);
}

unsigned int MySQL_Threads_Handler::get_global_version() {
	return __sync_fetch_and_add(&__global_MySQL_Thread_Variables_version,0);
}

int MySQL_Threads_Handler::listener_add(const char *address, int port) {
	char *s=(char *)malloc(strlen(address)+32);
	snprintf(s,strlen(address)+32,"%s:%d",address,port);
	int ret=listener_add((const char *)s);
	free(s);
	return ret;
}

int MySQL_Threads_Handler::listener_add(const char *iface) {
	int rc;
	int *perthrsocks=NULL;;
	rc=MLM->add(iface, num_threads, &perthrsocks);
	if (rc>-1) {
		unsigned int i;
		if (perthrsocks==NULL) {
			for (i=0;i<num_threads;i++) {
				MySQL_Thread *thr=(MySQL_Thread *)mysql_threads[i].worker;
				while(!__sync_bool_compare_and_swap(&thr->mypolls.pending_listener_add,0,rc)) {
					usleep(10); // pause a bit
				}
			}
		} else {
			for (i=0;i<num_threads;i++) {
				MySQL_Thread *thr=(MySQL_Thread *)mysql_threads[i].worker;
				while(!__sync_bool_compare_and_swap(&thr->mypolls.pending_listener_add,0,perthrsocks[i])) {
					usleep(10); // pause a bit
				}
			}
			free(perthrsocks);
		}
		// Wait until every worker has added the socket to its poll set, as
		// listener_del() waits for its removal. A worker can leave its bootstrap
		// spin just before the add is posted and take it only after its next
		// poll(). A PROXYSQL STOP in that window finds no listener to remove,
		// closes the socket, and the worker then adds the closed FD and asserts
		// on POLLNVAL (#6718).
		for (i=0;i<num_threads;i++) {
			MySQL_Thread *thr=(MySQL_Thread *)mysql_threads[i].worker;
			while(__sync_fetch_and_add(&thr->mypolls.pending_listener_add,0)) {
				usleep(std::min(std::max(mysql_thread___poll_timeout/20, 10000), 40000));
			}
		}
	}
	return rc;
}

int MySQL_Threads_Handler::listener_del(const char *iface) {
	int idx;
	while ((idx=MLM->find_idx(iface)) >= 0) {
		unsigned int i;
		int fd=MLM->get_fd(idx);
		for (i=0;i<num_threads;i++) {
			MySQL_Thread *thr=(MySQL_Thread *)mysql_threads[i].worker;
#ifdef SO_REUSEPORT
			if (GloVars.global.reuseport)
				while(!__sync_bool_compare_and_swap(&thr->mypolls.pending_listener_del,0,-1));
			else
#endif
			while(!__sync_bool_compare_and_swap(&thr->mypolls.pending_listener_del,0,fd));
		}
		for (i=0;i<num_threads;i++) {
			MySQL_Thread *thr=(MySQL_Thread *)mysql_threads[i].worker;
			while(__sync_fetch_and_add(&thr->mypolls.pending_listener_del,0)) {
				// Since 'listeners_stop' is performed in 'maintenance_loops' by the
				// workers this active-wait is likely to take some time.
				usleep(std::min(std::max(mysql_thread___poll_timeout/20, 10000), 40000));
			}
		}
		MLM->del(idx);
#ifdef SO_REUSEPORT
		if (GloVars.global.reuseport) {
			continue;
		}
#endif
		shutdown(fd,SHUT_RDWR);
		close(fd);
	}
	return 0;
}

void MySQL_Threads_Handler::wrlock() {
	pthread_rwlock_wrlock(&rwlock);
}

void MySQL_Threads_Handler::wrunlock() {
	pthread_rwlock_unlock(&rwlock);
}

void MySQL_Threads_Handler::rdlock() {
	pthread_rwlock_rdlock(&rwlock);
}

void MySQL_Threads_Handler::rdunlock() {
	pthread_rwlock_unlock(&rwlock);
}

int MySQL_Threads_Handler::set_int_variable_and_commit(
	const char* name, const char* value
) {
	wrlock();
	struct WriteUnlockGuard {
		MySQL_Threads_Handler& handler;
		~WriteUnlockGuard() { handler.wrunlock(); }
	} unlock_guard { *this };

	const int previous_value = get_variable_int(name);
	const bool variable_set = set_variable(name, value);
	assert(variable_set);
	if (variable_set) {
		(void)commit();
	}
	return previous_value;
}

MySQLThreadsCommitResult MySQL_Threads_Handler::commit() {
	MySQLThreadsCommitResult commit_result;
#ifdef PROXYSQL31
	const char *private_path = variables.caching_sha2_password_private_key_path != nullptr
		? variables.caching_sha2_password_private_key_path : "";
	const char *public_path = variables.caching_sha2_password_public_key_path != nullptr
		? variables.caching_sha2_password_public_key_path : "";
	MySQL_Caching_Sha2_RSA_Config rsa_config {
		variables.caching_sha2_password_auto_generate_rsa_keys,
		private_path,
		public_path,
		GloVars.datadir != nullptr ? GloVars.datadir : ""
	};
	MySQL_Caching_Sha2_RSA_Reload_Result rsa_reload = caching_sha2_rsa_manager_->reload(rsa_config);
	if (rsa_reload.accepted) {
		caching_sha2_rsa_accepted_auto_generate_ = rsa_config.auto_generate;
		caching_sha2_rsa_accepted_private_path_ = rsa_config.private_key_path;
		caching_sha2_rsa_accepted_public_path_ = rsa_config.public_key_path;
		caching_sha2_rsa_config_initialized_ = true;
	} else {
		proxy_error("Rejected caching_sha2_password RSA key configuration: %s\n", rsa_reload.error.c_str());
		commit_result.rejected_variables = {
			"caching_sha2_password_auto_generate_rsa_keys",
			"caching_sha2_password_private_key_path",
			"caching_sha2_password_public_key_path"
		};

		if (!caching_sha2_rsa_config_initialized_) {
			const std::string default_private_path = "proxysql-caching-sha2-private-key.pem";
			const std::string default_public_path = "proxysql-caching-sha2-public-key.pem";
			const bool candidate_is_default = rsa_config.auto_generate &&
				rsa_config.private_key_path == default_private_path &&
				rsa_config.public_key_path == default_public_path;
			bool default_accepted = false;
			std::string default_error = rsa_reload.error;
			if (!candidate_is_default) {
				MySQL_Caching_Sha2_RSA_Config fallback_config {
					true,
					default_private_path,
					default_public_path,
					rsa_config.datadir
				};
				const MySQL_Caching_Sha2_RSA_Reload_Result fallback = caching_sha2_rsa_manager_->reload(fallback_config);
				default_accepted = fallback.accepted;
				default_error = fallback.error;
			}
			if (default_accepted) {
				caching_sha2_rsa_accepted_auto_generate_ = true;
				caching_sha2_rsa_accepted_private_path_ = default_private_path;
				caching_sha2_rsa_accepted_public_path_ = default_public_path;
			} else {
				MySQL_Caching_Sha2_RSA_Config disabled_config { false, "", "", rsa_config.datadir };
				const MySQL_Caching_Sha2_RSA_Reload_Result disabled =
					caching_sha2_rsa_manager_->reload(disabled_config);
				if (!disabled.accepted) {
					proxy_error("Failed to disable unavailable caching_sha2_password RSA configuration: %s\n",
						disabled.error.c_str());
				}
				caching_sha2_rsa_accepted_auto_generate_ = false;
				caching_sha2_rsa_accepted_private_path_.clear();
				caching_sha2_rsa_accepted_public_path_.clear();
				proxy_error(
					"Default caching_sha2_password RSA key configuration is unavailable: %s. "
					"RSA public-key authentication is disabled; TLS authentication remains available.\n",
					default_error.c_str());
			}
			caching_sha2_rsa_config_initialized_ = true;
		}

		variables.caching_sha2_password_auto_generate_rsa_keys =
			caching_sha2_rsa_accepted_auto_generate_;
		free(variables.caching_sha2_password_private_key_path);
		free(variables.caching_sha2_password_public_key_path);
		variables.caching_sha2_password_private_key_path =
			strdup(caching_sha2_rsa_accepted_private_path_.c_str());
		variables.caching_sha2_password_public_key_path =
			strdup(caching_sha2_rsa_accepted_public_path_.c_str());
	}

	const auto parsed_server_versions = parse_mysql_server_version_by_interface(
		variables.server_version_by_interface != nullptr
			? variables.server_version_by_interface : ""
	);
	if (parsed_server_versions.accepted()) {
		accepted_server_version_by_interface_ = variables.server_version_by_interface;
		server_version_by_interface_snapshot_ = parsed_server_versions.catalog;
	} else {
		proxy_error(
			"Rejected mysql-server_version_by_interface: %s\n",
			parsed_server_versions.error.c_str()
		);
		free(variables.server_version_by_interface);
		variables.server_version_by_interface =
			strdup(accepted_server_version_by_interface_.c_str());
		commit_result.rejected_variables.push_back("server_version_by_interface");
	}
#endif
	__sync_add_and_fetch(&__global_MySQL_Thread_Variables_version,1);
	proxy_debug(PROXY_DEBUG_MYSQL_SERVER, 1, "Increasing version number to %d - all threads will notice this and refresh their variables\n", __global_MySQL_Thread_Variables_version);

#ifndef PROXYSQL31
	/**
	 * @brief Tier gate: pass-through authentication is v3.1-tier and later only.
	 *
	 * Pass-through authentication is a feature of the ProxySQL v3.1
	 * tier (3.1.x) and v4.0 tier (4.0.x); both define PROXYSQL31 (4.0
	 * implies 3.1). On the v3.0 tier (3.0.x, PROXYSQL31 undefined) the
	 * code still ships, but the feature must not be arm-able.
	 *
	 * We enforce that here, at commit() time, because commit() runs once
	 * per LOAD MYSQL VARIABLES TO RUNTIME and updates the master
	 * `variables` struct *before* the worker threads refresh their
	 * per-thread `mysql_thread___passthrough_auth_enabled` copies from it.
	 * Coercing the master flag to false here therefore guarantees the
	 * runtime gate is never armed on a v3.0-tier build, no matter how the
	 * value arrived (SET + LOAD, config file, a saved config carried over
	 * from a 3.1.x/4.0.x install, or a ProxySQL Cluster sync push).
	 *
	 * A saved config that has the flag set to 'true' still loads cleanly;
	 * it is simply forced back to 'false' with a single log line, rather
	 * than erroring the load. The coercion runs before the unknown_users
	 * misconfig warning below, so that warning does not spuriously fire on
	 * a v3.0-tier build where the feature is inert anyway.
	 */
	if (variables.passthrough_auth_enabled) {
		proxy_error(
			"pass-through authentication is not available on the ProxySQL "
			"Stable tier (3.0.x); mysql-passthrough_auth_enabled has been "
			"forced to 'false'. Use a 3.1.x (Innovative) or 4.0.x (AI/MCP) "
			"build to enable it.\n");
		variables.passthrough_auth_enabled = false;
	}
#endif // PROXYSQL31

	/**
	 * @brief Operator warning on dangerous pass-through configuration.
	 *
	 * Fires when LOAD MYSQL VARIABLES TO RUNTIME publishes a state where:
	 *   passthrough_auth_enabled=true
	 *   && passthrough_auth_unknown_users=true
	 *   && passthrough_auth_username_pattern=''
	 *
	 * That combination turns ProxySQL into a credential-stuffing oracle
	 * for every username an attacker can guess against the backend in
	 * @c passthrough_default_hg: there's no allowlist constraining which
	 * usernames may even reach the probe, and any pre-existing backend
	 * user can be tested with the per-IP rate-limit budget. Spec §7.1
	 * lists the @c username_pattern allowlist as the primary mitigation
	 * and assumes operators enabling @c unknown_users will set it.
	 *
	 * We emit a single proxy_warning at commit time so the warning lands
	 * exactly once per LOAD MYSQL VARIABLES TO RUNTIME -- not per worker-
	 * thread refresh -- and is visible in the main proxysql.log
	 * regardless of audit-log settings. If the operator subsequently
	 * sets a pattern, the next LOAD will not re-fire the warning.
	 */
	if (variables.passthrough_auth_enabled
		&& variables.passthrough_auth_unknown_users
		&& (variables.passthrough_auth_username_pattern == NULL
			|| variables.passthrough_auth_username_pattern[0] == '\0')) {
		proxy_warning(
			"pass-through auth: unknown_users=true with empty "
			"username_pattern (hg=%d). This permits ANY username at "
			"the probe stage; constrain with "
			"mysql-passthrough_auth_username_pattern. See "
			"doc/internal/passthrough_authentication.md §7.1.\n",
			variables.passthrough_default_hg);
	}
	return commit_result;
}


/**
 * Retrieves the string value of a specified global variable.
 *
 * This method searches for a global variable by name and returns its current
 * string value. It's used to access configuration settings that are stored
 * as strings within the MySQL Threads Handler. If the variable is not found,
 * or if it is not a string type, a default or NULL value may be returned.
 *
 * @param name The name of the variable to retrieve.
 * @return A pointer to the string value of the variable, or NULL if the
 * variable does not exist or is not of string type.
 */
char * MySQL_Threads_Handler::get_variable_string(char *name) {
	if (!strncmp(name,"monitor_",8)) {
		if (!strcmp(name,"monitor_username")) return strdup(variables.monitor_username);
		if (!strcmp(name,"monitor_password")) return strdup(variables.monitor_password);
		if (!strcmp(name,"monitor_replication_lag_use_percona_heartbeat")) return strdup(variables.monitor_replication_lag_use_percona_heartbeat);
	}
	if (!strncmp(name,"ssl_",4)) {
		if (!strcmp(name,"ssl_p2s_ca")) {
			if (variables.ssl_p2s_ca==NULL || strlen(variables.ssl_p2s_ca)==0) {
				return NULL;
			} else {
				return strdup(variables.ssl_p2s_ca);
			}
		}
		if (!strcmp(name,"ssl_p2s_cert")) {
			if (variables.ssl_p2s_cert==NULL || strlen(variables.ssl_p2s_cert)==0) {
				return NULL;
			} else {
				return strdup(variables.ssl_p2s_cert);
			}
		}
		if (!strcmp(name,"ssl_p2s_capath")) {
			if (variables.ssl_p2s_capath==NULL || strlen(variables.ssl_p2s_capath)==0) {
				return NULL;
			} else {
				return strdup(variables.ssl_p2s_capath);
			}
		}
		if (!strcmp(name,"ssl_p2s_key")) {
			if (variables.ssl_p2s_key==NULL || strlen(variables.ssl_p2s_key)==0) {
				return NULL;
			} else {
				return strdup(variables.ssl_p2s_key);
			}
		}
		if (!strcmp(name,"ssl_p2s_cipher")) {
			if (variables.ssl_p2s_cipher==NULL || strlen(variables.ssl_p2s_cipher)==0) {
				return NULL;
			} else {
				return strdup(variables.ssl_p2s_cipher);
			}
		}
		if (!strcmp(name,"ssl_p2s_crl")) {
			if (variables.ssl_p2s_crl==NULL || strlen(variables.ssl_p2s_crl)==0) {
				return NULL;
			} else {
				return strdup(variables.ssl_p2s_crl);
			}
		}
		if (!strcmp(name,"ssl_p2s_crlpath")) {
			if (variables.ssl_p2s_crlpath==NULL || strlen(variables.ssl_p2s_crlpath)==0) {
				return NULL;
			} else {
				return strdup(variables.ssl_p2s_crlpath);
			}
		}
	}
	if (!strcmp(name,"firewall_whitelist_errormsg")) {
		if (variables.firewall_whitelist_errormsg==NULL || strlen(variables.firewall_whitelist_errormsg)==0) {
			return NULL;
		} else {
			return strdup(variables.firewall_whitelist_errormsg);
		}
	}
	if (!strcmp(name,"init_connect")) {
		if (variables.init_connect==NULL || strlen(variables.init_connect)==0) {
			return NULL;
		} else {
			return strdup(variables.init_connect);
		}
	}
	if (!strcmp(name,"ldap_user_variable")) {
		if (variables.ldap_user_variable==NULL || strlen(variables.ldap_user_variable)==0) {
			return NULL;
		} else {
			return strdup(variables.ldap_user_variable);
		}
	}
	if (!strcmp(name,"add_ldap_user_comment")) {
		if (variables.add_ldap_user_comment==NULL || strlen(variables.add_ldap_user_comment)==0) {
			return NULL;
		} else {
			return strdup(variables.add_ldap_user_comment);
		}
	}
	if (!strncmp(name,"default_",8)) {
		for (int i=0; i<SQL_NAME_LAST_LOW_WM; i++) {
			if (mysql_tracked_variables[i].is_global_variable==false)
				continue;
			char buf[128];
			snprintf(buf, sizeof(buf), "default_%s", mysql_tracked_variables[i].internal_variable_name);
			if (!strcmp(name,buf)) {
				if (variables.default_variables[i]==NULL) {
					variables.default_variables[i]=strdup(mysql_tracked_variables[i].default_value);
				}
				return strdup(variables.default_variables[i]);
			}
		}
		if (!strcmp(name,"default_session_track_gtids")) {
			if (variables.default_session_track_gtids==NULL) {
				variables.default_session_track_gtids=strdup((char *)MYSQL_DEFAULT_SESSION_TRACK_GTIDS);
			}
			return strdup(variables.default_session_track_gtids);
		}
		if (!strcmp(name,"default_schema")) return strdup(variables.default_schema);
	}
	if (!strcmp(name,"server_version")) return strdup(variables.server_version);
#ifdef PROXYSQL31
	if (!strcmp(name,"server_version_by_interface")) return strdup(variables.server_version_by_interface);
#endif
	if (!strcmp(name,"eventslog_filename")) return strdup(variables.eventslog_filename);
	if (!strcmp(name,"auditlog_filename")) return strdup(variables.auditlog_filename);
	if (!strcmp(name,"interfaces")) return strdup(variables.interfaces);
	if (!strcmp(name,"resolution_family")) return strdup(variables.resolution_family);
	if (!strcmp(name,"keep_multiplexing_variables")) return strdup(variables.keep_multiplexing_variables);
	if (!strcmp(name,"default_authentication_plugin")) return strdup(variables.default_authentication_plugin);
#ifdef PROXYSQL31
	if (!strcmp(name,"caching_sha2_password_private_key_path")) return strdup(variables.caching_sha2_password_private_key_path);
	if (!strcmp(name,"caching_sha2_password_public_key_path")) return strdup(variables.caching_sha2_password_public_key_path);
#endif
	if (!strcmp(name,"passthrough_default_schema")) return strdup(variables.passthrough_default_schema ? variables.passthrough_default_schema : "");
	if (!strcmp(name,"passthrough_auth_username_pattern")) return strdup(variables.passthrough_auth_username_pattern ? variables.passthrough_auth_username_pattern : "");
	if (!strcmp(name,"proxy_protocol_networks")) return strdup(variables.proxy_protocol_networks);

	// LCOV_EXCL_START
	proxy_error("Not existing variable: %s\n", name); assert(0);
	return NULL;
	// LCOV_EXCL_STOP
}

uint32_t MySQL_Threads_Handler::get_variable_uint32(char *name) {
	if (!strcasecmp(name,"server_capabilities")) return variables.server_capabilities;
	// LCOV_EXCL_START
	proxy_error("Not existing variable: %s\n", name); assert(0);
	return 0;
	// LCOV_EXCL_STOP
}


/**
 * Retrieves the integer value of a specified global variable.
 *
 * This method is responsible for fetching the value of a global configuration
 * variable that is stored as an integer. It looks up the variable by its name
 * and returns the integer value associated with it. This is useful for obtaining
 * configuration settings that are expected to be numerical values. If the variable
 * cannot be found or is not an integer type, a default value may be returned,
 * typically indicating an error or not set state.
 *
 * @param name The name of the variable to retrieve.
 * @return The integer value of the variable if found and valid, otherwise a
 * default or error-indicating value.
 */
int MySQL_Threads_Handler::get_variable_int(const char *name) {
	// convert name to string, and lowercase
	std::string nameS = string(name);
	std::transform(nameS.begin(), nameS.end(), nameS.begin(), [](unsigned char c){ return std::tolower(c); });
	{
		// integer variable
		std::unordered_map<std::string, std::tuple<int *, int, int, bool>>::const_iterator it = VariablesPointers_int.find(nameS);
		if (it != VariablesPointers_int.end()) {
			int * v = std::get<0>(it->second);
			return *v;
		}
	}
	{
		// bool variable
		std::unordered_map<std::string, std::tuple<bool *, bool>>::const_iterator it = VariablesPointers_bool.find(nameS);
		if (it != VariablesPointers_bool.end()) {
			bool * v = std::get<0>(it->second);
			int a = (int)*v;
			return a;
		}
	}

//VALGRIND_DISABLE_ERROR_REPORTING;
	if (!strcmp(name,"stacksize")) return ( stacksize ? stacksize : DEFAULT_STACK_SIZE);
	// LCOV_EXCL_START
	proxy_error("Not existing variable: %s\n", name); assert(0);
	return 0;
	// LCOV_EXCL_STOP
//VALGRIND_ENABLE_ERROR_REPORTING;
}

/**
 * Retrieves the value of a specified configuration variable.
 *
 * This method looks up a global configuration variable by its name and returns its value as a char pointer.
 * It's designed to access various types of configuration settings within the MySQL Threads Handler context.
 * The function can return values for variables of different types, but the caller must ensure proper type handling.
 * If the variable is not found, a NULL pointer is returned.
 *
 * @param name The name of the variable to retrieve.
 * @return The value of the variable as a char pointer, or NULL if the variable does not exist.
 */
char * MySQL_Threads_Handler::get_variable(const char *name) {	// this is the public function, accessible from admin
//VALGRIND_DISABLE_ERROR_REPORTING;
#define INTBUFSIZE	4096
	char intbuf[INTBUFSIZE];

	// convert name to string, and lowercase
	std::string nameS = string(name);
	std::transform(nameS.begin(), nameS.end(), nameS.begin(), [](unsigned char c){ return std::tolower(c); });

	{
		// integer variable
		std::unordered_map<std::string, std::tuple<int *, int, int, bool>>::const_iterator it = VariablesPointers_int.find(nameS);
		if (it != VariablesPointers_int.end()) {
			int * v = std::get<0>(it->second);
			snprintf(intbuf, sizeof(intbuf), "%d", *v);
			return strdup(intbuf);
		}
	}
	{
		// bool variable
		std::unordered_map<std::string, std::tuple<bool *, bool>>::const_iterator it = VariablesPointers_bool.find(nameS);
		if (it != VariablesPointers_bool.end()) {
			bool * v = std::get<0>(it->second);
			return strdup(*v ? "true" : "false");
		}
	}

#ifdef PROXYSQL31
	if (!strcasecmp(name,"caching_sha2_password_private_key_path")) {
		return strdup(variables.caching_sha2_password_private_key_path);
	}
	if (!strcasecmp(name,"caching_sha2_password_public_key_path")) {
		return strdup(variables.caching_sha2_password_public_key_path);
	}
#endif


	if (!strcasecmp(name,"firewall_whitelist_errormsg")) {
		if (variables.firewall_whitelist_errormsg==NULL || strlen(variables.firewall_whitelist_errormsg)==0) {
			return NULL;
		} else {
			return strdup(variables.firewall_whitelist_errormsg);
		}
	}
	if (!strcasecmp(name,"init_connect")) {
		if (variables.init_connect==NULL || strlen(variables.init_connect)==0) {
			return NULL;
		} else {
			return strdup(variables.init_connect);
		}
	}
	if (!strcasecmp(name,"ldap_user_variable")) {
		if (variables.ldap_user_variable==NULL || strlen(variables.ldap_user_variable)==0) {
			return NULL;
		} else {
			return strdup(variables.ldap_user_variable);
		}
	}
	if (!strcasecmp(name,"add_ldap_user_comment")) {
		if (variables.add_ldap_user_comment==NULL || strlen(variables.add_ldap_user_comment)==0) {
			return NULL;
		} else {
			return strdup(variables.add_ldap_user_comment);
		}
	}
	if (!strcasecmp(name,"default_session_track_gtids")) {
		if (variables.default_session_track_gtids==NULL) {
			variables.default_session_track_gtids=strdup((char *)MYSQL_DEFAULT_SESSION_TRACK_GTIDS);
		}
		return strdup(variables.default_session_track_gtids);
	}
	if (strlen(name) > 8) {
		if (strncmp(name, "default_", 8) == 0) {
			for (unsigned int i = 0; i < SQL_NAME_LAST_LOW_WM ; i++) {
				if (mysql_tracked_variables[i].is_global_variable) {
					size_t var_len = strlen(mysql_tracked_variables[i].internal_variable_name);
					if (strlen(name) == (var_len+8)) {
						if (!strncmp(name+8, mysql_tracked_variables[i].internal_variable_name, var_len)) {
							return strdup(variables.default_variables[i]);
						}
					}
				}
			}
		}
	}
	if (!strcasecmp(name,"firewall_whitelist_errormsg")) return strdup(variables.firewall_whitelist_errormsg);
	if (!strcasecmp(name,"server_version")) return strdup(variables.server_version);
#ifdef PROXYSQL31
	if (!strcasecmp(name,"server_version_by_interface")) return strdup(variables.server_version_by_interface);
#endif
	if (!strcasecmp(name,"auditlog_filename")) return strdup(variables.auditlog_filename);
	if (!strcasecmp(name,"eventslog_filename")) return strdup(variables.eventslog_filename);
	if (!strcasecmp(name,"default_schema")) return strdup(variables.default_schema);
	if (!strcasecmp(name,"resolution_family")) return strdup(variables.resolution_family);
	if (!strcasecmp(name,"keep_multiplexing_variables")) return strdup(variables.keep_multiplexing_variables);
	if (!strcasecmp(name,"default_authentication_plugin")) return strdup(variables.default_authentication_plugin);
	if (!strcasecmp(name,"passthrough_default_schema")) return strdup(variables.passthrough_default_schema ? variables.passthrough_default_schema : "");
	if (!strcasecmp(name,"passthrough_auth_username_pattern")) return strdup(variables.passthrough_auth_username_pattern ? variables.passthrough_auth_username_pattern : "");
	if (!strcasecmp(name,"proxy_protocol_networks")) return strdup(variables.proxy_protocol_networks);
	if (!strcasecmp(name, "interfaces")) {
		return strdup((strlen(variables.interfaces) == 0) ? "0.0.0.0:6033" : variables.interfaces);
	}

	if (!strcasecmp(name,"server_capabilities")) {
		// FIXME : make it human readable
		snprintf(intbuf, sizeof(intbuf), "%" PRIu32, variables.server_capabilities);
		return strdup(intbuf);
	}
	// SSL variables
	if (!strncasecmp(name,"ssl_",4)) {
		if (!strcasecmp(name,"ssl_p2s_ca")) {
			if (variables.ssl_p2s_ca==NULL || strlen(variables.ssl_p2s_ca)==0) {
				return NULL;
			} else {
				return strdup(variables.ssl_p2s_ca);
			}
		}
		if (!strcasecmp(name,"ssl_p2s_capath")) {
			if (variables.ssl_p2s_capath==NULL || strlen(variables.ssl_p2s_capath)==0) {
				return NULL;
			} else {
				return strdup(variables.ssl_p2s_capath);
			}
		}
		if (!strcasecmp(name,"ssl_p2s_cert")) {
			if (variables.ssl_p2s_cert==NULL || strlen(variables.ssl_p2s_cert)==0) {
				return NULL;
			} else {
				return strdup(variables.ssl_p2s_cert);
			}
		}
		if (!strcasecmp(name,"ssl_p2s_key")) {
			if (variables.ssl_p2s_key==NULL || strlen(variables.ssl_p2s_key)==0) {
				return NULL;
			} else {
				return strdup(variables.ssl_p2s_key);
			}
		}
		if (!strcasecmp(name,"ssl_p2s_cipher")) {
			if (variables.ssl_p2s_cipher==NULL || strlen(variables.ssl_p2s_cipher)==0) {
				return NULL;
			} else {
				return strdup(variables.ssl_p2s_cipher);
			}
		}
		if (!strcasecmp(name,"ssl_p2s_crl")) {
			if (variables.ssl_p2s_crl==NULL || strlen(variables.ssl_p2s_crl)==0) {
				return NULL;
			} else {
				return strdup(variables.ssl_p2s_crl);
			}
		}
		if (!strcasecmp(name,"ssl_p2s_crlpath")) {
			if (variables.ssl_p2s_crlpath==NULL || strlen(variables.ssl_p2s_crlpath)==0) {
				return NULL;
			} else {
				return strdup(variables.ssl_p2s_crlpath);
			}
		}
	}
	// monitor variables
	if (!strncasecmp(name,"monitor_",8)) {
		if (!strcasecmp(name,"monitor_username")) return strdup(variables.monitor_username);
		if (!strcasecmp(name,"monitor_password")) return strdup(variables.monitor_password);
		if (!strcasecmp(name,"monitor_replication_lag_use_percona_heartbeat")) return strdup(variables.monitor_replication_lag_use_percona_heartbeat);
	}
	#ifdef PROXYSQL40
	if (!strcasecmp(name,"worker_event_engine")) {
		return strdup(worker_event_engine_name(glo_mysql_worker_event_engine));
	}
#endif // PROXYSQL40
	if (!strcasecmp(name,"threads")) {
		snprintf(intbuf, sizeof(intbuf), "%d", (configured_num_threads ? configured_num_threads : (num_threads ? num_threads : DEFAULT_NUM_THREADS)));
		return strdup(intbuf);
	}
	if (!strcasecmp(name,"stacksize")) {
		snprintf(intbuf, sizeof(intbuf), "%d", (int)(stacksize ? stacksize : DEFAULT_STACK_SIZE));
		return strdup(intbuf);
	}

	return NULL;
//VALGRIND_ENABLE_ERROR_REPORTING;
}


/**
 * Sets the value of a specified global variable.
 *
 * This method allows for the modification of global variables within the MySQL Threads Handler
 * by specifying the variable's name and the desired new value. It supports changing the values
 * of variables across various types, though the input is accepted as a string. Proper conversion
 * to the variable's actual type is performed internally. This function is key for dynamic configuration
 * updates and runtime adjustments of the proxy's behavior.
 *
 * @param name The name of the variable to set.
 * @param value The new value for the variable, passed as a const char pointer.
 * @return True if the variable was successfully updated, false otherwise.
 */
bool MySQL_Threads_Handler::validate_variable(const char* name, const char* value) const {
 if (name == nullptr || value == nullptr) return false;
 std::string key(name);
 std::transform(key.begin(), key.end(), key.begin(), [](unsigned char c) { return std::tolower(c); });
 auto boolean = [&]() { return !strcasecmp(value, "true") || !strcasecmp(value, "false") || !strcmp(value, "0") || !strcmp(value, "1"); };
 auto number = [&](long long low, long long high) {
  char* end = nullptr; errno = 0; long long v = strtoll(value, &end, 10);
  return value[0] && end && !*end && errno != ERANGE && v >= low && v <= high;
 };
 const auto integer = VariablesPointers_int.find(key);
 if (integer != VariablesPointers_int.end() && !std::get<3>(integer->second)) {
  if (key == "aws_blue_green_deployment_auto_discovery" && boolean()) return true;
  return number(std::get<1>(integer->second), std::get<2>(integer->second));
 }
 if (VariablesPointers_bool.count(key)) return boolean();
 if (key == "binlog_reader_connect_retry_msec") return number(200, 120000);
 if (key == "wait_timeout") return number(0, 20LL*24*3600*1000);
 if (key == "eventslog_format") return number(1, 2);
 if (key == "eventslog_flush_timeout" || key == "eventslog_flush_size" ||
     key == "auditlog_flush_timeout" || key == "auditlog_flush_size") return number(0, INT_MAX);
 if (key == "eventslog_rate_limit") return number(1, INT_MAX);
 if (key == "data_packets_history_size") return number(0, INT_MAX-1);
 if (key == "server_capabilities") return number(11, UINT32_MAX);
 if (key == "stacksize") return number(256*1024, 4*1024*1024);
 if (key == "threads") return number(1, 255);
#ifdef PROXYSQL40
 if (key == "worker_event_engine") { int engine = 0; return worker_event_engine_parse(value, &engine); }
#endif // PROXYSQL40
 if (key == "interfaces") return value[0] && (!variables.interfaces[0] || !strcmp(value, variables.interfaces));
 if (key == "default_session_track_gtids") return !strcasecmp(value,"OFF") || !strcasecmp(value,"OWN_GTID");
 if (key == "default_authentication_plugin") return !strcmp(value,"mysql_native_password") || !strcmp(value,"caching_sha2_password");
 if (key == "resolution_family") return mysql_resolution_family_is_valid(value);
 if (key == "monitor_replication_lag_use_percona_heartbeat") {
  if (!value[0]) return true;
  re2::RE2::Options options(RE2::Quiet); options.set_case_sensitive(false);
  re2::RE2 pattern("`?([a-z\\d_]+)`?\\.`?([a-z\\d_]+)`?", options);
  return re2::RE2::FullMatch(value, pattern);
 }
 if (key == "monitor_username" || key == "default_schema" || key == "server_version" || key == "keep_multiplexing_variables") return value[0];
 if (key == "default_charset") return proxysql_find_charset_name(value) != nullptr;
 if (key == "default_collation_connection") return proxysql_find_charset_collate(value) != nullptr;
#ifdef PROXYSQL31
 if (key == "server_version_by_interface") return parse_mysql_server_version_by_interface(value).accepted();
 if (key == "caching_sha2_password_private_key_path" || key == "caching_sha2_password_public_key_path") return true;
#endif
 if (key == "auditlog_filename" || key == "eventslog_filename") {
  const size_t length = strlen(value);
  if (length && value[length-1] == '/') return false;
  if (value[0] != '/') return true;
  std::string path(value); const auto split = path.rfind('/');
  DIR* directory = opendir(split == 0 ? "/" : path.substr(0, split).c_str());
  if (!directory) return false;
  closedir(directory); return true;
 }
 if (key == "monitor_password" || key == "init_connect" || key == "firewall_whitelist_errormsg" ||
     key == "ldap_user_variable" || key == "add_ldap_user_comment" || key == "passthrough_default_schema" ||
     key == "passthrough_auth_username_pattern" || key == "proxy_protocol_networks" || key == "ssl_p2s_ca" ||
     key == "ssl_p2s_capath" || key == "ssl_p2s_cert" || key == "ssl_p2s_key" || key == "ssl_p2s_cipher" ||
     key == "ssl_p2s_crl" || key == "ssl_p2s_crlpath") return true;
 if (key.compare(0,8,"default_") == 0) {
  for (int i=0; i<SQL_NAME_LAST_LOW_WM; ++i) {
   if (mysql_tracked_variables[i].is_global_variable &&
       key == std::string("default_") + mysql_tracked_variables[i].internal_variable_name) return true;
  }
 }
 return false;
}

static long parse_passthrough_failure_limit(const char* value) {
	// Zero disables a limit, so accept only a complete numeric value.
	char* end = nullptr;
	errno = 0;
	const long limit = strtol(value, &end, 10);
	return end == value || *end != '\0' || errno == ERANGE ? -1 : limit;
}

/**
 * @brief Validate and update a MySQL runtime variable through the admin interface.
 * @param name Null-terminated variable name.
 * @param value Null-terminated value; nullptr is rejected. Empty log filenames disable logging.
 * @return True if the variable accepts the supplied value, false otherwise.
 */
bool MySQL_Threads_Handler::set_variable(const char *name, const char *value) {	// this is the public function, accessible from admin
	if (!value) return false;
	size_t vallen=strlen(value);

	// convert name to string, and lowercase
	std::string nameS = string(name);
	std::transform(nameS.begin(), nameS.end(), nameS.begin(), [](unsigned char c){ return std::tolower(c); });
#ifdef PROXYSQL31
	if (nameS == "local_cache_starvation_factor") {
		char* end = nullptr;
		errno = 0;
		const long factor = strtol(value, &end, 10);
		if (end == value || *end != '\0' || errno == ERANGE || factor < 0 || factor > INT_MAX) {
			return false;
		}
	}
#endif // PROXYSQL31
	{
		// integer variable ?
		std::unordered_map<std::string, std::tuple<int *, int, int, bool>>::const_iterator it = VariablesPointers_int.find(nameS);
		if (it != VariablesPointers_int.end()) {
			// Log warnings for variables with possibly wrong values
			if (nameS == "auto_increment_delay_multiplex_timeout_ms") {
				int intv = atoi(value);
				if (intv <= 60) {
					proxy_warning("'mysql-auto_increment_delay_multiplex_timeout_ms' is set to a low value: %ums. Remember value is in 'ms'\n", intv);
				}
			}
			if (nameS == "query_rules_fast_routing_algorithm") {
				if (GloMyQPro) {
					int intv = atoi(value);
					if (intv >= std::get<1>(it->second) && intv <= std::get<2>(it->second)) {
						GloMyQPro->wrlock();
						GloMyQPro->query_rules_fast_routing_algorithm = intv;
						GloMyQPro->wrunlock();
					}
				}
			}
			bool special_variable = std::get<3>(it->second); // if special_variable is true, min and max values are ignored, and more input validation is needed
			if (special_variable == false) {
				// This option is stored as an integer for compatibility with the
				// existing variable interface, but is documented and commonly set
				// using the same true/false spelling as boolean variables.
				long intv;
				if (nameS == "aws_blue_green_deployment_auto_discovery" && strcasecmp(value, "true") == 0) {
					intv = 1;
				} else if (nameS == "aws_blue_green_deployment_auto_discovery" && strcasecmp(value, "false") == 0) {
					intv = 0;
				} else if (nameS == "passthrough_auth_max_failures_per_user" ||
					nameS == "passthrough_auth_max_failures_per_ip" ||
					nameS == "passthrough_auth_failure_window_s") {
					intv = parse_passthrough_failure_limit(value);
				} else {
					intv = atoi(value);
				}
				if (intv >= std::get<1>(it->second) && intv <= std::get<2>(it->second)) {
					int * v = std::get<0>(it->second);
					*v = static_cast<int>(intv);
					return true;
				}
				return false;
			} else {
				// we need to perform input validation
			}
		}
	}
	{
		// boolean variable ?
		std::unordered_map<std::string, std::tuple<bool *, bool>>::const_iterator it = VariablesPointers_bool.find(nameS);
		if (it != VariablesPointers_bool.end()) {
			bool special_variable = std::get<1>(it->second); // if special_variable is true, more input validation is needed
			if (special_variable == false) {
				bool * v = std::get<0>(it->second);
				if (strcasecmp(value,"true")==0 || strcasecmp(value,"1")==0) {
					*v = true;
					return true;
				}
				if (strcasecmp(value,"false")==0 || strcasecmp(value,"0")==0) {
					*v = false;
					return true;
				}
				return false;
			} else {
				// we need to perform input validation
			}
		}
	}

	// monitor variables
	if (!strncasecmp(name,"monitor_",8)) {
		if (!strcasecmp(name,"monitor_username")) {
			if (vallen) {
				free(variables.monitor_username);
				variables.monitor_username=strdup(value);
				return true;
			} else {
				return false;
			}
		}
		if (!strcasecmp(name,"monitor_password")) {
			free(variables.monitor_password);
			variables.monitor_password=strdup(value);
			return true;
		}
		if (!strcasecmp(name,"monitor_replication_lag_use_percona_heartbeat")) {
			if (vallen==0) { // empty string
				free(variables.monitor_replication_lag_use_percona_heartbeat);
				variables.monitor_replication_lag_use_percona_heartbeat=strdup(value);
				return true;
			} else {
				re2::RE2::Options *opt2=new re2::RE2::Options(RE2::Quiet);
				opt2->set_case_sensitive(false);
				char *patt = (char *)"`?([a-z\\d_]+)`?\\.`?([a-z\\d_]+)`?";
				RE2 *re = new RE2(patt, *opt2);
				bool rc=false;
				rc = RE2::FullMatch(value,*re);
				delete re;
				delete opt2;
				if(rc) {
					free(variables.monitor_replication_lag_use_percona_heartbeat);
					variables.monitor_replication_lag_use_percona_heartbeat=strdup(value);
					return true;
				} else {
					proxy_error("%s is an invalid value for %s, not matching regex \"%s\"\n", value, name, patt);
				}
				return false;
			}
		}
	}
	if (!strcasecmp(name,"binlog_reader_connect_retry_msec")) {
		int intv=atoi(value);
		if (intv >= 200 && intv <= 120000) {
			__sync_lock_test_and_set(&variables.binlog_reader_connect_retry_msec,intv);
			return true;
		} else {
			return false;
		}
	}
	if (!strcasecmp(name,"wait_timeout")) {
		int intv=atoi(value);
		if (intv >= 0 && intv <= 20*24*3600*1000) {
			variables.wait_timeout=intv;
			if (variables.wait_timeout < 5000) {
				proxy_warning("mysql-wait_timeout is set to a low value: %ums\n", variables.wait_timeout);
			}
			return true;
		} else {
			return false;
		}
	}
	if (!strcasecmp(name,"eventslog_format")) {
		int intv=atoi(value);
		if (intv >= 1 && intv <= 2) {
			if (variables.eventslog_format!=intv) {
				// if we are switching format, we need to switch file too
				if (GloMyLogger) {
					proxy_info("Switching query logging format from %d to %d\n", variables.eventslog_format , intv);
					GloMyLogger->flush_log();
				}
				variables.eventslog_format=intv;
			}
			return true;
		} else {
			return false;
		}
	}
	if (!strcasecmp(name,"eventslog_flush_timeout")) {
 		int intv=atoi(value);
 		if (intv >= 0) {
 			variables.eventslog_flush_timeout=intv;
			if (intv > 5 * 60 * 1000) {
 				proxy_warning("mysql-eventslog_flush_timeout is set to a high value: %dms\n", intv);
 			}
 			return true;
 		} else {
 			return false;
 		}
 	}
 	if (!strcasecmp(name,"eventslog_flush_size")) {
 		int intv=atoi(value);
 		if (intv >= 0) {
 			variables.eventslog_flush_size=intv;
 			if (intv > 10 * 1024 * 1024) {
 				proxy_warning("mysql-eventslog_flush_size is set to a high value: %d\n", intv);
 			}
 			return true;
 		} else {
 			return false;
 		}
 	}
 	if (!strcasecmp(name,"eventslog_rate_limit")) {
 		int intv=atoi(value);
 		if (intv >= 1) {
 			variables.eventslog_rate_limit=intv;
 			return true;
 		} else {
 			return false;
 		}
 	}
 	if (!strcasecmp(name,"auditlog_flush_timeout")) {
 		int intv=atoi(value);
 		if (intv >= 0) {
 			variables.auditlog_flush_timeout=intv;
			if (intv > 5 * 60 * 1000) {
 				proxy_warning("mysql-auditlog_flush_timeout is set to a high value: %dms\n", intv);
 			}
 			return true;
 		} else {
 			return false;
 		}
 	}
	if (!strcasecmp(name,"auditlog_flush_size")) {
 		int intv=atoi(value);
 		if (intv >= 0) {
 			variables.auditlog_flush_size=intv;
 			if (intv > 10 * 1024 * 1024) {
 				proxy_warning("mysql-auditlog_flush_size is set to a high value: %d\n", intv);
 			}
 			return true;
 		} else {
 			return false;
 		}
 	}
	if (!strcasecmp(name,"default_schema")) {
		if (vallen) {
			free(variables.default_schema);
			variables.default_schema=strdup(value);
			return true;
		} else {
			return false;
		}
	}
	if (!strcasecmp(name,"interfaces")) {
		if (vallen && strlen(variables.interfaces)==0) {
			free(variables.interfaces);
			variables.interfaces=strdup(value);
			return true;
		} else {
			if (vallen && strcmp(value,variables.interfaces)==0) {
				return true;
			} else {
				return false;
			}
		}
	}
	if (!strcasecmp(name,"server_version")) {
		if (vallen) {
			free(variables.server_version);
			if (strcmp(value,(const char *)"5.1.30")==0) { // per issue #632 , the default 5.1.30 is replaced with 5.5.30
				variables.server_version=strdup((char *)"5.5.30");
			} else {
				variables.server_version=strdup(value);
			}
			return true;
		} else {
			return false;
		}
	}
#ifdef PROXYSQL31
	if (!strcasecmp(name,"server_version_by_interface")) {
		free(variables.server_version_by_interface);
		variables.server_version_by_interface = strdup(value);
		return true;
	}
#endif

	if (!strcasecmp(name,"init_connect")) {
		if (variables.init_connect) free(variables.init_connect);
		variables.init_connect=NULL;
		if (vallen) {
			if (strcmp(value,"(null)"))
				variables.init_connect=strdup(value);
		}
		return true;
	}
	if (!strcasecmp(name,"firewall_whitelist_errormsg")) {
		if (variables.firewall_whitelist_errormsg) free(variables.firewall_whitelist_errormsg);
		variables.firewall_whitelist_errormsg=NULL;
		if (vallen) {
			if (strcmp(value,"(null)"))
				variables.firewall_whitelist_errormsg=strdup(value);
		}
		return true;
	}
	if (!strcasecmp(name,"ldap_user_variable")) {
		if (variables.ldap_user_variable) free(variables.ldap_user_variable);
		variables.ldap_user_variable=NULL;
		if (vallen) {
			if (strcmp(value,"(null)"))
				variables.ldap_user_variable=strdup(value);
		}
		return true;
	}
	if (!strcasecmp(name,"add_ldap_user_comment")) {
		if (variables.add_ldap_user_comment) free(variables.add_ldap_user_comment);
		variables.add_ldap_user_comment=NULL;
		if (vallen) {
			if (strcmp(value,"(null)"))
				variables.add_ldap_user_comment=strdup(value);
		}
		return true;
	}

	if (!strcasecmp(name,"default_session_track_gtids")) {
		if (variables.default_session_track_gtids) free(variables.default_session_track_gtids);
		variables.default_session_track_gtids=NULL;
		if (vallen) {
			// we only accept 2 value for session_track_gtids = OFF or OWN_GTID
			if (strcasecmp(value,(char *)"OFF") == 0) {
				// for convention, we stored the value as uppercase
				variables.default_session_track_gtids=strdup((char *)"OFF");
				return true;
			} else if (strcasecmp(value,(char *)"OWN_GTID") == 0) {
				// for convention, we stored the value as uppercase
				variables.default_session_track_gtids=strdup((char *)"OWN_GTID");
				return true;
			}
		}
		return false; // we couldn't set it to a valid value. It will be reset to default
	}

	if (!strncmp(name,"default_",8)) {
		for (int i=0; i<SQL_NAME_LAST_LOW_WM; i++) {
			if (mysql_tracked_variables[i].is_global_variable==false)
				continue;
			char buf[128];
			snprintf(buf, sizeof(buf), "default_%s", mysql_tracked_variables[i].internal_variable_name);
			if (!strcmp(name,buf)) {
				if (variables.default_variables[i]) free(variables.default_variables[i]);
				variables.default_variables[i] = NULL;
				if (vallen) {
					if (strcmp(value,"(null)"))
						variables.default_variables[i] = strdup(value);
				}
				if (variables.default_variables[i] == NULL)
					variables.default_variables[i] = strdup(mysql_tracked_variables[i].default_value);
				return true;
			}
		}
		if (!strcasecmp(name,"default_authentication_plugin")) {
			if (vallen) {
				const char * valids[2] = { "mysql_native_password", "caching_sha2_password" };
				for (long unsigned int i=0; i < sizeof(valids)/sizeof(char *) ; i++) {
					if (strcmp(valids[i],value)==0) {
						free(variables.default_authentication_plugin);
						variables.default_authentication_plugin=strdup(value);
						if (i==0) variables.default_authentication_plugin_int = 0;
						if (i==1) variables.default_authentication_plugin_int = 2;
						return true;
					}
				}
				// not found
				proxy_error("%s is an invalid value for default_authentication_plugin\n", value);
				return false;
			} else {
				return false;
			}
		}
	}

#ifdef PROXYSQL31
	if (!strcasecmp(name,"caching_sha2_password_private_key_path")) {
		free(variables.caching_sha2_password_private_key_path);
		variables.caching_sha2_password_private_key_path = strdup(value);
		return true;
	}
	if (!strcasecmp(name,"caching_sha2_password_public_key_path")) {
		free(variables.caching_sha2_password_public_key_path);
		variables.caching_sha2_password_public_key_path = strdup(value);
		return true;
	}
#endif


	if (!strcasecmp(name,"keep_multiplexing_variables")) {
		if (vallen) {
			free(variables.keep_multiplexing_variables);
			variables.keep_multiplexing_variables=strdup(value);
			return true;
		} else {
			return false;
		}
	}
	if (!strcasecmp(name,"passthrough_default_schema")) {
		if (variables.passthrough_default_schema) free(variables.passthrough_default_schema);
		variables.passthrough_default_schema = strdup(vallen ? value : "");
		return true;
	}
	if (!strcasecmp(name,"passthrough_auth_username_pattern")) {
		if (variables.passthrough_auth_username_pattern) free(variables.passthrough_auth_username_pattern);
		variables.passthrough_auth_username_pattern = strdup(vallen ? value : "");
		return true;
	}
	if (!strcasecmp(name,"resolution_family")) {
		if (mysql_resolution_family_is_valid(value)) {
			free(variables.resolution_family);
			variables.resolution_family=strdup(mysql_resolution_family_normalize(value));
			return true;
		}
		proxy_error("%s is an invalid value for %s. Supported values are system, ipv4, ipv6\n", value, name);
		return false;
	}
	if (!strcasecmp(name,"proxy_protocol_networks")) {
		bool ret = false;
		if (vallen == 0) {
			// accept empty string
			ret = true;
		} else if ( (vallen == 1) && strcmp(value,"*")==0) {
			// accept `*`
			ret = true;
		} else {
			ProxyProtocolInfo ppi;
			if (ppi.is_valid_subnet_list(value) == true) {
				ret = true;
			}
		}
		if (ret == true) {
			free(variables.proxy_protocol_networks);
			variables.proxy_protocol_networks=strdup(value);
			return true;
		} else {
			// Rejected, and reported as such: the previous list stays in effect, and Admin
			// warns and puts it back in the configuration. Reporting success here left the
			// invalid list in memory while every peer of the old list stayed trusted.
			return false;
		}
	}
	// SSL proxy to server variables
	if (!strcasecmp(name,"ssl_p2s_ca")) {
		if (variables.ssl_p2s_ca) free(variables.ssl_p2s_ca);
		variables.ssl_p2s_ca=NULL;
		if (vallen) {
			if (strcmp(value,"(null)"))
				variables.ssl_p2s_ca=strdup(value);
		}
		return true;
	}
	if (!strcasecmp(name,"ssl_p2s_capath")) {
		if (variables.ssl_p2s_capath) free(variables.ssl_p2s_capath);
		variables.ssl_p2s_capath=NULL;
		if (vallen) {
			if (strcmp(value,"(null)"))
				variables.ssl_p2s_capath=strdup(value);
		}
		return true;
	}
	if (!strcasecmp(name,"ssl_p2s_cert")) {
		if (variables.ssl_p2s_cert) free(variables.ssl_p2s_cert);
		variables.ssl_p2s_cert=NULL;
		if (vallen) {
			if (strcmp(value,"(null)"))
				variables.ssl_p2s_cert=strdup(value);
		}
		return true;
	}
	if (!strcasecmp(name,"ssl_p2s_key")) {
		if (variables.ssl_p2s_key) free(variables.ssl_p2s_key);
		variables.ssl_p2s_key=NULL;
		if (vallen) {
			if (strcmp(value,"(null)"))
				variables.ssl_p2s_key=strdup(value);
		}
		return true;
	}
	if (!strcasecmp(name,"ssl_p2s_cipher")) {
		if (variables.ssl_p2s_cipher) free(variables.ssl_p2s_cipher);
		variables.ssl_p2s_cipher=NULL;
		if (vallen) {
			if (strcmp(value,"(null)"))
				variables.ssl_p2s_cipher=strdup(value);
		}
		return true;
	}
	if (!strcasecmp(name,"ssl_p2s_crl")) {
		if (variables.ssl_p2s_crl) free(variables.ssl_p2s_crl);
		variables.ssl_p2s_crl=NULL;
		if (vallen) {
			if (strcmp(value,"(null)"))
				variables.ssl_p2s_crl=strdup(value);
		}
		return true;
	}
	if (!strcasecmp(name,"ssl_p2s_crlpath")) {
		if (variables.ssl_p2s_crlpath) free(variables.ssl_p2s_crlpath);
		variables.ssl_p2s_crlpath=NULL;
		if (vallen) {
			if (strcmp(value,"(null)"))
				variables.ssl_p2s_crlpath=strdup(value);
		}
		return true;
	}

	if (!strcasecmp(name,"auditlog_filename")) {
		if (vallen > 0 && value[vallen - 1] == '/') {
			proxy_error("%s is an invalid value for auditlog_filename, please specify a filename not just the path\n", value);
			return false;
		} else if (value[0] == '/') {
			char *full_path = strdup(value);
			char* eval_dirname = dirname(full_path);
			DIR* eventlog_dir = opendir(eval_dirname);
			if (eventlog_dir) {
				closedir(eventlog_dir);
				free(variables.auditlog_filename);
				variables.auditlog_filename = strdup(value);
				free(full_path);
				return true;
			} else {
				proxy_error("%s is an invalid value for auditlog_filename path, the directory cannot be accessed\n", eval_dirname);
				free(full_path);
				return false;
			}
		} else {
			free(variables.auditlog_filename);
			variables.auditlog_filename=strdup(value);
			return true;
		}
	}
	if (!strcasecmp(name,"eventslog_filename")) {
		if (vallen > 0 && value[vallen - 1] == '/') {
			proxy_error("%s is an invalid value for eventslog_filename, please specify a filename not just the path\n", value);
			return false;
		} else if (value[0] == '/') {
			char *full_path = strdup(value);
			char* eval_dirname = dirname(full_path);
			DIR* eventlog_dir = opendir(eval_dirname);
			if (eventlog_dir) {
				closedir(eventlog_dir);
				free(variables.eventslog_filename);
				variables.eventslog_filename = strdup(value);
				free(full_path);
				return true;
			} else {
				proxy_error("%s is an invalid value for eventslog_filename path, the directory cannot be accessed\n", eval_dirname);
				free(full_path);
				return false;
			}
		} else {
			free(variables.eventslog_filename);
			variables.eventslog_filename=strdup(value);
			return true;
		}
	}
	if (!strcasecmp(name,"server_capabilities")) {
		// replaced atoi() with strtoul() to have a 32 bit result
		uint32_t intv = strtoul(value, NULL, 10);
		if (intv > 10) {
			// Note that:
			// - some capabilities are changed at runtime while performing the handshake with the client
			// - even if we support 32 bits capabilities, many of them do not have any real meaning for proxysql (not supported)
			variables.server_capabilities=intv;
			return true;
		} else {
			return false;
		}
	}
	if (!strcasecmp(name,"stacksize")) {
		int intv=atoi(value);
		if (intv >= 256*1024 && intv <= 4*1024*1024) {
			stacksize=intv;
			return true;
		} else {
			return false;
		}
	}
	#ifdef PROXYSQL40
	// Latched: like "threads", the engine can only change before the worker threads exist.
	// A rejected change is reset by Admin with a warning and applies after a restart.
	if (!strcasecmp(name,"worker_event_engine")) {
		int engine = WORKER_EVENT_ENGINE_POLL;
		if (!worker_event_engine_parse(value, &engine)) {
			return false;
		}
		if (engine == glo_mysql_worker_event_engine) {
			return true;
		}
		if (mysql_threads == NULL) {
			glo_mysql_worker_event_engine = engine;
			return true;
		}
		return false;
	}
#endif // PROXYSQL40
	if (!strcasecmp(name,"threads")) {
		unsigned int intv=atoi(value);
		if ((num_threads==0 || num_threads==intv || mysql_threads==NULL) && intv > 0 && intv < 256) {
			configured_num_threads = intv;
			num_threads=GloVars.mysql_workers ? intv : 0;
			this->status_variables.p_gauge_array[p_th_gauge::mysql_thread_workers]->Set(num_threads);
			return true;
		} else {
			return false;
		}
	}
	if (!strcasecmp(name,"have_compress")) {
		if (strcasecmp(value,"true")==0 || strcasecmp(value,"1")==0) {
			variables.have_compress=true;
			variables.server_capabilities |= CLIENT_COMPRESS;
			variables.server_capabilities |= CLIENT_ZSTD_COMPRESSION_ALGORITHM;
			return true;
		}
		if (strcasecmp(value,"false")==0 || strcasecmp(value,"0")==0) {
			variables.have_compress=false;
			variables.server_capabilities &= ~CLIENT_COMPRESS;
			variables.server_capabilities &= ~CLIENT_ZSTD_COMPRESSION_ALGORITHM;
			return true;
		}
		return false;
	}
	if (!strcasecmp(name,"have_ssl")) {
		if (strcasecmp(value,"true")==0 || strcasecmp(value,"1")==0) {
			variables.have_ssl=true;
			variables.server_capabilities |= CLIENT_SSL;
			return true;
		}
		if (strcasecmp(value,"false")==0 || strcasecmp(value,"0")==0) {
			variables.have_ssl=false;
			variables.server_capabilities &= ~CLIENT_SSL;
			return true;
		}
		return false;
	}
	if (!strcasecmp(name,"forward_autocommit")) {
		if (strcasecmp(value,"true")==0 || strcasecmp(value,"1")==0) {
			proxy_error("Variable mysql-forward_autocommit is deprecated. See issue #3253\n");
			return false;
		}
		return false;
	}
	if (!strcasecmp(name,"data_packets_history_size")) {
		int intv=atoi(value);
		if (intv >= 0 && intv < INT_MAX) {
			variables.data_packets_history_size = intv;
			GloVars.global.data_packets_history_size = intv;
			return true;
		} else {
			return false;
		}
	}
	return false;
}


/**
 * Retrieves a list of all global configuration variables' names.
 *
 * This method returns an array of strings, each representing the name of a global configuration
 * variable managed by the MySQL Threads Handler. It's utilized to enumerate all available configuration
 * settings, facilitating dynamic inspection or modification of the proxy's configuration. The list
 * includes variables of all types and categories, providing a comprehensive overview of the proxy's
 * configurable parameters.
 *
 * @return A null-terminated array of char pointers, where each entry is the name of a global variable.
 * The last element of the array is NULL to indicate the end of the list.
 */
char ** MySQL_Threads_Handler::get_variables_list() {


	// initialize VariablesPointers_bool
	// it is safe to do it here because get_variables_list() is the first function called during start time
	if (VariablesPointers_bool.size() == 0) {
		VariablesPointers_bool["autocommit_false_is_transaction"] = make_tuple(&variables.autocommit_false_is_transaction, false);
		VariablesPointers_bool["autocommit_false_not_reusable"]   = make_tuple(&variables.autocommit_false_not_reusable,   false);
		VariablesPointers_bool["automatic_detect_sqli"]           = make_tuple(&variables.automatic_detect_sqli,           false);
		VariablesPointers_bool["client_session_track_gtid"]       = make_tuple(&variables.client_session_track_gtid,       false);
		VariablesPointers_bool["update_gtid_from_ok"]             = make_tuple(&variables.update_gtid_from_ok,             false);
		VariablesPointers_bool["commands_stats"]                  = make_tuple(&variables.commands_stats,                  false);
		VariablesPointers_bool["connection_warming"]              = make_tuple(&variables.connection_warming,              false);
		VariablesPointers_bool["default_reconnect"]               = make_tuple(&variables.default_reconnect,               false);
		VariablesPointers_bool["enable_client_deprecate_eof"]     = make_tuple(&variables.enable_client_deprecate_eof,     false);
		VariablesPointers_bool["enable_server_deprecate_eof"]     = make_tuple(&variables.enable_server_deprecate_eof,     false);
#ifdef PROXYSQL31
		VariablesPointers_bool["enable_client_query_attributes"]  = make_tuple(&variables.enable_client_query_attributes,  false);
		VariablesPointers_bool["enable_server_query_attributes"]  = make_tuple(&variables.enable_server_query_attributes,  false);
#endif
#ifdef PROXYSQLFFTO
		VariablesPointers_bool["ffto_enabled"]                    = make_tuple(&variables.ffto_enabled,                    false);
#endif
		VariablesPointers_bool["enable_load_data_local_infile"]   = make_tuple(&variables.enable_load_data_local_infile,   false);
		VariablesPointers_bool["enforce_autocommit_on_reads"]     = make_tuple(&variables.enforce_autocommit_on_reads,     false);
		VariablesPointers_bool["firewall_whitelist_enabled"]      = make_tuple(&variables.firewall_whitelist_enabled,      false);
		VariablesPointers_bool["kill_backend_connection_when_disconnect"] = make_tuple(&variables.kill_backend_connection_when_disconnect, false);
		VariablesPointers_bool["log_mysql_warnings_enabled"]      = make_tuple(&variables.log_mysql_warnings_enabled,      false);
		VariablesPointers_bool["log_unhealthy_connections"]       = make_tuple(&variables.log_unhealthy_connections,       false);
		VariablesPointers_bool["monitor_enabled"]                 = make_tuple(&variables.monitor_enabled,                 false);
		VariablesPointers_bool["monitor_replication_lag_group_by_host"] = make_tuple(&variables.monitor_replication_lag_group_by_host, false);
		VariablesPointers_bool["monitor_wait_timeout"]            = make_tuple(&variables.monitor_wait_timeout,            false);
		VariablesPointers_bool["monitor_writer_is_also_reader"]   = make_tuple(&variables.monitor_writer_is_also_reader,   false);
#ifdef PROXYSQL31
		VariablesPointers_bool["monitor_unshun_on_ping_success"]  = make_tuple(&variables.monitor_unshun_on_ping_success,  false);
#endif
		VariablesPointers_bool["multiplexing"]                    = make_tuple(&variables.multiplexing,                    false);
		VariablesPointers_bool["query_cache_stores_empty_result"] = make_tuple(&variables.query_cache_stores_empty_result, false);
		VariablesPointers_bool["query_digests"]                   = make_tuple(&variables.query_digests,                   false);
		VariablesPointers_bool["query_digests_lowercase"]         = make_tuple(&variables.query_digests_lowercase,         false);
		VariablesPointers_bool["query_digests_replace_null"]      = make_tuple(&variables.query_digests_replace_null,      false);
		VariablesPointers_bool["query_digests_no_digits"]         = make_tuple(&variables.query_digests_no_digits,         false);
		VariablesPointers_bool["query_digests_normalize_digest_text"] = make_tuple(&variables.query_digests_normalize_digest_text, false);
		VariablesPointers_bool["query_digests_track_hostname"]    = make_tuple(&variables.query_digests_track_hostname,    false);
		VariablesPointers_bool["query_digests_keep_comment"]      = make_tuple(&variables.query_digests_keep_comment,      false);
		VariablesPointers_bool["parse_failure_logs_digest"]       = make_tuple(&variables.parse_failure_logs_digest,       false);
		VariablesPointers_bool["servers_stats"]                   = make_tuple(&variables.servers_stats,                   false);
		VariablesPointers_bool["sessions_sort"]                   = make_tuple(&variables.sessions_sort,                   false);
		VariablesPointers_bool["stats_time_backend_query"]        = make_tuple(&variables.stats_time_backend_query,        false);
		VariablesPointers_bool["stats_time_query_processor"]      = make_tuple(&variables.stats_time_query_processor,      false);
		VariablesPointers_bool["use_tcp_keepalive"]               = make_tuple(&variables.use_tcp_keepalive,               false);
		VariablesPointers_bool["verbose_query_error"]             = make_tuple(&variables.verbose_query_error,             false);
		VariablesPointers_bool["ignore_min_gtid_annotations"]     = make_tuple(&variables.ignore_min_gtid_annotations,     false);
#ifdef IDLE_THREADS
		VariablesPointers_bool["session_idle_show_processlist"] = make_tuple(&variables.session_idle_show_processlist, false);
#endif // IDLE_THREADS
#ifdef DEBUG
		VariablesPointers_bool["session_debug"] = make_tuple(&variables.session_debug, false);
#endif /* DEBUG */
		// pass-through authentication
		VariablesPointers_bool["passthrough_auth_enabled"]        = make_tuple(&variables.passthrough_auth_enabled,        false);
		VariablesPointers_bool["passthrough_auth_empty_password"] = make_tuple(&variables.passthrough_auth_empty_password, false);
		VariablesPointers_bool["passthrough_auth_unknown_users"]  = make_tuple(&variables.passthrough_auth_unknown_users,  false);
		VariablesPointers_bool["passthrough_auth_require_tls"]    = make_tuple(&variables.passthrough_auth_require_tls,    false);
#ifdef PROXYSQL40
		VariablesPointers_bool["aws_locality_awareness"]          = make_tuple(&variables.aws_locality_awareness,          false);
#endif
#ifdef PROXYSQL31
		VariablesPointers_bool["caching_sha2_password_auto_generate_rsa_keys"] =
			make_tuple(&variables.caching_sha2_password_auto_generate_rsa_keys, false);
#endif
		// variables with special variable == true
		// the input validation for these variables MUST be EXPLICIT
		VariablesPointers_bool["have_compress"]      = make_tuple(&variables.have_compress,      true);
		VariablesPointers_bool["have_ssl"]           = make_tuple(&variables.have_ssl,           true);
	}


	// initialize VariablesPointers_int
	// it is safe to do it here because get_variables_list() is the first function called during start time
	if (VariablesPointers_int.size() == 0) {
		// Monitor variables
		VariablesPointers_int["aws_blue_green_deployment_auto_discovery"] = make_tuple(&variables.aws_blue_green_deployment_auto_discovery, 0, 1, false);
		VariablesPointers_int["monitor_history"]                     = make_tuple(&variables.monitor_history,                  1000, 7*24*3600*1000, false);

		VariablesPointers_int["monitor_connect_interval"]  = make_tuple(&variables.monitor_connect_interval,  100, 7*24*3600*1000, false);
		VariablesPointers_int["monitor_connect_timeout"]   = make_tuple(&variables.monitor_connect_timeout,   100,       600*1000, false);

		VariablesPointers_int["monitor_ping_interval"]     = make_tuple(&variables.monitor_ping_interval,     100, 7*24*3600*1000, false);
		VariablesPointers_int["monitor_ping_timeout"]      = make_tuple(&variables.monitor_ping_timeout,      100,       600*1000, false);
		VariablesPointers_int["monitor_ping_max_failures"] = make_tuple(&variables.monitor_ping_max_failures,   1,      1000*1000, false);

		VariablesPointers_int["monitor_aws_rds_topology_discovery_interval"] = make_tuple(&variables.monitor_aws_rds_topology_discovery_interval, 0, 100000, false);
		VariablesPointers_int["monitor_read_only_interval"]          = make_tuple(&variables.monitor_read_only_interval,        100, 7*24*3600*1000, false);
		VariablesPointers_int["monitor_read_only_timeout"]           = make_tuple(&variables.monitor_read_only_timeout,         100,       600*1000, false);
		VariablesPointers_int["monitor_read_only_max_timeout_count"] = make_tuple(&variables.monitor_read_only_max_timeout_count, 1,      1000*1000, false);

		VariablesPointers_int["monitor_replication_lag_interval"]    = make_tuple(&variables.monitor_replication_lag_interval,  100, 7*24*3600*1000, false);
		VariablesPointers_int["monitor_replication_lag_timeout"]     = make_tuple(&variables.monitor_replication_lag_timeout,   100,       600*1000, false);
		VariablesPointers_int["monitor_replication_lag_count"]       = make_tuple(&variables.monitor_replication_lag_count,       1,             10, false);

		VariablesPointers_int["monitor_groupreplication_healthcheck_interval"]          = make_tuple(&variables.monitor_groupreplication_healthcheck_interval,          100, 7*24*3600*1000, false);
		VariablesPointers_int["monitor_groupreplication_healthcheck_timeout"]           = make_tuple(&variables.monitor_groupreplication_healthcheck_timeout,           100,       600*1000, false);
		VariablesPointers_int["monitor_groupreplication_healthcheck_max_timeout_count"] = make_tuple(&variables.monitor_groupreplication_healthcheck_max_timeout_count,   1,             10, false);
		VariablesPointers_int["monitor_groupreplication_max_transactions_behind_count"] = make_tuple(&variables.monitor_groupreplication_max_transactions_behind_count,   1,             10, false);
		VariablesPointers_int["monitor_groupreplication_max_transactions_behind_for_read_only"] = make_tuple(&variables.monitor_groupreplication_max_transactions_behind_for_read_only,   0, 2, false);

		VariablesPointers_int["monitor_galera_healthcheck_interval"]          = make_tuple(&variables.monitor_galera_healthcheck_interval,          50, 7*24*3600*1000, false);
		VariablesPointers_int["monitor_galera_healthcheck_timeout"]           = make_tuple(&variables.monitor_galera_healthcheck_timeout,           50,       600*1000, false);
		VariablesPointers_int["monitor_galera_healthcheck_max_timeout_count"] = make_tuple(&variables.monitor_galera_healthcheck_max_timeout_count,  1,             10, false);

		VariablesPointers_int["monitor_query_interval"] = make_tuple(&variables.monitor_query_interval,  100, 7*24*3600*1000, false);
		VariablesPointers_int["monitor_query_timeout"]  = make_tuple(&variables.monitor_query_timeout,   100,       600*1000, false);

		VariablesPointers_int["monitor_threads_min"]    = make_tuple(&variables.monitor_threads_min, 2,  256, false);
		VariablesPointers_int["monitor_threads_max"]    = make_tuple(&variables.monitor_threads_max, 4, 1024, false);

		VariablesPointers_int["monitor_slave_lag_when_null"]   = make_tuple(&variables.monitor_slave_lag_when_null,    0, 604800, false);
		VariablesPointers_int["monitor_threads_queue_maxsize"] = make_tuple(&variables.monitor_threads_queue_maxsize, 16,   1024, false);

		VariablesPointers_int["monitor_local_dns_cache_ttl"] = make_tuple(&variables.monitor_local_dns_cache_ttl, 0, 7*24*3600*1000, false);
		VariablesPointers_int["monitor_local_dns_cache_refresh_interval"] = make_tuple(&variables.monitor_local_dns_cache_refresh_interval, 0, 7*24*3600*1000, false);
		VariablesPointers_int["monitor_local_dns_resolver_queue_maxsize"] = make_tuple(&variables.monitor_local_dns_resolver_queue_maxsize, 16, 1024, false);
		// mirroring
		VariablesPointers_int["mirror_max_concurrency"]  = make_tuple(&variables.mirror_max_concurrency, 1,     8*1024, false);
		VariablesPointers_int["mirror_max_queue_length"] = make_tuple(&variables.mirror_max_queue_length, 0, 1024*1024, false);
		// query processor and query digest
		VariablesPointers_int["auto_increment_delay_multiplex"]  = make_tuple(&variables.auto_increment_delay_multiplex,   0,     1000000, false);
		VariablesPointers_int["auto_increment_delay_multiplex_timeout_ms"]  = make_tuple(&variables.auto_increment_delay_multiplex_timeout_ms,   0, 3600*1000, false);
		VariablesPointers_int["default_query_delay"]             = make_tuple(&variables.default_query_delay,              0,   3600*1000, false);
		VariablesPointers_int["default_query_timeout"]           = make_tuple(&variables.default_query_timeout,         1000,20*24*3600*1000, false);
		VariablesPointers_int["query_digests_grouping_limit"]    = make_tuple(&variables.query_digests_grouping_limit,     1,        2089, false);
		VariablesPointers_int["query_digests_groups_grouping_limit"] = make_tuple(&variables.query_digests_groups_grouping_limit, 0, 2089, false);
		VariablesPointers_int["query_digests_max_digest_length"] = make_tuple(&variables.query_digests_max_digest_length, 16, 1*1024*1024, false);
		VariablesPointers_int["query_digests_max_query_length"]  = make_tuple(&variables.query_digests_max_query_length,  16, 1*1024*1024, false);
		VariablesPointers_int["query_rules_fast_routing_algorithm"]  = make_tuple(&variables.query_rules_fast_routing_algorithm,  1, 2, false);
		VariablesPointers_int["query_processor_iterations"]      = make_tuple(&variables.query_processor_iterations,       0,   1000*1000, false);
		VariablesPointers_int["query_processor_first_comment_parsing"] = make_tuple(&variables.query_processor_first_comment_parsing, 0, 3, false);
		// Engine 1 is PCRE (the semantics every released 3.x tag shipped),
		// engine 2 is RE2; engine 3, PCRE2, is opt-in and unavailable on the
		// v3.0 tier because the regex behaviour differences would change
		// matches silently (issue #6411).
#ifdef PROXYSQL31
		VariablesPointers_int["query_processor_regex"]           = make_tuple(&variables.query_processor_regex,            1,           3, false);
#else
		VariablesPointers_int["query_processor_regex"]           = make_tuple(&variables.query_processor_regex,            1,           2, false);
#endif
		VariablesPointers_int["query_processor_parser"]           = make_tuple(&variables.query_processor_parser,            0,           1, false);
		VariablesPointers_int["query_retries_on_failure"]        = make_tuple(&variables.query_retries_on_failure,         0,        1000, false);
		VariablesPointers_int["set_query_lock_on_hostgroup"]     = make_tuple(&variables.set_query_lock_on_hostgroup,      0,           1, false);
		VariablesPointers_int["set_parser_algorithm"]            = make_tuple(&variables.set_parser_algorithm,             1,           3, false);
		VariablesPointers_int["user_variable_tracking"]          = make_tuple(&variables.user_variable_tracking,           0,           1, false);

		// throttle
		VariablesPointers_int["throttle_connections_per_sec_to_hostgroup"] = make_tuple(&variables.throttle_connections_per_sec_to_hostgroup, 1, 100*1000*1000, false);
		VariablesPointers_int["throttle_max_bytes_per_second_to_client"]   = make_tuple(&variables.throttle_max_bytes_per_second_to_client,   0,    2147483647, false);
		VariablesPointers_int["throttle_ratio_server_to_client"]           = make_tuple(&variables.throttle_ratio_server_to_client,           0,           100, false);
		// pass-through authentication
		VariablesPointers_int["passthrough_default_hg"]                    = make_tuple(&variables.passthrough_default_hg,                    0,    1024*1024, false);
		VariablesPointers_int["passthrough_auth_cache_ttl_s"]              = make_tuple(&variables.passthrough_auth_cache_ttl_s,              0, 7*24*3600,    false);
		VariablesPointers_int["passthrough_auth_max_inflight_probes"]      = make_tuple(&variables.passthrough_auth_max_inflight_probes,      1,      10000, false);
		VariablesPointers_int["passthrough_auth_max_failures_per_user"]    = make_tuple(&variables.passthrough_auth_max_failures_per_user,    0,    1000000, false);
		VariablesPointers_int["passthrough_auth_max_failures_per_ip"]      = make_tuple(&variables.passthrough_auth_max_failures_per_ip,      0,    1000000, false);
		VariablesPointers_int["passthrough_auth_failure_window_s"]         = make_tuple(&variables.passthrough_auth_failure_window_s,         0,    7*24*3600, false);
		VariablesPointers_int["passthrough_auth_failure_map_cap"]          = make_tuple(&variables.passthrough_auth_failure_map_cap,        1000, 100000000, false);
		// backend management
		VariablesPointers_int["connpoll_reset_queue_length"] = make_tuple(&variables.connpoll_reset_queue_length, 0,           10000, false);
		VariablesPointers_int["default_max_latency_ms"]      = make_tuple(&variables.default_max_latency_ms,      0, 20*24*3600*1000, false);
		VariablesPointers_int["free_connections_pct"]        = make_tuple(&variables.free_connections_pct,        0,             100, false);
#ifdef PROXYSQL31
		VariablesPointers_int["local_cache_starvation_factor"] = make_tuple(&variables.local_cache_starvation_factor, 0, INT_MAX, false);
#endif // PROXYSQL31
		VariablesPointers_int["poll_timeout"]                = make_tuple(&variables.poll_timeout,               10,           20000, false);
		VariablesPointers_int["poll_timeout_on_failure"]     = make_tuple(&variables.poll_timeout_on_failure,    10,           20000, false);
		VariablesPointers_int["reset_connection_algorithm"]  = make_tuple(&variables.reset_connection_algorithm,  1,               2, false);
		VariablesPointers_int["shun_on_failures"]            = make_tuple(&variables.shun_on_failures,            0,        10000000, false);
		VariablesPointers_int["shun_recovery_time_sec"]      = make_tuple(&variables.shun_recovery_time_sec,      0,     3600*24*365, false);
		VariablesPointers_int["unshun_algorithm"]            = make_tuple(&variables.unshun_algorithm,            0,               1, false);
		VariablesPointers_int["hostgroup_manager_verbose"]   = make_tuple(&variables.hostgroup_manager_verbose,   0,               3, false);
		VariablesPointers_int["tcp_keepalive_time"]          = make_tuple(&variables.tcp_keepalive_time,          0,            7200, false);
		VariablesPointers_int["min_num_servers_lantency_awareness"]        = make_tuple(&variables.min_num_servers_lantency_awareness,        0, 10000, false);
		VariablesPointers_int["aurora_max_lag_ms_only_read_from_replicas"] = make_tuple(&variables.aurora_max_lag_ms_only_read_from_replicas, 0,   100, false);
		// connection management
		VariablesPointers_int["connect_retries_on_failure"]    = make_tuple(&variables.connect_retries_on_failure,    0,           1000, false);
		VariablesPointers_int["connect_retries_delay"]         = make_tuple(&variables.connect_retries_delay,         0,          10000, false);
		VariablesPointers_int["connect_timeout_client"]        = make_tuple(&variables.connect_timeout_client,      500,      3600*1000, false);
		VariablesPointers_int["connect_timeout_server"]        = make_tuple(&variables.connect_timeout_server,       10,       120*1000, false);
		VariablesPointers_int["connect_timeout_server_max"]    = make_tuple(&variables.connect_timeout_server_max,   10,      3600*1000, false);
		VariablesPointers_int["connection_delay_multiplex_ms"] = make_tuple(&variables.connection_delay_multiplex_ms, 0,       300*1000, false);
		VariablesPointers_int["connection_max_age_ms"]         = make_tuple(&variables.connection_max_age_ms,         0,   3600*24*1000, false);
		VariablesPointers_int["handle_unknown_charset"]        = make_tuple(&variables.handle_unknown_charset,        0, HANDLE_UNKNOWN_CHARSET__MAX_HANDLE_VALUE, false);
		VariablesPointers_int["ping_interval_server_msec"]     = make_tuple(&variables.ping_interval_server_msec,  1000, 7*24*3600*1000, false);
		VariablesPointers_int["ping_timeout_server"]           = make_tuple(&variables.ping_timeout_server,          10,       600*1000, false);
		VariablesPointers_int["fast_forward_grace_close_ms"]   = make_tuple(&variables.fast_forward_grace_close_ms,   0,      3600*1000, false);
#ifdef PROXYSQLFFTO
		VariablesPointers_int["ffto_max_buffer_size"]          = make_tuple(&variables.ffto_max_buffer_size,          1, 1024*1024*1024, false);
#endif
		VariablesPointers_int["client_host_cache_size"]        = make_tuple(&variables.client_host_cache_size,        0,      1024*1024, false);
		VariablesPointers_int["client_host_error_counts"]      = make_tuple(&variables.client_host_error_counts,      0,      1024*1024, false);
		VariablesPointers_int["handle_warnings"]			   = make_tuple(&variables.handle_warnings,				  0,			  1, false);
		VariablesPointers_int["evaluate_replication_lag_on_servers_load"] = make_tuple(&variables.evaluate_replication_lag_on_servers_load, 0, 1, false);
		VariablesPointers_int["protocol_compression_level"]    = make_tuple(&variables.protocol_compression_level,   -1,              9, false);
		VariablesPointers_int["zstd_compression_level"]       = make_tuple(&variables.zstd_compression_level,       1,              ZSTD_maxCLevel(), false);

		// logs
		VariablesPointers_int["auditlog_filesize"]     = make_tuple(&variables.auditlog_filesize,    1024*1024, 1*1024*1024*1024, false);
		VariablesPointers_int["eventslog_filesize"]    = make_tuple(&variables.eventslog_filesize,   1024*1024, 1*1024*1024*1024, false);
		VariablesPointers_int["eventslog_buffer_history_size"]     = make_tuple(&variables.eventslog_buffer_history_size,       0,  8*1024*1024, false);
		VariablesPointers_int["eventslog_table_memory_size"]       = make_tuple(&variables.eventslog_table_memory_size,         0,  8*1024*1024, false);
		VariablesPointers_int["eventslog_buffer_max_query_length"] = make_tuple(&variables.eventslog_buffer_max_query_length, 128, 32*1024*1024, false);
		VariablesPointers_int["eventslog_default_log"] = make_tuple(&variables.eventslog_default_log,        0,                1, false);
		VariablesPointers_int["eventslog_stmt_parameters"] = make_tuple(&variables.eventslog_stmt_parameters,    0,                1, false);
		// various
		VariablesPointers_int["long_query_time"]           = make_tuple(&variables.long_query_time,               0,  20*24*3600*1000, false);
		VariablesPointers_int["max_allowed_packet"]        = make_tuple(&variables.max_allowed_packet,         8192,   1024*1024*1024, false);
		VariablesPointers_int["max_connections"]           = make_tuple(&variables.max_connections,               1,        1000*1000, false);
		VariablesPointers_int["max_stmts_per_connection"]  = make_tuple(&variables.max_stmts_per_connection,      1,             1024, false);
		VariablesPointers_int["max_stmts_cache"]           = make_tuple(&variables.max_stmts_cache,             128,        1024*1024, false);
		VariablesPointers_int["max_transaction_idle_time"] = make_tuple(&variables.max_transaction_idle_time,  1000,  20*24*3600*1000, false);
		VariablesPointers_int["max_transaction_time"]      = make_tuple(&variables.max_transaction_time,       1000,  20*24*3600*1000, false);
		VariablesPointers_int["query_cache_size_mb"]       = make_tuple(&variables.query_cache_size_MB,           0,       1024*10240, false);
		VariablesPointers_int["query_cache_soft_ttl_pct"]  = make_tuple(&variables.query_cache_soft_ttl_pct,      0,              100, false);
		VariablesPointers_int["query_cache_handle_warnings"] = make_tuple(&variables.query_cache_handle_warnings, 0,                1, false);

#ifdef PROXYSQL40
		VariablesPointers_int["worker_epoll_client_threshold"]   = make_tuple(&variables.worker_epoll_client_threshold,      0,        10000000, false);
		VariablesPointers_int["worker_epoll_switch_interval_ms"] = make_tuple(&variables.worker_epoll_switch_interval_ms,    0,        3600000, false);
#endif // PROXYSQL40
#ifdef IDLE_THREADS
		VariablesPointers_int["session_idle_ms"]           = make_tuple(&variables.session_idle_ms,              1,        3600*1000, false);
#endif // IDLE_THREADS
		VariablesPointers_int["show_processlist_extended"] = make_tuple(&variables.show_processlist_extended,    0,                2, false);

		VariablesPointers_int["processlist_max_query_length"] = make_tuple(
			&variables.processlist_max_query_length,
			PROCESSLIST_MAX_QUERY_LEN_MIN,
			PROCESSLIST_MAX_QUERY_LEN_MAX,
			false
		);

		VariablesPointers_int["threshold_query_length"]    = make_tuple(&variables.threshold_query_length,    1024, 1*1024*1024*1024, false);
		VariablesPointers_int["threshold_resultset_size"]  = make_tuple(&variables.threshold_resultset_size,  1024, 1*1024*1024*1024, false);

		// variables with special variable == true
		// the input validation for these variables MUST be EXPLICIT
		VariablesPointers_int["binlog_reader_connect_retry_msec"] = make_tuple(&variables.binlog_reader_connect_retry_msec, 0, 0, true);
		VariablesPointers_int["eventslog_format"] = make_tuple(&variables.eventslog_format, 0, 0, true);
		VariablesPointers_int["eventslog_flush_timeout"] = make_tuple(&variables.eventslog_flush_timeout, 0, 0, true);
 		VariablesPointers_int["eventslog_flush_size"] = make_tuple(&variables.eventslog_flush_size, 0, 0, true);
 		VariablesPointers_int["eventslog_rate_limit"] = make_tuple(&variables.eventslog_rate_limit, 0, 0, true);
 		VariablesPointers_int["auditlog_flush_timeout"] = make_tuple(&variables.auditlog_flush_timeout, 0, 0, true);
 		VariablesPointers_int["auditlog_flush_size"] = make_tuple(&variables.auditlog_flush_size, 0, 0, true);
		VariablesPointers_int["wait_timeout"]     = make_tuple(&variables.wait_timeout,     0, 0, true);
		VariablesPointers_int["select_version_forwarding"] = make_tuple(&variables.select_version_forwarding, 0, 3, false);
		VariablesPointers_int["data_packets_history_size"] = make_tuple(&variables.data_packets_history_size, 0, 0, true);
		VariablesPointers_int["session_track_variables"]   = make_tuple(&variables.session_track_variables,   0, 2, false);
	}


	const size_t l=sizeof(mysql_thread_variables_names)/sizeof(char *);
	unsigned int i;
	size_t ltv = 0;
	for (i=0; i < SQL_NAME_LAST_LOW_WM ; i++) {
		if (mysql_tracked_variables[i].is_global_variable)
			ltv++;
	}
	char **ret=(char **)malloc(sizeof(char *)*(l+ltv)); // not adding + 1 because mysql_thread_variables_names is already NULL terminated
	size_t fv = 0;
	for (i=0; i < SQL_NAME_LAST_LOW_WM ; i++) {
		if (mysql_tracked_variables[i].is_global_variable) {
			char * m = (char *)malloc(strlen(mysql_tracked_variables[i].internal_variable_name)+1+strlen((char *)"default_"));
			snprintf(m,strlen(mysql_tracked_variables[i].internal_variable_name)+1+strlen((char *)"default_"),"default_%s", mysql_tracked_variables[i].internal_variable_name);
			ret[fv] = m;
			fv++;
		}
	}
	// this is an extra check.
	assert(fv==ltv);
	for (i=ltv;i<l+ltv-1;i++) {
		ret[i]=(strdup(mysql_thread_variables_names[i-ltv]));
	}
	ret[l+ltv-1] = NULL; // last value
	return ret;
}

/**
 * @brief Checks whether the MySQL Threads Handler has a specific variable.
 * 
 * This function checks if the MySQL Threads Handler contains a variable with the given name.
 * It first checks if the name starts with "default_" and matches the internal variable names 
 * stored in the MySQL tracked variables. If not found, it then checks against the list of 
 * thread variables.
 * 
 * @param name The name of the variable to check.
 * @return true if the variable is found, false otherwise.
 */
bool MySQL_Threads_Handler::has_variable(const char *name) {
	if (strlen(name) > 8) {
		if (strncmp(name, "default_", 8) == 0) {
			for (unsigned int i = 0; i < SQL_NAME_LAST_LOW_WM ; i++) {
				if (mysql_tracked_variables[i].is_global_variable) {
					size_t var_len = strlen(mysql_tracked_variables[i].internal_variable_name);
					if (strlen(name) == (var_len+8)) {
						if (!strncmp(name+8, mysql_tracked_variables[i].internal_variable_name, var_len)) {
							return true;
						}
					}
				}
			}
		}
	}
	size_t no_vars = sizeof(mysql_thread_variables_names) / sizeof(char *);
	for (unsigned int i = 0; i < no_vars-1 ; ++i) {
		size_t var_len = strlen(mysql_thread_variables_names[i]);
		if (strlen(name) == var_len && !strncmp(name, mysql_thread_variables_names[i], var_len)) {
			return true;
		}
	}
	return false;
}

void MySQL_Threads_Handler::print_version() {
	fprintf(stderr,"Standard MySQL Threads Handler rev. %s -- %s -- %s\n", MYSQL_THREAD_VERSION, __FILE__, __TIMESTAMP__);
}

/**
 * @brief Initializes the MySQL Threads Handler with the given number of threads and stack size.
 * 
 * This function initializes the MySQL Threads Handler with the specified number of threads and 
 * stack size. If the stack size is not provided (or is 0), it defaults to DEFAULT_STACK_SIZE. 
 * If the number of threads is not provided (or is 0), it defaults to DEFAULT_NUM_THREADS. 
 * After initialization, it sets the stack size using pthread_attr_setstacksize, allocates memory 
 * for the MySQL threads, and initializes status variables accordingly.
 * 
 * @param num The number of threads to initialize. If 0, defaults to DEFAULT_NUM_THREADS.
 * @param stack The size of the stack for each thread. If 0, defaults to DEFAULT_STACK_SIZE.
 */
void MySQL_Threads_Handler::init(unsigned int num, size_t stack) {
	if (num) configured_num_threads = num;
	if (!configured_num_threads) configured_num_threads = num_threads ? num_threads : DEFAULT_NUM_THREADS;
	if (!GloVars.mysql_workers) {
		num_threads = 0;
		this->status_variables.p_gauge_array[p_th_gauge::mysql_thread_workers]->Set(0);
		return;
	}

	if (stack) {
		stacksize = stack;
	} else if (stacksize == 0) {
		stacksize = DEFAULT_STACK_SIZE;
	}
	num_threads = configured_num_threads;
	this->status_variables.p_gauge_array[p_th_gauge::mysql_thread_workers]->Set(num_threads);
	int rc=pthread_attr_setstacksize(&attr, stacksize);
	assert(rc==0);
	mysql_threads=(proxysql_mysql_thread_t *)calloc(num_threads,sizeof(proxysql_mysql_thread_t));
#ifdef IDLE_THREADS
	if (mysql_idle_threads_enabled())
		mysql_threads_idles=(proxysql_mysql_thread_t *)calloc(num_threads,sizeof(proxysql_mysql_thread_t));
#endif // IDLE_THREADS
}

/**
 * @brief Creates a new MySQL thread and starts its execution.
 * 
 * This function creates a new MySQL thread with the specified thread number, start routine, 
 * and whether it's an idle thread or not. If idles is set to false, a regular MySQL thread 
 * is created using pthread_create. If idles is true and idle_threads are enabled, an idle 
 * MySQL thread is created. After creating the thread, it returns NULL.
 * 
 * @param tn The thread number to assign to the created thread.
 * @param start_routine The function the new thread should start executing.
 * @param idles A boolean indicating whether the created thread is an idle thread or not.
 * @return A pointer to the created MySQL thread.
 */
proxysql_mysql_thread_t * MySQL_Threads_Handler::create_thread(unsigned int tn, void *(*start_routine) (void *), bool idles) {
	if (idles==false) {
		if (pthread_create(&mysql_threads[tn].thread_id, &attr, start_routine , &mysql_threads[tn]) != 0 ) {
			// LCOV_EXCL_START
			proxy_error("Thread creation\n");
			assert(0);
			// LCOV_EXCL_STOP
		}
#if defined(__linux__) || defined(__FreeBSD__)
		if (GloVars.set_thread_name == true) {
			char thr_name[16];
			snprintf(thr_name, sizeof(thr_name), "MySQLWorker%d", tn);
			pthread_setname_np(mysql_threads[tn].thread_id, thr_name);
		}
#endif // defined(__linux__) || defined(__FreeBSD__)
#ifdef IDLE_THREADS
	} else {
		if (mysql_idle_threads_enabled()) {
			if (pthread_create(&mysql_threads_idles[tn].thread_id, &attr, start_routine , &mysql_threads_idles[tn]) != 0) {
				// LCOV_EXCL_START
				proxy_error("Thread creation\n");
				assert(0);
				// LCOV_EXCL_STOP
			}
#if defined(__linux__) || defined(__FreeBSD__)
			if (GloVars.set_thread_name == true) {
				char thr_name[16];
				snprintf(thr_name, sizeof(thr_name), "MySQLIdle%d", tn);
				pthread_setname_np(mysql_threads[tn].thread_id, thr_name);
			}
		}
#endif // defined(__linux__) || defined(__FreeBSD__)
#endif // IDLE_THREADS
	}
	return NULL;
}

void MySQL_Threads_Handler::shutdown_threads() {
	unsigned int i;
	shutdown_=1;
	if (mysql_threads) {
		for (i=0; i<num_threads; i++) {
			if (mysql_threads[i].worker) {
				pthread_mutex_lock(&mysql_threads[i].worker->thread_mutex);
				mysql_threads[i].worker->shutdown=1;
				pthread_mutex_unlock(&mysql_threads[i].worker->thread_mutex);
			}
		}
#ifdef IDLE_THREADS
		if (mysql_idle_threads_enabled()) {
			for (i=0; i<num_threads; i++) {
				if (mysql_threads_idles[i].worker) {
					// the guard above tests the idle thread, so the lock must be
					// taken on the idle thread too: mysql_threads[i].worker can
					// legitimately be NULL here (see signal_all_threads(), which
					// explicitly tolerates not-yet-ready worker slots).
					pthread_mutex_lock(&mysql_threads_idles[i].worker->thread_mutex);
					mysql_threads_idles[i].worker->shutdown=1;
					pthread_mutex_unlock(&mysql_threads_idles[i].worker->thread_mutex);
				}
			}
		}
#endif /* IDLE_THREADS */
		signal_all_threads(1);
		for (i=0; i<num_threads; i++) {
			if (mysql_threads[i].worker)
				pthread_join(mysql_threads[i].thread_id,NULL);
#ifdef IDLE_THREADS
			if (mysql_idle_threads_enabled()) {
				if (mysql_threads_idles[i].worker)
					pthread_join(mysql_threads_idles[i].thread_id,NULL);
			}
#endif /* IDLE_THREADS */
		}
	}
}

void MySQL_Threads_Handler::register_thread_before_run_loop() {
	threads_registered.fetch_add(1, std::memory_order_acq_rel); // NOSONAR(cpp:S8417): deliberate acq_rel -- the start-up gate orders every registration before any run(), and the wait side pairs with acquire
}

void MySQL_Threads_Handler::wait_for_all_threads_to_exit_run_loop() {
	// Every thread that registers also calls this, and every registration happens
	// before the caller enters MySQL_Thread::run(), so this count is final by the
	// time any thread can reach this point.
	const unsigned int expected = threads_registered.load(std::memory_order_acquire); // NOSONAR(cpp:S8417): deliberate acquire -- pairs with the acq_rel registrations, which all precede the start-up gate
	threads_exited_run_loop.fetch_add(1, std::memory_order_acq_rel); // NOSONAR(cpp:S8417): deliberate acq_rel -- the release publishes this thread's run-loop exit, the acquire pairs with the exits of peer threads
	const unsigned long long started = monotonic_time();
	unsigned long long next_report = started + THREADS_EXIT_REPORT_INTERVAL_US;
	unsigned int exited = threads_exited_run_loop.load(std::memory_order_acquire); // NOSONAR(cpp:S8417): deliberate acquire -- pairs with the acq_rel exit increments
	while (exited < expected) {
		usleep(50);
		const unsigned long long now = monotonic_time();
		if (now >= next_report) {
			// Never abort: a shutdown that is merely slow must not become a crash.
			// Just make the stall visible, and keep waiting.
			proxy_error("Still waiting for all MySQL worker/idle threads to leave their run loop: %u of %u exited after %llu seconds. Shutdown is stalled on a thread that has not returned from MySQL_Thread::run()\n",
				exited, expected, (now - started) / 1000000);
			next_report = now + THREADS_EXIT_REPORT_INTERVAL_US;
		}
		exited = threads_exited_run_loop.load(std::memory_order_acquire); // NOSONAR(cpp:S8417): deliberate acquire -- pairs with the acq_rel exit increments
	}
}

void MySQL_Threads_Handler::start_listeners() {
	if (!GloVars.mysql_workers) {
		bootstrapping_listeners = false;
		return;
	}

	// we set bootstrapping_listeners to true
	// In this way MySQL_Thread will knows there are more listeners to add
	// and it will continue looping until all listeners are added
	bootstrapping_listeners = true;
	char *_tmp=NULL;
	_tmp=GloMTH->get_variable((char *)"interfaces");
	if (strlen(_tmp)==0) {
		//GloMTH->set_variable((char *)"interfaces", (char *)"0.0.0.0:6033;/tmp/proxysql.sock"); // set default
		GloMTH->set_variable((char *)"interfaces", (char *)"0.0.0.0:6033"); // changed. See isseu #1104
	}
	free(_tmp);
	tokenizer_t tok;
	tokenizer( &tok, variables.interfaces, ";", TOKENIZER_NO_EMPTIES );
	const char* token;
	for (token = tokenize( &tok ); token; token = tokenize( &tok )) {
		listener_add((char *)token);
	}
	free_tokenizer( &tok );
	// no more listeners to add
	bootstrapping_listeners = false;
}

void MySQL_Threads_Handler::stop_listeners() {
	if (variables.interfaces==NULL || strlen(variables.interfaces)==0)
		return;
	tokenizer_t tok;
	tokenizer( &tok, variables.interfaces, ";", TOKENIZER_NO_EMPTIES );
	const char* token;
	for (token = tokenize( &tok ); token; token = tokenize( &tok )) {
		listener_del((char *)token);
	}
	free_tokenizer( &tok );
}

MySQL_Client_Host_Cache_Entry MySQL_Threads_Handler::find_client_host_cache(struct sockaddr* client_sockaddr) {
	MySQL_Client_Host_Cache_Entry entry { 0, 0 };
	// Client_sockaddr **shouldn't** ever by 'NULL', no matter the
	// 'session_type' in from which this function is called. Because
	// `MySQL_Session::client_myds::client_addr` should **always** be
	// initialized before `handler` is called.
	assert(client_sockaddr != NULL);
	if (client_sockaddr->sa_family != AF_INET && client_sockaddr->sa_family != AF_INET6) {
		return entry;
	}
	std::string client_addr = get_client_addr(client_sockaddr);
	if (client_addr == "127.0.0.1") {
		return entry;
	}

	pthread_mutex_lock(&mutex_client_host_cache);
	auto found_entry = client_host_cache.find(client_addr);
	if (found_entry != client_host_cache.end()) {
		entry = found_entry->second;
	}
	pthread_mutex_unlock(&mutex_client_host_cache);

	return entry;
}

/**
 * @brief Number of columns for representing a 'MySQL_Client_Host_Cache_Entry'
 *   in a 'SQLite3_result'.
 */
const int CLIENT_HOST_CACHE_COLUMNS = 3;

/**
 * @brief Helper function that converts a given client address and a
 *   'MySQL_Client_Host_Cache_Entry', into a row for a 'SQLite3_result' for
 *   table 'STATS_SQLITE_TABLE_MYSQL_CLIENT_HOST_CACHE'.
 *
 * @param address The client address to be added to the resulset row.
 * @param entry The 'MySQL_Client_Host_Cache_Entry' to be added to the resulset
 *   row.
 *
 * @return A pointer array holding the values for each of the columns of the
 *   row. It should be freed through helper function 'free_client_host_cache_row'.
 */
char** client_host_cache_entry_row(
	const std::string address, const MySQL_Client_Host_Cache_Entry& entry
) {
	// INET6_ADDRSTRLEN length should be enough for holding any member:
	//  { address: MAX INET6_ADDRSTRLEN, updated_at: uint64_t, error_count: uint32_t }
	char buff[INET6_ADDRSTRLEN];
	char** row =
		static_cast<char**>(malloc(sizeof(char*)*CLIENT_HOST_CACHE_COLUMNS));

	time_t __now = time(NULL);
	unsigned long long curtime = monotonic_time();
	time_t last_updated = __now - curtime/1000000 + entry.updated_at/1000000;

	row[0]=strdup(address.c_str());
	snprintf(buff, sizeof(buff), "%u", entry.error_count);
	row[1]=strdup(buff);
	snprintf(buff, sizeof(buff), "%lld", static_cast<long long>(last_updated));
	row[2]=strdup(buff);

	return row;
}

/**
 * @brief Helper function to free the row returned by
 * 'client_host_cache_entry_row'.
 *
 * @param row The pointer array holding the row values to be freed.
 */
static void free_client_host_cache_row(char** row) {
	for (int i = 0; i < CLIENT_HOST_CACHE_COLUMNS; i++) {
		free(row[i]);
	}
	free(row);
}

SQLite3_result* MySQL_Threads_Handler::get_client_host_cache(bool reset) {
	SQLite3_result *result = new SQLite3_result(CLIENT_HOST_CACHE_COLUMNS);

	pthread_mutex_lock(&mutex_client_host_cache);
	result->add_column_definition(SQLITE_TEXT,"client_address");
	result->add_column_definition(SQLITE_TEXT,"error_count");
	result->add_column_definition(SQLITE_TEXT,"last_updated");

	for (const auto& cache_entry : client_host_cache) {
		char** row = client_host_cache_entry_row(cache_entry.first, cache_entry.second);
		result->add_row(row);
		free_client_host_cache_row(row);
	}

	if (reset) {
		client_host_cache.clear();
	}

	pthread_mutex_unlock(&mutex_client_host_cache);
	return result;
}

void MySQL_Threads_Handler::update_client_host_cache(struct sockaddr* client_sockaddr, bool error) {
	// Client_sockaddr **shouldn't** ever by 'NULL', no matter the
	// 'session_type' in from which this function is called. Because
	// `MySQL_Session::client_myds::client_addr` should **always** be
	// initialized before `handler` is called.
	assert(client_sockaddr != NULL);
	if (client_sockaddr->sa_family != AF_INET && client_sockaddr->sa_family != AF_INET6) {
		return;
	}
	std::string client_addr = get_client_addr(client_sockaddr);
	if (client_addr == "127.0.0.1") {
		return;
	}

	if (error) {
		pthread_mutex_lock(&mutex_client_host_cache);
		// If the cache is full, find the oldest entry on it, and update/remove it.
		if (
			mysql_thread___client_host_cache_size &&
			client_host_cache.size() >= static_cast<size_t>(mysql_thread___client_host_cache_size)
		) {
			auto older_elem = std::min_element(
				client_host_cache.begin(),
				client_host_cache.end(),
				[] (const std::pair<std::string, MySQL_Client_Host_Cache_Entry>& f_entry,
					const std::pair<std::string, MySQL_Client_Host_Cache_Entry>& s_entry)
				{
					return f_entry.second.updated_at < s_entry.second.updated_at;
				}
			);
			if (older_elem != client_host_cache.end()) {
				if (older_elem->first != client_addr) {
					client_host_cache.erase(older_elem);
				}
			}
		}

		// Find the entry for the client, and update/insert it.
		auto cache_entry = client_host_cache.find(client_addr);
		if (cache_entry != client_host_cache.end()) {
			cache_entry->second.error_count += 1;
			cache_entry->second.updated_at = monotonic_time();
		} else {
			// Notice than the value of 'mysql_thread___client_host_cache_size' can
			// change at runtime. Due to this, we should only insert when the size of the
			// cache is smaller than this value, otherwise we could end in situations in
			// which cache doesn't shrink after it's size is reduced at runtime.
			if (client_host_cache.size() < static_cast<size_t>(mysql_thread___client_host_cache_size)) {
				MySQL_Client_Host_Cache_Entry new_entry { monotonic_time(), 1 };
				client_host_cache.insert({client_addr, new_entry});
			}
		}
		pthread_mutex_unlock(&mutex_client_host_cache);
	} else {
		pthread_mutex_lock(&mutex_client_host_cache);
		client_host_cache.erase(client_addr);
		pthread_mutex_unlock(&mutex_client_host_cache);
	}
}

/**
 * @brief Flushes the client host cache.
 * 
 * This function locks the mutex associated with the client host cache, clears the cache,
 * and then unlocks the mutex. It is used to remove all entries from the client host cache.
 * 
 * @note This function assumes that the mutex_client_host_cache has been initialized 
 * and is accessible within the MySQL Threads Handler.
 */
void MySQL_Threads_Handler::flush_client_host_cache() {
	pthread_mutex_lock(&mutex_client_host_cache);
	client_host_cache.clear();
	pthread_mutex_unlock(&mutex_client_host_cache);
}

MySQL_Threads_Handler::~MySQL_Threads_Handler() {
	if (variables.monitor_username) { free(variables.monitor_username); variables.monitor_username=NULL; }
	if (variables.monitor_password) { free(variables.monitor_password); variables.monitor_password=NULL; }
	if (variables.monitor_replication_lag_use_percona_heartbeat) {
		free(variables.monitor_replication_lag_use_percona_heartbeat);
		variables.monitor_replication_lag_use_percona_heartbeat=NULL;
	}
	if (variables.resolution_family) { free(variables.resolution_family); variables.resolution_family=NULL; }
	if (variables.default_schema) free(variables.default_schema);
	if (variables.interfaces) free(variables.interfaces);
	if (variables.server_version) free(variables.server_version);
#ifdef PROXYSQL31
	if (variables.server_version_by_interface) free(variables.server_version_by_interface);
#endif
	if (variables.keep_multiplexing_variables) free(variables.keep_multiplexing_variables);
	if (variables.default_authentication_plugin) free(variables.default_authentication_plugin);
#ifdef PROXYSQL31
	if (variables.caching_sha2_password_private_key_path) free(variables.caching_sha2_password_private_key_path);
	if (variables.caching_sha2_password_public_key_path) free(variables.caching_sha2_password_public_key_path);
#endif
	if (variables.passthrough_default_schema) free(variables.passthrough_default_schema);
	if (variables.passthrough_auth_username_pattern) free(variables.passthrough_auth_username_pattern);
	if (variables.proxy_protocol_networks) free(variables.proxy_protocol_networks);
	if (variables.firewall_whitelist_errormsg) free(variables.firewall_whitelist_errormsg);
	if (variables.init_connect) free(variables.init_connect);
	if (variables.ldap_user_variable) free(variables.ldap_user_variable);
	if (variables.add_ldap_user_comment) free(variables.add_ldap_user_comment);
	if (variables.default_session_track_gtids) free(variables.default_session_track_gtids);
	if (variables.eventslog_filename) free(variables.eventslog_filename);
	if (variables.auditlog_filename) free(variables.auditlog_filename);
	if (variables.ssl_p2s_ca) free(variables.ssl_p2s_ca);
	if (variables.ssl_p2s_capath) free(variables.ssl_p2s_capath);
	if (variables.ssl_p2s_cert) free(variables.ssl_p2s_cert);
	if (variables.ssl_p2s_key) free(variables.ssl_p2s_key);
	if (variables.ssl_p2s_cipher) free(variables.ssl_p2s_cipher);
	if (variables.ssl_p2s_crl) free(variables.ssl_p2s_crl);
	if (variables.ssl_p2s_crlpath) free(variables.ssl_p2s_crlpath);

  for (int i=0; i<SQL_NAME_LAST_LOW_WM; i++) {
		if (variables.default_variables[i]) {
			free(variables.default_variables[i]);
			variables.default_variables[i]=NULL;
		}
	}
	free(mysql_threads);
	mysql_threads=NULL;
#ifdef IDLE_THREADS
	if (mysql_idle_threads_enabled()) {
		free(mysql_threads_idles);
		mysql_threads_idles=NULL;
	}
#endif // IDLE_THREADS
	delete MLM;
	MLM=NULL;
}

MySQL_Thread::~MySQL_Thread() {
#ifdef PROXYSQL_EPOLL_ENGINE
	// Drop the epoll state before any session or listener is destroyed.
	epoll_engine_stop<MySQL_Thread>();
#endif // PROXYSQL_EPOLL_ENGINE
#ifdef PROXYSQL40
	// First sever every session-to-request association while the sessions and
	// token source are still alive. Only then close the independently-held
	// inbox duplicate so late provider publications are harmless drops.
	while (!aws_iam_waiters.empty()) {
		auto waiter = aws_iam_waiters.begin();
		MySQL_Session *session = waiter->second;
		if (session != nullptr) {
			session->cancel_aws_iam_wait();
		} else {
			aws_iam_waiters.erase(waiter);
		}
	}
	if (aws_iam_inbox) {
		aws_iam_inbox->close();
		aws_iam_inbox.reset();
	}
#endif // PROXYSQL40

	if (mysql_sessions) {
		while(mysql_sessions->len) {
			MySQL_Session *sess=(MySQL_Session *)mysql_sessions->remove_index_fast(0);
				if (sess->session_type == PROXYSQL_SESSION_ADMIN || sess->session_type == PROXYSQL_SESSION_STATS) {
					char _buf[1024];
					snprintf(_buf, sizeof(_buf), "%s:%d:%s()", __FILE__, __LINE__, __func__);
					if (GloMyLogger) { GloMyLogger->log_audit_entry(PROXYSQL_MYSQL_AUTH_CLOSE, sess, NULL, _buf); }
				}
				delete sess;
			}
		delete mysql_sessions;
		mysql_sessions=NULL;
		GloMyQPro->end_thread(); // only for real threads
	}

	if (mirror_queue_mysql_sessions) {
		while(mirror_queue_mysql_sessions->len) {
			MySQL_Session *sess=(MySQL_Session *)mirror_queue_mysql_sessions->remove_index_fast(0);
				delete sess;
			}
		delete mirror_queue_mysql_sessions;
		mirror_queue_mysql_sessions=NULL;
	}

	if (mirror_queue_mysql_sessions_cache) {
		while(mirror_queue_mysql_sessions_cache->len) {
			MySQL_Session *sess=(MySQL_Session *)mirror_queue_mysql_sessions_cache->remove_index_fast(0);
				delete sess;
			}
		delete mirror_queue_mysql_sessions_cache;
		mirror_queue_mysql_sessions_cache=NULL;
	}

#ifdef IDLE_THREADS
	if (mysql_idle_threads_enabled()) {
		if (idle_mysql_sessions) {
			while(idle_mysql_sessions->len) {
				MySQL_Session *sess=(MySQL_Session *)idle_mysql_sessions->remove_index_fast(0);
					delete sess;
				}
			delete idle_mysql_sessions;
		}

		if (resume_mysql_sessions) {
			while(resume_mysql_sessions->len) {
				MySQL_Session *sess=(MySQL_Session *)resume_mysql_sessions->remove_index_fast(0);
					delete sess;
				}
			delete resume_mysql_sessions;
		}

		if (myexchange.idle_mysql_sessions) {
			while(myexchange.idle_mysql_sessions->len) {
				MySQL_Session *sess=(MySQL_Session *)myexchange.idle_mysql_sessions->remove_index_fast(0);
					delete sess;
				}
			delete myexchange.idle_mysql_sessions;
		}

		if (myexchange.resume_mysql_sessions) {
			while(myexchange.resume_mysql_sessions->len) {
				MySQL_Session *sess=(MySQL_Session *)myexchange.resume_mysql_sessions->remove_index_fast(0);
					delete sess;
				}
			delete myexchange.resume_mysql_sessions;
		}
	}
#endif // IDLE_THREADS

	if (cached_connections) {
		return_local_connections();
		delete cached_connections;
	}

	unsigned int i;
	for (i=0;i<mypolls.len;i++) {
		if (
			mypolls.myds[i] && // fix bug #278 . This should be caused by not initialized datastreams used to ping the backend
			mypolls.myds[i]->myds_type==MYDS_LISTENER) {
			delete mypolls.myds[i];
		}
	}

	if (my_idle_conns)
		free(my_idle_conns);

	if (mysql_thread___resolution_family) { free(mysql_thread___resolution_family); mysql_thread___resolution_family=NULL; }
	if (mysql_thread___monitor_username) { free(mysql_thread___monitor_username); mysql_thread___monitor_username=NULL; }
	if (mysql_thread___monitor_password) { free(mysql_thread___monitor_password); mysql_thread___monitor_password=NULL; }
	if (mysql_thread___monitor_replication_lag_use_percona_heartbeat) {
		free(mysql_thread___monitor_replication_lag_use_percona_heartbeat);
		mysql_thread___monitor_replication_lag_use_percona_heartbeat=NULL;
	}
	if (mysql_thread___default_schema) { free(mysql_thread___default_schema); mysql_thread___default_schema=NULL; }
	if (mysql_thread___server_version) { free(mysql_thread___server_version); mysql_thread___server_version=NULL; }
	if (mysql_thread___keep_multiplexing_variables) { free(mysql_thread___keep_multiplexing_variables); mysql_thread___keep_multiplexing_variables=NULL; }
	if (mysql_thread___default_authentication_plugin) { free(mysql_thread___default_authentication_plugin); mysql_thread___default_authentication_plugin=NULL; }
	if (mysql_thread___passthrough_default_schema) { free(mysql_thread___passthrough_default_schema); mysql_thread___passthrough_default_schema=NULL; }
	if (mysql_thread___passthrough_auth_username_pattern) { free(mysql_thread___passthrough_auth_username_pattern); mysql_thread___passthrough_auth_username_pattern=NULL; }
	if (mysql_thread___proxy_protocol_networks) { free(mysql_thread___proxy_protocol_networks); mysql_thread___proxy_protocol_networks=NULL; }
	if (mysql_thread___firewall_whitelist_errormsg) { free(mysql_thread___firewall_whitelist_errormsg); mysql_thread___firewall_whitelist_errormsg=NULL; }
	if (mysql_thread___init_connect) { free(mysql_thread___init_connect); mysql_thread___init_connect=NULL; }
	if (mysql_thread___ldap_user_variable) { free(mysql_thread___ldap_user_variable); mysql_thread___ldap_user_variable=NULL; }
	if (mysql_thread___add_ldap_user_comment) { free(mysql_thread___add_ldap_user_comment); mysql_thread___add_ldap_user_comment=NULL; }
	if (mysql_thread___default_session_track_gtids) { free(mysql_thread___default_session_track_gtids); mysql_thread___default_session_track_gtids=NULL; }

	for (int i=0; i<SQL_NAME_LAST_LOW_WM; i++) {
		if (mysql_thread___default_variables[i]) {
			free(mysql_thread___default_variables[i]);
			mysql_thread___default_variables[i] = NULL;
		}
	}

	if (mysql_thread___eventslog_filename) { free(mysql_thread___eventslog_filename); mysql_thread___eventslog_filename=NULL; }
	if (mysql_thread___auditlog_filename) { free(mysql_thread___auditlog_filename); mysql_thread___auditlog_filename=NULL; }
	if (mysql_thread___ssl_p2s_ca) { free(mysql_thread___ssl_p2s_ca); mysql_thread___ssl_p2s_ca=NULL; }
	if (mysql_thread___ssl_p2s_capath) { free(mysql_thread___ssl_p2s_capath); mysql_thread___ssl_p2s_capath=NULL; }
	if (mysql_thread___ssl_p2s_cert) { free(mysql_thread___ssl_p2s_cert); mysql_thread___ssl_p2s_cert=NULL; }
	if (mysql_thread___ssl_p2s_key) { free(mysql_thread___ssl_p2s_key); mysql_thread___ssl_p2s_key=NULL; }
	if (mysql_thread___ssl_p2s_cipher) { free(mysql_thread___ssl_p2s_cipher); mysql_thread___ssl_p2s_cipher=NULL; }
	if (mysql_thread___ssl_p2s_crl) { free(mysql_thread___ssl_p2s_crl); mysql_thread___ssl_p2s_crl=NULL; }
	if (mysql_thread___ssl_p2s_crlpath) { free(mysql_thread___ssl_p2s_crlpath); mysql_thread___ssl_p2s_crlpath=NULL; }


	if (match_regexes) {
		Session_Regex *sr=NULL;
		sr=match_regexes[0];
		delete sr;
		sr=match_regexes[1];
		delete sr;
		sr=match_regexes[2];
		delete sr;
		sr = match_regexes[3];
		delete sr;
		free(match_regexes);
		match_regexes=NULL;
	}
	if (thr_SetParser != NULL) {
		delete thr_SetParser;
		thr_SetParser = NULL;
	}

}

bool MySQL_Thread::init() {
	int i;
	mysql_sessions = new PtrArray();
	mirror_queue_mysql_sessions = new PtrArray();
	mirror_queue_mysql_sessions_cache = new PtrArray();
	cached_connections = new PtrArray();
	assert(mysql_sessions);

#ifdef IDLE_THREADS
	if (mysql_idle_threads_enabled()) {
		idle_mysql_sessions = new PtrArray();
		resume_mysql_sessions = new PtrArray();

		myexchange.idle_mysql_sessions = new PtrArray();
		myexchange.resume_mysql_sessions = new PtrArray();
		pthread_mutex_init(&myexchange.mutex_idles,NULL);
		pthread_mutex_init(&myexchange.mutex_resumes,NULL);
		assert(idle_mysql_sessions);
		assert(resume_mysql_sessions);
	}
#endif // IDLE_THREADS

	pthread_mutex_init(&kq.m,NULL);

	shutdown=0;
	my_idle_conns=(MySQL_Connection **)malloc(sizeof(MySQL_Connection *)*SESSIONS_FOR_CONNECTIONS_HANDLER);
	memset(my_idle_conns,0,sizeof(MySQL_Connection *)*SESSIONS_FOR_CONNECTIONS_HANDLER);
	GloMyQPro->init_thread();
	refresh_variables();
	i=pipe(pipefd);
	assert(i==0);
	ioctl_FIONBIO(pipefd[0],1);
	ioctl_FIONBIO(pipefd[1],1);
	mypolls.add(POLLIN, pipefd[0], NULL, 0);
#ifdef PROXYSQL40
	aws_iam_inbox = std::make_shared<AwsIamWorkerInbox>(pipefd[1]);
#endif // PROXYSQL40

	thr_SetParser = new MySQL_Set_Stmt_Parser("");
	match_regexes=(Session_Regex **)malloc(sizeof(Session_Regex *)*4);
//	match_regexes[0]=new Session_Regex((char *)"^SET (|SESSION |@@|@@session.)SQL_LOG_BIN( *)(:|)=( *)");
	match_regexes[0] = NULL; // NOTE: historically we used match_regexes[0] for SET SQL_LOG_BIN . Not anymore
	
	std::stringstream ss;
	ss << "^SET (|SESSION |LOCAL |@@|@@session.|@@local.)`?(" << mysql_variables.variables_regexp << "SESSION_TRACK_GTIDS|TX_ISOLATION|TX_READ_ONLY|TRANSACTION_ISOLATION|TRANSACTION_READ_ONLY)`?( *)(:|)=( *)";
	match_regexes[1]=new Session_Regex((char *)ss.str().c_str());

	match_regexes[2]=new Session_Regex((char *)MYSQL_SET_TRANSACTION_DIGEST_REGEX);
	match_regexes[3]=new Session_Regex((char *)"^(set)(?: +)((charset)|(character +set))(?: )");

	return true;
}

#ifdef PROXYSQL40
uint64_t MySQL_Thread::register_aws_iam_waiter(MySQL_Session *session) {
	if (session == nullptr || !aws_iam_inbox || !aws_iam_inbox->available()) return 0;
	for (;;) {
		uint64_t opaque_id = next_aws_iam_waiter_id++;
		if (opaque_id == 0) continue;
		if (aws_iam_waiters.emplace(opaque_id, session).second) return opaque_id;
	}
}

void MySQL_Thread::cancel_aws_iam_waiter(uint64_t opaque_id) {
	if (opaque_id != 0) aws_iam_waiters.erase(opaque_id);
}

void MySQL_Thread::drain_aws_iam_completions() {
	if (!aws_iam_inbox || !aws_iam_inbox->has_pending()) return;
	auto completions = aws_iam_inbox->drain();
	for (auto& completion : completions) {
		auto waiter = aws_iam_waiters.find(completion.opaque_id);
		if (waiter == aws_iam_waiters.end()) continue;
		MySQL_Session *session = waiter->second;
		aws_iam_waiters.erase(waiter);
		if (session != nullptr) {
			session->accept_aws_iam_completion(
				completion.opaque_id, std::move(completion.result));
			EPOLL_MARK_READY(this, session, false);
		}
	}
}
#endif // PROXYSQL40

struct pollfd * MySQL_Thread::get_pollfd(unsigned int i) {
	return &mypolls.fds[i];
}

void MySQL_Thread::poll_listener_add(int sock) {
	MySQL_Data_Stream *listener_DS = new MySQL_Data_Stream();
	listener_DS->myds_type=MYDS_LISTENER;
	listener_DS->fd=sock;

	proxy_debug(PROXY_DEBUG_NET,1,"Created listener %p for socket %d\n", listener_DS, sock);

	/**
	 * @brief Register listener socket with ProxySQL_Poll for incoming connections
	 *
	 * This usage pattern registers a listener socket file descriptor with the ProxySQL_Poll instance
	 * to monitor for incoming client connections. The listener data stream handles the accept()
	 * operation when connection events are detected.
	 *
	 * Usage pattern: mypolls.add(POLLIN, sock, listener_DS, monotonic_time())
	 * - POLLIN: Monitor for read events (new connections ready to accept)
	 * - sock: Listener socket file descriptor
	 * - listener_DS: Data stream associated with the listener (accepts connections)
	 * - monotonic_time(): Current timestamp for tracking socket registration time
	 *
	 * Called during: Listener setup and initialization
	 * Purpose: Enables the thread to accept incoming MySQL client connections
	 */
	mypolls.add(POLLIN, sock, listener_DS, monotonic_time());
}

void MySQL_Thread::poll_listener_del(int sock) {
	/**
	 * @brief Remove listener socket from the poll set using efficient index lookup
	 *
	 * This usage pattern demonstrates the complete removal workflow for listener sockets:
	 * 1. Find the index of the socket in the poll set using find_index()
	 * 2. Remove the socket using remove_index_fast() with the found index
	 *
	 * Usage pattern:
	 * int i = mypollolls.find_index(sock);           // Find index by file descriptor
	 * if (i>=0) {
	 *     mypolls.remove_index_fast(i);          // Remove by index (O(1) operation)
	 * }
	 *
	 * find_index(sock): Returns index of socket or -1 if not found
	 * remove_index_fast(i): Removes the entry at index i efficiently
	 *
	 * Called during: Listener shutdown and cleanup
	 * Purpose: Properly removes listener sockets from polling to prevent memory leaks
	 */
	int i=mypolls.find_index(sock);
	if (i>=0) {
		MySQL_Data_Stream *myds=mypolls.myds[i];
		mypolls.remove_index_fast(i);
#ifdef SO_REUSEPORT
		if (GloVars.global.reuseport)
#else
		myds->fd=-1;	// this to prevent that delete myds will shutdown the fd;
#endif
		delete myds;
	}
}

#ifdef PROXYSQL31
void MySQL_Thread::drop_from_poll(MySQL_Data_Stream *ds) {
	if (!ds) return;
#ifdef PROXYSQL_EPOLL_ENGINE
	if (ds->sess) EPOLL_TOUCH(this, ds->sess);
#endif // PROXYSQL_EPOLL_ENGINE
	const int idx = ds->poll_fds_idx;
	if (idx >= 0 && static_cast<unsigned>(idx) < mypolls.len && mypolls.myds[idx] == ds) {
		mypolls.remove_index_fast(idx);
	} else if (idx >= 0 || ds->mypolls == &mypolls) {
		// Preserve defensive cleanup for inconsistent registration metadata.
		// Normal admission/rearm/teardown uses the maintained index above.
		for (unsigned i = 0; i < mypolls.len;) {
			if (mypolls.myds[i] == ds) mypolls.remove_index_fast(i);
			else ++i;
		}
	}
	ds->poll_fds_idx = -1;
	ds->mypolls = NULL;
}

void MySQL_Thread::queue_session_continuation(MySQL_Session *sess) {
    queue_session_work(session_continuations, sess);
}
void MySQL_Thread::cancel_session_continuation(MySQL_Session *sess) {
    cancel_session_work(session_continuations, sess);
}
void MySQL_Thread::close_scheduled_session(unsigned index) {
    auto *sess = static_cast<MySQL_Session*>(mysql_sessions->index(index));
    char location[1024];
    if (sess->client_myds && sess->killed)
        proxy_warning("Closing killed client connection %s:%d\n", sess->client_myds->addr.addr, sess->client_myds->addr.port);
    snprintf(location, sizeof(location), "%s:%d:%s()", __FILE__, __LINE__, __func__);
    GloMyLogger->log_audit_entry(PROXYSQL_MYSQL_AUTH_CLOSE, sess, NULL, location);
    unregister_session(index);
    delete sess;
}

void MySQL_Thread::enter_waiter(MySQL_Session *sess, unsigned hid) {
	EPOLL_TOUCH(this, sess);
	waiter_lists.admit(sess);
	if (sess->waiter_node.session) return;
	sess->waiter_node.session = sess;
	sess->waiter_node.hid = hid;
	if (sess->client_myds && sess->client_myds->fd >= 0) {
		const int idx = sess->client_myds->poll_fds_idx;
		if (idx < 0) mypolls.add(waiter_client_poll_events(), sess->client_myds->fd, sess->client_myds, curtime);
		else mypolls.fds[idx].events = waiter_client_poll_events();
	}
	if (sess->mybe) drop_from_poll(sess->mybe->server_myds);
	waiter_lists.push_back(sess->waiter_node, &sess->hostgroup_pool_wait);
}

void MySQL_Thread::leave_waiter(MySQL_Session *sess, bool restore_client) {
	if (!sess->waiter_node.session) return;
	EPOLL_TOUCH(this, sess);
	waiter_lists.unlink(sess->waiter_node, curtime);
	sess->waiter_node = PgSQL_Waiter_Node{};
	if (restore_client && sess->client_myds && sess->client_myds->fd >= 0) {
		const int idx = sess->client_myds->poll_fds_idx;
		if (idx < 0) mypolls.add(POLLIN | POLLOUT, sess->client_myds->fd, sess->client_myds, curtime);
		else mypolls.fds[idx].events = POLLIN | POLLOUT;
	}
}

#endif // PROXYSQL31
void MySQL_Thread::unregister_session(int idx) {
	if (mysql_sessions==NULL) return;
#ifdef PROXYSQL31
	MySQL_Session *sess=(MySQL_Session *)mysql_sessions->index(idx);
    cancel_session_continuation(sess);
	leave_waiter(sess, false);
	drop_from_poll(sess->client_myds);
	if (sess->mybe) drop_from_poll(sess->mybe->server_myds);
	proxy_debug(PROXY_DEBUG_NET,1,"Thread=%p, Session=%p -- Unregistered session\n", this, sess);
#else
	proxy_debug(PROXY_DEBUG_NET,1,"Thread=%p, Session=%p -- Unregistered session\n", this, mysql_sessions->index(idx));
#endif // PROXYSQL31
#ifdef PROXYSQL_EPOLL_ENGINE
	// Last, after the calls above that touch the session: unlink it from every list.
	if (epoll_state) epoll_on_unregister<MySQL_Thread, MySQL_Session>(idx);
#endif // PROXYSQL_EPOLL_ENGINE
	mysql_sessions->remove_index_fast(idx);
}


// this function was inline in MySQL_Thread::run()
/**
 * @brief Retrieves multiple idle connections and processes them.
 * 
 * This method retrieves multiple idle connections from the MySQL Hostgroup Manager (MyHGM) and processes them.
 * It updates the number of idle connections (num_idles) based on the retrieved connections. For each idle connection,
 * it creates a new MySQL session, attaches the connection to the appropriate backend, assigns a file descriptor,
 * sets necessary parameters, registers the session with the connection handler, and initiates handling.
 * 
 * @param num_idles Reference to an integer to store the number of idle connections retrieved.
 * 
 * @note This method assumes that MyHGM, my_idle_conns, SESSIONS_FOR_CONNECTIONS_HANDLER, curtime, and relevant MySQL thread variables have been properly initialized and are accessible.
 */
void MySQL_Thread::run___get_multiple_idle_connections(int& num_idles) {
	int i;
	num_idles=MyHGM->get_multiple_idle_connections(-1, curtime-mysql_thread___ping_interval_server_msec*1000, my_idle_conns, SESSIONS_FOR_CONNECTIONS_HANDLER);
	for (i=0; i<num_idles; i++) {
		MySQL_Data_Stream *myds;
		MySQL_Connection *mc=my_idle_conns[i];
		MySQL_Session *sess=new MySQL_Session();
		sess->mybe=sess->find_or_create_backend(mc->parent->myhgc->hid);

		myds=sess->mybe->server_myds;
		myds->attach_connection(mc);
		myds->assign_fd_from_mysql_conn();
		myds->myds_type=MYDS_BACKEND;

		sess->to_process=1;
		myds->wait_until=curtime+mysql_thread___ping_timeout_server*1000;	// max_timeout
		mc->last_time_used=curtime;
		myds->myprot.init(&myds, myds->myconn->userinfo, NULL);
		sess->status=PINGING_SERVER;
		myds->DSS=STATE_MARIADB_PING;
		register_session_connection_handler(sess,true);
		int rc=sess->handler();
		if (rc==-1) {
			unsigned int sess_idx=mysql_sessions->len-1;
			unregister_session(sess_idx);
			delete sess;
		}
	}
	processing_idles=true;
	last_processing_idles=curtime;
}

// this function was inline in MySQL_Thread::run()
/**
 * @brief Cleans up the mirror queue by removing excess sessions.
 * 
 * This function checks if the length of the mirror queue exceeds the maximum concurrency limit.
 * If it does, it iteratively removes sessions from the mirror queue until its length matches 
 * the maximum concurrency limit or falls below it. For each removed session, it updates 
 * the mirror sessions current count and increments the mirror concurrency gauge accordingly.
 */
void MySQL_Thread::run___cleanup_mirror_queue() {
	unsigned int l = (unsigned int)mysql_thread___mirror_max_concurrency;
	if (mirror_queue_mysql_sessions_cache->len > l) {
		while (mirror_queue_mysql_sessions_cache->len > mirror_queue_mysql_sessions->len && mirror_queue_mysql_sessions_cache->len > l) {
			MySQL_Session *newsess=(MySQL_Session *)mirror_queue_mysql_sessions_cache->remove_index_fast(0);
			__sync_add_and_fetch(&GloMTH->status_variables.mirror_sessions_current,1);
			GloMTH->status_variables.p_gauge_array[p_th_gauge::mirror_concurrency]->Increment();
			delete newsess;
		}
	}
}


#ifdef IDLE_THREADS
/**
 * @brief Handles session assignment and retrieval between worker and idle threads.
 * 
 * This block of code checks if the global configuration allows idle threads and if the current thread
 * is not an idle maintenance thread. If both conditions are met, it randomly selects an idle worker thread
 * and assigns sessions to it. Then, it retrieves sessions from the idle thread.
 * 
 * @note This functionality is part of the management of worker and idle threads in the MySQL thread pool.
 * It facilitates the distribution of sessions between active worker threads and idle threads to optimize resource utilization.
 * 
 * @param idle_maintenance_thread Flag indicating whether the current thread is an idle maintenance thread.
 * @param GloVars Global configuration variables for the MySQL thread.
 * @param GloMTH Global MySQL thread handlers object.
 */
void MySQL_Thread::run_MoveSessionsBetweenThreads() {
	if (mysql_idle_threads_enabled()) {
		int r=rand_fast()%(GloMTH->num_threads);
		MySQL_Thread *thr=GloMTH->mysql_threads_idles[r].worker;
		worker_thread_assigns_sessions_to_idle_thread(thr);
		worker_thread_gets_sessions_from_idle_thread();
	}
}

void MySQL_Thread::run_Handle_epoll_wait(int rc) {
	if (rc) {
		int i;
		for (i=0; i<rc; i++) {
			if (events[i].data.u32) {
				idle_thread_prepares_session_to_send_to_worker_thread(i);
			}
		}
		// FIXME: this loop seems suboptimal, it can be combined with the previous one
		for (i=0; i<rc; i++) {
			if (events[i].events == EPOLLIN && events[i].data.u32==0) {
				unsigned char c;
				int fd=pipefd[0];
				if (read(fd, &c, 1)<=0) {
				} else {
					//i=rc;
					maintenance_loop=true;
				}
			}
		}
	}
	if (mysql_sessions->len && maintenance_loop) {
		if (curtime == last_maintenance_time) {
			idle_thread_to_kill_idle_sessions();
		}
	}
}
#endif // IDLE_THREADS


void MySQL_Thread::run_BootstrapListener() {
	unsigned int n;
	while ( // spin here if ...
		(n=__sync_add_and_fetch(&mypolls.pending_listener_add,0)) // there is a new listener to add
		||
		(GloMTH->bootstrapping_listeners == true) // MySQL_Thread_Handlers has more listeners to configure
	) {
		if (n) {
			poll_listener_add(n);
			assert(__sync_bool_compare_and_swap(&mypolls.pending_listener_add,n,0));
		}
		// The delay for the active-wait is a fraction of 'poll_timeout'. Since other
		// threads may be waiting on poll for further operations, checks are meaningless
		// until that timeout expires (other workers make progress).
		usleep(std::min(std::max(mysql_thread___poll_timeout/20, 10000), 40000) + (rand_fast() % 2000));
	}
}

int MySQL_Thread::run_ComputePollTimeout() {
	proxy_debug(PROXY_DEBUG_NET, 7, "poll_timeout=%u\n", mypolls.poll_timeout);
	if (mysql_thread___wait_timeout==0) {
		// we should be going into PAUSE mode
		if (mypolls.poll_timeout==0 || mypolls.poll_timeout > 100000) {
			mypolls.poll_timeout=100000;
		}
	}
	proxy_debug(PROXY_DEBUG_NET, 7, "poll_timeout=%u\n", mypolls.poll_timeout);


	pre_poll_time=curtime;
	int ttw = ( mypolls.poll_timeout ? ( mypolls.poll_timeout/1000 < (unsigned int) mysql_thread___poll_timeout ? mypolls.poll_timeout/1000 : mysql_thread___poll_timeout ) : mysql_thread___poll_timeout );
#ifdef PROXYSQL31
    if (tune_queued_work_poll_timeout(session_continuations, curtime, ttw)) return 0;
	if (!waiter_lists.empty()) {
		// Waiters cannot republish their backend timeout on a client-only
		// wake. Preserve the configured retry interval and input read rearm.
		const auto elapsed = curtime >= last_b_rearm_us ? curtime - last_b_rearm_us : 0;
		const int rearm_ms = elapsed < 50000 ? (50000 - elapsed + 999) / 1000 : 50;
		ttw = std::min(ttw, std::min(std::max(1, mysql_thread___poll_timeout_on_failure), rearm_ms));
	}
#endif // PROXYSQL31
	return ttw;
}


void MySQL_Thread::run_StopListener() {
	unsigned int n;
	while ((n=__sync_add_and_fetch(&mypolls.pending_listener_del,0))) {	// spin here
		if (static_cast<int>(n) == -1) {
			for (unsigned int i = 0; i < mypolls.len; i++) {
				if (mypolls.myds[i] && mypolls.myds[i]->myds_type == MYDS_LISTENER) {
					poll_listener_del(mypolls.myds[i]->fd);
				}
			}
		} else {
			poll_listener_del(n);
		}
		assert(__sync_bool_compare_and_swap(&mypolls.pending_listener_del,n,0));
	}
}

// main loop
/**
 * @brief Main loop for the MySQL thread.
 * 
 * This method represents the main loop executed by the MySQL thread. It performs various tasks including handling idle connections,
 * processing sessions, performing maintenance, and updating variables. The loop continues executing until shutdown is initiated.
 * 
 * @note This method assumes that relevant variables, mutexes, and objects have been properly initialized.
 */
void MySQL_Thread::run() {
	int rc;

#ifdef IDLE_THREADS
	bool idle_maintenance_thread=epoll_thread;
	if (idle_maintenance_thread) {
		// we check if it is the first time we are called
		if (efd==-1) {
			efd = EPOLL_CREATE;
			int fd=pipefd[0];
			struct epoll_event event;
			memset(&event,0,sizeof(event)); // let's make valgrind happy
			event.events = EPOLLIN;
			event.data.u32=0; // special value to point to the pipe
			epoll_ctl(efd, EPOLL_CTL_ADD, fd, &event);
		}
	}
#endif // IDLE_THREADS

	curtime=monotonic_time();
	atomic_curtime=curtime;

	pthread_mutex_lock(&thread_mutex);
	while (shutdown==0) {

#ifdef IDLE_THREADS
	if (idle_maintenance_thread) {
		goto __run_skip_1;
	}
#endif // IDLE_THREADS

	int num_idles;
	if (processing_idles==true &&	(last_processing_idles < curtime-mysql_thread___ping_timeout_server*1000)) {
		processing_idles=false;
	}
	if (processing_idles==false &&  (last_processing_idles < curtime-mysql_thread___ping_interval_server_msec*1000) ) {
		run___get_multiple_idle_connections(num_idles);
	}

#ifdef IDLE_THREADS
__run_skip_1:

		if (idle_maintenance_thread) {
			idle_thread_gets_sessions_from_worker_thread();
		} else {
#endif // IDLE_THREADS

			handle_mirror_queue_mysql_sessions();

			ProcessAllMyDS_BeforePoll<MySQL_Thread>();

#ifdef IDLE_THREADS
			run_MoveSessionsBetweenThreads();
		}
#endif // IDLE_THREADS

		pthread_mutex_unlock(&thread_mutex);
		run_BootstrapListener();

		// flush mysql log file
		GloMyLogger->flush();

		int ttw = run_ComputePollTimeout();

#ifdef IDLE_THREADS
		if (mysql_idle_threads_enabled() && idle_maintenance_thread) {
			memset(events,0,sizeof(struct epoll_event)*MY_EPOLL_THREAD_MAXEVENTS); // let's make valgrind happy. It also seems that needs to be zeroed anyway
			// we call epoll()
			rc = epoll_wait (efd, events, MY_EPOLL_THREAD_MAXEVENTS, mysql_thread___poll_timeout);
		} else {
#endif // IDLE_THREADS
		//this is the only portion of code not protected by a global mutex
		proxy_debug(PROXY_DEBUG_NET,5,"Calling poll with timeout %d\n", ttw );
		// poll is called with a timeout of mypolls.poll_timeout if set , or mysql_thread___poll_timeout
		/**
	 * @brief Execute main poll() loop to monitor all registered FDs
	 *
	 * This usage pattern demonstrates the core polling mechanism that drives ProxySQL's event loop.
	 * The poll() system call blocks until one of the registered file descriptors becomes ready
	 * or the timeout expires.
	 *
	 * Usage pattern: rc = poll(mypolls.fds, mypolls.len, ttw)
	 * - mypollolls.fds: Array of pollfd structures containing file descriptors and events
	 * - mypolls.len: Number of file descriptors to monitor
	 * - ttw: Timeout in milliseconds (mydynamic poll timeout)
	 *
	 * Return codes:
	 * - > 0: Number of file descriptors with events
	 * - 0: Timeout occurred
	 * - -1: Error (errno set)
	 *
	 * Called during: Main event loop iteration
	 * Purpose: Enables efficient I/O multiplexing across all connections
	 */
#ifdef PROXYSQL31
		const bool b_rearm = (curtime >= last_b_rearm_us + 50000);
		if (b_rearm) {
			last_b_rearm_us = curtime;
			waiter_lists.for_each_hid([&](unsigned, PgSQL_Waiter_Node *head, size_t waiter_count) {
				// Periodically allow input reads for every waiter. Between
				// these windows only terminal events should wake the worker.
				for (auto *n = head; n; n = n->next) {
					auto *sess = static_cast<MySQL_Session*>(n->session);
					if (sess->client_myds && sess->client_myds->fd >= 0) {
						const int idx = sess->client_myds->poll_fds_idx;
						const short events = POLLIN | waiter_client_poll_events();
						if (idx < 0) mypolls.add(events, sess->client_myds->fd, sess->client_myds, curtime);
						else mypolls.fds[idx].events = events;
					}
				}
				(void)waiter_count;
			});
		}
#endif // PROXYSQL31
		rc=poll(mypolls.fds,mypolls.len, ttw);
		proxy_debug(PROXY_DEBUG_NET,5,"%s\n", "Returning poll");
#ifdef IDLE_THREADS
		}
#endif // IDLE_THREADS

		if (unlikely(maintenance_loop == true)) {
			if (unlikely(__sync_add_and_fetch(&mypolls.pending_listener_del,0))) {
				run_StopListener();
			}
		}

		pthread_mutex_lock(&thread_mutex);
		if (shutdown == 1) { return; }
		mypolls.poll_timeout=0; // always reset this to 0 . If a session needs a specific timeout, it will set this one

		curtime=monotonic_time();
		atomic_curtime=curtime;

		poll_timeout_bool=false;
		if (
#ifdef IDLE_THREADS
			idle_maintenance_thread==false &&
#endif // IDLE_THREADS
			(curtime >= (pre_poll_time + ttw))) {
				poll_timeout_bool=true;
			}
		unsigned long long maintenance_interval = 1000000; // hardcoded value for now
#ifdef IDLE_THREADS
		if (idle_maintenance_thread) {
			maintenance_interval=maintenance_interval*2;
		}
#endif // IDLE_THREADS
		if (curtime > last_maintenance_time + maintenance_interval) {
			last_maintenance_time=curtime;
			maintenance_loop=true;
			servers_table_version_previous = servers_table_version_current;
			servers_table_version_current = MyHGM->get_servers_table_version();
			// during a maintenance loop (every 1 second) we read has_gtid_port from MyHGM
			retrieve_gtids_required = MyHGM->has_gtid_port;
		} else {
			maintenance_loop=false;
		}
		// Sessions read init_connect (and aws_iam_region) from this thread's
		// copy; refresh it if LOAD MYSQL SERVERS TO RUNTIME changed them.
		refresh_hostgroup_strings(MyHGM);

		handle_kill_queues();

		// update polls statistics
		mypolls.loops++;
		mypolls.loop_counters->incr(curtime/1000000);

		if (maintenance_loop == true
#ifdef IDLE_THREADS
		// in case of idle thread
		// do not run any mirror cleanup and do not
		// update query processor stats
		&& idle_maintenance_thread == false
#endif // IDLE_THREADS
		) {
			// house keeping
			run___cleanup_mirror_queue();
			GloMyQPro->update_query_processor_stats();
		}

			if (rc == -1 && errno == EINTR)
				// poll() timeout, try again
				continue;
			if (rc == -1) {
			// LCOV_EXCL_START
				// error , exit
				perror("poll()");
				exit(EXIT_FAILURE);
			// LCOV_EXCL_STOP
			}

		if (__sync_add_and_fetch(&__global_MySQL_Thread_Variables_version,0) > __thread_MySQL_Thread_Variables_version) {
			refresh_variables();
		}

		run_SetAllSession_ToProcess0<MySQL_Thread,MySQL_Session>();

#ifdef IDLE_THREADS
		// here we handle epoll_wait()
		if (mysql_idle_threads_enabled() && idle_maintenance_thread) {
			run_Handle_epoll_wait(rc);
			unsigned int w=rand_fast()%(GloMTH->num_threads);
			MySQL_Thread *thr=GloMTH->mysql_threads[w].worker;
			if (resume_mysql_sessions->len) {
#ifdef PROXYSQL31
				// Compare a random worker and its neighbor, assigning the whole
				// batch to the lighter one. Include pending resumptions so later
				// handoffs account for work already promised to that worker.
				// The atomic hint can lag active-session changes until the next
				// worker loop; it never reads another thread's PtrArray directly.
				unsigned int nthr = GloMTH->num_threads;
				if (nthr > 1) {
					unsigned int w2 = (w + 1) % nthr;
					MySQL_Thread *thr2 = GloMTH->mysql_threads[w2].worker;
					unsigned int load1 = thr->worker_load.load(std::memory_order_relaxed);
					unsigned int load2 = thr2->worker_load.load(std::memory_order_relaxed);
					idle_thread_assigns_sessions_to_worker_thread((load2 < load1) ? thr2 : thr);
				} else {
					idle_thread_assigns_sessions_to_worker_thread(thr);
				}
#else
				idle_thread_assigns_sessions_to_worker_thread(thr);
#endif // PROXYSQL31
			} else {
				idle_thread_check_if_worker_thread_has_unprocess_resumed_sessions_and_signal_it(thr);
			}
		} else {
#endif // IDLE_THREADS
			ProcessAllMyDS_AfterPoll<MySQL_Thread>();
#ifdef PROXYSQL31
			if (last_b_rearm_us == pre_poll_time) {
				waiter_lists.for_each_hid([&](unsigned, PgSQL_Waiter_Node *head, size_t waiter_count) {
					// End the read window without losing the disconnect watch.
					for (auto *n = head; n; n = n->next) {
						auto *sess = static_cast<MySQL_Session*>(n->session);
						if (sess->client_myds && sess->client_myds->poll_fds_idx >= 0)
							mypolls.fds[sess->client_myds->poll_fds_idx].events = waiter_client_poll_events();
					}
					(void)waiter_count;
				});
			}
#endif // PROXYSQL31
#ifdef PROXYSQL40
			// IAM providers only enqueue opaque completions. Resolve them to
			// live sessions here, on the owning worker, before session dispatch.
			drain_aws_iam_completions();
#endif // PROXYSQL40
			// iterate through all sessions and process the session logic
			process_all_sessions();
			return_local_connections();
#ifdef IDLE_THREADS
		}
#endif // IDLE_THREADS

#ifdef DEBUG
		// This block is only used for Watchdog unit tests:
		// Specifically for PROXYSQLTEST cases 55 0 and 55 1.
		while (watchdog_test__simulated_delay_ms > 0) {
			std::this_thread::sleep_for(std::chrono::milliseconds(100));
		}
#endif
#ifdef PROXYSQL_EPOLL_ENGINE
		// Readiness mode by client count (DESIGN.md §4.0): on a switch to epoll mode,
		// return to run_worker() with thread_mutex held.
		if (maintenance_loop && epoll_mode_update<MySQL_Thread>()) return;
#endif // PROXYSQL_EPOLL_ENGINE
	}
}
// end of ::run()

#ifdef PROXYSQL_EPOLL_ENGINE
void MySQL_Thread::run_worker() {
	pthread_mutex_lock(&thread_mutex);
	curtime=monotonic_time();
	epoll_mode_update<MySQL_Thread>(); // threshold 0: epoll mode from the start
	pthread_mutex_unlock(&thread_mutex);
	for (;;) {
		if (epoll_state) {
			run_epoll();
		} else {
			run();
		}
		// Both loops return with thread_mutex held, as run() always did on shutdown.
		if (shutdown) return;
		pthread_mutex_unlock(&thread_mutex);
	}
}

void MySQL_Thread::run_epoll() {
	int rc;
	curtime=monotonic_time();
	atomic_curtime=curtime;

	pthread_mutex_lock(&thread_mutex);
	while (shutdown==0) {
		// (1) as run(): idle backend pings and queued mirror sessions
		int num_idles;
		if (processing_idles==true &&	(last_processing_idles < curtime-mysql_thread___ping_timeout_server*1000)) {
			processing_idles=false;
		}
		if (processing_idles==false &&  (last_processing_idles < curtime-mysql_thread___ping_interval_server_msec*1000) ) {
			run___get_multiple_idle_connections(num_idles);
		}
		handle_mirror_queue_mysql_sessions();

		// (2) TOUCHED pass, in place of ProcessAllMyDS_BeforePoll()
		epoll_touched_pass<MySQL_Thread, MySQL_Session>();
		epoll_stats.active_sessions.store(epoll_state->active.size(), std::memory_order_relaxed);
		epoll_stats.registered_fds.store(epoll_set->size(), std::memory_order_relaxed);
#ifdef DEBUG
		if (maintenance_loop || (epoll_state->counters.iterations & 1023) == 0) {
			epoll_verify<MySQL_Thread, MySQL_Session>("before wait");
		}
#endif // DEBUG
		if (unlikely(epoll_set->attach_failed)) {
			// An fd is not watched: leave epoll mode before waiting.
			proxy_warning("epoll engine: epoll_ctl(ADD) failed for fd %d: %s (errno %d); worker returns to poll mode\n",
				epoll_set->attach_fd, strerror(epoll_set->attach_errno), epoll_set->attach_errno);
			if (epoll_mode_update<MySQL_Thread>()) return;
		}
		const int epoll_ttw = epoll_compute_ttw<MySQL_Thread, MySQL_Session>(INT_MAX, last_maintenance_time);

		pthread_mutex_unlock(&thread_mutex);
		run_BootstrapListener();

		// flush mysql log file
		GloMyLogger->flush();

		int ttw = run_ComputePollTimeout();
		// The v3.1 waiter read window (DESIGN.md §8)
		const bool b_rearm = (curtime >= last_b_rearm_us + 50000);
		if (b_rearm) {
			last_b_rearm_us = curtime;
			epoll_waiter_window<MySQL_Thread, MySQL_Session>(true);
		}
		if (epoll_ttw < ttw) ttw = epoll_ttw;
		proxy_debug(PROXY_DEBUG_NET,5,"Calling epoll_wait with timeout %d\n", ttw );
		rc = mypolls.epoll_wait_ready(ttw);
		proxy_debug(PROXY_DEBUG_NET,5,"%s\n", "Returning epoll_wait");

		if (unlikely(maintenance_loop == true)) {
			if (unlikely(__sync_add_and_fetch(&mypolls.pending_listener_del,0))) {
				run_StopListener();
			}
		}

		pthread_mutex_lock(&thread_mutex);
		if (shutdown == 1) { return; }
		mypolls.poll_timeout=0;

		curtime=monotonic_time();
		atomic_curtime=curtime;

		poll_timeout_bool = (curtime >= (pre_poll_time + ttw));
		unsigned long long maintenance_interval = 1000000; // as run()
		if (curtime > last_maintenance_time + maintenance_interval) {
			last_maintenance_time=curtime;
			maintenance_loop=true;
			servers_table_version_previous = servers_table_version_current;
			servers_table_version_current = MyHGM->get_servers_table_version();
			retrieve_gtids_required = MyHGM->has_gtid_port;
		} else {
			maintenance_loop=false;
		}
		refresh_hostgroup_strings(MyHGM);

		handle_kill_queues();

		mypolls.loops++;
		mypolls.loop_counters->incr(curtime/1000000);

		if (maintenance_loop == true) {
			run___cleanup_mirror_queue();
			GloMyQPro->update_query_processor_stats();
		}

		if (rc == -1 && errno == EINTR)
			continue;
		if (rc == -1) {
			// LCOV_EXCL_START
			perror("epoll_wait()");
			exit(EXIT_FAILURE);
			// LCOV_EXCL_STOP
		}

		if (__sync_add_and_fetch(&__global_MySQL_Thread_Variables_version,0) > __thread_MySQL_Thread_Variables_version) {
			refresh_variables();
			epoll_touch_all<MySQL_Thread, MySQL_Session>(); // timeouts may have changed
		}

		// (3) dispatch: ProcessAllMyDS_AfterPoll() for the reported entries only. Only
		// woken sessions get to_process, so run_SetAllSession_ToProcess0() is not needed.
		for (size_t k = 0; k < epoll_set->ready.size(); k++) {
			const int idx = mypolls.epoll_ready_index(k);
			if (idx < 0) continue; // removed since the wait
			const unsigned int n = (unsigned int)idx;
			mypolls.fds[n].revents = epoll_set->ready[k].revents;
			MySQL_Data_Stream *myds = mypolls.myds[n];
			if (myds == NULL) {
				if (mypolls.fds[n].fd == pipefd[0]) {
					read_one_byte_from_pipe<MySQL_Thread>(n);
				}
				mypolls.fds[n].revents = 0;
				continue;
			}
			if (myds->myds_type == MYDS_LISTENER) {
				listener_handle_new_connection(myds, n);
				mypolls.fds[n].revents = 0;
				continue;
			}
			MySQL_Session *sess = myds->sess;
			process_data_on_data_stream(myds, n);
			if (sess) {
				epoll_state->mark_ready(sess->epoll);
			}
		}
		if (last_b_rearm_us == pre_poll_time) {
			epoll_waiter_window<MySQL_Thread, MySQL_Session>(false);
		}
		// IAM providers only enqueue opaque completions; their sessions are marked READY.
		drain_aws_iam_completions();

		// (4) deadlines, (5) maintenance over the ACTIVE sessions only
		epoll_timers<MySQL_Thread, MySQL_Session>();
		if (maintenance_loop) {
			unsigned int total_active_transactions_ = 0;
			epoll_sweep<MySQL_Thread, MySQL_Session>(total_active_transactions_);
			unsigned int total_active_transactions_tmp;
			total_active_transactions_tmp=__sync_add_and_fetch(&status_variables.active_transactions,0);
			__sync_bool_compare_and_swap(&status_variables.active_transactions,total_active_transactions_tmp,total_active_transactions_);
		}

		// (6) READY pass: process_all_sessions() for the READY sessions only
		{
			unsigned int n;
			bool sess_sort=mysql_thread___sessions_sort;
			const bool partition_wanted = update_partition_gate();
			epoll_ready_begin<MySQL_Thread, MySQL_Session>(sess_sort && partition_wanted);
			Worker_Scheduler<MySQL_Thread, MySQL_Session, MySQL_Connection, MySQL_HostGroups_Manager> scheduler(*this, *MyHGM);
			bool no_backend_loop_needed = false;
			while (Epoll_Session_State *e = epoll_ready_next()) {
				MySQL_Session *sess = static_cast<MySQL_Session*>(e->self);
				n = e->thread_sess_idx;
				epoll_probe_begin<MySQL_Session>(sess);
		// BEGIN EPOLL-DUP mysql_process_all_sessions_body copy sha=9caf5ad37d70
		if (sess->mirror==true) { // this is a mirror session
			if (sess->status==WAITING_CLIENT_DATA) { // the mirror session has completed
				ProcessAllSessions_CompletedMirrorSession(n, sess);
				continue;
			}
		}
		if (sess->status == CONNECTING_CLIENT) {
			unsigned long long sess_time = sess->IdleTime();
			if (sess_time/1000 > (unsigned long long)mysql_thread___connect_timeout_client) {
				proxy_warning("Closing not established client connection %s:%d after %llums\n",sess->client_myds->addr.addr,sess->client_myds->addr.port, sess_time/1000);
				sess->healthy = 0;
				if (mysql_thread___client_host_cache_size) {
					GloMTH->update_client_host_cache(sess->client_myds->client_addr, true);
				}
			}
		}
		// (the maintenance block runs in epoll_sweep() / epoll_timers())
		if (unlikely(sess->healthy==0)) {
			ProcessAllSessions_Healthy0(sess, n);
		} else if (sess->waiter_node.session && sess->killed) {
			// Cleanup must not depend on reaching this node in the checkout scan:
			// an earlier vanilla miss can stop that scan for the hostgroup.
			char location[1024];
			snprintf(location, sizeof(location), "%s:%d:%s()", __FILE__, __LINE__, __func__);
			GloMyLogger->log_audit_entry(PROXYSQL_MYSQL_AUTH_CLOSE, sess, NULL, location);
			unregister_session(n);
			--n;
			delete sess;
		} else if (sess->waiter_node.session) {
			continue;
		} else {
			if (sess->to_process==1) {
				if (sess->pause_until <= curtime) {
                    if (sess->continuation_queued) continue;
                    if (scheduler.defer_backendless_session(sess)) {
                        no_backend_loop_needed = true;
                        continue;
                    }
                    rc = scheduler.run_session(sess) == Session_Run_Result::Close ? -1 : 0;

					if (rc==-1 || sess->killed==true) {
						char _buf[1024];
						if (sess->client_myds && sess->killed)
							proxy_warning("Closing killed client connection %s:%d\n",sess->client_myds->addr.addr,sess->client_myds->addr.port);
						snprintf(_buf, sizeof(_buf), "%s:%d:%s()", __FILE__, __LINE__, __func__);
						GloMyLogger->log_audit_entry(PROXYSQL_MYSQL_AUTH_CLOSE, sess, NULL, _buf);
						unregister_session(n);
						n--;
						delete sess;
					}
				}
                else if (sess->killed) {
                    no_backend_loop_needed = true;
                }
			} else {
				if (unlikely(sess->killed==true)) {
					// this is a special cause, if killed the session needs to be executed no matter if paused
					sess->handler();
					char _buf[1024];
					if (sess->client_myds)
						proxy_warning("Closing killed client connection %s:%d\n",sess->client_myds->addr.addr,sess->client_myds->addr.port);
					snprintf(_buf, sizeof(_buf), "%s:%d:%s()", __FILE__, __LINE__, __func__);
					GloMyLogger->log_audit_entry(PROXYSQL_MYSQL_AUTH_CLOSE, sess, NULL, _buf);
					unregister_session(n);
					n--;
					delete sess;
				}
			}
		}
        scheduler.dispatch_released();
		// END EPOLL-DUP mysql_process_all_sessions_body copy
			}
			epoll_probe_end<MySQL_Session>();
			scheduler.run_late_epoll(no_backend_loop_needed);
		}
		return_local_connections();

		if (maintenance_loop) {
			epoll_publish_stats<MySQL_Thread>();
			// Readiness mode by client count (DESIGN.md §4.0).
			if (epoll_mode_update<MySQL_Thread>()) return;
		}
		epoll_state->counters.iterations++;

#ifdef DEBUG
		// This block is only used for Watchdog unit tests:
		// Specifically for PROXYSQLTEST cases 55 0 and 55 1.
		while (watchdog_test__simulated_delay_ms > 0) {
			std::this_thread::sleep_for(std::chrono::milliseconds(100));
		}
#endif
	}
}
#endif // PROXYSQL_EPOLL_ENGINE

#ifdef IDLE_THREADS

/**
 * @brief Moves idle threads to kill idle sessions.
 * 
 * This function iterates through a portion of MySQL sessions to scan for idle sessions.
 * If the current time exceeds the wait timeout threshold, it marks sessions idle for longer
 * than the timeout as killed. It then removes the killed sessions from the session map,
 * adjusts the map if necessary, unregisters the sessions, and adds them to the list of
 * sessions to be resumed. Additionally, it removes associated data streams from the poll list
 * and epoll control, updating relevant indices and pointers.
 * 
 * @note This function assumes that MySQL sessions and related data structures have been
 * initialized and are accessible within the MySQL Thread.
 */
void MySQL_Thread::idle_thread_to_kill_idle_sessions() {
	if (mysess_idx + SESS_TO_SCAN_idle_thread > mysql_sessions->len) {
		mysess_idx=0;
	}
	unsigned int i;
	for (i=0 ; i < SESS_TO_SCAN_idle_thread && mysess_idx < mysql_sessions->len; i++) {
		uint32_t sess_pos=mysess_idx;
		MySQL_Session *mysess=(MySQL_Session *)mysql_sessions->index(sess_pos);
		unsigned long long effective_wait_timeout = std::min(
			static_cast<unsigned long long>(mysql_thread___wait_timeout),
			static_cast<unsigned long long>(mysess->wait_timeout)
		);
		// curtime is a monotonic clock, so shortly after boot it can still be
		// smaller than the wait timeout. No session can have been idle for that
		// long then (min_idle stays 0), but a killed session must be handed
		// back to a worker all the same, as PgSQL_Thread does.
		unsigned long long min_idle = 0;
		if (curtime > (unsigned long long)effective_wait_timeout*1000) {
			min_idle = curtime - (unsigned long long)effective_wait_timeout*1000;
		}
		if (mysess->idle_since < min_idle) {
			unsigned long long sess_time = curtime - mysess->idle_since;
			proxy_warning("Killing client connection %s:%d because inactive for %llums\n", mysess->client_myds->addr.addr, mysess->client_myds->addr.port, sess_time/1000);
			mysess->killed=true;

			// Increment counter for timeout-terminated connections
			mysess->thread->status_variables.stvar[st_var_timeout_terminated_connections]++;
		}
		if (mysess->killed==true) { // because idle or for any other reason
			MySQL_Data_Stream *tmp_myds=mysess->client_myds;
			int dsidx=tmp_myds->poll_fds_idx;
			//fprintf(stderr,"Removing session %p, DS %p idx %d\n",mysess,tmp_myds,dsidx);
			mypolls.remove_index_fast(dsidx);
			tmp_myds->mypolls=NULL;
			mysess->thread=NULL;
			// we first delete the association in sessmap
			sessmap.erase(mysess->thread_session_id);
			if (mysql_sessions->len > 1) {
			// take the last element and adjust the map
				MySQL_Session *mysess_last=(MySQL_Session *)mysql_sessions->index(mysql_sessions->len-1);
				if (mysess->thread_session_id != mysess_last->thread_session_id)
					sessmap[mysess_last->thread_session_id]=sess_pos;
			}
			unregister_session(sess_pos);
			resume_mysql_sessions->add(mysess);
			epoll_ctl(efd, EPOLL_CTL_DEL, tmp_myds->fd, NULL);
		}
		mysess_idx++;
	}
}

void MySQL_Thread::idle_thread_prepares_session_to_send_to_worker_thread(int i) {
	// NOTE: not sure why, sometime events returns odd values. If set, we take it out as normal worker threads know how to handle it
	if (events[i].events) {
		uint32_t sess_thr_id=events[i].data.u32;
		uint32_t sess_pos=sessmap[sess_thr_id];
		MySQL_Session *mysess=(MySQL_Session *)mysql_sessions->index(sess_pos);
		MySQL_Data_Stream *tmp_myds=mysess->client_myds;
		int dsidx=tmp_myds->poll_fds_idx;
		//fprintf(stderr,"Removing session %p, DS %p idx %d\n",mysess,tmp_myds,dsidx);
		mypolls.remove_index_fast(dsidx);
		tmp_myds->mypolls=NULL;
		mysess->thread=NULL;
		// we first delete the association in sessmap
		sessmap.erase(mysess->thread_session_id);
		if (mysql_sessions->len > 1) {
			// take the last element and adjust the map
			MySQL_Session *mysess_last=(MySQL_Session *)mysql_sessions->index(mysql_sessions->len-1);
			if (mysess->thread_session_id != mysess_last->thread_session_id)
				sessmap[mysess_last->thread_session_id]=sess_pos;
		}
		unregister_session(sess_pos);
		resume_mysql_sessions->add(mysess);
		epoll_ctl(efd, EPOLL_CTL_DEL, tmp_myds->fd, NULL);
	}
}

void MySQL_Thread::idle_thread_check_if_worker_thread_has_unprocess_resumed_sessions_and_signal_it(MySQL_Thread *thr) {
	pthread_mutex_lock(&thr->myexchange.mutex_resumes);
	if (shutdown==0 && thr->shutdown==0 && thr->myexchange.resume_mysql_sessions->len) {
		unsigned char c=0;
		int fd=thr->pipefd[1];
		if (write(fd,&c,1)==-1) {
			//proxy_error("Error while signaling maintenance thread\n");
		}
	}
	pthread_mutex_unlock(&thr->myexchange.mutex_resumes);
}

/**
 * @brief Assigns idle sessions to a worker thread for processing.
 * 
 * This function is executed by an idle thread to assign idle sessions to a specified worker thread
 * for processing. It locks the mutex associated with the worker thread's session exchange mechanism,
 * checks if there are sessions to resume, and if so, transfers them to the worker thread's list
 * of sessions to resume. After transferring sessions, it determines whether to send a signal to the
 * worker thread to inform it of the presence of new sessions.
 * 
 * @param thr The worker thread to which idle sessions will be assigned.
 */
void MySQL_Thread::idle_thread_assigns_sessions_to_worker_thread(MySQL_Thread *thr) {
	bool send_signal = false;
	// send_signal variable will control if we need to signal or not
	// the worker thread
	pthread_mutex_lock(&thr->myexchange.mutex_resumes);
	if (shutdown==0 && thr->shutdown==0)
	if (resume_mysql_sessions->len) {
#ifdef PROXYSQL31
		const unsigned int transferred = resume_mysql_sessions->len;
#endif // PROXYSQL31
		while (resume_mysql_sessions->len) {
			MySQL_Session *mysess=(MySQL_Session *)resume_mysql_sessions->remove_index_fast(0);
			thr->myexchange.resume_mysql_sessions->add(mysess);
		}
#ifdef PROXYSQL31
		thr->worker_load.fetch_add(transferred, std::memory_order_relaxed);
#endif // PROXYSQL31
		send_signal=true; // signal only if there are sessions to resume
	}
	pthread_mutex_unlock(&thr->myexchange.mutex_resumes);
	if (send_signal) { // signal only if there are sessions to resume
		unsigned char c=0;
		//MySQL_Thread *thr=GloMTH->mysql_threads[w].worker;
		// we signal the thread to inform there are sessions
		int fd=thr->pipefd[1];
		if (write(fd,&c,1)==-1) {
			//proxy_error("Error while signaling maintenance thread\n");
		}
	}
}

/**
 * @brief Assigns idle sessions to an idle thread for processing.
 * 
 * This function is executed by a worker thread to assign idle sessions to a specified idle thread
 * for processing. It checks if both the current thread and the idle thread are not in shutdown mode,
 * and if there are idle sessions to assign. If conditions are met, it locks the mutex associated with
 * the idle thread's session exchange mechanism, transfers idle sessions to the idle thread's list of
 * sessions to process, and sends a signal to the idle thread if its session queue was empty before
 * transferring sessions.
 * 
 * @param thr The idle thread to which idle sessions will be assigned.
 */
void MySQL_Thread::worker_thread_assigns_sessions_to_idle_thread(MySQL_Thread *thr) {
	if (shutdown==0 && thr->shutdown==0 && idle_mysql_sessions->len) {
		pthread_mutex_lock(&thr->myexchange.mutex_idles);
		bool empty_queue=true;
		if (thr->myexchange.idle_mysql_sessions->len) {
			// there are already sessions in the queues. We assume someone already notified worker 0
			empty_queue=false;
		}
		while (idle_mysql_sessions->len) {
			MySQL_Session *mysess=(MySQL_Session *)idle_mysql_sessions->remove_index_fast(0);
			thr->myexchange.idle_mysql_sessions->add(mysess);
		}
		pthread_mutex_unlock(&thr->myexchange.mutex_idles);
		if (empty_queue==true) {
			unsigned char c=1;
			int fd=thr->pipefd[1];
			if (write(fd,&c,1)==-1) {
				//proxy_error("Error while signaling maintenance thread\n");
			}
		}
	}
}

/**
 * @brief Worker thread retrieves sessions from the idle thread for processing.
 * 
 * This function is executed by a worker thread to retrieve sessions from the idle thread
 * for processing. It locks the mutex associated with the session exchange mechanism,
 * checks if there are sessions to resume, and if so, retrieves them from the idle thread's
 * list of sessions to be resumed. For each retrieved session, it registers the session,
 * adds its associated data stream to the poll list for monitoring read events, and updates
 * the poll timestamp. After processing all available sessions, it unlocks the mutex.
 * 
 * @note This function assumes that the worker thread's session exchange mechanism has been
 * initialized and is accessible within the MySQL Thread.
 */
void MySQL_Thread::worker_thread_gets_sessions_from_idle_thread() {
	pthread_mutex_lock(&myexchange.mutex_resumes);
	if (myexchange.resume_mysql_sessions->len) {
		//unsigned int maxsess=GloMTH->resume_mysql_sessions->len;
		while (myexchange.resume_mysql_sessions->len) {
			MySQL_Session *mysess=(MySQL_Session *)myexchange.resume_mysql_sessions->remove_index_fast(0);
			register_session(this, mysess, false);
			MySQL_Data_Stream *myds=mysess->client_myds;

			/**
			 * @brief Add client session to poll set for resumed connections
			 *
			 * This usage pattern registers a client data stream for resumed connections
			 * during session restoration in IDLE_THREADS mode.
			 *
			 * Usage pattern: mypolls.add(POLLIN, myds->fd, myds, monotonic_time())
			 * - POLLIN: Monitor for read events (client data available)
			 * - myds->fd: Client socket file descriptor
			 * - myds: MySQL_Data_Stream instance for the client session
			 * - monotonic_time(): Current timestamp for tracking session registration time
			 *
			 * Called during: Session restoration in IDLE_THREADS mode
			 * Purpose: Enables the thread to receive and process client MySQL protocol data
			 *          for resumed sessions
			 */
			mypolls.add(POLLIN, myds->fd, myds, monotonic_time());
		}
	}
#ifdef PROXYSQL31
	// Refresh even after an empty drain: active sessions may have closed or
	// moved idle. Keep this under the queue lock so pending additions cannot
	// be overwritten, and draining does not briefly reduce the load hint.
	worker_load.store(mysql_sessions->len, std::memory_order_relaxed);
#endif // PROXYSQL31
	pthread_mutex_unlock(&myexchange.mutex_resumes);
}
#endif // IDLE_THREADS


bool MySQL_Thread::process_data_on_data_stream(MySQL_Data_Stream *myds, unsigned int n) {
#ifdef PROXYSQL31
	assert(myds->sess);
	if (myds->myds_type == MYDS_FRONTEND && myds->sess->waiter_node.session &&
		waiter_client_terminal(mypolls.fds[n].revents)) {
		if (mypolls.fds[n].revents & POLLNVAL) {
			myds->fd = -1; // Already closed; destruction must not close it again.
			if (myds->myconn) myds->myconn->fd = -1;
		}
		myds->shut_soft();
		myds->sess->set_unhealthy();
		return true;
	}
#endif
				if (mypolls.fds[n].revents) {
#ifdef IDLE_THREADS
					if (myds->myds_type==MYDS_FRONTEND) {
						if (epoll_thread) {
							mypolls.remove_index_fast(n);
							myds->mypolls=NULL;
							unsigned int i;
							for (i=0;i<mysql_sessions->len;i++) {
								MySQL_Session *mysess=(MySQL_Session *)mysql_sessions->index(i);
								if (mysess==myds->sess) {
									mysess->thread=NULL;
									unregister_session(i);
									//exit_cond=true;
									resume_mysql_sessions->add(myds->sess);
									return false;
								}
							}
						}
					}
#endif // IDLE_THREADS
					mypolls.last_recv[n]=curtime;
					myds->revents=mypolls.fds[n].revents;
					myds->sess->to_process=1;
					assert(myds->sess->status!=session_status___NONE);
				} else {
					// no events
					if (myds->wait_until && curtime > myds->wait_until) {
						// timeout
						myds->sess->to_process=1;
						assert(myds->sess->status!=session_status___NONE);
					} else {
						if (myds->sess->pause_until && curtime > myds->sess->pause_until) {
							// timeout
							myds->sess->to_process=1;
						}
					}
				}
				if (myds->myds_type==MYDS_BACKEND && myds->sess->status!=FAST_FORWARD) {
					if (mypolls.fds[n].revents) {
					// this part of the code fixes an important bug
					// if a connection in use but idle (ex: running a transaction)
					// get data, immediately destroy the session
					//
					// this can happen, for example, with a low wait_timeout and running transaction
						if (myds->sess->status==WAITING_CLIENT_DATA) {
							if (myds->myconn && myds->myconn->async_state_machine==ASYNC_IDLE) {
								proxy_warning("Detected broken idle connection on %s:%d\n", myds->myconn->parent->address, myds->myconn->parent->port);
								myds->destroy_MySQL_Connection_From_Pool(false);
								myds->sess->set_unhealthy();
								return false;
							}
						}
					}
					return true;
				}
				if (myds->myds_type==MYDS_INTERNAL_GENAI) {
					// INTERNAL_GENAI doesn't need special idle connection handling
					return true;
				}
				if (mypolls.fds[n].revents) {
					if (mypolls.myds[n]->DSS < STATE_MARIADB_BEGIN || mypolls.myds[n]->DSS > STATE_MARIADB_END) {
						// only if we aren't using MariaDB Client Library
						int rb = 0;
						do {
							rb = myds->read_from_net();
							if (rb > 0 && myds->myds_type == MYDS_FRONTEND) {
								status_variables.stvar[st_var_queries_frontends_bytes_recv] += rb;
							}
							myds->read_pkts();

							if (rb > 0 && myds->myds_type == MYDS_BACKEND) {
								if (myds->sess->session_fast_forward) {
									if (myds->encrypted == true) { // we are in fast_forward mode and encrypted == true
										// PMC-10004
										// we probably should use SSL_pending() and/or SSL_has_pending() to determine
										// if there is more data to be read, but it doesn't seem to be working.
										// Therefore we try to call read_from_net() again as long as there is data.
										// Previously we hardcoded 16KB but it seems that it can return in smaller
										// chunks of 4KB.
										// We finally removed the chunk size as it seems that any size is possible.
/*
										int sslp = SSL_pending(myds->ssl);
										int sslhp = SSL_has_pending(myds->ssl);
										proxy_debug(PROXY_DEBUG_NET, 5, "Session=%p: in fast_forward mode and SSL read %d bytes , SSL_pending: %d bytes , SSL_has_pending: %d\n", myds->sess, rb, sslp, sslhp);
*/
										proxy_debug(PROXY_DEBUG_NET, 5, "Session=%p, DataStream=%p , thread_session_id=%u -- in fast_forward mode and SSL read %d bytes\n", myds->sess, myds, myds->sess->thread_session_id, rb);
										while (rb > 0) {
											rb = myds->read_from_net();
											if (rb > 0 && myds->myds_type == MYDS_FRONTEND) {
												status_variables.stvar[st_var_queries_frontends_bytes_recv] += rb;
											}
											proxy_debug(PROXY_DEBUG_NET, 5, "Session=%p, DataStream=%p -- in fast_forward mode and SSL read %d bytes\n", myds->sess, myds, rb);
											myds->read_pkts();
										}
										rb = 0; // exit loop
									} else { // we are in fast_forward mode and encrypted == false
										struct pollfd _fds;
										nfds_t _nfds = 1;
										_fds.fd = mypolls.fds[n].fd;
										_fds.events = POLLIN;
										_fds.revents = 0;
										int _rc = poll(&_fds, _nfds, 0);
										if ((_rc > 0) && _fds.revents == POLLIN) {
											// there is more data
											myds->revents = _fds.revents;
										} else {
											rb = 0; // exit loop
										}
									}
								} else {
									rb = 0; // exit loop
								}
							} else {
								bool set_rb_zero = true;
								if (rb > 0 && myds->myds_type == MYDS_FRONTEND) {
									if (myds->encrypted == true) {
										if (SSL_is_init_finished(myds->ssl)) {
											if (myds->data_in_rbio()) {
												set_rb_zero = false;
											}
										}
									}
								}
								if (set_rb_zero)
									rb = 0; // exit loop
							}
						} while (rb > 0);

					} else {
						if (mypolls.fds[n].revents) {
							myds->myconn->handler(mypolls.fds[n].revents);
							myds->sync_connecting_fd();
						}
					}
					if ( (mypolls.fds[n].events & POLLOUT)
							&&
							( (mypolls.fds[n].revents & POLLERR) || (mypolls.fds[n].revents & POLLHUP) )
					) {
						myds->set_net_failure();
					}
					myds->check_data_flow();
				}


	      if (myds->active==0) {
					if (myds->sess->client_myds==myds) {
						proxy_debug(PROXY_DEBUG_NET,1, "Session=%p, DataStream=%p -- Deleting FD %d\n", myds->sess, myds, myds->fd);
						myds->sess->set_unhealthy();
					} else {
						// if this is a backend with fast_forward, set unhealthy
						// if this is a backend without fast_forward, do not set unhealthy: it will be handled by client library
						if (myds->sess->session_fast_forward) { // if fast forward
							if (myds->myds_type==MYDS_BACKEND) { // and backend
						//		myds->sess->set_unhealthy(); // set unhealthy
							// Fast Forward Grace Close Logic:
							// If the backend closed during fast forward mode, we defer session closure to allow
							// pending client output buffers to drain, preventing data loss.
							// Detect if backend closed during fast forward
								if (myds->sess->backend_closed_in_fast_forward == false) {
									myds->sess->backend_closed_in_fast_forward = true;
									//cerr << __FILE__ << ":" << __LINE__ << " grace_start_time from " << myds->sess->fast_forward_grace_start_time << " to " << curtime << endl;
									myds->sess->fast_forward_grace_start_time = curtime;
								}
								if (myds->sess->backend_closed_in_fast_forward) {
									if (myds->PSarrayIN->len == 0 && myds->sess->client_myds->PSarrayOUT->len == 0 && (myds->sess->client_myds->queueOUT.head - myds->sess->client_myds->queueOUT.tail) == 0) {
										// buffers empty, close
										myds->sess->set_unhealthy(); // set unhealthy
									} else if (curtime - myds->sess->fast_forward_grace_start_time > (unsigned long long)mysql_thread___fast_forward_grace_close_ms * 1000) {
										// timeout, close
										myds->sess->set_unhealthy(); // set unhealthy
									}
								}
							}
						}
					}
				}
	return true;
}


// this function was inline in MySQL_Thread::process_all_sessions()
void MySQL_Thread::ProcessAllSessions_CompletedMirrorSession(unsigned int& n, MySQL_Session *sess) {
	unregister_session(n);
	n--;
	unsigned int l = (unsigned int)mysql_thread___mirror_max_concurrency;
	if (mirror_queue_mysql_sessions->len*0.3 > l) l=mirror_queue_mysql_sessions->len*0.3;
	if (mirror_queue_mysql_sessions_cache->len <= l) {
		bool to_cache=true;
		if (sess->mybe) {
			if (sess->mybe->server_myds) {
				to_cache=false;
			}
		}
		if (to_cache) {
			__sync_sub_and_fetch(&GloMTH->status_variables.mirror_sessions_current,1);
			GloMTH->status_variables.p_gauge_array[p_th_gauge::mirror_concurrency]->Decrement();
			mirror_queue_mysql_sessions_cache->add(sess);
		} else {
			delete sess;
		}
	} else {
		delete sess;
	}
}


// this function was inline in MySQL_Thread::process_all_sessions()
/**
 * @brief Processes a session in the maintenance loop.
 * 
 * This function performs maintenance tasks for a session within the maintenance loop. It handles checks related to session
 * timeouts, active transactions, and server table version changes. Depending on the conditions, it may kill the session,
 * simulate data in failed backend connections, or update expired connections if multiplexing is enabled.
 * 
 * @param sess The MySQL session to process.
 * @param sess_time The time elapsed since the session started, in milliseconds.
 * @param total_active_transactions_ Reference to the total number of active transactions across all sessions.
 */
void MySQL_Thread::ProcessAllSessions_MaintenanceLoop(MySQL_Session *sess, unsigned long long sess_time, unsigned int& total_active_transactions_) {
	unsigned int numTrx=0;
	total_active_transactions_ += sess->active_transactions;
	sess->to_process=1;
	/**
	 * @brief Handles session timeout conditions and associated actions.
	 * 
	 * This block of code evaluates whether the session has exceeded either the maximum transaction idle time
	 * or the wait timeout duration. If either condition is met, it takes appropriate action:
	 * 
	 * - If the session has active transactions, it checks if the maximum transaction time has been exceeded
	 *   and kills the session if necessary.
	 * - If the session does not have active transactions, it kills the session if it has been inactive for longer
	 *   than the wait timeout duration.
	 * 
	 * If none of the timeout conditions are met, it continues to evaluate the session's active transactions
	 * against the maximum transaction time criteria and kills the session if necessary.
	 * 
	 * @param sess_time The time elapsed since the session started, in milliseconds.
	 * @param curtime The current time, in milliseconds.
	 * @param sess The MySQL session to handle.
	 */
	unsigned long long effective_wait_timeout = std::min(
		static_cast<unsigned long long>(mysql_thread___wait_timeout),
		static_cast<unsigned long long>(sess->wait_timeout)
	);
	if ((sess_time/1000 > static_cast<unsigned long long>(mysql_thread___max_transaction_idle_time)) ||
	    (sess_time/1000 > effective_wait_timeout)) {
		//numTrx = sess->NumActiveTransactions();
		numTrx = sess->active_transactions;
		if (numTrx) {
			// the session has idle transactions, kill it
			if (sess_time/1000 > (unsigned long long)mysql_thread___max_transaction_idle_time) {
				sess->killed=true;
				if (sess->client_myds) {
					proxy_warning("Killing client connection %s:%d because of (possible) transaction idle for %llums\n",sess->client_myds->addr.addr,sess->client_myds->addr.port, sess_time/1000);
				}
			}
		} else {
			// the session is idle, kill it
			if (sess_time/1000 > effective_wait_timeout) {
				sess->killed=true;
				if (sess->client_myds) {
					proxy_warning("Killing client connection %s:%d because inactive for %llums\n",sess->client_myds->addr.addr,sess->client_myds->addr.port, sess_time/1000);
				}

				// Increment counter for timeout-terminated connections
				sess->thread->status_variables.stvar[st_var_timeout_terminated_connections]++;
			}
		}
	} else {
		if (sess->active_transactions > 0) {
			// here is all the logic related to max_transaction_time
			unsigned long long trx_started = sess->transaction_started_at;
			if (trx_started > 0 && curtime > trx_started) {
				unsigned long long trx_time = curtime - trx_started;
				unsigned long long trx_time_ms = trx_time/1000;
				if (trx_time_ms > (unsigned long long)mysql_thread___max_transaction_time) {
					sess->killed=true;
					if (sess->client_myds) {
						proxy_warning("Killing client connection %s:%d because of (possible) transaction running for %llums\n",sess->client_myds->addr.addr,sess->client_myds->addr.port, trx_time_ms);
					}
				}
			}
		}
	}
	/**
	 * @brief Handles server table version change and its associated actions.
	 * 
	 * This block of code checks if the current server table version differs from the previous version,
	 * indicating a change in server configurations. If there is a change, it performs the following actions:
	 * 
	 * - If the session is in fast forward mode and has offline backends, it immediately kills the client connection.
	 * - If the session is not in fast forward mode, it searches for connections that should be terminated,
	 *   and simulates data in them by failing the backend connections instead of killing the sessions.
	 * 
	 * This block also addresses bug fix #1085 related to handling client connections using an OFFLINE node.
	 */
	if (servers_table_version_current != servers_table_version_previous) { // bug fix for #1085
		// Immediatelly kill all client connections using an OFFLINE node when session_fast_forward == true
		if (sess->session_fast_forward) {
			if (sess->HasOfflineBackends()) {
				sess->killed=true;
				proxy_warning("Killing client connection %s:%d due to 'session_fast_forward' and offline backends\n", sess->client_myds->addr.addr, sess->client_myds->addr.port);
			}
		} else {
			// Search for connections that should be terminated, and simulate data in them
			// the following 2 lines of code replace the previous 2 lines
			// instead of killing the sessions, fails the backend connections
			if (sess->SetEventInOfflineBackends()) {
				sess->to_process=1;
			}
		}
	}

	// Perform the maintenance for expired connections on the session

	/**
	 * @brief Checks for expired connections and updates them if multiplexing is enabled.
	 * 
	 * If multiplexing is enabled, this block of code defines lambda functions to check for expired connections
	 * based on auto-increment delay and connection delay multiplexing criteria. It then creates a vector of these
	 * functions and passes it to the `update_expired_conns` method of the session object to update expired connections.
	 */
	if (mysql_thread___multiplexing) {
		const auto auto_incr_delay_multiplex_check = [curtime=this->curtime] (MySQL_Connection* myconn) -> bool {
			const uint64_t multiplex_timeout_ms = mysql_thread___auto_increment_delay_multiplex_timeout_ms;
			const bool multiplex_delayed_enabled = multiplex_timeout_ms != 0 && myconn->auto_increment_delay_token > 0;
			const bool timeout_expired = multiplex_delayed_enabled && myconn->myds->wait_until != 0 && myconn->myds->wait_until < curtime;
			return timeout_expired;
		};

		const auto conn_delay_multiplex = [curtime=this->curtime] (MySQL_Connection* myconn) -> bool {
			const bool multiplex_delayed = mysql_thread___connection_delay_multiplex_ms != 0 && myconn->multiplex_delayed == true;
			const bool timeout_expired = multiplex_delayed && myconn->myds->wait_until != 0 && myconn->myds->wait_until < curtime;
			return timeout_expired;
		};

		const vector<function<bool(MySQL_Connection*)>> expire_conn_checks {
			auto_incr_delay_multiplex_check,
			conn_delay_multiplex
		};

		sess->update_expired_conns(expire_conn_checks);
	}
}


void MySQL_Thread::ProcessAllSessions_Healthy0(MySQL_Session *sess, unsigned int& n) {
	char _buf[1024];
	if (sess->client_myds) {
		if (mysql_thread___log_unhealthy_connections) {
			const char *user =
				(sess->client_myds->myconn && sess->client_myds->myconn->userinfo && sess->client_myds->myconn->userinfo->username)
				? sess->client_myds->myconn->userinfo->username : "unknown";
			const int current_hostgroup = sess->current_hostgroup;
			const unsigned long backend_id =
				(sess->mybe && sess->mybe->server_myds && sess->mybe->server_myds->myconn)
				? sess->mybe->server_myds->myconn->get_mysql_thread_id() : 0;
			if (sess->session_fast_forward == SESSION_FORWARD_TYPE_NONE) {
				proxy_warning(
					"Closing unhealthy client connection %s:%d , user '%s' , hostgroup %d , connection %lu\n", sess->client_myds->addr.addr,
					sess->client_myds->addr.port, user, current_hostgroup, backend_id
				);
			} else {
				string extra_info = "";
				if (sess->backend_closed_in_fast_forward == true) {
					unsigned long long lapse = curtime - sess->fast_forward_grace_start_time;
					extra_info = "Yes , " + to_string(lapse/1000) + " ms ago"; 
				} else {
					extra_info = "No";
				}
				proxy_warning(
					"Closing 'fast_forward' client connection %s:%d , user '%s' , hostgroup %d , connection %lu . Backend already close: %s\n",
					sess->client_myds->addr.addr, sess->client_myds->addr.port,
					user, current_hostgroup, backend_id, extra_info.c_str()
				);
			}
		}
	}
	snprintf(_buf, sizeof(_buf), "%s:%d:%s()", __FILE__, __LINE__, __func__);
	GloMyLogger->log_audit_entry(PROXYSQL_MYSQL_AUTH_CLOSE, sess, NULL, _buf);
	unregister_session(n);
	n--;
	delete sess;
}

/**
 * @brief Processes all active sessions within the MySQL thread.
 * 
 * This function iterates through all active sessions within the MySQL thread and performs various actions based on the session state and conditions.
 * 
 * If the session sorting flag is enabled and there are more than three sessions, it sorts the sessions.
 * 
 * For each session, it performs the following tasks:
 * - Checks if the session is a mirror session and handles completed mirror sessions accordingly.
 * - Handles client connection establishment timeout if the session is in the CONNECTING_CLIENT state.
 * - Executes maintenance tasks on sessions if the MySQL thread is in maintenance mode.
 * - Handles unhealthy sessions by closing them and logging audit entries.
 * - Executes the session handler if it needs processing and is not paused, handling session termination if needed.
 * 
 * After processing all sessions, if the MySQL thread is in maintenance mode, it updates the total active transactions.
 * 
 * @param sess_sort Flag indicating whether session sorting is enabled.
 * @param mysql_sessions Pointer to the list of MySQL sessions.
 * @param mysql_thread___connect_timeout_client Timeout value for establishing client connections.
 * @param mysql_thread___wait_timeout Timeout value for inactive sessions.
 * @param mysql_thread___log_unhealthy_connections Flag indicating whether to log unhealthy connections.
 * @param curtime Current timestamp.
 * @param maintenance_loop Flag indicating whether the MySQL thread is in maintenance mode.
 * @param status_variables Struct containing status variables for the MySQL thread.
 * @param total_active_transactions_ Reference variable to store the total active transactions.
 * @param rc Variable to store the return code of session handlers.
 */
void MySQL_Thread::process_all_sessions() {
	unsigned int n;
	unsigned int total_active_transactions_=0;
#ifdef IDLE_THREADS
	bool idle_maintenance_thread=epoll_thread;
#endif // IDLE_THREADS
	int rc;
	bool sess_sort=mysql_thread___sessions_sort;
#ifdef IDLE_THREADS
	if (idle_maintenance_thread) {
		sess_sort=false;
	}
#endif // IDLE_THREADS
	const bool partition_wanted = update_partition_gate();
	if (sess_sort && mysql_sessions->len > 3 && partition_wanted) {
		ProcessAllSessions_Partition<MySQL_Session>();
	}
#ifdef PROXYSQL31
    Worker_Scheduler<MySQL_Thread, MySQL_Session, MySQL_Connection, MySQL_HostGroups_Manager> scheduler(*this, *MyHGM);
    bool no_backend_loop_needed = false;
#endif // PROXYSQL31
	for (n=0; n<mysql_sessions->len; n++) {
		MySQL_Session *sess=(MySQL_Session *)mysql_sessions->index(n);
#ifdef DEBUG
		if(sess==sess_stopat) {
			sess_stopat=sess;
		}
#endif
		// BEGIN EPOLL-DUP mysql_process_all_sessions_body
		if (sess->mirror==true) { // this is a mirror session
			if (sess->status==WAITING_CLIENT_DATA) { // the mirror session has completed
				ProcessAllSessions_CompletedMirrorSession(n, sess);
				continue;
			}
		}
		if (sess->status == CONNECTING_CLIENT) {
			unsigned long long sess_time = sess->IdleTime();
			if (sess_time/1000 > (unsigned long long)mysql_thread___connect_timeout_client) {
				proxy_warning("Closing not established client connection %s:%d after %llums\n",sess->client_myds->addr.addr,sess->client_myds->addr.port, sess_time/1000);
				sess->healthy = 0;
				if (mysql_thread___client_host_cache_size) {
					GloMTH->update_client_host_cache(sess->client_myds->client_addr, true);
				}
			}
		}
		if (maintenance_loop) {
			unsigned long long sess_time = sess->IdleTime();
#ifdef IDLE_THREADS
			if (idle_maintenance_thread==false)
#endif // IDLE_THREADS
			{
				ProcessAllSessions_MaintenanceLoop(sess, sess_time, total_active_transactions_);
			}
#ifdef IDLE_THREADS
				else
			{
				unsigned long long effective_wait_timeout = std::min(
					static_cast<unsigned long long>(mysql_thread___wait_timeout),
					static_cast<unsigned long long>(sess->wait_timeout)
				);
				if ( sess_time/1000 > effective_wait_timeout ) {
					sess->killed=true;
					sess->to_process=1;
					proxy_warning("Killing client connection %s:%d because inactive for %llums\n", sess->client_myds->addr.addr, sess->client_myds->addr.port, sess_time/1000);

					// Increment counter for timeout-terminated connections
					sess->thread->status_variables.stvar[st_var_timeout_terminated_connections]++;
				}
			}
#endif // IDLE_THREADS
		} else {
			// NOTE: we used the special value -1 to inform MySQL_Session::handler() to recompute it
			// removing this logic in 2.0.15
			//sess->active_transactions = -1;
		}
		if (unlikely(sess->healthy==0)) {
			ProcessAllSessions_Healthy0(sess, n);
#ifdef PROXYSQL31
		} else if (sess->waiter_node.session && sess->killed) {
			// Cleanup must not depend on reaching this node in the checkout scan:
			// an earlier vanilla miss can stop that scan for the hostgroup.
			char location[1024];
			snprintf(location, sizeof(location), "%s:%d:%s()", __FILE__, __LINE__, __func__);
			GloMyLogger->log_audit_entry(PROXYSQL_MYSQL_AUTH_CLOSE, sess, NULL, location);
			unregister_session(n);
			--n;
			delete sess;
		} else if (sess->waiter_node.session) {
			continue;
#endif // PROXYSQL31
		} else {
			if (sess->to_process==1) {
				if (sess->pause_until <= curtime) {
#ifdef PROXYSQL31
                    if (sess->continuation_queued) continue;
                    if (scheduler.defer_backendless_session(sess)) {
                        no_backend_loop_needed = true;
                        continue;
                    }
#endif // PROXYSQL31
#ifdef PROXYSQL31
                    rc = scheduler.run_session(sess) == Session_Run_Result::Close ? -1 : 0;
#else
					rc=sess->handler();
#endif

					if (rc==-1 || sess->killed==true) {
						char _buf[1024];
						if (sess->client_myds && sess->killed)
							proxy_warning("Closing killed client connection %s:%d\n",sess->client_myds->addr.addr,sess->client_myds->addr.port);
						snprintf(_buf, sizeof(_buf), "%s:%d:%s()", __FILE__, __LINE__, __func__);
						GloMyLogger->log_audit_entry(PROXYSQL_MYSQL_AUTH_CLOSE, sess, NULL, _buf);
						unregister_session(n);
						n--;
						delete sess;
					}
				}
#ifdef PROXYSQL31
                else if (sess->killed) {
                    no_backend_loop_needed = true;
                }
#endif
			} else {
				if (unlikely(sess->killed==true)) {
					// this is a special cause, if killed the session needs to be executed no matter if paused
					sess->handler();
					char _buf[1024];
					if (sess->client_myds)
						proxy_warning("Closing killed client connection %s:%d\n",sess->client_myds->addr.addr,sess->client_myds->addr.port);
					snprintf(_buf, sizeof(_buf), "%s:%d:%s()", __FILE__, __LINE__, __func__);
					GloMyLogger->log_audit_entry(PROXYSQL_MYSQL_AUTH_CLOSE, sess, NULL, _buf);
					unregister_session(n);
					n--;
					delete sess;
				}
			}
		}
#ifdef PROXYSQL31
        scheduler.dispatch_released();
#endif
		// END EPOLL-DUP mysql_process_all_sessions_body
    }
#ifdef PROXYSQL31
    scheduler.run_late(no_backend_loop_needed);
#endif // PROXYSQL31
	if (maintenance_loop) {
		unsigned int total_active_transactions_tmp;
		total_active_transactions_tmp=__sync_add_and_fetch(&status_variables.active_transactions,0);
		__sync_bool_compare_and_swap(&status_variables.active_transactions,total_active_transactions_tmp,total_active_transactions_);
	}
}


/**
 * @brief Refreshes MySQL thread variables from global MySQL thread handler.
 * 
 * This method locks the global MySQL thread handler mutex and refreshes various MySQL thread variables
 * from the global MySQL thread handler. It retrieves values for variables such as maximum allowed packet size,
 * automatic SQL injection detection, firewall whitelist status, TCP keepalive usage, TCP keepalive time,
 * connection throttling per second to host groups, maximum transaction idle time, maximum transaction time,
 * threshold query length, threshold result set size, maximum query digest length, maximum query length for digests,
 * wait timeout, default variables, replication lag evaluation on server load, and session debugging mode.
 * 
 * @note This method assumes that the global MySQL thread handler (GloMTH) and relevant variables such as
 * mysql_thread___default_variables have been properly initialized and are accessible.
 */
void MySQL_Thread::refresh_variables() {
	pthread_mutex_lock(&GloVars.global.ext_glomth_mutex);
	if (GloMTH==NULL) {
		return;
	}
	GloMTH->wrlock();
	__thread_MySQL_Thread_Variables_version=__global_MySQL_Thread_Variables_version;
	REFRESH_VARIABLE_INT (max_allowed_packet);
	REFRESH_VARIABLE_BOOL(automatic_detect_sqli);
	REFRESH_VARIABLE_BOOL(firewall_whitelist_enabled);
	REFRESH_VARIABLE_BOOL(use_tcp_keepalive);
	REFRESH_VARIABLE_INT(tcp_keepalive_time);
	REFRESH_VARIABLE_INT(throttle_connections_per_sec_to_hostgroup);
	REFRESH_VARIABLE_INT(max_transaction_idle_time);
	REFRESH_VARIABLE_INT(max_transaction_time);
	REFRESH_VARIABLE_INT(threshold_query_length);
	REFRESH_VARIABLE_INT(threshold_resultset_size);
	REFRESH_VARIABLE_INT(query_digests_max_digest_length);
	REFRESH_VARIABLE_INT(query_digests_max_query_length);
	REFRESH_VARIABLE_INT(wait_timeout);
	REFRESH_VARIABLE_INT(throttle_max_bytes_per_second_to_client);
	REFRESH_VARIABLE_INT(throttle_ratio_server_to_client);
	REFRESH_VARIABLE_INT(max_connections);
	REFRESH_VARIABLE_INT(max_stmts_per_connection);
	REFRESH_VARIABLE_INT(max_stmts_cache);
	REFRESH_VARIABLE_INT(mirror_max_concurrency);
	REFRESH_VARIABLE_INT(mirror_max_queue_length);
	REFRESH_VARIABLE_INT(default_query_delay);
	REFRESH_VARIABLE_INT(default_query_timeout);
	REFRESH_VARIABLE_INT(query_processor_iterations);
	REFRESH_VARIABLE_INT(query_processor_first_comment_parsing);
	REFRESH_VARIABLE_INT(query_processor_regex);
	REFRESH_VARIABLE_INT(query_processor_parser);
	REFRESH_VARIABLE_INT(set_query_lock_on_hostgroup);
	REFRESH_VARIABLE_INT(set_parser_algorithm);
	REFRESH_VARIABLE_INT(user_variable_tracking);
	REFRESH_VARIABLE_INT(reset_connection_algorithm);
	REFRESH_VARIABLE_INT(auto_increment_delay_multiplex);
	REFRESH_VARIABLE_INT(auto_increment_delay_multiplex_timeout_ms);
	REFRESH_VARIABLE_INT(default_max_latency_ms);
	REFRESH_VARIABLE_INT(long_query_time);
	REFRESH_VARIABLE_INT(query_cache_size_MB);
	REFRESH_VARIABLE_INT(query_cache_soft_ttl_pct);
	REFRESH_VARIABLE_INT(query_cache_handle_warnings);
	REFRESH_VARIABLE_INT(ping_interval_server_msec);
	REFRESH_VARIABLE_INT(ping_timeout_server);
	REFRESH_VARIABLE_INT(shun_on_failures);
	REFRESH_VARIABLE_INT(shun_recovery_time_sec);
	REFRESH_VARIABLE_INT(unshun_algorithm);
	REFRESH_VARIABLE_INT(query_retries_on_failure);
	REFRESH_VARIABLE_INT(connect_retries_on_failure);
	REFRESH_VARIABLE_INT(connection_delay_multiplex_ms);
	REFRESH_VARIABLE_INT(connection_max_age_ms);
	REFRESH_VARIABLE_INT(connect_timeout_client);
	REFRESH_VARIABLE_INT(connect_timeout_server);
	REFRESH_VARIABLE_INT(connect_timeout_server_max);
	REFRESH_VARIABLE_INT(free_connections_pct);
#ifdef PROXYSQL31
	REFRESH_VARIABLE_INT(local_cache_starvation_factor);
#endif // PROXYSQL31
	REFRESH_VARIABLE_INT(fast_forward_grace_close_ms);
#ifdef PROXYSQLFFTO
	REFRESH_VARIABLE_BOOL(ffto_enabled);
	REFRESH_VARIABLE_INT(ffto_max_buffer_size);
#endif
	REFRESH_VARIABLE_INT(select_version_forwarding);
#ifdef PROXYSQL40
	REFRESH_VARIABLE_INT(worker_epoll_client_threshold);
	REFRESH_VARIABLE_INT(worker_epoll_switch_interval_ms);
#endif // PROXYSQL40
#ifdef IDLE_THREADS
	REFRESH_VARIABLE_INT(session_idle_ms);
#endif // IDLE_THREADS
	REFRESH_VARIABLE_INT(connect_retries_delay);

	REFRESH_VARIABLE_CHAR(monitor_username);
	REFRESH_VARIABLE_CHAR(monitor_password);
	REFRESH_VARIABLE_CHAR(monitor_replication_lag_use_percona_heartbeat);

	// SSL proxy to server
	REFRESH_VARIABLE_CHAR(ssl_p2s_ca);
	REFRESH_VARIABLE_CHAR(ssl_p2s_capath);
	REFRESH_VARIABLE_CHAR(ssl_p2s_cert);
	REFRESH_VARIABLE_CHAR(ssl_p2s_key);
	REFRESH_VARIABLE_CHAR(ssl_p2s_cipher);
	REFRESH_VARIABLE_CHAR(ssl_p2s_crl);
	REFRESH_VARIABLE_CHAR(ssl_p2s_crlpath);

	REFRESH_VARIABLE_BOOL(monitor_wait_timeout);
	REFRESH_VARIABLE_BOOL(monitor_writer_is_also_reader);
#ifdef PROXYSQL31
	REFRESH_VARIABLE_BOOL(monitor_unshun_on_ping_success);
#endif
	REFRESH_VARIABLE_BOOL(monitor_enabled);
	REFRESH_VARIABLE_INT(monitor_history);
	REFRESH_VARIABLE_INT(monitor_connect_interval);
	REFRESH_VARIABLE_INT(monitor_connect_timeout);
	REFRESH_VARIABLE_INT(monitor_ping_interval);
	REFRESH_VARIABLE_INT(monitor_ping_max_failures);
	REFRESH_VARIABLE_INT(monitor_ping_timeout);
	REFRESH_VARIABLE_INT(monitor_aws_rds_topology_discovery_interval);
	REFRESH_VARIABLE_INT(aws_blue_green_deployment_auto_discovery);
	REFRESH_VARIABLE_INT(monitor_read_only_interval);
	REFRESH_VARIABLE_INT(monitor_read_only_timeout);
	REFRESH_VARIABLE_INT(monitor_read_only_max_timeout_count);
	REFRESH_VARIABLE_BOOL(monitor_replication_lag_group_by_host);
	REFRESH_VARIABLE_INT(monitor_replication_lag_interval);
	REFRESH_VARIABLE_INT(monitor_replication_lag_timeout);
	REFRESH_VARIABLE_INT(monitor_replication_lag_count);
	REFRESH_VARIABLE_INT(monitor_groupreplication_healthcheck_interval);
	REFRESH_VARIABLE_INT(monitor_groupreplication_healthcheck_timeout);
	REFRESH_VARIABLE_INT(monitor_groupreplication_healthcheck_max_timeout_count);
	REFRESH_VARIABLE_INT(monitor_groupreplication_max_transactions_behind_count);
	REFRESH_VARIABLE_INT(monitor_groupreplication_max_transactions_behind_for_read_only);
	REFRESH_VARIABLE_INT(monitor_galera_healthcheck_interval);
	REFRESH_VARIABLE_INT(monitor_galera_healthcheck_timeout);
	REFRESH_VARIABLE_INT(monitor_galera_healthcheck_max_timeout_count);
	REFRESH_VARIABLE_INT(monitor_query_interval);
	REFRESH_VARIABLE_INT(monitor_query_timeout);
	REFRESH_VARIABLE_INT(monitor_slave_lag_when_null);
	REFRESH_VARIABLE_INT(monitor_threads_min);
	REFRESH_VARIABLE_INT(monitor_threads_max);
	REFRESH_VARIABLE_INT(monitor_threads_queue_maxsize);
	REFRESH_VARIABLE_INT(monitor_local_dns_cache_ttl);
	REFRESH_VARIABLE_INT(monitor_local_dns_cache_refresh_interval);
	REFRESH_VARIABLE_INT(monitor_local_dns_resolver_queue_maxsize);
	REFRESH_VARIABLE_CHAR(resolution_family);

	REFRESH_VARIABLE_CHAR(firewall_whitelist_errormsg);
	REFRESH_VARIABLE_CHAR(init_connect);
	REFRESH_VARIABLE_CHAR(ldap_user_variable);
	REFRESH_VARIABLE_CHAR(add_ldap_user_comment);
	REFRESH_VARIABLE_CHAR(default_session_track_gtids);

	for (int i=0; i<SQL_NAME_LAST_LOW_WM; i++) {
		if (mysql_thread___default_variables[i]) {
			free(mysql_thread___default_variables[i]);
			mysql_thread___default_variables[i] = NULL;
		}
		char buf[128];
		if (mysql_tracked_variables[i].is_global_variable) {
		snprintf(buf, sizeof(buf), "default_%s",mysql_tracked_variables[i].internal_variable_name);
			mysql_thread___default_variables[i] = GloMTH->get_variable_string(buf);
		}
	}

	REFRESH_VARIABLE_CHAR(server_version);
#ifdef PROXYSQL31
	server_version_by_interface_snapshot_ = GloMTH->server_version_by_interface_snapshot();
#endif
	REFRESH_VARIABLE_INT(eventslog_filesize);
	REFRESH_VARIABLE_INT(eventslog_table_memory_size);
	REFRESH_VARIABLE_INT(eventslog_buffer_history_size);
	{
		int elmhs = mysql_thread___eventslog_buffer_history_size;
		if (GloMyLogger->MyLogCB->getBufferSize() != static_cast<size_t>(elmhs)) {
			GloMyLogger->MyLogCB->setBufferSize(elmhs);
		}
	}
	REFRESH_VARIABLE_INT(eventslog_buffer_max_query_length);
	REFRESH_VARIABLE_INT(eventslog_default_log);
	REFRESH_VARIABLE_INT(eventslog_format);
	REFRESH_VARIABLE_INT(eventslog_stmt_parameters);
	REFRESH_VARIABLE_INT(eventslog_flush_timeout);
 	REFRESH_VARIABLE_INT(eventslog_flush_size);
 	REFRESH_VARIABLE_INT(eventslog_rate_limit);
	REFRESH_VARIABLE_CHAR(eventslog_filename);
	REFRESH_VARIABLE_INT(auditlog_filesize);
	REFRESH_VARIABLE_CHAR(auditlog_filename);
	REFRESH_VARIABLE_INT(auditlog_flush_timeout);
 	REFRESH_VARIABLE_INT(auditlog_flush_size);
	GloMyLogger->events_set_base_filename(); // both filename and filesize are set here
	GloMyLogger->audit_set_base_filename(); // both filename and filesize are set here
	REFRESH_VARIABLE_CHAR(default_schema);
	REFRESH_VARIABLE_CHAR(keep_multiplexing_variables);
	REFRESH_VARIABLE_CHAR(proxy_protocol_networks);
	REFRESH_VARIABLE_CHAR(default_authentication_plugin);
	mysql_thread___default_authentication_plugin_int = GloMTH->variables.default_authentication_plugin_int;
	REFRESH_VARIABLE_BOOL(passthrough_auth_enabled);
	REFRESH_VARIABLE_BOOL(passthrough_auth_empty_password);
	REFRESH_VARIABLE_BOOL(passthrough_auth_unknown_users);
	REFRESH_VARIABLE_BOOL(passthrough_auth_require_tls);
#ifdef PROXYSQL40
	REFRESH_VARIABLE_BOOL(aws_locality_awareness);
#endif
	REFRESH_VARIABLE_INT(passthrough_default_hg);
	REFRESH_VARIABLE_INT(passthrough_auth_cache_ttl_s);
	REFRESH_VARIABLE_INT(passthrough_auth_max_inflight_probes);
	REFRESH_VARIABLE_INT(passthrough_auth_max_failures_per_user);
	REFRESH_VARIABLE_INT(passthrough_auth_max_failures_per_ip);
	REFRESH_VARIABLE_INT(passthrough_auth_failure_window_s);
	REFRESH_VARIABLE_INT(passthrough_auth_failure_map_cap);
	REFRESH_VARIABLE_CHAR(passthrough_default_schema);
	REFRESH_VARIABLE_CHAR(passthrough_auth_username_pattern);
	mysql_thread___server_capabilities=GloMTH->get_variable_uint32((char *)"server_capabilities");
	REFRESH_VARIABLE_INT(handle_unknown_charset);
	REFRESH_VARIABLE_INT(poll_timeout);
	REFRESH_VARIABLE_INT(poll_timeout_on_failure);
	REFRESH_VARIABLE_BOOL(have_compress);
	REFRESH_VARIABLE_INT(protocol_compression_level);
	REFRESH_VARIABLE_INT(zstd_compression_level);
	REFRESH_VARIABLE_BOOL(have_ssl);
	REFRESH_VARIABLE_BOOL(multiplexing);
	REFRESH_VARIABLE_BOOL(log_unhealthy_connections);
	REFRESH_VARIABLE_BOOL(connection_warming);
	REFRESH_VARIABLE_BOOL(enforce_autocommit_on_reads);
	REFRESH_VARIABLE_BOOL(autocommit_false_not_reusable);
	REFRESH_VARIABLE_BOOL(autocommit_false_is_transaction);
	REFRESH_VARIABLE_BOOL(verbose_query_error);
	REFRESH_VARIABLE_BOOL(commands_stats);
	REFRESH_VARIABLE_BOOL(query_digests);
	REFRESH_VARIABLE_BOOL(query_digests_lowercase);
	REFRESH_VARIABLE_BOOL(query_digests_replace_null);
	REFRESH_VARIABLE_BOOL(query_digests_no_digits);
	REFRESH_VARIABLE_BOOL(query_digests_normalize_digest_text);
	REFRESH_VARIABLE_BOOL(query_digests_track_hostname);
	REFRESH_VARIABLE_INT(query_digests_grouping_limit);
	REFRESH_VARIABLE_INT(query_digests_groups_grouping_limit);
	REFRESH_VARIABLE_BOOL(query_digests_keep_comment);
	REFRESH_VARIABLE_BOOL(parse_failure_logs_digest);
	variables.min_num_servers_lantency_awareness=GloMTH->get_variable_int((char *)"min_num_servers_lantency_awareness");
	variables.aurora_max_lag_ms_only_read_from_replicas=GloMTH->get_variable_int((char *)"aurora_max_lag_ms_only_read_from_replicas");
	variables.stats_time_backend_query=(bool)GloMTH->get_variable_int((char *)"stats_time_backend_query");
	variables.stats_time_query_processor=(bool)GloMTH->get_variable_int((char *)"stats_time_query_processor");
	variables.query_cache_stores_empty_result=(bool)GloMTH->get_variable_int((char *)"query_cache_stores_empty_result");
	REFRESH_VARIABLE_INT(hostgroup_manager_verbose);
	REFRESH_VARIABLE_BOOL(kill_backend_connection_when_disconnect);
	REFRESH_VARIABLE_BOOL(client_session_track_gtid);
	REFRESH_VARIABLE_BOOL(update_gtid_from_ok);
	REFRESH_VARIABLE_BOOL(sessions_sort);
	REFRESH_VARIABLE_BOOL(servers_stats);
	REFRESH_VARIABLE_BOOL(default_reconnect);
	REFRESH_VARIABLE_BOOL(enable_client_deprecate_eof);
	REFRESH_VARIABLE_BOOL(enable_server_deprecate_eof);
#ifdef PROXYSQL31
	REFRESH_VARIABLE_BOOL(enable_client_query_attributes);
	REFRESH_VARIABLE_BOOL(enable_server_query_attributes);
#endif
	REFRESH_VARIABLE_BOOL(enable_load_data_local_infile);
	REFRESH_VARIABLE_BOOL(log_mysql_warnings_enabled);
	REFRESH_VARIABLE_INT(client_host_cache_size);
	REFRESH_VARIABLE_INT(client_host_error_counts);
	REFRESH_VARIABLE_INT(handle_warnings);
	REFRESH_VARIABLE_INT(evaluate_replication_lag_on_servers_load);
	REFRESH_VARIABLE_BOOL(ignore_min_gtid_annotations);
	REFRESH_VARIABLE_INT(session_track_variables);
#ifdef DEBUG
	REFRESH_VARIABLE_BOOL(session_debug);
#endif /* DEBUG */
	GloMTH->wrunlock();
	pthread_mutex_unlock(&GloVars.global.ext_glomth_mutex);
}

MySQL_Thread::MySQL_Thread()
#ifdef PROXYSQL31
	: waiter_lists([](PoolFairness::Waiter& waiter) { MyHGM->cancel_pool_wait(waiter); })
#endif
{
	pthread_mutex_init(&thread_mutex,NULL);
	my_idle_conns=NULL;
	cached_connections=NULL;
	push_local_counter=0;
	mysql_sessions=NULL;
	mirror_queue_mysql_sessions=NULL;
	mirror_queue_mysql_sessions_cache=NULL;
#ifdef IDLE_THREADS
	efd=-1;
	epoll_thread=false;
	mysess_idx=0;
	idle_mysql_sessions=NULL;
	resume_mysql_sessions=NULL;
	myexchange.idle_mysql_sessions=NULL;
	myexchange.resume_mysql_sessions=NULL;
#endif // IDLE_THREADS
	processing_idles=false;
	last_processing_idles=0;
	__thread_MySQL_Thread_Variables_version=0;
	mysql_thread___server_version=NULL;
	mysql_thread___select_version_forwarding=3;  // default: smart (fallback to 1)
	mysql_thread___init_connect=NULL;
	mysql_thread___ldap_user_variable=NULL;
	mysql_thread___add_ldap_user_comment=NULL;
	mysql_thread___eventslog_filename=NULL;
	mysql_thread___auditlog_filename=NULL;
	mysql_thread___resolution_family=strdup("system");  // default: system (AF_UNSPEC)

	// SSL proxy to server
	mysql_thread___ssl_p2s_ca=NULL;
	mysql_thread___ssl_p2s_capath=NULL;
	mysql_thread___ssl_p2s_cert=NULL;
	mysql_thread___ssl_p2s_key=NULL;
	mysql_thread___ssl_p2s_cipher=NULL;
	mysql_thread___ssl_p2s_crl=NULL;
	mysql_thread___ssl_p2s_crlpath=NULL;

	mysql_thread___protocol_compression_level=3;
	mysql_thread___zstd_compression_level=3;

	last_maintenance_time=0;
	last_move_to_idle_thread_time=0;
	maintenance_loop=true;
	retrieve_gtids_required = false;

	servers_table_version_previous=0;
	servers_table_version_current=0;

	status_variables.active_transactions=0;

	for (unsigned int i = 0; i < MY_st_var_END ; i++) {
		status_variables.stvar[i] = 0;
	}
	match_regexes=NULL;

	variables.min_num_servers_lantency_awareness = 1000;
	variables.aurora_max_lag_ms_only_read_from_replicas = 2;
	variables.stats_time_backend_query=false;
	variables.stats_time_query_processor=false;
	variables.query_cache_stores_empty_result=true;

	for (int i=0; i<SQL_NAME_LAST_LOW_WM; i++) {
		mysql_thread___default_variables[i] = NULL;
	}
	shutdown=0;
	thr_SetParser = NULL;
}

/**
 * @brief Registers a session with the connection handler.
 * 
 * This method registers a session with the connection handler of the MySQL thread. It sets the thread pointer
 * of the session to the current MySQL thread, marks the session as being handled by the connections handler,
 * and adds the session to the MySQL sessions list.
 * 
 * @param _sess Pointer to the MySQL_Session object to register.
 * @param _new Boolean flag indicating whether the session is new.
 * 
 * @note This method assumes that the MySQL sessions list (mysql_sessions) has been properly initialized and is accessible.
 */
void MySQL_Thread::register_session_connection_handler(MySQL_Session *_sess, bool _new) {
	_sess->thread=this;
	_sess->connections_handler=true;
	assert(_new);
	mysql_sessions->add(_sess);
#ifdef PROXYSQL_EPOLL_ENGINE
	if (epoll_state) epoll_registered(_sess->epoll);
#endif // PROXYSQL_EPOLL_ENGINE
}


/**
 * @brief Unregisters a session from the connection handler.
 * 
 * This method unregisters a session from the connection handler of the MySQL thread. It removes the session
 * from the MySQL sessions list based on the provided index.
 * 
 * @param idx Index of the session in the MySQL sessions list to unregister.
 * @param _new Boolean flag indicating whether the session is new.
 * 
 * @note This method assumes that the MySQL sessions list (mysql_sessions) has been properly initialized and is accessible.
 */
void MySQL_Thread::unregister_session_connection_handler(int idx, bool _new) {
	assert(_new);
#ifdef PROXYSQL_EPOLL_ENGINE
	if (epoll_state) epoll_on_unregister<MySQL_Thread, MySQL_Session>(idx);
#endif // PROXYSQL_EPOLL_ENGINE
	mysql_sessions->remove_index_fast(idx);
}

void MySQL_Thread::listener_handle_new_connection(MySQL_Data_Stream *myds, unsigned int n) {
	const iface_info* ifi = GloMTH->MLM_find_iface_from_fd(myds->fd);
	const unsigned int accept_limit = listener_accept_batch_limit(GloMTH->num_threads, ifi);
	for (unsigned int accepted = 0; accepted < accept_limit; ++accepted) {
		union {
			struct sockaddr_in in;
			struct sockaddr_in6 in6;
		} custom_sockaddr;
		struct sockaddr *addr=(struct sockaddr *)malloc(sizeof(custom_sockaddr));
		socklen_t addrlen=sizeof(custom_sockaddr);
		memset(addr, 0, sizeof(custom_sockaddr));
		const int c = accept(myds->fd, addr, &addrlen);
		if (c < 0) {
			free(addr);
			break;
		}
#ifdef PROXYSQL40
		if (ifi != nullptr) {
			const auto gate = proxysql_plugin_listener_gate_close_if_closed(
				ifi->address, static_cast<uint16_t>(ifi->port), c, monotonic_time());
			if (gate) {
				if (gate->should_warn) {
					proxy_warning("Plugin listener %s:%u is not ready: %s\n",
						ifi->address, ifi->port, gate->gate.reason.c_str());
				}
				mypolls.fds[n].revents=0;
				free(addr);
				continue;
			}
		}
#endif /* PROXYSQL40 */
		if (mysql_thread___client_host_cache_size) {
			MySQL_Client_Host_Cache_Entry client_host_entry =
				GloMTH->find_client_host_cache(addr);
			if (
				client_host_entry.updated_at != 0 &&
				client_host_entry.error_count >= static_cast<uint32_t>(mysql_thread___client_host_error_counts)
			) {
				std::string client_addr = get_client_addr(addr);
				proxy_error(
					"Closing connection because client '%s' reached 'mysql-client_host_error_counts': %d\n",
					client_addr.c_str(), mysql_thread___client_host_error_counts
				);
				close(c);
				free(addr);
				status_variables.stvar[st_var_client_host_error_killed_connections] += 1;
				continue;
			}
		}

		// create a new client connection
		mypolls.fds[n].revents=0;
		MySQL_Session *sess=create_new_session_and_client_data_stream<MySQL_Thread, MySQL_Session*>(c);
		__sync_add_and_fetch(&MyHGM->status.client_connections_created,1);
		if (__sync_add_and_fetch(&MyHGM->status.client_connections,1) > mysql_thread___max_connections) {
			sess->max_connections_reached=true;
		}
		sess->client_myds->client_addrlen=addrlen;
		sess->client_myds->client_addr=addr;

		switch (sess->client_myds->client_addr->sa_family) {
			case AF_INET: {
				struct sockaddr_in *ipv4 = (struct sockaddr_in *)sess->client_myds->client_addr;
				char buf[INET_ADDRSTRLEN];
				inet_ntop(sess->client_myds->client_addr->sa_family, &ipv4->sin_addr, buf, INET_ADDRSTRLEN);
				sess->client_myds->addr.addr = strdup(buf);
				sess->client_myds->addr.port = htons(ipv4->sin_port);
				break;
			}
			case AF_INET6: {
				struct sockaddr_in6 *ipv6 = (struct sockaddr_in6 *)sess->client_myds->client_addr;
				char buf[INET6_ADDRSTRLEN];
				inet_ntop(sess->client_myds->client_addr->sa_family, &ipv6->sin6_addr, buf, INET6_ADDRSTRLEN);
				sess->client_myds->addr.addr = strdup(buf);
				sess->client_myds->addr.port = htons(ipv6->sin6_port);
				break;
			}
			default:
				sess->client_myds->addr.addr = strdup("localhost");
				break;
		}

		if (ifi) {
			sess->client_myds->proxy_addr.addr=strdup(ifi->address);
			sess->client_myds->proxy_addr.port=ifi->port;
#ifdef PROXYSQL31
			const string server_version = resolve_mysql_server_version_for_interface(
				*server_version_by_interface_snapshot_, ifi->iface, mysql_thread___server_version
			);
			sess->client_myds->pin_frontend_server_version(server_version);
#endif
		}
		if (sess->client_myds->myprot.generate_pkt_initial_handshake(true,NULL,NULL, &sess->thread_session_id, true) == false) {
			assert(mysql_sessions->len != 0 && mysql_sessions->index(mysql_sessions->len - 1) == sess);
			unregister_session(mysql_sessions->len - 1);
			delete sess;
			continue;
		}
		ioctl_FIONBIO(sess->client_myds->fd, 1);

		/**
		 * @brief Add client socket to poll set with both read and write monitoring
		 *
		 * This usage pattern registers a client socket with both POLLIN and POLLOUT events,
		 * which is typically done during initial client setup when we need to send the
		 * initial handshake packet and also be ready to receive client responses.
		 *
		 * Usage pattern: mypolls.add(POLLIN|POLLOUT, sess->client_myds->fd, sess->client_myds, curtime)
		 * - POLLIN|POLLOUT: Monitor both read and write events
		 * - sess->client_myds->fd: Client socket file descriptor
		 * - sess->client_myds: MySQL_Data_Stream instance for the client
		 * - curtime: Current timestamp for tracking
		 *
		 * Called during: Initial client connection setup after handshake packet generation
		 * Purpose: Enables bidirectional communication with the client during setup phase
		 *
		 * Note: This ensures we can send the initial handshake immediately and also handle
		 * any client packets that might arrive before the handshake is complete.
		 */
		mypolls.add(POLLIN|POLLOUT, sess->client_myds->fd, sess->client_myds, curtime);
		proxy_debug(PROXY_DEBUG_NET,1,"Session=%p -- Adding client FD %d\n", sess, sess->client_myds->fd);

		// we now enforce sending the 'initial handshake packet' as soon as it's generated. This
		// is done to prevent situations in which a client sends a packet *before* receiving
		// this 'initial handshake', leading to invalid state in dataflow, since it will be
		// data in both ends of the datastream. For more details see #3342.
		sess->writeout();
	}
}

SQLite3_result * MySQL_Threads_Handler::SQL3_GlobalStatus(bool _memory) {
	const int colnum=2;
	char buf[256];
	char **pta=(char **)malloc(sizeof(char *)*colnum);
	if (_memory == true) {
		Get_Memory_Stats();
	}
	proxy_debug(PROXY_DEBUG_MYSQL_CONNECTION, 4, "Dumping MySQL Global Status\n");
	SQLite3_result *result=new SQLite3_result(colnum);
	result->add_column_definition(SQLITE_TEXT,"Variable_Name");
	result->add_column_definition(SQLITE_TEXT,"Variable_Value");
	// NOTE: as there is no string copy, we do NOT free pta[0] and pta[1]
	{ // uptime
		unsigned long long t1=monotonic_time();
		pta[0] = (char *)"ProxySQL_Uptime";
		snprintf(buf, sizeof(buf), "%llu",(t1-GloVars.global.start_time)/1000/1000);
		pta[1]=buf;
		result->add_row(pta);
	}
	{	// Active Transactions
		pta[0]=(char *)"Active_Transactions";
		snprintf(buf, sizeof(buf), "%u",get_active_transations());
		pta[1]=buf;
		result->add_row(pta);
	}
	{	// Connections created
		pta[0]=(char *)"Client_Connections_aborted";
		snprintf(buf, sizeof(buf), "%lu",MyHGM->status.client_connections_aborted);
		pta[1]=buf;
		result->add_row(pta);
	}
	{	// Connections
		pta[0]=(char *)"Client_Connections_connected";
		snprintf(buf, sizeof(buf), "%d",MyHGM->status.client_connections);
		pta[1]=buf;
		result->add_row(pta);
	}
	{	// Connections
		pta[0]=(char *)"Client_Connections_connected_prim_pass";
		snprintf(buf, sizeof(buf), "%d",MyHGM->status.client_connections_prim_pass);
		pta[1]=buf;
		result->add_row(pta);
	}
	{	// Connections
		pta[0]=(char *)"Client_Connections_connected_addl_pass";
		snprintf(buf, sizeof(buf), "%d",MyHGM->status.client_connections_addl_pass);
		pta[1]=buf;
		result->add_row(pta);
	}
	{	// Connections created
		pta[0]=(char *)"Client_Connections_created";
		snprintf(buf, sizeof(buf), "%lu",MyHGM->status.client_connections_created);
		pta[1]=buf;
		result->add_row(pta);
	}
	{	// Connections created using cached 'clear_text_passwords'
		pta[0]=(char *)"Client_Connections_sha2cached";
		snprintf(buf, sizeof(buf), "%lu",MyHGM->status.client_connections_sha2cached);
		pta[1]=buf;
		result->add_row(pta);
	}
	{
		// Connections
		pta[0]=(char *)"Server_Connections_aborted";
		snprintf(buf, sizeof(buf), "%lu",MyHGM->status.server_connections_aborted);
		pta[1]=buf;
		result->add_row(pta);
	}
	{
		// Connections
		pta[0]=(char *)"Server_Connections_connected";
		snprintf(buf, sizeof(buf), "%lu",MyHGM->status.server_connections_connected);
		pta[1]=buf;
		result->add_row(pta);
	}
	{
		// Connections
		pta[0]=(char *)"Server_Connections_created";
		snprintf(buf, sizeof(buf), "%lu",MyHGM->status.server_connections_created);
		pta[1]=buf;
		result->add_row(pta);
	}
	{
		// Connections delayed
		pta[0]=(char *)"Server_Connections_delayed";
		snprintf(buf, sizeof(buf), "%lu",MyHGM->status.server_connections_delayed);
		pta[1]=buf;
		result->add_row(pta);
	}
#ifdef IDLE_THREADS
	{	// Connections non idle
		pta[0]=(char *)"Client_Connections_non_idle";
		snprintf(buf, sizeof(buf), "%u",get_non_idle_client_connections());
		pta[1]=buf;
		result->add_row(pta);
	}
#endif // IDLE_THREADS
#ifdef PROXYSQL_EPOLL_ENGINE
	if (mysql_threads) {
		std::vector<Base_Thread*> thrs;
		for (unsigned int i = 0; i < num_threads; i++) {
			if (mysql_threads[i].worker) thrs.push_back(mysql_threads[i].worker);
		}
		for (const auto &kv : epoll_status_values(thrs, glo_mysql_worker_event_engine)) {
			pta[0] = (char *)kv.first;
			snprintf(buf, sizeof(buf), "%s", kv.second.c_str());
			pta[1] = buf;
			result->add_row(pta);
		}
	}
#endif // PROXYSQL_EPOLL_ENGINE
	{	// MySQL Backend buffers bytes
		pta[0]=(char *)"mysql_backend_buffers_bytes";
		snprintf(buf, sizeof(buf), "%llu",get_mysql_backend_buffers_bytes());
		pta[1]=buf;
		result->add_row(pta);
	}
	{	// MySQL Frontend buffers bytes
		pta[0]=(char *)"mysql_frontend_buffers_bytes";
		snprintf(buf, sizeof(buf), "%llu",get_mysql_frontend_buffers_bytes());
		pta[1]=buf;
		result->add_row(pta);
	}
	{	// MySQL Frontend buffers bytes
		pta[0]=(char *)"mysql_session_internal_bytes";
		snprintf(buf, sizeof(buf), "%llu",get_mysql_session_internal_bytes());
		pta[1]=buf;
		result->add_row(pta);
	}
	{	// Queries autocommit
		pta[0]=(char *)"Com_autocommit";
		snprintf(buf, sizeof(buf), "%llu",MyHGM->status.autocommit_cnt);
		pta[1]=buf;
		result->add_row(pta);
	}
	{	// Queries filtered autocommit
		pta[0]=(char *)"Com_autocommit_filtered";
		snprintf(buf, sizeof(buf), "%llu",MyHGM->status.autocommit_cnt_filtered);
		pta[1]=buf;
		result->add_row(pta);
	}
	{	// Queries commit
		pta[0]=(char *)"Com_commit";
		snprintf(buf, sizeof(buf), "%llu",MyHGM->status.commit_cnt);
		pta[1]=buf;
		result->add_row(pta);
	}
	{	// Queries filtered commit
		pta[0]=(char *)"Com_commit_filtered";
		snprintf(buf, sizeof(buf), "%llu",MyHGM->status.commit_cnt_filtered);
		pta[1]=buf;
		result->add_row(pta);
	}
	{	// Queries rollback
		pta[0]=(char *)"Com_rollback";
		snprintf(buf, sizeof(buf), "%llu",MyHGM->status.rollback_cnt);
		pta[1]=buf;
		result->add_row(pta);
	}
	{	// Queries filtered rollback
		pta[0]=(char *)"Com_rollback_filtered";
		snprintf(buf, sizeof(buf), "%llu",MyHGM->status.rollback_cnt_filtered);
		pta[1]=buf;
		result->add_row(pta);
	}
	{	// Queries backend CHANGE_USER
		pta[0]=(char *)"Com_backend_change_user";
		snprintf(buf, sizeof(buf), "%llu",MyHGM->status.backend_change_user);
		pta[1]=buf;
		result->add_row(pta);
	}
	{	// Queries backend INIT DB
		pta[0]=(char *)"Com_backend_init_db";
		snprintf(buf, sizeof(buf), "%llu",MyHGM->status.backend_init_db);
		pta[1]=buf;
		result->add_row(pta);
	}
	{	// Queries backend SET NAMES
		pta[0]=(char *)"Com_backend_set_names";
		snprintf(buf, sizeof(buf), "%llu",MyHGM->status.backend_set_names);
		pta[1]=buf;
		result->add_row(pta);
	}
	{	// Queries frontend INIT DB
		pta[0]=(char *)"Com_frontend_init_db";
		snprintf(buf, sizeof(buf), "%llu",MyHGM->status.frontend_init_db);
		pta[1]=buf;
		result->add_row(pta);
	}
	{	// Queries frontend SET NAMES
		pta[0]=(char *)"Com_frontend_set_names";
		snprintf(buf, sizeof(buf), "%llu",MyHGM->status.frontend_set_names);
		pta[1]=buf;
		result->add_row(pta);
	}
	{	// Queries frontend USE DB
		pta[0]=(char *)"Com_frontend_use_db";
		snprintf(buf, sizeof(buf), "%llu",MyHGM->status.frontend_use_db);
		pta[1]=buf;
		result->add_row(pta);
	}
	for (unsigned int i=0; i<sizeof(MySQL_Thread_status_variables_counter_array)/sizeof(mythr_st_vars_t) ; i++) {
		if (MySQL_Thread_status_variables_counter_array[i].name) {
			if (strlen(MySQL_Thread_status_variables_counter_array[i].name)) {
				pta[0] = MySQL_Thread_status_variables_counter_array[i].name;
				unsigned long long stvar =
					get_status_variable(
						MySQL_Thread_status_variables_counter_array[i].v_idx,
						MySQL_Thread_status_variables_counter_array[i].m_idx,
						MySQL_Thread_status_variables_counter_array[i].conv
					);
				snprintf(buf, sizeof(buf), "%llu", stvar);
				pta[1] = buf;
				result->add_row(pta);
			}
		}
	}
	// Gauge variables
	for (unsigned int i=0; i<sizeof(MySQL_Thread_status_variables_gauge_array)/sizeof(mythr_g_st_vars_t) ; i++) {
		if (MySQL_Thread_status_variables_gauge_array[i].name) {
			if (strlen(MySQL_Thread_status_variables_gauge_array[i].name)) {
				pta[0] = MySQL_Thread_status_variables_gauge_array[i].name;
				unsigned long long stvar =
					get_status_variable(
						MySQL_Thread_status_variables_gauge_array[i].v_idx,
						MySQL_Thread_status_variables_gauge_array[i].m_idx,
						MySQL_Thread_status_variables_gauge_array[i].conv
					);
				snprintf(buf, sizeof(buf), "%llu", stvar);
				pta[1] = buf;
				result->add_row(pta);
			}
		}
	}
	{	// Mirror current concurrency
		pta[0]=(char *)"Mirror_concurrency";
		snprintf(buf, sizeof(buf), "%u",status_variables.mirror_sessions_current);
		pta[1]=buf;
		result->add_row(pta);
	}
	{	// Mirror queue length
		pta[0]=(char *)"Mirror_queue_length";
		snprintf(buf, sizeof(buf), "%llu",get_total_mirror_queue());
		pta[1]=buf;
		result->add_row(pta);
	}
	{	// Queries that are SELECT for update or equivalent
		pta[0]=(char *)"Selects_for_update__autocommit0";
		snprintf(buf, sizeof(buf), "%llu",MyHGM->status.select_for_update_or_equivalent);
		pta[1]=buf;
		result->add_row(pta);
	}
	{	// Servers_table_version
		pta[0]=(char *)"Servers_table_version";
		snprintf(buf, sizeof(buf), "%u",MyHGM->get_servers_table_version());
		pta[1]=buf;
		result->add_row(pta);
	}
	{	// MySQL Threads workers
		pta[0]=(char *)"MySQL_Thread_Workers";
		snprintf(buf, sizeof(buf), "%d",num_threads);
		pta[1]=buf;
		result->add_row(pta);
	}
	{	// Access_Denied_Wrong_Password
		pta[0]=(char *)"Access_Denied_Wrong_Password";
		snprintf(buf, sizeof(buf), "%llu",MyHGM->status.access_denied_wrong_password);
		pta[1]=buf;
		result->add_row(pta);
	}
	{	// Access_Denied_Max_Connections
		pta[0]=(char *)"Access_Denied_Max_Connections";
		snprintf(buf, sizeof(buf), "%llu",MyHGM->status.access_denied_max_connections);
		pta[1]=buf;
		result->add_row(pta);
	}
	{	// Access_Denied_Max_User_Connections
		pta[0]=(char *)"Access_Denied_Max_User_Connections";
		snprintf(buf, sizeof(buf), "%llu",MyHGM->status.access_denied_max_user_connections);
		pta[1]=buf;
		result->add_row(pta);
	}
	if (GloMyMon) {
		{	// MySQL Monitor workers
			pta[0]=(char *)"MySQL_Monitor_Workers";
			snprintf(buf, sizeof(buf), "%d",( variables.monitor_enabled ? GloMyMon->num_threads : 0));
			pta[1]=buf;
			result->add_row(pta);
		}
		{	// MySQL Monitor workers
			pta[0]=(char *)"MySQL_Monitor_Workers_Aux";
			snprintf(buf, sizeof(buf), "%d",( variables.monitor_enabled ? GloMyMon->aux_threads : 0));
			pta[1]=buf;
			result->add_row(pta);
		}
		{	// MySQL Monitor workers
			pta[0]=(char *)"MySQL_Monitor_Workers_Started";
			snprintf(buf, sizeof(buf), "%d",( variables.monitor_enabled ? GloMyMon->started_threads : 0));
			pta[1]=buf;
			result->add_row(pta);
		}
		{
			pta[0]=(char *)"MySQL_Monitor_connect_check_OK";
			snprintf(buf, sizeof(buf), "%llu", GloMyMon->connect_check_OK);
			pta[1]=buf;
			result->add_row(pta);
		}
		{
			pta[0]=(char *)"MySQL_Monitor_connect_check_ERR";
			snprintf(buf, sizeof(buf), "%llu", GloMyMon->connect_check_ERR);
			pta[1]=buf;
			result->add_row(pta);
		}
		{
			pta[0]=(char *)"MySQL_Monitor_ping_check_OK";
			snprintf(buf, sizeof(buf), "%llu", GloMyMon->ping_check_OK);
			pta[1]=buf;
			result->add_row(pta);
		}
		{
			pta[0]=(char *)"MySQL_Monitor_ping_check_ERR";
			snprintf(buf, sizeof(buf), "%llu", GloMyMon->ping_check_ERR);
			pta[1]=buf;
			result->add_row(pta);
		}
		{
			pta[0]=(char *)"MySQL_Monitor_read_only_check_OK";
			snprintf(buf, sizeof(buf), "%llu", GloMyMon->read_only_check_OK);
			pta[1]=buf;
			result->add_row(pta);
		}
		{
			pta[0]=(char *)"MySQL_Monitor_read_only_check_ERR";
			snprintf(buf, sizeof(buf), "%llu", GloMyMon->read_only_check_ERR);
			pta[1]=buf;
			result->add_row(pta);
		}
		{
			pta[0]=(char *)"MySQL_Monitor_replication_lag_check_OK";
			snprintf(buf, sizeof(buf), "%llu", GloMyMon->replication_lag_check_OK);
			pta[1]=buf;
			result->add_row(pta);
		}
		{
			pta[0]=(char *)"MySQL_Monitor_replication_lag_check_ERR";
			snprintf(buf, sizeof(buf), "%llu", GloMyMon->replication_lag_check_ERR);
			pta[1]=buf;
			result->add_row(pta);
		}
		{
			pta[0] = (char*)"MySQL_Monitor_dns_cache_queried";
			snprintf(buf, sizeof(buf), "%llu", GloMyMon->dns_cache_queried.load());
			pta[1] = buf;
			result->add_row(pta);
		}
		{
			pta[0] = (char*)"MySQL_Monitor_dns_cache_lookup_success";
			snprintf(buf, sizeof(buf), "%llu", GloMyMon->dns_cache_lookup_success.load());
			pta[1] = buf;
			result->add_row(pta);
		}
		{
			pta[0] = (char*)"MySQL_Monitor_dns_cache_record_updated";
			snprintf(buf, sizeof(buf), "%llu", GloMyMon->dns_cache_record_updated.load());
			pta[1] = buf;
			result->add_row(pta);
		}
	}
	free(pta);
	return result;
}


/**
 * @brief Retrieves memory statistics from all MySQL threads.
 * 
 * This function iterates through all MySQL threads, including both active worker threads and idle maintenance threads if enabled,
 * to retrieve memory statistics using the `Get_Memory_Stats()` function for each thread.
 * 
 * It first determines the total number of threads to iterate based on the number of active worker threads (`num_threads`) and
 * whether idle threads are enabled (`mysql_idle_threads_enabled()`). If idle threads are enabled, it doubles the count to include
 * both active worker threads and idle maintenance threads.
 * 
 * For each thread, it acquires a lock on the thread mutex to safely retrieve memory statistics and then releases the lock.
 * If any thread is found to be NULL during iteration, indicating that it is not ready, the function exits early.
 * 
 * @note This function assumes that the `Get_Memory_Stats()` function is implemented for MySQL_Thread objects to retrieve memory statistics.
 * 
 * @param num_threads Number of active worker threads.
 * @param mysql_threads Array of active worker threads.
 * @param mysql_threads_idles Array of idle maintenance threads.
 * @param GloVars Struct containing global variables.
 */
void MySQL_Threads_Handler::Get_Memory_Stats() {
	unsigned int i;
	unsigned int j;
	j=num_threads;
#ifdef IDLE_THREADS
	if (mysql_idle_threads_enabled()) {
		j+=num_threads;
	}
#endif // IDLE_THREADS
	for (i=0;i<j;i++) {
		MySQL_Thread *thr=NULL;
		if (i<num_threads && mysql_threads) {
			thr=(MySQL_Thread *)mysql_threads[i].worker;
#ifdef IDLE_THREADS
		} else {
			if (mysql_idle_threads_enabled() && mysql_threads_idles) {
				thr=(MySQL_Thread *)mysql_threads_idles[i-num_threads].worker;
			}
#endif // IDLE_THREADS
		}
		if (thr==NULL) return; // quick exit, at least one thread is not ready
		pthread_mutex_lock(&thr->thread_mutex);
		thr->Get_Memory_Stats();
		pthread_mutex_unlock(&thr->thread_mutex);
	}
}

namespace {

/**
 * @brief Column indexes used by MySQL processlist filtering and sorting helpers.
 */
struct mysql_processlist_columns_t {
	static constexpr int session_id = 1;
	static constexpr int username = 2;
	static constexpr int database = 3;
	static constexpr int hostgroup = 6;
	static constexpr int command = 11;
	static constexpr int time_ms = 12;
	static constexpr int info = 13;
};

/**
 * @brief Safely return a row field or an empty string when missing.
 *
 * @param row Source processlist row.
 * @param idx Field index in the processlist result.
 * @return Pointer to the requested field or an empty-string literal.
 */
static const char* mysql_pl_field(const SQLite3_row* row, int idx) {
	if (!row || idx < 0 || idx >= row->cnt || !row->fields[idx]) {
		return "";
	}
	return row->fields[idx];
}

/**
 * @brief Parse a processlist numeric field as unsigned integer.
 *
 * Invalid or empty values are normalized to zero so sorting and filtering remain
 * deterministic for partial rows.
 *
 * @param value Text field containing an integer representation.
 * @return Parsed unsigned value, or `0` on parse failure.
 */
static uint64_t mysql_pl_to_u64(const char* value) {
	if (!value || !value[0]) {
		return 0;
	}

	char* end = nullptr;
	errno = 0;
	unsigned long long parsed = strtoull(value, &end, 10);
	if (end == value || *end != '\0' || errno != 0) {
		return 0;
	}

	return static_cast<uint64_t>(parsed);
}

/**
 * @brief Case-(in)sensitive substring matcher used by `match_info`.
 *
 * @param haystack Candidate text.
 * @param needle Substring to search for.
 * @param case_sensitive Whether matching should be case-sensitive.
 * @return true when @p needle is found in @p haystack.
 */
static bool mysql_pl_contains(const std::string& haystack, const std::string& needle, bool case_sensitive) {
	if (needle.empty()) {
		return true;
	}

	if (case_sensitive) {
		return haystack.find(needle) != std::string::npos;
	}

	auto it = std::search(
		haystack.begin(),
		haystack.end(),
		needle.begin(),
		needle.end(),
		[](char lhs, char rhs) {
			return std::tolower(static_cast<unsigned char>(lhs)) ==
			       std::tolower(static_cast<unsigned char>(rhs));
		}
	);
	return it != haystack.end();
}

/**
 * @brief Evaluate whether a MySQL processlist row matches caller filters.
 *
 * @param row Processlist row from `SQL3_Processlist`.
 * @param opts Typed query options supplied by the caller.
 * @return true when the row satisfies all active filters.
 */
static bool mysql_pl_row_matches(const SQLite3_row* row, const processlist_query_options_t& opts) {
	if (!opts.username.empty() && opts.username != mysql_pl_field(row, mysql_processlist_columns_t::username)) {
		return false;
	}
	if (!opts.database.empty() && opts.database != mysql_pl_field(row, mysql_processlist_columns_t::database)) {
		return false;
	}
	if (opts.hostgroup >= 0) {
		const int row_hostgroup = static_cast<int>(mysql_pl_to_u64(mysql_pl_field(row, mysql_processlist_columns_t::hostgroup)));
		if (row_hostgroup != opts.hostgroup) {
			return false;
		}
	}
	if (!opts.command.empty() && opts.command != mysql_pl_field(row, mysql_processlist_columns_t::command)) {
		return false;
	}
	if (opts.min_time_ms >= 0) {
		const uint64_t row_time_ms = mysql_pl_to_u64(mysql_pl_field(row, mysql_processlist_columns_t::time_ms));
		if (row_time_ms < static_cast<uint64_t>(opts.min_time_ms)) {
			return false;
		}
	}
	if (opts.has_session_id) {
		const uint64_t row_session_id = mysql_pl_to_u64(mysql_pl_field(row, mysql_processlist_columns_t::session_id));
		if (row_session_id != opts.session_id) {
			return false;
		}
	}
	if (!opts.match_info.empty()) {
		const std::string info = mysql_pl_field(row, mysql_processlist_columns_t::info);
		if (!mysql_pl_contains(info, opts.match_info, opts.info_case_sensitive)) {
			return false;
		}
	}

	return true;
}

/**
 * @brief Compare two MySQL processlist rows according to typed sort options.
 *
 * The comparison applies a deterministic tie-breaker on `SessionID` so paging
 * remains stable across repeated calls with identical data.
 *
 * @param lhs Left-hand row.
 * @param rhs Right-hand row.
 * @param opts Query options carrying sort key and direction.
 * @return true when @p lhs should be ordered before @p rhs.
 */
static bool mysql_pl_row_less(const SQLite3_row* lhs, const SQLite3_row* rhs, const processlist_query_options_t& opts) {
	const uint64_t lhs_session_id = mysql_pl_to_u64(mysql_pl_field(lhs, mysql_processlist_columns_t::session_id));
	const uint64_t rhs_session_id = mysql_pl_to_u64(mysql_pl_field(rhs, mysql_processlist_columns_t::session_id));

	auto string_compare = [&](int idx) -> int {
		const std::string lhs_value = mysql_pl_field(lhs, idx);
		const std::string rhs_value = mysql_pl_field(rhs, idx);
		if (lhs_value < rhs_value) {
			return -1;
		}
		if (lhs_value > rhs_value) {
			return 1;
		}
		return 0;
	};

	auto numeric_compare = [&](int idx) -> int {
		const uint64_t lhs_value = mysql_pl_to_u64(mysql_pl_field(lhs, idx));
		const uint64_t rhs_value = mysql_pl_to_u64(mysql_pl_field(rhs, idx));
		if (lhs_value < rhs_value) {
			return -1;
		}
		if (lhs_value > rhs_value) {
			return 1;
		}
		return 0;
	};

	int cmp = 0;
	switch (opts.sort_by) {
		case processlist_sort_by_t::time_ms:
			cmp = numeric_compare(mysql_processlist_columns_t::time_ms);
			break;
		case processlist_sort_by_t::session_id:
			cmp = numeric_compare(mysql_processlist_columns_t::session_id);
			break;
		case processlist_sort_by_t::username:
			cmp = string_compare(mysql_processlist_columns_t::username);
			break;
		case processlist_sort_by_t::hostgroup:
			cmp = numeric_compare(mysql_processlist_columns_t::hostgroup);
			break;
		case processlist_sort_by_t::command:
			cmp = string_compare(mysql_processlist_columns_t::command);
			break;
		case processlist_sort_by_t::none:
		default:
			cmp = 0;
			break;
	}

	if (cmp != 0) {
		return opts.sort_desc ? (cmp > 0) : (cmp < 0);
	}

	return lhs_session_id < rhs_session_id;
}

/**
 * @brief Apply typed filtering, sorting, and pagination to MySQL processlist rows.
 *
 * This post-processing stage is intentionally local to `SQL3_Processlist()` so
 * the same API can serve:
 * - legacy Admin stats refreshes (options disabled, full result)
 * - MCP live queries (options enabled with filters and page controls)
 *
 * @param result Mutable resultset generated by `SQL3_Processlist()`.
 * @param opts Query options controlling filtering/sorting/pagination.
 */
static void apply_mysql_processlist_query_options(SQLite3_result* result, const processlist_query_options_t& opts) {
	if (!result || !opts.enabled) {
		return;
	}

	std::vector<SQLite3_row*> filtered_rows;
	filtered_rows.reserve(result->rows.size());

	for (SQLite3_row* row : result->rows) {
		if (mysql_pl_row_matches(row, opts)) {
			filtered_rows.push_back(row);
		} else {
			delete row;
		}
	}

	if (opts.sort_by != processlist_sort_by_t::none && filtered_rows.size() > 1) {
		std::stable_sort(
			filtered_rows.begin(),
			filtered_rows.end(),
			[&opts](const SQLite3_row* lhs, const SQLite3_row* rhs) {
				return mysql_pl_row_less(lhs, rhs, opts);
			}
		);
	}

	size_t begin = std::min<size_t>(opts.offset, filtered_rows.size());
	size_t end = begin;
	if (opts.disable_pagination) {
		begin = 0;
		end = filtered_rows.size();
	} else {
		const uint64_t requested_end = static_cast<uint64_t>(begin) + static_cast<uint64_t>(opts.limit);
		end = std::min<size_t>(filtered_rows.size(), static_cast<size_t>(requested_end));
	}

	std::vector<SQLite3_row*> paged_rows;
	paged_rows.reserve(end > begin ? (end - begin) : 0);

	for (size_t idx = 0; idx < filtered_rows.size(); ++idx) {
		SQLite3_row* row = filtered_rows[idx];
		if (idx >= begin && idx < end) {
			paged_rows.push_back(row);
		} else {
			delete row;
		}
	}

	result->rows.swap(paged_rows);
	result->rows_count = static_cast<int>(result->rows.size());
}

} // namespace

SQLite3_result * MySQL_Threads_Handler::SQL3_Processlist(processlist_config_t args) {
	const int colnum=16;
        char port[NI_MAXSERV];
	proxy_debug(PROXY_DEBUG_MYSQL_CONNECTION, 4, "Dumping MySQL Processlist\n");
	SQLite3_result *result=new SQLite3_result(colnum);
	result->add_column_definition(SQLITE_TEXT,"ThreadID");
	result->add_column_definition(SQLITE_TEXT,"SessionID");
	result->add_column_definition(SQLITE_TEXT,"user");
	result->add_column_definition(SQLITE_TEXT,"db");
	result->add_column_definition(SQLITE_TEXT,"cli_host");
	result->add_column_definition(SQLITE_TEXT,"cli_port");
	result->add_column_definition(SQLITE_TEXT,"hostgroup");
	result->add_column_definition(SQLITE_TEXT,"l_srv_host");
	result->add_column_definition(SQLITE_TEXT,"l_srv_port");
	result->add_column_definition(SQLITE_TEXT,"srv_host");
	result->add_column_definition(SQLITE_TEXT,"srv_port");
	result->add_column_definition(SQLITE_TEXT,"command");
	result->add_column_definition(SQLITE_TEXT,"time_ms");
	result->add_column_definition(SQLITE_TEXT,"info");
	result->add_column_definition(SQLITE_TEXT,"status_flags");
	result->add_column_definition(SQLITE_TEXT,"extended_info");
	unsigned int i;
	unsigned int i2;
//	signal_all_threads(1);
	i2=num_threads;
#ifdef IDLE_THREADS
	if (mysql_idle_threads_enabled()) {
		i2+=num_threads;
	}
#endif // IDLE_THREADS

	for (i=0;i<i2;i++) {
		MySQL_Thread *thr=NULL;
		if (i<num_threads && mysql_threads) {
			thr=(MySQL_Thread *)mysql_threads[i].worker;
#ifdef IDLE_THREADS
		} else {
			if (mysql_idle_threads_enabled() && args.show_idle_session && mysql_threads_idles) {
				thr=(MySQL_Thread *)mysql_threads_idles[i-num_threads].worker;
			}
#endif // IDLE_THREADS
		}
		if (thr==NULL) break; // quick exit, at least one thread is not ready
		pthread_mutex_lock(&thr->thread_mutex);
		unsigned int j;
		for (j=0; j<thr->mysql_sessions->len; j++) {
			MySQL_Session *sess=(MySQL_Session *)thr->mysql_sessions->pdata[j];
#if defined(PROXYSQL_EPOLL_ENGINE) && defined(IDLE_THREADS)
			// The epoll engine replaces idle threads on every worker, in poll and in epoll mode:
			// with session_idle_show_processlist=false the sessions an idle thread would hold
			// (idle for at least session_idle_ms) are hidden, as idle threads did.
			if (!args.show_idle_session && mysql_workers_replace_idle_threads() &&
				sess->IdleTime() >= (unsigned long long)variables.session_idle_ms * 1000 &&
				thr->session_idle_for_idle_threads<MySQL_Thread, MySQL_Session>(sess)) {
				continue;
			}
#endif // PROXYSQL_EPOLL_ENGINE && IDLE_THREADS
			if (sess->client_myds) {
				char buf[1024];
				char **pta=(char **)malloc(sizeof(char *)*colnum);
				snprintf(buf, sizeof(buf), "%u", i);
				pta[0]=strdup(buf);
				snprintf(buf, sizeof(buf), "%u", sess->thread_session_id);
				pta[1]=strdup(buf);
				MySQL_Connection_userinfo *ui=sess->client_myds->myconn->userinfo;
				pta[2]=NULL;
				pta[3]=NULL;
				if (ui) {
					if (ui->username) {
						pta[2]=strdup(ui->username);
					} else {
						pta[2]=strdup("unauthenticated user");
					}
					if (ui->schemaname) {
						pta[3]=strdup(ui->schemaname);
					}
				}

				if (sess->mirror==false) {
					switch (sess->client_myds->client_addr->sa_family) {
						case AF_INET:
							if (sess->client_myds->addr.addr != NULL) {
								pta[4] = strdup(sess->client_myds->addr.addr);
								snprintf(port, sizeof(port), "%d", sess->client_myds->addr.port);
								pta[5] = strdup(port);
							} else {
								struct sockaddr_in *ipv4 = (struct sockaddr_in *)sess->client_myds->client_addr;
								inet_ntop(sess->client_myds->client_addr->sa_family, &ipv4->sin_addr, buf, INET_ADDRSTRLEN);
								pta[4] = strdup(buf);
								snprintf(port, sizeof(port), "%d", ntohs(ipv4->sin_port));
								pta[5] = strdup(port);
							}
							break;
						case AF_INET6:
							if (sess->client_myds->addr.addr != NULL) {
								pta[4] = strdup(sess->client_myds->addr.addr);
								snprintf(port, sizeof(port), "%d", sess->client_myds->addr.port);
								pta[5] = strdup(port);
							} else {
								struct sockaddr_in6 *ipv6 = (struct sockaddr_in6 *)sess->client_myds->client_addr;
								inet_ntop(sess->client_myds->client_addr->sa_family, &ipv6->sin6_addr, buf, INET6_ADDRSTRLEN);
								pta[4] = strdup(buf);
								snprintf(port, sizeof(port), "%d", ntohs(ipv6->sin6_port));
								pta[5] = strdup(port);
							}
							break;
						default:
							pta[4] = strdup("localhost");
							pta[5] = NULL;
							break;
					}
				} else {
					pta[4] = strdup("mirror_internal");
					pta[5] = NULL;
				}
				snprintf(buf, sizeof(buf), "%d", sess->current_hostgroup);
				pta[6]=strdup(buf);
				if (sess->mybe && sess->mybe->server_myds && sess->mybe->server_myds->myconn) {
					MySQL_Connection *mc=sess->mybe->server_myds->myconn;


					struct sockaddr addr;
					socklen_t addr_len=sizeof(struct sockaddr);
					memset(&addr,0,addr_len);
					int rc;
					rc=getsockname(mc->fd, &addr, &addr_len);
					if (rc==0) {
						switch (addr.sa_family) {
							case AF_INET: {
								struct sockaddr_in *ipv4 = (struct sockaddr_in *)&addr;
								inet_ntop(addr.sa_family, &ipv4->sin_addr, buf, INET_ADDRSTRLEN);
								pta[7] = strdup(buf);
								snprintf(port, sizeof(port), "%d", ntohs(ipv4->sin_port));
								pta[8] = strdup(port);
								break;
								}
							case AF_INET6: {
								struct sockaddr_in6 *ipv6 = (struct sockaddr_in6 *)&addr;
								inet_ntop(addr.sa_family, &ipv6->sin6_addr, buf, INET6_ADDRSTRLEN);
								pta[7] = strdup(buf);
								snprintf(port, sizeof(port), "%d", ntohs(ipv6->sin6_port));
								pta[8] = strdup(port);
								break;
								}
							default:
								pta[7] = strdup("localhost");
								pta[8] = NULL;
								break;
						}
					} else {
						pta[7]=NULL;
						pta[8]=NULL;
					}

					pta[9]=strdup(mc->parent->address);
					snprintf(buf, sizeof(buf), "%d", mc->parent->port);
					pta[10]=strdup(buf);
					pta[13] = sess->get_current_query(args.max_query_length);
					snprintf(buf, sizeof(buf), "%d", mc->status_flags);
					pta[14]=strdup(buf);
				} else {
					pta[7]=NULL;
					pta[8]=NULL;
					pta[9]=NULL;
					pta[10]=NULL;
					pta[13]=NULL;
					pta[14]=NULL;
				}
				switch (sess->status) {
					case CONNECTING_SERVER:
						pta[11]=strdup("Connect");
						break;
#ifdef PROXYSQL40
					case WAITING_AWS_IAM_TOKEN:
						pta[11]=strdup("Waiting AWS IAM token");
						break;
#endif // PROXYSQL40
					case PROCESSING_QUERY:
						if (sess->pause_until > sess->thread->curtime) {
							pta[11]=strdup("Delay");
						} else {
							pta[11]=strdup("Query");
						}
						break;
					case WAITING_CLIENT_DATA:
						pta[11]=strdup("Sleep");
						break;
					case CHANGING_USER_SERVER:
                                                pta[11]=strdup("Changing user server");
                                                break;
					case CHANGING_USER_CLIENT:
						pta[11]=strdup("Change user client");
						break;
					case RESETTING_CONNECTION:
                                                pta[11]=strdup("Resetting connection");
                                                break;
					case CHANGING_SCHEMA:
						pta[11]=strdup("InitDB");
						break;
					case PROCESSING_STMT_EXECUTE:
						pta[11]=strdup("Execute");
						break;
					case PROCESSING_STMT_PREPARE:
						pta[11]=strdup("Prepare");
						break;
					case CONNECTING_CLIENT:
                                                pta[11]=strdup("Connecting client");
                                                break;
					case PINGING_SERVER:
                                                pta[11]=strdup("Pinging server");
                                                break;
					case WAITING_SERVER_DATA:
                                                pta[11]=strdup("Waiting server data");
                                                break;
					case CHANGING_CHARSET:
                                                pta[11]=strdup("Changing charset");
                                                break;
					case CHANGING_AUTOCOMMIT:
                                                pta[11]=strdup("Changing autocommit");
                                                break;
					case SETTING_INIT_CONNECT:
                                                pta[11]=strdup("Setting init connect");
                                                break;
/*
					case SETTING_SQL_LOG_BIN:
                                                pta[11]=strdup("Set log bin");
                                                break;
					case SETTING_SQL_MODE:
                                                pta[11]=strdup("Set SQL mode");
                                                break;
					case SETTING_TIME_ZONE:
                                                pta[11]=strdup("Set TZ");
                                                break;
*/
					case SETTING_VARIABLE:
						{
							int idx = sess->changing_variable_idx;
							if (idx < SQL_NAME_LAST_HIGH_WM) {
								char buf[128];
								snprintf(buf, sizeof(buf), "Setting variable %s", mysql_tracked_variables[idx].set_variable_name);
								pta[11]=strdup(buf);
							} else {
								pta[11]=strdup("Setting variable");
							}
						}
                                                break;
					case FAST_FORWARD:
                                                pta[11]=strdup("Fast forward");
                                                break;
					case session_status___NONE:
                                                pta[11]=strdup("None");
                                                break;
					default:
						snprintf(buf, sizeof(buf), "%d", sess->status);
						pta[11]=strdup(buf);
						break;
				}
				if (sess->mirror==false) {
					int idx = sess->client_myds->poll_fds_idx;
					// Pool waiters can be outside poll; their session age remains available.
					unsigned long long last_time = sess->start_time;
					auto& polls = sess->thread->mypolls;
					if (idx >= 0 && static_cast<unsigned int>(idx) < polls.len &&
						polls.myds[idx] == sess->client_myds) {
						last_time = std::max(polls.last_sent[idx], polls.last_recv[idx]);
					}
					if (last_time>sess->thread->curtime) {
						last_time=sess->thread->curtime;
					}
					snprintf(buf, sizeof(buf), "%llu", (sess->thread->curtime - last_time)/1000 );
				} else {
					// for mirror session we only consider the start time
					snprintf(buf, sizeof(buf), "%llu", (sess->thread->curtime - sess->start_time)/1000 );
				}
				pta[12]=strdup(buf);

				pta[15]=NULL;
				if (args.show_extended) {
					json j;
					sess->generate_proxysql_internal_session_json(j);
					if (args.show_extended == 2) {
						std::string s = j.dump(4, ' ', false, json::error_handler_t::replace);
						pta[15] = strdup(s.c_str());
					} else {
						std::string s = j.dump(-1, ' ', false, json::error_handler_t::replace);
						pta[15] = strdup(s.c_str());
					}
				}
				result->add_row(pta);
				unsigned int k;
				for (k=0; k<colnum; k++) {
					if (pta[k])
						free(pta[k]);
				}
				free(pta);
			}
		}
		pthread_mutex_unlock(&thr->thread_mutex);
	}

	/**
	 * Apply optional in-memory query options used by MCP and other internal
	 * consumers. Legacy callers keep `query_options.enabled=false`, so their
	 * behavior remains unchanged and they still receive the full processlist.
	 */
	apply_mysql_processlist_query_options(result, args.query_options);

	return result;
}

void MySQL_Threads_Handler::signal_all_threads(unsigned char _c) {
	unsigned int i;
	unsigned char c=_c;
	if (mysql_threads==0) return;
	for (i=0;i<num_threads;i++) {
		MySQL_Thread *thr=(MySQL_Thread *)mysql_threads[i].worker;
		if (thr==NULL) return; // quick exit, at least one thread is not ready
		int fd=thr->pipefd[1];
		if (write(fd,&c,1)==-1) {
			proxy_error("Error during write in signal_all_threads()\n");
		}
	}
#ifdef IDLE_THREADS
	if (mysql_idle_threads_enabled())
	for (i=0;i<num_threads;i++) {
		MySQL_Thread *thr=(MySQL_Thread *)mysql_threads_idles[i].worker;
		if (thr==NULL) return; // quick exit, at least one thread is not ready
		int fd=thr->pipefd[1];
		if (write(fd,&c,1)==-1) {
			proxy_error("Error during write in signal_all_threads()\n");
		}
	}
#endif // IDLE_THREADS
}

void MySQL_Threads_Handler::kill_connection_or_query(uint32_t _thread_session_id, bool query, char *username) {
	unsigned int i;
	for (i=0;i<num_threads;i++) {
		MySQL_Thread *thr=(MySQL_Thread *)mysql_threads[i].worker;
		thr_id_usr *tu = (thr_id_usr *)malloc(sizeof(thr_id_usr));
		tu->id = _thread_session_id;
		tu->username = strdup(username);
		pthread_mutex_lock(&thr->kq.m);
		if (query) {
			thr->kq.query_ids.push_back(tu);
		} else {
			thr->kq.conn_ids.push_back(tu);
		}
		pthread_mutex_unlock(&thr->kq.m);

	}
#ifdef IDLE_THREADS
	if (mysql_idle_threads_enabled()) {
		for (i=0;i<num_threads;i++) {
			MySQL_Thread *thr=(MySQL_Thread *)mysql_threads_idles[i].worker;
			thr_id_usr *tu = (thr_id_usr *)malloc(sizeof(thr_id_usr));
			tu->id = _thread_session_id;
			tu->username = strdup(username);
			pthread_mutex_lock(&thr->kq.m);
			if (query) {
				thr->kq.query_ids.push_back(tu);
			} else {
				thr->kq.conn_ids.push_back(tu);
			}
			pthread_mutex_unlock(&thr->kq.m);
		}
	}
#endif
	signal_all_threads(0);
}

bool MySQL_Threads_Handler::kill_session(uint32_t _thread_session_id) {
	bool ret=false;
	unsigned int i;
	signal_all_threads(1);
	for (i=0;i<num_threads;i++) {
		MySQL_Thread *thr=(MySQL_Thread *)mysql_threads[i].worker;
		pthread_mutex_lock(&thr->thread_mutex);
	}
#ifdef IDLE_THREADS
	if (mysql_idle_threads_enabled())
	for (i=0;i<num_threads;i++) {
		MySQL_Thread *thr=(MySQL_Thread *)mysql_threads_idles[i].worker;
		pthread_mutex_lock(&thr->thread_mutex);
	}
#endif // IDLE_THREADS
	for (i=0;i<num_threads;i++) {
		MySQL_Thread *thr=(MySQL_Thread *)mysql_threads[i].worker;
		unsigned int j;
		for (j=0; j<thr->mysql_sessions->len; j++) {
			MySQL_Session *sess=(MySQL_Session *)thr->mysql_sessions->pdata[j];
			if (sess->thread_session_id==_thread_session_id) {
				sess->killed=true;
#ifdef PROXYSQL_EPOLL_ENGINE
				// The thread is woken by signal_all_threads() above.
				if (thr->epoll_state) thr->epoll_state->mark_ready(sess->epoll);
#endif // PROXYSQL_EPOLL_ENGINE
				ret=true;
				goto __exit_kill_session;
			}
		}
	}
#ifdef IDLE_THREADS
	if (mysql_idle_threads_enabled())
	for (i=0;i<num_threads;i++) {
		MySQL_Thread *thr=(MySQL_Thread *)mysql_threads_idles[i].worker;
		unsigned int j;
		for (j=0; j<thr->mysql_sessions->len; j++) {
			MySQL_Session *sess=(MySQL_Session *)thr->mysql_sessions->pdata[j];
			if (sess->thread_session_id==_thread_session_id) {
				sess->killed=true;
				ret=true;
				goto __exit_kill_session;
			}
		}
	}
#endif // IDLE_THREADS
__exit_kill_session:
	for (i=0;i<num_threads;i++) {
		MySQL_Thread *thr=(MySQL_Thread *)mysql_threads[i].worker;
		pthread_mutex_unlock(&thr->thread_mutex);
	}
#ifdef IDLE_THREADS
	if (mysql_idle_threads_enabled())
	for (i=0;i<num_threads;i++) {
		MySQL_Thread *thr=(MySQL_Thread *)mysql_threads_idles[i].worker;
		pthread_mutex_unlock(&thr->thread_mutex);
	}
#endif // IDLE_THREADS
	return ret;
}

unsigned long long MySQL_Threads_Handler::get_total_mirror_queue() {
	if ((__sync_fetch_and_add(&status_variables.threads_initialized, 0) == 0) || this->shutdown_) return 0;
	unsigned long long q=0;
	unsigned int i;
	for (i=0;i<num_threads;i++) {
		if (mysql_threads) {
			MySQL_Thread *thr=(MySQL_Thread *)mysql_threads[i].worker;
			if (thr)
				q+=thr->mirror_queue_mysql_sessions->len; // this is a dirty read
		}
	}
	this->status_variables.p_gauge_array[p_th_gauge::mirror_queue_lengths]->Set(q);

	return q;
}


unsigned long long MySQL_Threads_Handler::get_status_variable(
	enum MySQL_Thread_status_variable v_idx,
	p_th_counter::metric m_idx,
	unsigned long long conv
) {
	if ((__sync_fetch_and_add(&status_variables.threads_initialized, 0) == 0) || this->shutdown_) return 0;
	unsigned long long q=0;
	unsigned int i;
	for (i=0;i<num_threads;i++) {
		if (mysql_threads) {
			MySQL_Thread *thr=(MySQL_Thread *)mysql_threads[i].worker;
			if (thr)
				q+=__sync_fetch_and_add(&thr->status_variables.stvar[v_idx],0);
		}
	}
#ifdef IDLE_THREADS
	if (mysql_idle_threads_enabled())
	for (i=0;i<num_threads;i++) {
		if (mysql_threads_idles) {
			MySQL_Thread *thr=(MySQL_Thread *)mysql_threads_idles[i].worker;
			if (thr)
				q+=__sync_fetch_and_add(&thr->status_variables.stvar[v_idx],0);
		}
	}
#endif // IDLE_THREADS
	if (m_idx != p_th_counter::SIZE_) {
		const auto& cur_val = status_variables.p_counter_array[m_idx]->Value();
		double final_val = 0;

		if (conv != 0) {
			final_val = (q - (cur_val * conv)) / conv;
		} else {
			final_val = q - cur_val;
		}

		status_variables.p_counter_array[m_idx]->Increment(final_val);
	}
	return q;

}

unsigned long long MySQL_Threads_Handler::get_status_variable(
	enum MySQL_Thread_status_variable v_idx,
	p_th_gauge::metric m_idx,
	unsigned long long conv
) {
	if ((__sync_fetch_and_add(&status_variables.threads_initialized, 0) == 0) || this->shutdown_) return 0;
	unsigned long long q=0;
	unsigned int i;
	for (i=0;i<num_threads;i++) {
		if (mysql_threads) {
			MySQL_Thread *thr=(MySQL_Thread *)mysql_threads[i].worker;
			if (thr)
				q+=__sync_fetch_and_add(&thr->status_variables.stvar[v_idx],0);
		}
	}
#ifdef IDLE_THREADS
	if (mysql_idle_threads_enabled())
	for (i=0;i<num_threads;i++) {
		if (mysql_threads_idles) {
			MySQL_Thread *thr=(MySQL_Thread *)mysql_threads_idles[i].worker;
			if (thr)
				q+=__sync_fetch_and_add(&thr->status_variables.stvar[v_idx],0);
		}
	}
#endif // IDLE_THREADS
	if (m_idx != p_th_gauge::SIZE_) {
		double final_val = 0;

		if (conv != 0) {
			final_val = q / static_cast<double>(conv);
		} else {
			final_val = q;
		}

		status_variables.p_gauge_array[m_idx]->Set(final_val);
	}
	return q;

}

unsigned int MySQL_Threads_Handler::get_active_transations() {
	if ((__sync_fetch_and_add(&status_variables.threads_initialized, 0) == 0) || this->shutdown_) return 0;
	unsigned long long q=0;
	unsigned int i;
	for (i=0;i<num_threads;i++) {
		if (mysql_threads) {
			MySQL_Thread *thr=(MySQL_Thread *)mysql_threads[i].worker;
			if (thr)
				q+=__sync_fetch_and_add(&thr->status_variables.active_transactions,0);
		}
	}
	this->status_variables.p_gauge_array[p_th_gauge::active_transactions]->Set(q);

	return q;
}

#ifdef IDLE_THREADS
unsigned int MySQL_Threads_Handler::get_non_idle_client_connections() {
	if ((__sync_fetch_and_add(&status_variables.threads_initialized, 0) == 0) || this->shutdown_) return 0;
	unsigned long long q=0;
	unsigned int i;
	for (i=0;i<num_threads;i++) {
		if (mysql_threads) {
			MySQL_Thread *thr=(MySQL_Thread *)mysql_threads[i].worker;
			if (thr) {
#ifdef PROXYSQL_EPOLL_ENGINE
				// When the epoll engine replaces idle threads, the sessions an idle thread would
				// hold are not counted: in epoll mode only the sessions that are not PARKED
				// count, in poll mode those found idle at the last maintenance tick are skipped.
				if (mysql_workers_replace_idle_threads()) {
					if (thr->epoll_mode_active.load(std::memory_order_relaxed)) {
						q += thr->epoll_stats.active_sessions.load(std::memory_order_relaxed);
					} else {
						const unsigned long long len = __sync_fetch_and_add(&thr->mysql_sessions->len, 0);
						const unsigned long long idle = thr->epoll_stats.poll_idle_sessions.load(std::memory_order_relaxed);
						q += len - std::min(len, idle);
					}
				} else
#endif // PROXYSQL_EPOLL_ENGINE
				q+=__sync_fetch_and_add(&thr->mysql_sessions->len,0);
			}
		}
	}
	this->status_variables.p_gauge_array[p_th_gauge::client_connections_non_idle]->Set(q);

	return q;
}
#endif // IDLE_THREADS

unsigned long long MySQL_Threads_Handler::get_mysql_backend_buffers_bytes() {
	if ((__sync_fetch_and_add(&status_variables.threads_initialized, 0) == 0) || this->shutdown_) return 0;
	unsigned long long q=0;
	unsigned int i;
	for (i=0;i<num_threads;i++) {
		if (mysql_threads) {
			MySQL_Thread *thr=(MySQL_Thread *)mysql_threads[i].worker;
			if (thr)
				q+=__sync_fetch_and_add(&thr->status_variables.stvar[st_var_mysql_backend_buffers_bytes],0);
		}
	}
	this->status_variables.p_gauge_array[p_th_gauge::mysql_backend_buffers_bytes]->Set(q);

	return q;
}

unsigned long long MySQL_Threads_Handler::get_mysql_frontend_buffers_bytes() {
	if ((__sync_fetch_and_add(&status_variables.threads_initialized, 0) == 0) || this->shutdown_) return 0;
	unsigned long long q=0;
	unsigned int i;
	for (i=0;i<num_threads;i++) {
		if (mysql_threads) {
			MySQL_Thread *thr=(MySQL_Thread *)mysql_threads[i].worker;
			if (thr)
				q+=__sync_fetch_and_add(&thr->status_variables.stvar[st_var_mysql_frontend_buffers_bytes],0);
		}
	}
#ifdef IDLE_THREADS
	if (mysql_idle_threads_enabled())
	for (i=0;i<num_threads;i++) {
		if (mysql_threads_idles) {
			MySQL_Thread *thr=(MySQL_Thread *)mysql_threads_idles[i].worker;
			if (thr)
				q+=__sync_fetch_and_add(&thr->status_variables.stvar[st_var_mysql_frontend_buffers_bytes],0);
		}
	}
#endif // IDLE_THREADS
	this->status_variables.p_gauge_array[p_th_gauge::mysql_frontend_buffers_bytes]->Set(q);

	return q;
}

unsigned long long MySQL_Threads_Handler::get_mysql_session_internal_bytes() {
	if ((__sync_fetch_and_add(&status_variables.threads_initialized, 0) == 0) || this->shutdown_) return 0;
	unsigned long long q=0;
	unsigned int i;
	for (i=0;i<num_threads;i++) {
		if (mysql_threads) {
			MySQL_Thread *thr=(MySQL_Thread *)mysql_threads[i].worker;
			if (thr)
				q+=__sync_fetch_and_add(&thr->status_variables.stvar[st_var_mysql_session_internal_bytes],0);
		}
#ifdef IDLE_THREADS
	if (mysql_idle_threads_enabled())
		if (mysql_threads_idles) {
			MySQL_Thread *thr=(MySQL_Thread *)mysql_threads_idles[i].worker;
			if (thr)
				q+=__sync_fetch_and_add(&thr->status_variables.stvar[st_var_mysql_session_internal_bytes],0);
		}
#endif // IDLE_THREADS
	}
	this->status_variables.p_gauge_array[p_th_gauge::mysql_session_internal_bytes]->Set(q);

	return q;
}

void MySQL_Threads_Handler::p_update_metrics() {
	get_total_mirror_queue();
	get_active_transations();
#ifdef IDLE_THREADS
	get_non_idle_client_connections();
#endif // IDLE_THREADS
	for (unsigned int i=0; i<sizeof(MySQL_Thread_status_variables_counter_array)/sizeof(mythr_st_vars_t) ; i++) {
		if (MySQL_Thread_status_variables_counter_array[i].name) {
			get_status_variable(
				MySQL_Thread_status_variables_counter_array[i].v_idx,
				MySQL_Thread_status_variables_counter_array[i].m_idx,
				MySQL_Thread_status_variables_counter_array[i].conv
			);
		}
	}
	// Gauge variables
	for (unsigned int i=0; i<sizeof(MySQL_Thread_status_variables_gauge_array)/sizeof(mythr_g_st_vars_t) ; i++) {
		if (MySQL_Thread_status_variables_gauge_array[i].name) {
			get_status_variable(
				MySQL_Thread_status_variables_gauge_array[i].v_idx,
				MySQL_Thread_status_variables_gauge_array[i].m_idx,
				MySQL_Thread_status_variables_gauge_array[i].conv
			);
		}
	}
	this->status_variables.p_gauge_array[p_th_gauge::mysql_wait_timeout]->Set(this->variables.wait_timeout);
	this->status_variables.p_gauge_array[p_th_gauge::mysql_monitor_ping_interval]->Set(this->variables.monitor_ping_interval/1000.0);
	this->status_variables.p_gauge_array[p_th_gauge::mysql_max_connections]->Set(this->variables.max_connections);
	this->status_variables.p_gauge_array[p_th_gauge::mysql_monitor_enabled]->Set(this->variables.monitor_enabled);
	this->status_variables.p_gauge_array[p_th_gauge::mysql_monitor_ping_timeout]->Set(this->variables.monitor_ping_timeout/1000.0);
	this->status_variables.p_gauge_array[p_th_gauge::mysql_monitor_ping_max_failures]->Set(this->variables.monitor_ping_max_failures);
	this->status_variables.p_gauge_array[p_th_gauge::mysql_monitor_aws_rds_topology_discovery_interval]->Set(this->variables.monitor_aws_rds_topology_discovery_interval);
	this->status_variables.p_gauge_array[p_th_gauge::mysql_monitor_read_only_interval]->Set(this->variables.monitor_read_only_interval/1000.0);
	this->status_variables.p_gauge_array[p_th_gauge::mysql_monitor_read_only_timeout]->Set(this->variables.monitor_read_only_timeout/1000.0);
	this->status_variables.p_gauge_array[p_th_gauge::mysql_monitor_writer_is_also_reader]->Set(this->variables.monitor_writer_is_also_reader);
	this->status_variables.p_gauge_array[p_th_gauge::mysql_monitor_replication_lag_group_by_host]->Set(this->variables.monitor_replication_lag_group_by_host);
	this->status_variables.p_gauge_array[p_th_gauge::mysql_monitor_replication_lag_interval]->Set(this->variables.monitor_replication_lag_interval/1000.0);
	this->status_variables.p_gauge_array[p_th_gauge::mysql_monitor_replication_lag_timeout]->Set(this->variables.monitor_replication_lag_timeout/1000.0);
	this->status_variables.p_gauge_array[p_th_gauge::mysql_monitor_history]->Set(this->variables.monitor_history/1000.0);
}

/**
 * @brief Retrieves memory statistics for the MySQL thread.
 * 
 * This function calculates memory statistics for the MySQL thread, including backend and frontend buffers,
 * as well as memory usage for internal session structures.
 * 
 * Memory statistics are stored in the `status_variables` object, particularly in the `stvar` array.
 * 
 * If there are active MySQL sessions associated with the thread, additional memory statistics are computed
 * based on session-related data structures and buffers.
 * 
 * @note This function assumes that the `Memory_Stats()` function is implemented for MySQL_Session objects to retrieve session memory statistics.
 */
void MySQL_Thread::Get_Memory_Stats() {
	unsigned int i;
	status_variables.stvar[st_var_mysql_backend_buffers_bytes]=0;
	status_variables.stvar[st_var_mysql_frontend_buffers_bytes]=0;
	status_variables.stvar[st_var_mysql_session_internal_bytes]=sizeof(MySQL_Thread);
	if (mysql_sessions) {
		status_variables.stvar[st_var_mysql_session_internal_bytes]+=(mysql_sessions->size)*sizeof(MySQL_Session *);
		if (epoll_thread==false) {
			for (i=0; i<mysql_sessions->len; i++) {
				MySQL_Session *sess=(MySQL_Session *)mysql_sessions->index(i);
				sess->Memory_Stats();
			}
		} else {
#ifdef PROXYSQL31
			// Epoll/idle worker: sessions may be owned/moved by another thread,
			// so their rings cannot be inspected safely. Report a conservative
			// per-connection upper bound: the input ring plus the largest output
			// ring a compressed connection can grow to. The per-session path
			// used by normal workers reports the actual capacities.
			status_variables.stvar[st_var_mysql_frontend_buffers_bytes]+=(mysql_sessions->len * (QUEUE_IN_DEFAULT_SIZE + QUEUE_OUT_COMPRESSED_SIZE));
#else
			status_variables.stvar[st_var_mysql_frontend_buffers_bytes]+=(mysql_sessions->len * QUEUE_T_DEFAULT_SIZE * 2);
#endif
			status_variables.stvar[st_var_mysql_session_internal_bytes]+=(mysql_sessions->len * sizeof(MySQL_Connection));
#if !defined(__FreeBSD__) && !defined(__APPLE__)
			status_variables.stvar[st_var_mysql_session_internal_bytes]+=((sizeof(int) + sizeof(int) + sizeof(std::_Rb_tree_node_base)) * mysql_sessions->len );
#else
			status_variables.stvar[st_var_mysql_session_internal_bytes]+=((sizeof(int) + sizeof(int) + 32) * mysql_sessions->len );
#endif
		}
  }
}


/**
 * @brief Retrieves a MySQL connection from the local cache based on specified criteria.
 * 
 * This function retrieves a MySQL connection from the local cache managed by the MySQL_Thread instance.
 * It searches for a suitable connection based on the provided parameters such as host group ID, session information,
 * GTID UUID, GTID transaction ID, and maximum lag time. If a matching connection is found, it is removed from the
 * cache and returned to the caller.
 * 
 * @param _hid The host group ID to which the connection belongs.
 * @param sess The MySQL session associated with the connection.
 * @param gtid_uuid The GTID UUID used for replication, or NULL if not used.
 * @param gtid_trxid The GTID transaction ID.
 * @param max_lag_ms The maximum lag time allowed for the connection in milliseconds.
 * @return A pointer to the retrieved MySQL connection if found; otherwise, NULL.
 */
MySQL_Connection * MySQL_Thread::get_MyConn_local(
	unsigned int _hid, MySQL_Session *sess, char *gtid_uuid,
	uint64_t gtid_trxid, int max_lag_ms,
	MySQLBackendAuthType requested_type)
{
	// some sanity check
	if (sess == NULL) return NULL;
	if (sess->client_myds == NULL) return NULL;
	if (sess->client_myds->myconn == NULL) return NULL;
	if (sess->client_myds->myconn->userinfo == NULL) return NULL;
	unsigned int i;
	const uint64_t lag_now_ms = max_lag_ms >= 0 && !gtid_uuid ? monotonic_time() / 1000 : 0;
	unsigned long long session_track_backoff_until;
	// Mirror of the hot-path optimization in 'MyHGC::get_random_MySrvC()': only ENFORCED
	// mode ever writes 'MySrvC::session_track_backoff_until', so in DISABLED/OPTIONAL we
	// can skip the per-iteration atomic load entirely. The common case stays allocation-
	// and atomic-free; the branch is well-predicted because the mode changes rarely.
	const bool check_session_track_backoff =
		(mysql_thread___session_track_variables == session_track_variables::ENFORCED);
	std::vector<MySrvC *> parents; // this is a vector of srvers that needs to be excluded in case gtid_uuid is used
	MySQL_Connection *c=NULL;
	MySQL_Connection *client_conn = sess->client_myds->myconn;
	bool use_aws_locality = false;
#ifdef PROXYSQL40
	std::shared_ptr<const AwsLocalitySnapshot> aws_locality_snapshot;
	if (mysql_thread___aws_locality_awareness && MyHGM != nullptr &&
		MyHGM->aws_locality_manager() != nullptr) {
		aws_locality_snapshot = MyHGM->aws_locality_manager()->snapshot();
		use_aws_locality = aws_locality_snapshot != nullptr &&
			aws_locality_snapshot->enabled &&
			aws_locality_snapshot->has_hostgroup(_hid);
	}
#endif
	if (!use_aws_locality) {
	for (i=0; i<cached_connections->len;) {
		c = (MySQL_Connection *) cached_connections->index(i);

		// Skip unhealthy or non-reusable connections
		if (!c->healthy || !c->reusable) {
			++i;
			continue;
		}

		// Skip cached connections whose parent server is inside the session-tracking
		// capability backoff window. See 'MySrvC::session_track_backoff_until' for the
		// full rationale; reads are relaxed because the deadline is compared against
		// 'curtime' and small reordering is harmless.
		if (check_session_track_backoff) {
			session_track_backoff_until = c->parent->session_track_backoff_until.load(std::memory_order_relaxed);
			if (session_track_backoff_until > curtime) {
				++i;
				continue;
			}
		}

		if (c->parent->myhgc->hid==_hid && sess->client_myds->myconn->match_tracked_options(c)) { // options are all identical
			if (
				(gtid_uuid == NULL) || // gtid_uuid is not used
				(gtid_uuid && find(parents.begin(), parents.end(), c->parent) == parents.end()) // the server is currently not excluded
			) {
				if (c->requires_CHANGE_USER(client_conn, requested_type)==false) { // CHANGE_USER is not required
					char *schema = client_conn->userinfo->schemaname;
					if (strcmp(c->userinfo->schemaname,schema)==0) { // same schema
						unsigned int not_match = 0; // number of not matching session variables
						c->number_of_matching_session_variables(client_conn, not_match);
						if (not_match == 0) { // all session variables match
							if (gtid_uuid) { // gtid_uuid is used
								// we first check if we already excluded this parent (MySQL Server)
								MySrvC *mysrvc = c->parent;
								std::vector<MySrvC *>::iterator it;
								it = find(parents.begin(), parents.end(), mysrvc);
								if (it == parents.end()) {
									// we didn't exclude this server (yet?)
									bool gtid_found = false;
									gtid_found = MyHGM->gtid_exists(mysrvc, gtid_uuid, gtid_trxid);
									if (gtid_found) { // this server has the correct GTID
										c=(MySQL_Connection *)cached_connections->remove_index_fast(i);
										return c;
									} else {
										parents.push_back(mysrvc); // stop evaluating this server
									}
								}
							} else { // gtid_is not used
								if (max_lag_ms >= 0) {
									if (!c->parent->meets_aws_aurora_lag_limit(max_lag_ms, lag_now_ms)) {
										status_variables.stvar[st_var_aws_aurora_replicas_skipped_during_query]++;
										++i;
										continue;
									}
								}
								// return the connection
								c=(MySQL_Connection *)cached_connections->remove_index_fast(i);
								return c;
							}
						}
					}
				}
			}
		}
		++i;
	}
	return NULL;
	}

#ifdef PROXYSQL40
	const bool is_session_track_backoff_enabled = check_session_track_backoff;
	const int max_lag_ms_local = max_lag_ms;
	const char* requested_schema = client_conn->userinfo ? client_conn->userinfo->schemaname : nullptr;
	MySQL_Connection* requested_connection = client_conn;
	const MySQLBackendAuthType requested_auth_type = requested_type;
	const time_t current_time = curtime;
	auto& thread_status_variables = status_variables;

	auto connection_is_eligible = [requested_connection, requested_auth_type, requested_schema,
		is_session_track_backoff_enabled, max_lag_ms_local, current_time, lag_now_ms,
			&thread_status_variables, gtid_uuid, _hid](
		MySQL_Connection* candidate, bool record_lag_skip) -> bool {
		if (!candidate->healthy || !candidate->reusable) {
			return false;
		}
		if (is_session_track_backoff_enabled &&
			candidate->parent->session_track_backoff_until.load(std::memory_order_relaxed) > current_time) {
			return false;
		}
		if (candidate->parent->myhgc->hid != _hid ||
			!requested_connection->match_tracked_options(candidate) ||
			candidate->requires_CHANGE_USER(requested_connection, requested_auth_type)) {
			return false;
		}
			if (requested_schema != nullptr) {
				const char* candidate_schema = candidate->userinfo ? candidate->userinfo->schemaname : nullptr;
				if (candidate_schema == nullptr ||
					strcmp(candidate_schema, requested_schema) != 0) {
					return false;
				}
			}
			unsigned int not_match = 0;
		candidate->number_of_matching_session_variables(requested_connection, not_match);
		if (not_match != 0) {
			return false;
		}
		if (gtid_uuid == nullptr && max_lag_ms_local >= 0 &&
			!candidate->parent->meets_aws_aurora_lag_limit(max_lag_ms_local, lag_now_ms)) {
			if (record_lag_skip) {
				thread_status_variables.stvar[
					st_var_aws_aurora_replicas_skipped_during_query]++;
			}
			return false;
		}
		return true;
	};

	aws_locality_candidates.clear();
	// push_MyConn_local() grows this reusable storage before inserting into the
	// cache. A direct cache mutation would violate that invariant; fail neutral
	// instead of allocating in the selection path.
	if (aws_locality_candidates.capacity() < cached_connections->len) {
		return NULL;
	}
	for (i = 0; i < cached_connections->len; ++i) {
		auto* candidate = static_cast<MySQL_Connection*>(cached_connections->index(i));
		if (connection_is_eligible(candidate, true)) {
			aws_locality_candidates.push_back({candidate->parent, i});
		}
	}
	std::sort(aws_locality_candidates.begin(), aws_locality_candidates.end(),
		[](const AwsLocalityCachedCandidate& lhs,
			const AwsLocalityCachedCandidate& rhs) {
			if (lhs.parent != rhs.parent) {
				return std::less<MySrvC*>()(lhs.parent, rhs.parent);
			}
			return lhs.cached_index < rhs.cached_index;
		});

	uint64_t total_weight = 0;
	unsigned int num_candidates = 0;
	for (i = 0; i < aws_locality_candidates.size();) {
		MySrvC* parent = aws_locality_candidates[i].parent;
		unsigned int next = i + 1;
		while (next < aws_locality_candidates.size() &&
			aws_locality_candidates[next].parent == parent) {
			++next;
		}
		if (gtid_uuid != nullptr && !MyHGM->gtid_exists(parent, gtid_uuid, gtid_trxid)) {
			i = next;
			continue;
		}
		total_weight = aws_locality_saturating_add(total_weight,
			aws_locality_snapshot->effective_weight(
				_hid, parent->address, parent->port, parent->weight));
		++num_candidates;
		i = next;
	}
	const uint64_t random_value =
		(static_cast<uint64_t>(rand_fast()) << 32) |
		static_cast<uint64_t>(rand_fast());
	if (num_candidates == 0) {
		return NULL;
	}
	const bool uniform_fallback = total_weight == 0;
	const uint64_t target = uniform_fallback
		? random_value % num_candidates : random_value % total_weight;
	uint64_t cumulative = 0;
	unsigned int ordinal = 0;
	for (i = 0; i < aws_locality_candidates.size();) {
		const auto& candidate = aws_locality_candidates[i];
		MySrvC* parent = candidate.parent;
		unsigned int next = i + 1;
		while (next < aws_locality_candidates.size() &&
			aws_locality_candidates[next].parent == parent) {
			++next;
		}
		if (gtid_uuid != nullptr && !MyHGM->gtid_exists(parent, gtid_uuid, gtid_trxid)) {
			i = next;
			continue;
		}
		if (uniform_fallback) {
			if (ordinal++ == target) {
				return static_cast<MySQL_Connection*>(
					cached_connections->remove_index_fast(candidate.cached_index));
			}
			i = next;
			continue;
		}
		cumulative = aws_locality_saturating_add(cumulative,
			aws_locality_snapshot->effective_weight(
				_hid, parent->address, parent->port, parent->weight));
		if (target < cumulative) {
			return static_cast<MySQL_Connection*>(
				cached_connections->remove_index_fast(candidate.cached_index));
		}
		i = next;
	}
#endif
	return NULL;
}


/**
 * @brief Pushes a MySQL connection to the local connection pool.
 * 
 * This function is responsible for adding a MySQL connection to the local connection pool.
 * It resets the insert_id and checks if the associated server is online and the connection is idle
 * before adding it to the pool.
 * 
 * If the server is online and the connection is idle, the connection is added to the cached connections pool.
 * Otherwise, if the server is not online or the connection is not idle, the connection is pushed to the
 * global connection pool managed by MySQL_Host_Group_Manager.
 * 
 * @param c Pointer to the MySQL_Connection object to be pushed to the local connection pool.
 */
void MySQL_Thread::push_MyConn_local(MySQL_Connection *c
#ifdef PROXYSQL31
    , MySQL_Session *releasing_session
#endif
) {
	if (!c->healthy) {
		MyHGM->push_MyConn_to_pool(c);
		return;
	}

	// Cache eligible releases until the end of the worker pass, subject to
	// sharing capacity with waiting workers.
	MySrvC *mysrvc=(MySrvC *)c->parent;
	// reset insert_id #1093
	c->mysql->insert_id = 0;
	if (mysrvc->get_status() == MYSQL_SERVER_STATUS_ONLINE) {
		const unsigned n = (GloMTH && GloMTH->num_threads > 0) ? GloMTH->num_threads : 1;
		if (c->async_state_machine == ASYNC_IDLE) {
#ifdef PROXYSQL31
			if (releasing_session) releasing_session->note_backend_release(mysrvc->myhgc->hid);
			// Oversized queries require the shared-pool retirement path even
			// if the worker has enough capacity to cache every other release.
			if (GloMTH && c->largest_query_length <= static_cast<unsigned int>(GloMTH->variables.threshold_query_length) &&
				should_cache_released_connection(n, !waiter_lists.empty(), mysrvc->myhgc->pool_stats,
				mysql_thread___local_cache_starvation_factor, push_local_counter)) {
#else
			if ((push_local_counter++ % n) == 0) {
#endif // PROXYSQL31
#ifdef PROXYSQL40
				const size_t required_capacity = cached_connections->len + 1;
				if (aws_locality_candidates.capacity() < required_capacity) {
					const size_t grown_capacity = std::max<size_t>(
						32, std::max(required_capacity,
							aws_locality_candidates.capacity() * 2));
					aws_locality_candidates.reserve(grown_capacity);
				}
#endif
				cached_connections->add(c);
				return;
			}
		}
	}
	MyHGM->push_MyConn_to_pool(c);
}


/**
 * @brief Returns all locally cached MySQL connections to the global connection pool.
 * 
 * This function is responsible for returning all locally cached MySQL connections to the global connection pool.
 * It checks if there are any cached connections available, and if so, it pushes them back to the global connection pool
 * managed by MySQL_Host_Group_Manager. After returning the connections, it clears the local cached connections pool.
 */
void MySQL_Thread::return_local_connections() {
	if (cached_connections->len==0) {
		return;
	}
	MyHGM->push_MyConn_to_pool_array((MySQL_Connection **)cached_connections->pdata, cached_connections->len);
	while (cached_connections->len) {
		cached_connections->remove_index_fast(0);
	}
}

#ifdef PROXYSQL31
void MySQL_Thread::return_local_connections(unsigned int hostgroup) {
    // A fresh/incompatible checkout must publish its cached capacity, but a
    // miss in one hostgroup must not flush compatible caches for all others.
    unsigned retained = 0;
    for (unsigned i = 0; i < cached_connections->len; ++i) {
        auto *conn = static_cast<MySQL_Connection*>(cached_connections->index(i));
        if (conn->parent->myhgc->hid != hostgroup) {
            if (retained != i)
                std::swap(cached_connections->pdata[retained], cached_connections->pdata[i]);
            ++retained;
        }
    }
    const unsigned published = cached_connections->len - retained;
    if (!published) return;
    MyHGM->push_MyConn_to_pool_array(
        reinterpret_cast<MySQL_Connection**>(cached_connections->pdata + retained), published);
    while (cached_connections->len > retained)
        cached_connections->remove_index_fast(cached_connections->len - 1);
}
#endif // PROXYSQL31

/**
 * @brief Scans sessions to kill based on connection and query IDs stored in the kill queue.
 * 
 * This function scans sessions to kill based on the connection and query IDs stored in the kill queue.
 * It iterates over the MySQL sessions and checks if any session matches the IDs stored in the kill queue.
 * If a session matches, it is marked for termination.
 * 
 * For idle threads, it also scans sessions in the idle and resume sessions queues maintained by the session exchange.
 * 
 * @note This function assumes that the kill queue (kq) contains connection and query IDs to be scanned.
 * 
 * @see MySQL_Thread::Scan_Sessions_to_Kill
 */
void MySQL_Thread::Scan_Sessions_to_Kill_All() {
#ifdef PROXYSQL_EPOLL_ENGINE
	if (epoll_state) {
		// The id hash holds every session of this thread with an id: scan only the
		// targets (the queues are sent to every thread). Idle threads are not in use.
		PtrArray targets;
		std::vector<uint32_t> ids;
		for (thr_id_usr *t : kq.conn_ids) ids.push_back(t->id);
		for (thr_id_usr *t : kq.query_ids) ids.push_back(t->id);
		epoll_kill_candidates<MySQL_Thread, MySQL_Session>(targets, ids);
		if (targets.len) {
			Scan_Sessions_to_Kill(&targets);
		}
#ifdef DEBUG
		// A scan consumes one request per target: a second one for the same session is dropped below.
		for (unsigned int n = 0; n < mysql_sessions->len; n++) {
			MySQL_Session *sess = (MySQL_Session *)mysql_sessions->index(n);
			if (std::find(targets.pdata, targets.pdata + targets.len, (void *)sess) != targets.pdata + targets.len) continue;
			const uint32_t id = sess->thread_session_id;
			for (thr_id_usr *t : kq.conn_ids) assert(t->id != id);
			for (thr_id_usr *t : kq.query_ids) assert(t->id != id);
		}
#endif // DEBUG
	} else
#endif // PROXYSQL_EPOLL_ENGINE
	if (kq.conn_ids.size() + kq.query_ids.size()) {
		Scan_Sessions_to_Kill(mysql_sessions);
	}
#ifdef IDLE_THREADS
	if (mysql_idle_threads_enabled()) {
		if (kq.conn_ids.size() + kq.query_ids.size()) {
			Scan_Sessions_to_Kill(idle_mysql_sessions);
		}
		if (kq.conn_ids.size() + kq.query_ids.size()) {
			Scan_Sessions_to_Kill(resume_mysql_sessions);
		}
		if (kq.conn_ids.size() + kq.query_ids.size()) {
			pthread_mutex_lock(&myexchange.mutex_idles);
			Scan_Sessions_to_Kill(myexchange.idle_mysql_sessions);
			pthread_mutex_unlock(&myexchange.mutex_idles);
		}
		if (kq.conn_ids.size() + kq.query_ids.size()) {
			pthread_mutex_lock(&myexchange.mutex_resumes);
			Scan_Sessions_to_Kill(myexchange.resume_mysql_sessions);
			pthread_mutex_unlock(&myexchange.mutex_resumes);
		}
	}
#endif
	for (std::vector<thr_id_usr *>::iterator it=kq.conn_ids.begin(); it!=kq.conn_ids.end(); ++it) {
		thr_id_usr *t = *it;
		free(t->username);
		free(t);
	}
	for (std::vector<thr_id_usr *>::iterator it=kq.query_ids.begin(); it!=kq.query_ids.end(); ++it) {
		thr_id_usr *t = *it;
		free(t->username);
		free(t);
	}
	kq.conn_ids.clear();
	kq.query_ids.clear();
}


/**
 * @brief Scans sessions in the provided session array to mark sessions for termination based on kill queue IDs.
 * 
 * This function scans sessions in the provided session array (mysess) to identify sessions that match the connection
 * and query IDs stored in the kill queue (kq). If a session matches a connection or query ID, it is marked for termination.
 * 
 * @param mysess Pointer to the session array to be scanned.
 * 
 * @note This function assumes that the kill queue (kq) contains connection and query IDs to be scanned.
 */
void MySQL_Thread::Scan_Sessions_to_Kill(PtrArray *mysess) {
			for (unsigned int n=0; n<mysess->len && ( kq.conn_ids.size() + kq.query_ids.size() ) ; n++) {
				MySQL_Session *_sess=(MySQL_Session *)mysess->index(n);
				bool cont=true;
				for (std::vector<thr_id_usr *>::iterator it=kq.conn_ids.begin(); cont && it!=kq.conn_ids.end(); ++it) {
					thr_id_usr *t = *it;
					if (t->id == _sess->thread_session_id) {
						if (_sess->client_myds) {
						       if (strcmp(t->username,_sess->client_myds->myconn->userinfo->username)==0) {
								_sess->killed=true;
							}
						}
						cont=false;
						free(t->username);
						free(t);
						kq.conn_ids.erase(it);
					}
				}
				for (std::vector<thr_id_usr *>::iterator it=kq.query_ids.begin(); cont && it!=kq.query_ids.end(); ++it) {
					thr_id_usr *t = *it;
					if (t->id == _sess->thread_session_id) {
						proxy_info("Killing query %d\n", t->id);
						if (_sess->client_myds) {
						       if (strcmp(t->username,_sess->client_myds->myconn->userinfo->username)==0) {
								if (_sess->mybe) {
									if (_sess->mybe->server_myds) {
										_sess->mybe->server_myds->wait_until=curtime;
										_sess->mybe->server_myds->kill_type=1;
									}
								}
							}
						}
						cont=false;
						free(t->username);
						free(t);
						kq.query_ids.erase(it);
					}
				}
			}
}

#ifdef IDLE_THREADS
/**
 * @brief Moves sessions from the idle thread's session array to the worker thread's session array.
 * 
 * This function is called by the idle maintenance thread to transfer sessions from the idle session array
 * managed by the exchange structure to the worker thread's session array. It locks the mutex associated
 * with the idle session array, iterates through the sessions, registers each session, adds it to the worker
 * thread's poll array, and adds it to the epoll set for monitoring read events. Finally, it updates the session
 * map to map thread IDs to the positions in the worker thread's session array.
 */
void MySQL_Thread::idle_thread_gets_sessions_from_worker_thread() {
	pthread_mutex_lock(&myexchange.mutex_idles);
	while (myexchange.idle_mysql_sessions->len) {
		MySQL_Session *mysess=(MySQL_Session *)myexchange.idle_mysql_sessions->remove_index_fast(0);
		register_session(this, mysess, false);
		MySQL_Data_Stream *myds=mysess->client_myds;
		mypolls.add(POLLIN, myds->fd, myds, monotonic_time());
		// add in epoll()
		struct epoll_event event;
		memset(&event,0,sizeof(event)); // let's make valgrind happy
		event.data.u32=mysess->thread_session_id;
		event.events = EPOLLIN;
		epoll_ctl (efd, EPOLL_CTL_ADD, myds->fd, &event);
		// we map thread_id -> position in mysql_session (end of the list)
		sessmap[mysess->thread_session_id]=mysql_sessions->len-1;
		//fprintf(stderr,"Adding session %p idx, DS %p idx %d\n",mysess,myds,myds->poll_fds_idx);
	}
	pthread_mutex_unlock(&myexchange.mutex_idles);
}
#endif // IDLE_THREADS

void MySQL_Thread::handle_mirror_queue_mysql_sessions() {
	while (mirror_queue_mysql_sessions->len) {
		if (__sync_add_and_fetch(&GloMTH->status_variables.mirror_sessions_current,1) > (unsigned int)mysql_thread___mirror_max_concurrency ) {
			__sync_sub_and_fetch(&GloMTH->status_variables.mirror_sessions_current,1);
			//goto __mysql_thread_exit_add_mirror; // we can't add more mirror sessions at runtime
			return;
		} else {
			int idx;
			idx=fastrand()%(mirror_queue_mysql_sessions->len);
			MySQL_Session *newsess=(MySQL_Session *)mirror_queue_mysql_sessions->remove_index_fast(idx);
			register_session(this, newsess);
			newsess->handler(); // execute immediately
			if (newsess->status==WAITING_CLIENT_DATA) { // the mirror session has completed
				unregister_session(mysql_sessions->len-1);
				unsigned int l = (unsigned int)mysql_thread___mirror_max_concurrency;
				if (mirror_queue_mysql_sessions->len*0.3 > l) l=mirror_queue_mysql_sessions->len*0.3;
				if (mirror_queue_mysql_sessions_cache->len <= l) {
					bool to_cache=true;
					if (newsess->mybe) {
						if (newsess->mybe->server_myds) {
							to_cache=false;
						}
					}
					if (to_cache) {
						__sync_sub_and_fetch(&GloMTH->status_variables.mirror_sessions_current,1);
						mirror_queue_mysql_sessions_cache->add(newsess);
					} else {
						delete newsess;
					}
				} else {
					delete newsess;
				}
			}
			//newsess->to_process=0;
		}
	}
}


/**
 * @brief Handles the kill queues by scanning sessions to kill and setting the maintenance loop flag.
 * 
 * This function is responsible for handling the kill queues. It locks the mutex associated with the kill queues,
 * scans the sessions to kill if there are pending connections or queries in the kill queues, and sets the maintenance
 * loop flag to true to initiate maintenance tasks. After processing the kill queues, it releases the mutex.
 */
void MySQL_Thread::handle_kill_queues() {
	pthread_mutex_lock(&kq.m);
	if (kq.conn_ids.size() + kq.query_ids.size()) {
		Scan_Sessions_to_Kill_All();
#ifdef PROXYSQL_EPOLL_ENGINE
		// In epoll mode the targets were marked READY; no maintenance tick is forced.
		if (epoll_state == nullptr)
#endif // PROXYSQL_EPOLL_ENGINE
		maintenance_loop=true;
	}
	pthread_mutex_unlock(&kq.m);
}
