#include "Embedded_Plugin_Service.h"
#include "../deps/json/json.hpp"
#include <atomic>
using json = nlohmann::json;
#define PROXYJSON

#include "MySQL_HostGroups_Manager.h"
#include "MySQL_Thread.h"
#include "proxysql.h"
#include "cpp.h"
#include "proxysql_utils.h"
#include "re2/re2.h"
#include "re2/regexp.h"
#include "mysqld_error.h"
#include <errmsg.h>

#include <openssl/crypto.h>

#include "MySQL_Data_Stream.h"
#include "MySQL_Query_Processor.h"
#include "query_classification_cache.h"
#include "Query_Processor_ParserSQL.h"
#include "MySQL_PreparedStatement.h"
#include "Embedded_MySQL_Prepared.h"
#ifdef PROXYSQL40
#include "Embedded_Admin_MySQL_Prepared.h"
#endif
// GenAI_Thread.h, AI_Features_Manager.h, LLM_Bridge.h moved to
// plugins/genai/include/ in Step 5.  Step 4.A removed all session-side
// GENAI:/LLM: prefix dispatch, so MySQL_Session no longer references
// any of those classes.
#include "MySQL_Logger.hpp"
#include "StatCounters.h"
#include "MySQL_Authentication.hpp"
#include "MySQL_Backend_Auth.h"
#include "Aws_Iam_Provider.h"
#include "MySQL_Passthrough_Auth_Cache.h"
#include "MySQL_LDAP_Authentication.hpp"
#include "MySQL_Protocol.h"
#include "SQLite3_Server.h"
#include "MySQL_Variables.h"
#include "ProxySQL_Cluster.hpp"
#include "MySQL_Query_Cache.h"
#include "MySQL_Query_Attributes.h"
#include "ProxySQL_PluginManager.h"
#ifdef PROXYSQLFFTO
#include "MySQLFFTO.hpp"
#endif

#include "libinjection.h"
#include "libinjection_sqli.h"

#include <algorithm>
#include <limits>

#define SELECT_VERSION_COMMENT "select @@version_comment limit 1"
#define SELECT_VERSION_COMMENT_LEN 32
#define SELECT_DB_USER "select DATABASE(), USER() limit 1"
#define SELECT_DB_USER_LEN 33
#define SELECT_CHARSET_STATUS "select @@character_set_client, @@character_set_connection, @@character_set_server, @@character_set_database limit 1"
#define SELECT_CHARSET_STATUS_LEN 115
#define PROXYSQL_VERSION_COMMENT "\x01\x00\x00\x01\x01\x27\x00\x00\x02\x03\x64\x65\x66\x00\x00\x00\x11\x40\x40\x76\x65\x72\x73\x69\x6f\x6e\x5f\x63\x6f\x6d\x6d\x65\x6e\x74\x00\x0c\x21\x00\x18\x00\x00\x00\xfd\x00\x00\x1f\x00\x00\x05\x00\x00\x03\xfe\x00\x00\x02\x00\x0b\x00\x00\x04\x0a(ProxySQL)\x05\x00\x00\x05\xfe\x00\x00\x02\x00"
#define PROXYSQL_VERSION_COMMENT_LEN 81

// PROXYSQL_VERSION_COMMENT_WITH_OK is sent instead of PROXYSQL_VERSION_COMMENT
// if Client supports CLIENT_DEPRECATE_EOF
#define PROXYSQL_VERSION_COMMENT_WITH_OK "\x01\x00\x00\x01\x01" \
"\x27\x00\x00\x02\x03\x64\x65\x66\x00\x00\x00\x11\x40\x40\x76\x65\x72\x73\x69\x6f\x6e\x5f\x63\x6f\x6d\x6d\x65\x6e\x74\x00\x0c\x21\x00\x18\x00\x00\x00\xfd\x00\x00\x1f\x00\x00" \
"\x0b\x00\x00\x03\x0a(ProxySQL)" \
"\x07\x00\x00\x04\xfe\x00\x00\x02\x00\x00\x00"
#define PROXYSQL_VERSION_COMMENT_WITH_OK_LEN 74

#define SELECT_CONNECTION_ID "SELECT CONNECTION_ID()"
#define SELECT_CONNECTION_ID_LEN 22
#define SELECT_LAST_INSERT_ID "SELECT LAST_INSERT_ID()"
#define SELECT_LAST_INSERT_ID_LEN 23
#define SELECT_LAST_INSERT_ID_FROM_DUAL "SELECT LAST_INSERT_ID() FROM DUAL"
#define SELECT_LAST_INSERT_ID_FROM_DUAL_LEN 33
#define SELECT_LAST_INSERT_ID_LIMIT1 "SELECT LAST_INSERT_ID() LIMIT 1"
#define SELECT_LAST_INSERT_ID_LIMIT1_LEN 31
#define SELECT_VARIABLE_IDENTITY "SELECT @@IDENTITY"
#define SELECT_VARIABLE_IDENTITY_LEN 17
#define SELECT_VARIABLE_IDENTITY_LIMIT1 "SELECT @@IDENTITY LIMIT 1"
#define SELECT_VARIABLE_IDENTITY_LIMIT1_LEN 25
#define SELECT_MYSQL_VERSION "SELECT @@version"
#define SELECT_MYSQL_VERSION_LEN 16
#define SELECT_MYSQL_VERSION_FUNC "SELECT VERSION()"
#define SELECT_MYSQL_VERSION_FUNC_LEN 16

#define SHOW_STATUS_LIKE_SSL_VERSION "SHOW STATUS LIKE 'Ssl_version"
#define SHOW_STATUS_LIKE_SSL_VERSION_LEN 29

#ifdef PROXYSQL40
static void record_aws_iam_backend_connection(bool success) {
	AwsIamTokenSourceLease source = acquire_global_aws_iam_token_source();
	if (source) source->record_backend_connection(success);
}
#endif // PROXYSQL40

#define EXPMARIA

using std::function;
using std::vector;

static inline char is_digit(char c) {
	if(c >= '0' && c <= '9')
		return 1;
	return 0;
}

static bool reconstruct_fast_forward_query(const PtrSize_t& pkt, PtrSize_t& reconstructed_pkt) {
	constexpr size_t header_size = sizeof(mysql_hdr);
	constexpr size_t max_payload = 0x00ffffff;
	if (!pkt.ptr || pkt.size < header_size) {
		return false;
	}

	const size_t logical_size = static_cast<size_t>(pkt.size) - header_size;
	if (logical_size < max_payload) {
		reconstructed_pkt = pkt;
		return true;
	}

	const size_t full_packets = logical_size / max_payload;
	const size_t remainder = logical_size % max_payload;
	const size_t packet_count = full_packets + (remainder ? 1 : 0) + (remainder == 0 ? 1 : 0);
	if (packet_count > (std::numeric_limits<size_t>::max() - logical_size) / header_size) {
		return false;
	}
	const size_t reconstructed_size = logical_size + packet_count * header_size;
	if (reconstructed_size > std::numeric_limits<unsigned int>::max()) {
		return false;
	}

	auto* output = static_cast<unsigned char*>(l_alloc(reconstructed_size));
	if (!output) {
		return false;
	}
	const auto* source = static_cast<const unsigned char*>(pkt.ptr);
	size_t logical_offset = 0;
	size_t output_offset = 0;
	unsigned int sequence = source[3];
	do {
		const size_t payload = std::min(max_payload, logical_size - logical_offset);
		output[output_offset] = payload & 0xff;
		output[output_offset + 1] = (payload >> 8) & 0xff;
		output[output_offset + 2] = (payload >> 16) & 0xff;
		output[output_offset + 3] = sequence++ & 0xff;
		if (payload) {
			memcpy(output + output_offset + header_size,
				source + header_size + logical_offset, payload);
		}
		logical_offset += payload;
		output_offset += header_size + payload;
	} while (logical_offset < logical_size);

	if (remainder == 0) {
		memset(output + output_offset, 0, header_size);
		output[output_offset + 3] = sequence & 0xff;
		output_offset += header_size;
	}
	assert(output_offset == reconstructed_size);
	reconstructed_pkt.ptr = output;
	reconstructed_pkt.size = static_cast<unsigned int>(reconstructed_size);
	return true;
}

static inline char is_normal_char(char c) {
	if(c >= 'a' && c <= 'z')
		return 1;
	if(c >= 'A' && c <= 'Z')
		return 1;
	if(c >= '0' && c <= '9')
		return 1;
	if(c == '$' || c == '_')
		return 1;
	return 0;
}

static const std::set<std::string> mysql_variables_boolean = {
	"aurora_read_replica_read_committed",
	"foreign_key_checks",
	"innodb_strict_mode",
	"innodb_table_locks",
	"sql_auto_is_null",
	"sql_big_selects",
	"sql_generate_invisible_primary_key",
	"sql_log_bin",
	"sql_quote_show_create",
	"sql_require_primary_key",
	"sql_safe_updates",
	"unique_checks",
};

static const std::set<std::string> mysql_variables_numeric = {
	"auto_increment_increment",
	"auto_increment_offset",
	"group_concat_max_len",
	"innodb_lock_wait_timeout",
	"join_buffer_size",
	"lock_wait_timeout",
	"long_query_time",
	"max_execution_time",
	"max_heap_table_size",
	"max_join_size",
	"max_sort_length",
	"max_statement_time",
	"optimizer_prune_level",
	"optimizer_search_depth",
	"optimizer_use_condition_selectivity",
	"query_cache_type",
	"sort_buffer_size",
	"sql_select_limit",
	"timestamp",
	"tmp_table_size",
	"wsrep_sync_wait",
	"wsrep_trx_fragment_size"
};
static const std::set<std::string> mysql_variables_strings = {
	"default_storage_engine",
	"default_tmp_storage_engine",
	"group_replication_consistency",
	"lc_messages",
	"lc_time_names",
	"log_slow_filter",
	"optimizer_switch",
	"wsrep_osu_method",
	"wsrep_trx_fragment_unit",
};

static const RE2 re_inline_comment("(?U)/\\*.*\\*/");
static const RE2 re_versioned_set_comment("^/\\*!\\d\\d\\d\\d\\d SET(.*)\\*/");
static const RE2 re_session_dot_upper("SESSION.");
static const RE2 re_session_space_upper("SESSION ");
static const RE2 re_session_dot_lower("session.");
static const RE2 re_session_space_lower("session ");

// quiet + case insensitive, shared by the patterns below that need it
static const re2::RE2::Options re_ci_quiet_options = [] {
	re2::RE2::Options o(RE2::Quiet);
	o.set_case_sensitive(false);
	return o;
}();
// case listed in #1373, tried only when parseSetCommand() found nothing
static const RE2 re_issue_1373_sql_mode("^SET @@SQL_MODE *(?:|:)= *(?:'||\")(.*)(?:'||\") *, *@@sql_auto_is_null *(?:|:)= *(?:(?:\\w|\\d)*) *, @@wait_timeout *(?:|:)= *(?:\\d*)$",
	re_ci_quiet_options);
static const RE2 re_kill_command("^KILL\\s+(CONNECTION |QUERY |)\\s*(\\d+)\\s*$", re_ci_quiet_options);

#include "proxysql_find_charset.h"

extern MySQL_Authentication *GloMyAuth;
extern MySQL_Passthrough_Auth_Cache *GloMyPTAuthCache;
extern MySQL_LDAP_Authentication *GloMyLdapAuth;
extern ProxySQL_Admin *GloAdmin;
extern MySQL_Logger *GloMyLogger;
extern MySQL_STMT_Manager_v14 *GloMyStmt;

extern SQLite3_Server *GloSQLite3Server;

#ifdef PROXYSQL40
// Returns the session's cached policy by reference: the caller in
// handler_again___verify_backend_user_schema() runs for every query.
static const MySQLBackendAuthPolicy& resolved_backend_auth_policy_for_session(
	MySQL_Session& session)
{
	const char *backend_username =
		session.client_myds != nullptr &&
		session.client_myds->myconn != nullptr &&
		session.client_myds->myconn->userinfo != nullptr
			? session.client_myds->myconn->userinfo->username : nullptr;
	return session.backend_auth_policy_for(backend_username);
}
#endif // PROXYSQL40

#ifdef PROXYSQLCLICKHOUSE
extern ClickHouse_Authentication *GloClickHouseAuth;
extern ClickHouse_Server *GloClickHouseServer;
#endif /* PROXYSQLCLICKHOUSE */

// GloAI / GloGATH moved to the genai plugin in Step 5.
// MySQL_Session no longer references either after Step 4.A removed
// the GENAI:/LLM: prefix dispatch.

/**
 * @brief Converts session type to a human-readable string.
 * @param session_type The session type to convert.
 * @return A string representing the session type.
 */
/*
std::string proxysql_session_type_str(enum proxysql_session_type session_type) {
	if (session_type == PROXYSQL_SESSION_MYSQL) {
		return "PROXYSQL_SESSION_MYSQL";
	} else if (session_type == PROXYSQL_SESSION_ADMIN) {
		return "PROXYSQL_SESSION_ADMIN";
	} else if (session_type == PROXYSQL_SESSION_STATS) {
		return "PROXYSQL_SESSION_STATS";
	} else if (session_type == PROXYSQL_SESSION_SQLITE) {
		return "PROXYSQL_SESSION_SQLITE";
	} else if (session_type == PROXYSQL_SESSION_CLICKHOUSE) {
		return "PROXYSQL_SESSION_CLICKHOUSE";
	} else if (session_type == PROXYSQL_SESSION_MYSQL_EMU) {
		return "PROXYSQL_SESSION_MYSQL_EMU";
	} else {
		return "PROXYSQL_SESSION_NONE";
	}
};*/




KillArgs::KillArgs(char* u, char* p, char* h, unsigned int P, unsigned int _hid, unsigned long i, int kt, int _use_ssl, MySQL_Thread* _mt) :
	KillArgs(u, p, h, P, _hid, i, kt, _use_ssl, _mt, NULL) {
	// resolving DNS if available in Cache
	if (h && P) {
		const std::string& ip = MySQL_Monitor::dns_lookup(h, false);

		if (ip.empty() == false) {
			ip_addr = strdup(ip.c_str());
		}
	}
}

KillArgs::KillArgs(char* u, char* p, char* h, unsigned int P,
	unsigned int _hid, unsigned long i, int kt, int _use_ssl,
	MySQL_Thread *_mt, char *ip) :
	KillArgs(u, p, h, P, _hid, i, kt, _use_ssl, _mt, ip,
		MySQLBackendAuthType::PASSWORD, h, "", u,
		std::chrono::steady_clock::now() + std::chrono::seconds(5)) {}

KillArgs::KillArgs(char* u, char* p, char* h, unsigned int P,
	unsigned int _hid, unsigned long i, int kt, int _use_ssl,
	MySQL_Thread *_mt, char *ip, MySQLBackendAuthType auth_type,
	const char *endpoint, const char *aws_region, const char *db_user,
	std::chrono::steady_clock::time_point deadline) {
	username=u ? strdup(u) : nullptr;
	password=auth_type == MySQLBackendAuthType::AWS_IAM
		? nullptr : (p ? strdup(p) : nullptr);
	hostname=h ? strdup(h) : nullptr;
	ip_addr = NULL;
	if (ip)
		ip_addr = strdup(ip);
	port=P;
	hid=_hid;
	id=i;
	kill_type=kt;
	use_ssl=_use_ssl;
	mt=_mt;
	backend_auth_type=auth_type;
	configured_endpoint=endpoint != nullptr ? endpoint : "";
	region=aws_region != nullptr ? aws_region : "";
	database_user=db_user != nullptr ? db_user : "";
	token_deadline=deadline;
}

KillArgs::~KillArgs() {
	free(username);
	free(password);
	free(hostname);
	if (ip_addr)
		free(ip_addr);
}

const char* KillArgs::get_host_address() const {
	const char* host_address = hostname;

	if (ip_addr)
		host_address = ip_addr;

	return host_address;
}

#ifdef PROXYSQL40
static void cleanse_iam_connector_password(MYSQL *mysql) {
	if (mysql == nullptr || mysql->passwd == nullptr) return;
	OPENSSL_cleanse(mysql->passwd, strlen(mysql->passwd));
	free(mysql->passwd);
	mysql->passwd = nullptr;
}
#endif // PROXYSQL40


/**
 * @brief Thread function to kill a query or connection on a MySQL server.
 *
 * This function is executed in a separate thread to kill a query or connection on a MySQL server.
 * It establishes a connection to the MySQL server and sends a kill command to terminate the specified query or connection.
 *
 * @param[in] arg A pointer to a KillArgs structure containing the necessary parameters for killing the query or connection.
 * @return nullptr.
 */
void* kill_query_thread(void *arg) {
	KillArgs *ka=(KillArgs *)arg;
#ifdef PROXYSQL40
	const bool iam_mode =
		ka->backend_auth_type == MySQLBackendAuthType::AWS_IAM;
	AwsIamTokenResult iam_result;
	AwsIamTokenSourceLease iam_source;
#else
	// AWS IAM backend authentication is a v4.0 feature.
	constexpr bool iam_mode = false;
#endif // PROXYSQL40
	const char *connect_user = ka->username;
	const char *connect_password = ka->password;
	//! It initializes a new MySQL_Thread object to handle MySQL-related operations.
	std::unique_ptr<MySQL_Thread> mysql_thr(new MySQL_Thread());
	set_thread_name("KillQuery", GloVars.set_thread_name);
	//! Retrieves the current time and refreshes thread variables.
	mysql_thr->curtime=monotonic_time();
	mysql_thr->refresh_variables();

	//! Initializes ssl_params to NULL, which holds SSL parameters for the MySQL connection.
	MySQLServers_SslParams * ssl_params = NULL;

	//! Initializes a new MySQL connection using mysql_init(NULL).
	MYSQL *mysql=mysql_init(NULL);
	if (!mysql) {
		goto __exit_kill_query_thread;
	}

	//! Sets specific connection attributes such as program_name and _server_host using mysql_options4().
	mysql_options4(mysql, MYSQL_OPT_CONNECT_ATTR_ADD, "program_name", "proxysql_killer");
	mysql_options4(mysql, MYSQL_OPT_CONNECT_ATTR_ADD, "_server_host", ka->hostname);
#ifdef PROXYSQL40
	{
		const my_bool native_password_sha1 = ka->native_password_sha1;
		mysql_options(mysql, MARIADB_OPT_PROXYSQL_NATIVE_PASSWORD_SHA1, &native_password_sha1);
	}
#endif

	//! If SSL is enabled and port information is available, it retrieves SSL parameters for the server from MyHGM and configures the MySQL connection accordingly.
	if (ka->use_ssl && ka->port) {
		const char *ssl_endpoint = iam_mode && !ka->configured_endpoint.empty()
			? ka->configured_endpoint.c_str() : ka->hostname;
		const char *ssl_user = iam_mode && !ka->database_user.empty()
			? ka->database_user.c_str() : ka->username;
		ssl_params = MyHGM->get_Server_SSL_Params(
			const_cast<char *>(ssl_endpoint), ka->port,
			const_cast<char *>(ssl_user));
		MySQL_Connection::set_ssl_params(mysql,ssl_params);
		mysql_options(mysql, MARIADB_OPT_SSL_KEYLOG_CALLBACK, (void*)proxysql_keylog_write_line_callback);
	}

#ifdef PROXYSQL40
	if (iam_mode) {
		iam_source = acquire_global_aws_iam_token_source();
		AwsIamConnectionConfigInput input;
		input.database_user = ka->database_user;
		input.configured_endpoint = ka->configured_endpoint;
		input.port = ka->port;
		input.region = ka->region;
		input.use_ssl = ka->use_ssl != 0;
		input.ssl_ca = ssl_params != nullptr
			? ssl_params->ssl_ca
			: (mysql_thread___ssl_p2s_ca != nullptr ? mysql_thread___ssl_p2s_ca : "");
		input.ssl_capath = ssl_params != nullptr
			? ssl_params->ssl_capath
			: (mysql_thread___ssl_p2s_capath != nullptr ? mysql_thread___ssl_p2s_capath : "");
		input.support_compiled = iam_source && iam_source->support_compiled();
		const AwsIamConnectionConfigResult config =
			validate_mysql_aws_iam_connection(input);
		if (config.status != AwsIamConnectionConfigStatus::OK ||
			!iam_source) {
			proxy_error(
				"AWS IAM kill helper failure user='%s' hostgroup=%u endpoint='%s'"
				" region='%s' category='%s' code='' request_id=''\n",
				ka->database_user.c_str(), ka->hid,
				ka->configured_endpoint.c_str(), ka->region.c_str(),
				!iam_source
					? "token_source_unavailable" : config.failure_code.c_str());
			goto __exit_kill_query_thread;
		}

		iam_result = iam_source->request_blocking(
			config.key, ka->token_deadline);
		if (iam_result.status != AwsIamStatus::OK || iam_result.token.empty()) {
			proxy_error(
				"AWS IAM kill helper failure user='%s' hostgroup=%u endpoint='%s'"
				" region='%s' category='%s' code='%s' request_id='%s'\n",
				ka->database_user.c_str(), ka->hid,
				ka->configured_endpoint.c_str(), ka->region.c_str(),
				iam_result.failure.category.empty()
					? "token_request_failed" : iam_result.failure.category.c_str(),
				iam_result.failure.aws_error_code.c_str(),
				iam_result.failure.request_id.c_str());
			goto __exit_kill_query_thread;
		}
		const auto remaining = ka->token_deadline -
			std::chrono::steady_clock::now();
		const auto connect_timeout_seconds =
			std::chrono::duration_cast<std::chrono::seconds>(remaining).count();
		if (connect_timeout_seconds <= 0) {
			proxy_error(
				"AWS IAM kill helper failure user='%s' hostgroup=%u endpoint='%s'"
				" region='%s' category='helper_deadline_exceeded' code='' request_id=''\n",
				ka->database_user.c_str(), ka->hid,
				ka->configured_endpoint.c_str(), ka->region.c_str());
			goto __exit_kill_query_thread;
		}

		my_bool enabled = 1;
		my_bool reconnect = 0;
		const unsigned int connect_timeout =
			static_cast<unsigned int>(connect_timeout_seconds);
		mysql_options(mysql, MYSQL_OPT_CONNECT_TIMEOUT, &connect_timeout);
		mysql_options(mysql, MYSQL_OPT_SSL_ENFORCE, &enabled);
		mysql_options(mysql, MYSQL_OPT_SSL_VERIFY_SERVER_CERT, &enabled);
		mysql_options(mysql, MYSQL_ENABLE_CLEARTEXT_PLUGIN, &enabled);
		mysql_options(mysql, MYSQL_OPT_RECONNECT, &reconnect);
		mysql_options(mysql, MARIADB_OPT_TLS_SERVER_NAME,
			config.key.endpoint.c_str());
		connect_user = ka->database_user.c_str();
		connect_password = iam_result.token.c_str();
	}
#endif // PROXYSQL40

	MYSQL *ret;

	//! Depending on the type of operation (kill_type), constructs a KILL command string (buf) to terminate the specified query or connection.
	if (ka->port) {
		switch (ka->kill_type) {
			case KILL_QUERY:
				proxy_warning("KILL QUERY %lu on %s:%d\n", ka->id, ka->hostname, ka->port);
				if (ka->mt) {
					ka->mt->status_variables.stvar[st_var_killed_queries]++;
				}
				break;
			case KILL_CONNECTION:
				proxy_warning("KILL CONNECTION %lu on %s:%d\n", ka->id, ka->hostname, ka->port);
				if (ka->mt) {
					ka->mt->status_variables.stvar[st_var_killed_connections]++;
				}
				break;
			default:
				break;
		}
		ret=mysql_real_connect(mysql, ka->get_host_address(), connect_user,
			connect_password, NULL, ka->port, NULL, 0);
	} else {
		switch (ka->kill_type) {
			case KILL_QUERY:
				proxy_warning("KILL QUERY %lu on localhost\n", ka->id);
				break;
			case KILL_CONNECTION:
				proxy_warning("KILL CONNECTION %lu on localhost\n", ka->id);
				break;
			default:
				break;
		}
		ret=mysql_real_connect(mysql,"localhost",connect_user,connect_password,NULL,0,ka->hostname,0);
	}
#ifdef PROXYSQL40
	if (iam_mode) {
		cleanse_iam_connector_password(mysql);
		iam_result.token.clear();
		iam_source->record_backend_connection(ret != nullptr);
	}
#endif // PROXYSQL40
	if (!ret) {
		int myerr = mysql_errno(mysql);
		if (iam_mode) {
			proxy_error(
				"AWS IAM kill helper failure user='%s' hostgroup=%u endpoint='%s'"
				" region='%s' category='backend_connect' code='' request_id=''\n",
				ka->database_user.c_str(), ka->hid,
				ka->configured_endpoint.c_str(), ka->region.c_str());
		} else if (ssl_params != NULL && myerr == 2026) {
			proxy_error("Failed to connect to server %s:%d to run KILL %s %lu.  SSL Params: %s , %s , %s , %s , %s , %s , %s , %s\n",
				ka->hostname, ka->port, ( ka->kill_type==KILL_QUERY ? "QUERY" : "CONNECTION" ) , ka->id,
				ssl_params->ssl_ca.c_str() , ssl_params->ssl_cert.c_str() , ssl_params->ssl_key.c_str() , ssl_params->ssl_capath.c_str() ,
				ssl_params->ssl_crl.c_str() , ssl_params->ssl_crlpath.c_str() , ssl_params->ssl_cipher.c_str() , ssl_params->tls_version.c_str()
			);
		} else {
			proxy_error("Failed to connect to server %s:%d to run KILL %s %lu: Error: %s\n" , ka->hostname, ka->port, ( ka->kill_type==KILL_QUERY ? "QUERY" : "CONNECTION" ) , ka->id, mysql_error(mysql));
		}
		MyHGM->p_update_mysql_error_counter(p_mysql_error_type::mysql, ka->hid, ka->hostname, ka->port, mysql_errno(mysql));
		goto __exit_kill_query_thread;
	}

	MySQL_Monitor::update_dns_cache_from_mysql_conn(mysql);

	char buf[100];
	switch (ka->kill_type) {
		case KILL_QUERY:
			snprintf(buf, sizeof(buf), "KILL QUERY %lu", ka->id);
			break;
		case KILL_CONNECTION:
			snprintf(buf, sizeof(buf), "KILL CONNECTION %lu", ka->id);
			break;
		default:
			snprintf(buf, sizeof(buf), "KILL %lu", ka->id);
			break;
	}
	//! Executes the KILL command using mysql_query() on the established MySQL connection. Note that this call is blocking.
	// FIXME: these 2 calls are blocking, fortunately on their own thread
	mysql_query(mysql,buf);
__exit_kill_query_thread:
	//! clean-up
#ifdef PROXYSQL40
	if (iam_mode) {
		cleanse_iam_connector_password(mysql);
		iam_result.token.clear();
	}
#endif // PROXYSQL40
	if (mysql)
		mysql_close(mysql);
	delete ka;
	if (ssl_params != NULL) {
		delete ssl_params;
		ssl_params = NULL;
	}
	// De-initializes per-thread structures. Required in all auxiliary threads using MySQL and SSL.
	mysql_thread_end();
	return NULL;
}

extern MySQL_Query_Processor* GloMyQPro;
extern MySQL_Query_Cache *GloMyQC;
extern ProxySQL_Admin *GloAdmin;
extern MySQL_Threads_Handler *GloMTH;


/**
 * @brief Default constructor.
 * Initializes all member variables to their default values.
 */
Query_Info::Query_Info()
  : sess(nullptr), mysql_stmt(nullptr), stmt_meta(nullptr), stmt_global_id(0)
{
	MyComQueryCmd=MYSQL_COM_QUERY___NONE;
	QueryPointer=NULL;
	QueryLength=0;
	memset(&QueryParserArgs, 0, sizeof(QueryParserArgs));
	stmt_info=NULL;
	bool_is_select_NOT_for_update=false;
	bool_is_select_NOT_for_update_computed=false;
	have_affected_rows=false; // if affected rows is set, last_insert_id is set too
	waiting_since = 0;
	affected_rows=0;
	last_insert_id = 0;
	rows_sent=0;
	multi_result=false;
	start_time=0;
	end_time=0;
	stmt_client_id=0;
}

/**
 * @brief Destructor.
 * Frees resources associated with QueryParserArgs and stmt_info.
 */
Query_Info::~Query_Info() {
	GloMyQPro->query_parser_free(&QueryParserArgs);
	if (stmt_info) {
		stmt_info=NULL;
	}
}

/**
 * @brief Initializes query information.
 * @param _p Pointer to the query data.
 * @param len Length of the query data.
 * @param mysql_header Flag indicating whether MySQL header is present.
 */
void Query_Info::begin(unsigned char *_p, int len, bool mysql_header) {
	MyComQueryCmd=MYSQL_COM_QUERY___NONE;
	QueryPointer=NULL;
	QueryLength=0;
	mysql_stmt=NULL;
	stmt_meta=NULL;
	memset(&QueryParserArgs, 0, sizeof(QueryParserArgs));
	start_time=sess->thread->curtime;
	init(_p, len, mysql_header);
	if (mysql_thread___commands_stats || mysql_thread___query_digests) {
		query_parser_init();
		if (mysql_thread___commands_stats)
			query_parser_command_type();
	}
	bool_is_select_NOT_for_update=false;
	bool_is_select_NOT_for_update_computed=false;
	have_affected_rows=false; // if affected rows is set, last_insert_id is set too
	waiting_since = 0;
	affected_rows=0;
	last_insert_id = 0;
	rows_sent=0;
	multi_result=false;
	logged=false;
	sess->gtid_hid=-1;
	stmt_client_id=0;
}


/**
 * @brief Finalizes query information.
 * Updates query counters and performs clean-up.
 */
void Query_Info::end() {
#ifdef PROXYSQL31
	stmt_cache_valid = false;
#endif
	logged = false;
	query_parser_update_counters();
	query_parser_free();
	if ((end_time-start_time) > (unsigned int)mysql_thread___long_query_time*1000) {
		__sync_add_and_fetch(&sess->thread->status_variables.stvar[st_var_queries_slow],1);
	}
	if (sess->with_gtid) {
		__sync_add_and_fetch(&sess->thread->status_variables.stvar[st_var_queries_gtid],1);
	}
	assert(mysql_stmt==NULL);
	if (stmt_info) {
		stmt_info=NULL;
	}
	if (stmt_meta) { // fix bug #796: memory is not freed in case of error during STMT_EXECUTE
		if (stmt_meta->pkt) {
			uint32_t stmt_global_id=0;
			memcpy(&stmt_global_id,(char *)(stmt_meta->pkt)+5,sizeof(uint32_t));
			sess->SLDH->reset(stmt_global_id);
			free(stmt_meta->pkt);
			stmt_meta->pkt=NULL;
		}
		stmt_meta = NULL;
	}
}

/**
 * @brief Initializes query information with the given parameters.
 * @param _p Pointer to the query data.
 * @param len Length of the query data.
 * @param mysql_header Flag indicating whether MySQL header is present.
 */
void Query_Info::init(unsigned char *_p, int len, bool mysql_header) {
	QueryLength=(mysql_header ? len-5 : len);
	QueryPointer=(mysql_header ? _p+5 : _p);
	MyComQueryCmd = MYSQL_COM_QUERY__UNINITIALIZED;
	bool_is_select_NOT_for_update=false;
	bool_is_select_NOT_for_update_computed=false;
	have_affected_rows=false; // if affected rows is set, last_insert_id is set too
	waiting_since = 0;
	affected_rows=0;
	last_insert_id = 0;
	rows_sent=0;
}

/**
 * @brief Initializes the query parser.
 */
void Query_Info::query_parser_init() {
	GloMyQPro->query_parser_init(&QueryParserArgs,(char *)QueryPointer,QueryLength,0);
}

/**
 * @brief Retrieves the command type of the query from the query parser.
 * @return The command type of the query.
 */
enum MYSQL_COM_QUERY_command Query_Info::query_parser_command_type() {
	MyComQueryCmd= GloMyQPro->query_parser_command_type(&QueryParserArgs);
	return MyComQueryCmd;
}

/**
 * @brief Frees resources associated with the query parser.
 */
void Query_Info::query_parser_free() {
	GloMyQPro->query_parser_free(&QueryParserArgs);
}

/**
 * @brief Updates query counters and resets member variables.
 * @return The number of rows affected by the query.
 */
unsigned long long Query_Info::query_parser_update_counters() {
	if (stmt_info) {
		MyComQueryCmd=stmt_info->MyComQueryCmd;
	}
	if (MyComQueryCmd==MYSQL_COM_QUERY___NONE) return 0; // this means that it was never initialized
	if (MyComQueryCmd == MYSQL_COM_QUERY__UNINITIALIZED) return 0; // this means that it was never initialized
	unsigned long long ret= GloMyQPro->query_parser_update_counters(sess, MyComQueryCmd, &QueryParserArgs, end_time-start_time);
	MyComQueryCmd=MYSQL_COM_QUERY___NONE;
	QueryPointer=NULL;
	QueryLength=0;
	return ret;
}

/**
 * @brief Retrieves the digest text of the query from the query parser.
 * @return The digest text of the query.
 */
char * Query_Info::get_digest_text() {
	return GloMyQPro->get_digest_text(&QueryParserArgs);
}

/**
 * @brief Checks if the query is a SELECT statement with the NOT FOR UPDATE clause.
 * @return True if the query is a SELECT statement with the NOT FOR UPDATE clause, false otherwise.
 */
bool Query_Info::is_select_NOT_for_update() {
	if (stmt_info) { // we are processing a prepared statement. We already have the information
		return stmt_info->is_select_NOT_for_update;
	}
	if (QueryPointer==NULL) {
		return false;
	}
	if (bool_is_select_NOT_for_update_computed) {
		return bool_is_select_NOT_for_update;
	}
	bool_is_select_NOT_for_update_computed=true;
	if (QueryLength<7) {
		return false;
	}
	char *QP = (char *)QueryPointer;
	size_t ql = QueryLength;
	// we try to use the digest, if avaiable
	if (QueryParserArgs.digest_text) {
		QP = QueryParserArgs.digest_text;
		ql = strlen(QP);
	}
	if (strncasecmp(QP,(char *)"SELECT ",7)) {
		return false;
	}
	// if we arrive till here, it is a SELECT
	if (ql>=17) {
		char *p=QP;
		p+=ql-11;
		if (strncasecmp(p," FOR UPDATE",11)==0) {
			__sync_fetch_and_add(&MyHGM->status.select_for_update_or_equivalent, 1);
			return false;
		}
		p=QP;
		p+=ql-10;
		if (strncasecmp(p," FOR SHARE",10)==0) {
			__sync_fetch_and_add(&MyHGM->status.select_for_update_or_equivalent, 1);
			return false;
		}
		if (ql>=25) {
			char *p=QP;
			p+=ql-19;
			if (strncasecmp(p," LOCK IN SHARE MODE",19)==0) {
				__sync_fetch_and_add(&MyHGM->status.select_for_update_or_equivalent, 1);
				return false;
			}
			p=QP;
			p+=ql-7;
			if (strncasecmp(p," NOWAIT",7)==0) {
				// let simplify. If NOWAIT is used, we assume FOR UPDATE|SHARE is used
				__sync_fetch_and_add(&MyHGM->status.select_for_update_or_equivalent, 1);
				return false;
			}
			p=QP;
			p+=ql-12;
			if (strncasecmp(p," SKIP LOCKED",12)==0) {
				// let simplify. If SKIP LOCKED is used, we assume FOR UPDATE|SHARE is used
				__sync_fetch_and_add(&MyHGM->status.select_for_update_or_equivalent, 1);
				return false;
			}
			p=QP;
			char buf[129];
			if (ql>=128) { // for long query, just check the last 128 bytes
				p+=ql-128;
				memcpy(buf,p,128);
				buf[128]=0;
			} else {
				memcpy(buf,p,ql);
				buf[ql]=0;
			}
			if (strcasestr(buf," FOR ")) {
				if (strcasestr(buf," FOR UPDATE ")) {
					__sync_fetch_and_add(&MyHGM->status.select_for_update_or_equivalent, 1);
					return false;
				}
				if (strcasestr(buf," FOR SHARE ")) {
					__sync_fetch_and_add(&MyHGM->status.select_for_update_or_equivalent, 1);
					return false;
				}
			}
		}
	}
	bool_is_select_NOT_for_update=true;
	return true;
}

/**
 * @brief Checks if a SQL text reads the session's autocommit variable.
 * @details Matches '@@autocommit', '@@session.autocommit' and
 *   '@@local.autocommit' in any case, with optional spaces and comments around
 *   the '.', the name optionally backquoted, and not followed by an identifier
 *   character. '@@global.autocommit' is not the session's value and does not
 *   match. Skipped: string literals ('...', "..."), backquoted identifiers that
 *   are not the variable's name, and comments ('/' '*' ... '*' '/', '#', and
 *   '--' followed by a space or a control character).
 * @param backslash_escapes Whether a backslash in a string literal escapes the
 *   next byte, as it does unless the SQL mode includes NO_BACKSLASH_ESCAPES.
 * @param executable_comments Whether the content of executable comments
 *   ('/' '*' '!' ... '*' '/', and MariaDB's '/' '*' 'M' '!' ... '*' '/') is
 *   scanned as SQL, or the comments are skipped. Whether the server executes
 *   it depends on the server and its version.
 */
static bool reads_session_autocommit(const char* sql, size_t length, bool backslash_escapes,
		bool executable_comments) {
	const char* const end = sql + length;
	const auto skip_ci = [end](const char* p, const char* word) -> size_t {
		const size_t n = strlen(word);
		return (static_cast<size_t>(end - p) >= n && strncasecmp(p, word, n) == 0) ? n : 0;
	};
	const auto identifier_char = [](char c) {
		return isalnum(static_cast<unsigned char>(c)) || c == '_' || c == '$';
	};
	// Whether the scan is inside the content of an executable comment.
	bool in_executable = false;
	// Skips the comment at 'p', or the delimiters of an executable comment
	// (whose content is kept). Returns 'p' when there is none.
	const auto skip_comment = [end, executable_comments, &in_executable](const char* p) {
		if (end - p >= 2 && p[0] == '/' && p[1] == '*') {
			const char* q = p + 2;
			if (end - q >= 2 && q[0] == 'M' && q[1] == '!') q++; // MariaDB executable comment
			if (executable_comments && !in_executable && q < end && *q == '!') {
				q++;
				while (q < end && isdigit(static_cast<unsigned char>(*q))) q++; // version
				in_executable = true;
				return q;
			}
			const char* close = static_cast<const char*>(memmem(p + 2, end - (p + 2), "*/", 2));
			return close ? close + 2 : end;
		}
		if (in_executable && end - p >= 2 && p[0] == '*' && p[1] == '/') {
			in_executable = false;
			return p + 2; // end of an executable comment
		}
		if (p < end && (*p == '#' || (*p == '-' && end - p > 2 && p[1] == '-' &&
				(isspace(static_cast<unsigned char>(p[2])) || iscntrl(static_cast<unsigned char>(p[2])))))) {
			const char* newline = static_cast<const char*>(memchr(p, '\n', end - p));
			return newline ? newline + 1 : end;
		}
		return p;
	};
	// Skips spaces and comments between two tokens.
	const auto skip_gap = [end, &skip_comment](const char* p) {
		for (;;) {
			while (p < end && isspace(static_cast<unsigned char>(*p))) p++;
			const char* next = skip_comment(p);
			if (next == p) return p;
			p = next;
		}
	};
	// Skips a quoted literal or identifier starting at 'p' (on its quote).
	const auto skip_quoted = [end, backslash_escapes](const char* p) {
		const char quote = *p++;
		while (p < end) {
			if (*p == '\\' && backslash_escapes && quote != '`' && end - p > 1) {
				p += 2;
			} else if (*p == quote) {
				p++;
				if (p < end && *p == quote) {
					p++; // doubled quote inside the literal or identifier
				} else {
					break;
				}
			} else {
				p++;
			}
		}
		return p;
	};
	for (const char* p = sql; p < end; ) {
		if (*p == '\'' || *p == '"' || *p == '`') {
			p = skip_quoted(p);
			continue;
		}
		const char* after_comment = skip_comment(p);
		if (after_comment != p) {
			p = after_comment;
			continue;
		}
		if (*p == '@' && end - p > 1 && p[1] == '@') {
			const char* q = p + 2;
			size_t n = skip_ci(q, "session");
			if (n == 0) n = skip_ci(q, "local");
			if (n && (q + n == end || !identifier_char(q[n]))) {
				const char* dot = skip_gap(q + n);
				if (dot < end && *dot == '.') {
					q = skip_gap(dot + 1);
				}
			}
			const bool backquoted = q < end && *q == '`';
			if (backquoted) q++;
			n = skip_ci(q, "autocommit");
			if (n) {
				q += n;
				if (backquoted ? (q < end && *q == '`') : (q == end || !identifier_char(*q))) {
					return true;
				}
			}
			p += 2;
			continue;
		}
		p++;
	}
	return false;
}

/**
 * @brief Checks if the query can run on a backend connection in autocommit
 *   mode while the client has autocommit=0.
 * @details With 'mysql-enforce_autocommit_on_reads=false', a SELECT that is not
 *   a locking read runs without first applying the client's autocommit=0, so
 *   that it does not start a transaction on the backend. A query that reads
 *   the session's autocommit variable must see the client's value: it returns
 *   false, and the backend's autocommit is aligned first.
 *
 *   Not when 'mysql-autocommit_false_is_transaction' or
 *   'mysql-autocommit_false_not_reusable' is enabled: there a backend
 *   connection with autocommit=0 is an active transaction (kept by the
 *   session, and by 'transaction_persistent' on the hostgroup the read was
 *   routed to) or is not returned to the pool. Such reads keep running in
 *   backend autocommit mode, as before.
 * @return True if the query is a SELECT not FOR UPDATE that can run with the
 *   backend in autocommit mode, false otherwise.
 */
bool Query_Info::can_run_with_backend_autocommit() {
	if (is_select_NOT_for_update() == false) {
		return false;
	}
	if (mysql_thread___autocommit_false_is_transaction || mysql_thread___autocommit_false_not_reusable) {
		return true;
	}
	const char* sql = stmt_info ? stmt_info->query : reinterpret_cast<const char*>(QueryPointer);
	const size_t length = stmt_info ? stmt_info->query_length : (QueryLength > 0 ? QueryLength : 0);
	if (sql == NULL || memmem(sql, length, "@@", 2) == NULL) {
		return true;
	}
	// The SQL mode of the session (NO_BACKSLASH_ESCAPES) decides where a string
	// literal ends, and the server and its version whether the content of an
	// executable comment runs. ProxySQL knows neither here (the SQL mode may come
	// from the server's global setting): a query that reads the variable with
	// any of the readings is treated as reading it. A query treated as a read
	// that is not one runs as with mysql-enforce_autocommit_on_reads=true: with
	// the client's autocommit=0, as on the server directly.
	for (const bool backslash_escapes : {true, false}) {
		for (const bool executable_comments : {true, false}) {
			if (reads_session_autocommit(sql, length, backslash_escapes, executable_comments)) {
				return false;
			}
		}
	}
	return true;
}


void MySQL_Session::set_status(enum session_status e) {
#ifdef PROXYSQL40
	if (e != WAITING_AWS_IAM_TOKEN && aws_iam_waiter_id != 0) {
		cancel_aws_iam_wait();
	}
#endif // PROXYSQL40
	if (e==session_status___NONE) {
		if (mybe) {
			if (mybe->server_myds) {
				assert(mybe->server_myds->myconn==0);
				if (mybe->server_myds->myconn) {
					assert(mybe->server_myds->myconn->async_state_machine==ASYNC_IDLE);
				}
			}
		}
	}
	status=e;
}

#ifdef PROXYSQL40
// AWS IAM backend authentication (v4.0 only: the token source is installed by
// the plugin chassis). Nothing below is compiled into v3.0/v3.1 builds.
void MySQL_Session::accept_aws_iam_completion(
	uint64_t opaque_id, AwsIamTokenResult&& result) {
	// The worker registry has already consumed opaque_id. Re-check the
	// session-side gate because a timeout/state transition may have won just
	// before this drain.
	if (status != WAITING_AWS_IAM_TOKEN || aws_iam_waiter_id != opaque_id ||
		aws_iam_connection == nullptr) {
		return;
	}
	aws_iam_completion = std::move(result);
	aws_iam_completion_ready = true;
	pause_until = 0;
	to_process = 1;
}

// Policy returned by backend_auth_policy_for() when no backend row can resolve
// to anything but PASSWORD. Its database_user is empty: callers read it only for
// AWS_IAM and INVALID.
static const MySQLBackendAuthPolicy k_password_backend_auth_policy = [] {
	MySQLBackendAuthPolicy policy;
	policy.type = MySQLBackendAuthType::PASSWORD;
	return policy;
}();

const MySQLBackendAuthPolicy& MySQL_Session::backend_auth_policy_for(const char *backend_username) {
	// No backend row uses a non-PASSWORD policy (no AWS IAM user configured):
	// skip the cache lookup and its username compare, which run for every query.
	// Users apply to new client connections only, so the session keeps the
	// policy it resolved across a later LOAD MYSQL USERS:
	// - the first decision taken here is stored in the cache, so the session
	//   keeps PASSWORD if its user gets another policy later;
	// - a session that cached another policy (AWS IAM resolved while such rows
	//   existed) takes the full path, which returns that cached policy.
	// A null username still takes the full path (it resolves to INVALID).
	if (backend_username != nullptr && !GloMyAuth->has_non_password_backend_auth() &&
		(!cached_backend_auth_policy_valid || cached_backend_auth_policy.type == MySQLBackendAuthType::PASSWORD)) {
		if (!cached_backend_auth_policy_valid) {
			cached_backend_auth_policy = k_password_backend_auth_policy;
			cached_backend_auth_policy_user = backend_username;
			cached_backend_auth_policy_valid = true;
		}
		return k_password_backend_auth_policy;
	}
	const char *user = backend_username != nullptr ? backend_username : "";
	if (!cached_backend_auth_policy_valid || cached_backend_auth_policy_user != user) {
		cached_backend_auth_policy = resolve_mysql_backend_auth_policy(*GloMyAuth, backend_username);
		cached_backend_auth_policy_user = user;
		cached_backend_auth_policy_valid = true;
	}
	return cached_backend_auth_policy;
}

void MySQL_Session::cancel_aws_iam_wait() {
	if (!aws_iam_state_used) {
		// Nothing to release or clear; keep the one side effect callers rely on.
		pause_until = 0;
		return;
	}
	if (!aws_iam_completion_ready && aws_iam_token_source_lease &&
		aws_iam_request_handle.value != 0) {
		aws_iam_token_source_lease->cancel(aws_iam_request_handle);
	}
	if (aws_iam_waiter_id != 0 && thread != nullptr) {
		thread->cancel_aws_iam_waiter(aws_iam_waiter_id);
	}
	if (aws_iam_waiting_session_counted && aws_iam_token_source_lease) {
		aws_iam_token_source_lease->record_waiting_session(false);
	}
	aws_iam_waiting_session_counted = false;

	if (aws_iam_connection != nullptr) {
		if (mybe != nullptr && mybe->server_myds != nullptr &&
			mybe->server_myds->myconn == aws_iam_connection) {
			// Not yet detached (a failure before the token wait started).
			mybe->server_myds->destroy_MySQL_Connection_From_Pool(false);
		} else {
			// The detached reservation held during the token wait.
			if (thread != nullptr) aws_iam_connection->last_time_used = thread->curtime;
			aws_iam_connection->send_quit = false;
			MyHGM->destroy_MyConn_from_pool(aws_iam_connection);
		}
	}

	aws_iam_completion.token.clear();
	aws_iam_completion = AwsIamTokenResult {};
	aws_iam_token_key = AwsIamTokenKey {};
	aws_iam_request_handle = {};
	aws_iam_connection = nullptr;
	aws_iam_waiter_id = 0;
	aws_iam_deadline_us = 0;
	aws_iam_completion_ready = false;
	aws_iam_connect_token_key = AwsIamTokenKey {};
	aws_iam_connect_token_generation = 0;
	aws_iam_fresh_token_retry_attempted = false;
	pause_until = 0;
	aws_iam_token_source_lease = AwsIamTokenSourceLease {};
	aws_iam_state_used = false;
}

void MySQL_Session::fail_aws_iam_backend(
	const char *failure_code, const AwsIamRedactedFailure *provider_failure) {
	const std::string database_user = aws_iam_token_key.database_user;
	const std::string endpoint = aws_iam_token_key.endpoint;
	const std::string region = aws_iam_token_key.region;
	const char *category = provider_failure != nullptr &&
		!provider_failure->category.empty()
		? provider_failure->category.c_str()
		: (failure_code != nullptr ? failure_code : "unknown");
	const char *aws_code = provider_failure != nullptr
		? provider_failure->aws_error_code.c_str() : "";
	const char *request_id = provider_failure != nullptr
		? provider_failure->request_id.c_str() : "";

	proxy_error(
		"AWS IAM backend token failure user='%s' hostgroup=%d endpoint='%s' region='%s'"
		" category='%s' code='%s' request_id='%s'\n",
		database_user.c_str(), current_hostgroup, endpoint.c_str(), region.c_str(),
		category, aws_code, request_id);

	MySQL_Data_Stream *backend = mybe != nullptr ? mybe->server_myds : nullptr;
	cancel_aws_iam_wait();
	while (!previous_status.empty()) previous_status.pop();

	static const char generic_error[] = "Unable to connect to backend";
	if (client_myds != nullptr) {
		client_myds->setDSS_STATE_QUERY_SENT_NET();
		client_myds->myprot.generate_pkt_ERR(
			true, NULL, NULL, client_myds->pkt_sid + 1, 9002,
			(char *)"HY000", generic_error, true);
		client_myds->pkt_sid++;
	}
	RequestEnd(backend, 9002, generic_error);
	if (backend != nullptr) backend->max_connect_time = 0;
	// RequestEnd deliberately leaves fast-forward sessions in their current
	// state. Make every IAM failure terminal explicitly, matching the existing
	// CONNECTING_SERVER failure disposition and preventing waiter re-entry.
	set_status(WAITING_CLIENT_DATA);
}

void MySQL_Session::fail_invalid_backend_auth_policy(
	MySQL_Data_Stream *backend, const char *database_user,
	const char *failure_code)
{
	proxy_error(
		"Invalid backend authentication policy user='%s' hostgroup=%d category='%s'\n",
		database_user != nullptr ? database_user : "", current_hostgroup,
		failure_code != nullptr ? failure_code : "invalid_policy");

	static const char generic_error[] = "Unable to connect to backend";
	if (client_myds != nullptr) {
		client_myds->setDSS_STATE_QUERY_SENT_NET();
		client_myds->myprot.generate_pkt_ERR(
			true, NULL, NULL, client_myds->pkt_sid + 1, 9002,
			(char *)"HY000", generic_error, true);
		client_myds->pkt_sid++;
	}
	RequestEnd(backend, 9002, generic_error);
	while (!previous_status.empty()) previous_status.pop();
	if (backend != nullptr && backend->myconn != nullptr) {
		backend->destroy_MySQL_Connection_From_Pool(false);
	}
	if (backend != nullptr) backend->max_connect_time = 0;
	set_status(WAITING_CLIENT_DATA);
}

int MySQL_Session::handler_again___status_WAITING_AWS_IAM_TOKEN() {
	if (status != WAITING_AWS_IAM_TOKEN || aws_iam_waiter_id == 0 ||
		aws_iam_connection == nullptr || mybe == nullptr ||
		mybe->server_myds == nullptr ||
		mybe->server_myds->myconn != nullptr) {
		fail_aws_iam_backend("invalid_wait_state");
		return 0;
	}

	const unsigned long long backend_deadline = mybe->server_myds->max_connect_time;
	if ((backend_deadline != 0 && thread->curtime >= backend_deadline) ||
		(aws_iam_deadline_us != 0 && thread->curtime >= aws_iam_deadline_us)) {
		fail_aws_iam_backend(
			backend_deadline != 0 && backend_deadline <= aws_iam_deadline_us
				? "backend_deadline" : "token_timeout");
		return 0;
	}

	if (!aws_iam_completion_ready) return 0;
	if (aws_iam_completion.status != AwsIamStatus::OK ||
		aws_iam_completion.token.empty()) {
		AwsIamRedactedFailure failure = aws_iam_completion.failure;
		fail_aws_iam_backend("token_request_failed", &failure);
		return 0;
	}
	if (previous_status.empty() || previous_status.top() != CONNECTING_SERVER) {
		fail_aws_iam_backend("invalid_resume_state");
		return 0;
	}

	MySQL_Connection *connection = aws_iam_connection;
	AwsIamTokenKey key = std::move(aws_iam_token_key);
	AwsIamTokenResult completion = std::move(aws_iam_completion);
	aws_iam_connect_token_key = key;
	aws_iam_connect_token_generation = completion.generation;
	previous_status.pop();
	if (aws_iam_waiting_session_counted && aws_iam_token_source_lease) {
		aws_iam_token_source_lease->record_waiting_session(false);
	}
	aws_iam_waiting_session_counted = false;
	aws_iam_request_handle = {};
	aws_iam_connection = nullptr;
	aws_iam_waiter_id = 0;
	aws_iam_deadline_us = 0;
	aws_iam_completion_ready = false;
	aws_iam_completion = AwsIamTokenResult {};
	aws_iam_token_key = AwsIamTokenKey {};
	pause_until = 0;
	set_status(CONNECTING_SERVER);
	aws_iam_token_source_lease = AwsIamTokenSourceLease {};

	// Attach and connect in one step, as for any other new connection: the
	// backend stream gets the connection and its socket together.
	mybe->server_myds->attach_connection(connection);
	connection->attach_aws_iam_token(key, std::move(completion));
	connection->handler(0);
	mybe->server_myds->fd = connection->fd;
	mybe->server_myds->DSS = STATE_MARIADB_CONNECTING;
	connection->reusable = true;
	return 0;
}
#endif // PROXYSQL40

/**
 * @brief Constructs a new MySQL session object.
 */
MySQL_Session::MySQL_Session() {
	thread_session_id=0;
	//handler_ret = 0;
	pause_until=0;
	qpo=new MySQL_Query_Processor_Output();
	qpo->init();
	start_time=0;
	command_counters=new StatCounters(15,10);
	healthy=1;
	autocommit=true;
	autocommit_handled=false;
	sending_set_autocommit=false;
	committing_tracked_set=false;
	pending_tracked_set.reset();
	autocommit_on_hostgroup=-1;
	killed=false;
	session_type=PROXYSQL_SESSION_MYSQL;
	//admin=false;
	connections_handler=false;
	max_connections_reached=false;
	//stats=false;
	client_authenticated=false;
	default_schema=NULL;
	user_attributes=NULL;
	schema_locked=false;
	session_fast_forward=SESSION_FORWARD_TYPE_NONE;
#ifdef PROXYSQLFFTO
	ffto_bypassed=false;
#endif
	//started_sending_data_to_client=false;
	handler_function=NULL;
	client_myds=NULL;
	to_process=0;
	mybe=NULL;
	mirror=false;
	mirrorPkt.ptr=NULL;
	mirrorPkt.size=0;
	set_status(session_status___NONE);
	warning_in_hg = -1;

	idle_since = 0;
	transaction_started_at = 0;

	CurrentQuery.sess=this;
	CurrentQuery.mysql_stmt=NULL;
	CurrentQuery.stmt_meta=NULL;
	CurrentQuery.stmt_global_id=0;
	CurrentQuery.stmt_client_id=0;
	CurrentQuery.stmt_info=NULL;

	current_hostgroup=-1;
	default_hostgroup=-1;
	previous_hostgroup=-1;
	locked_on_hostgroup=-1;
	locked_on_hostgroup_and_all_variables_set=false;
	next_query_flagIN=-1;
	mirror_hostgroup=-1;
	mirror_flagOUT=-1;
	active_transactions=0;

	with_gtid = false;
	use_ssl = false;
	change_user_auth_switch = false;

	//gtid_trxid = 0;
	gtid_hid = -1;
	memset(gtid_buf,0,sizeof(gtid_buf));

	match_regexes=NULL;

	init(); // we moved this out to allow CHANGE_USER

	last_insert_id=0; // #1093

	last_HG_affected_rows = -1; // #1421 : advanced support for LAST_INSERT_ID()
	proxysql_node_address = NULL;
	use_ldap_auth = false;
	passthrough_credential = false;
	passthrough_connect_in_flight = false;
	passthrough_connect_failed = false;
	passthrough_connect_fail_reason = NULL;
	this->wait_timeout = mysql_thread___wait_timeout;
	backend_closed_in_fast_forward = false;
	fast_forward_grace_start_time = 0;
}

/**
 * @brief Resets the MySQL session to its initial state.
 */
void MySQL_Session::reset() {
#ifdef PROXYSQL31
	pipeline_disown();
#endif
#ifdef PROXYSQL31
	clear_captured_warnings();
	capture_warnings_pending = capture_backend_needed = false;
	pipeline_shadow = {};
#endif
	// A disconnected client can leave before the probe completion handler.
	if (passthrough_connect_in_flight) {
		passthrough_connect_in_flight = false;
		if (GloMyPTAuthCache) {
			GloMyPTAuthCache->release_inflight();
		}
	}
	const bool was_healthy = healthy;
	// Registered embedded endpoints own native statements outside proxy metadata.
	if (session_type == PROXYSQL_SESSION_DUCKDB
#ifdef PROXYSQL40
	    || admin_prepared_registered
#endif
	) {
		if (auto error = embedded::reset_mysql_prepared(*this)) {
			proxy_error("Embedded prepared reset failed: %s\n", error->message.c_str());
			healthy = false;
			return;
		}
	}
	if (was_healthy && !healthy) return;
#ifndef PROXYSQL31
	pending_user_variable_set.reset();
#endif

#ifdef PROXYSQL40
	cancel_aws_iam_wait();
	cached_backend_auth_policy_valid = false;
#endif // PROXYSQL40
	current_query_user_variable_safe = false;
	current_query_user_variable_unsafe_fallback = false;
	current_query_user_variable_context_change = false;
	user_variable_tracking_latched = false;
	user_variable_backend_authoritative = false;
	user_variable_replay_batches.clear();
	user_variable_replay_batch_index = 0;
	autocommit=true;
	autocommit_handled=false;
	sending_set_autocommit=false;
	committing_tracked_set=false;
	pending_tracked_set.reset();
	autocommit_on_hostgroup=-1;
	warning_in_hg = -1;
	current_hostgroup=-1;
	default_hostgroup=-1;
	locked_on_hostgroup=-1;
	locked_on_hostgroup_and_all_variables_set=false;
	if (sess_STMTs_meta) {
		delete sess_STMTs_meta;
		sess_STMTs_meta=NULL;
	}
	if (SLDH) {
		delete SLDH;
		SLDH=NULL;
	}
	if (mybes) {
		reset_all_backends();
		delete mybes;
		mybes=NULL;
	}
	mybe=NULL;

	with_gtid = false;
	/*
	 * Clear the pass-through credential flag so a session that authed
	 * via the cache or a probe does NOT carry the flag across
	 * COM_RESET_CONNECTION / COM_CHANGE_USER. Both COM_RESET_CONNECTION
	 * (lib/MySQL_Session.cpp `handler___status_WAITING_CLIENT_DATA___-
	 * STATE_SLEEP___MYSQL_COM_RESET_CONNECTION`) and COM_CHANGE_USER
	 * call this reset(); without clearing the flag, the eviction hook
	 * in handler_again___status_CONNECTING_SERVER's ER_ACCESS_DENIED
	 * branch would mis-attribute a future 1045 from the *new* user back
	 * to the original passthrough cache entry -- exactly the
	 * over-eviction class of bug commit a050d0d43 was meant to close.
	 *
	 * The flag is RE-SET to true in PPHR_verify_password (on cache hit)
	 * and in handler_again___status_AUTHENTICATING_BACKEND_FOR_CLIENT
	 * (on probe success), so a re-authenticated passthrough session
	 * still ends up with it true via the natural code path.
	 */
	passthrough_credential = false;
	passthrough_connect_failed = false;
	passthrough_connect_fail_reason = NULL;
	backend_closed_in_fast_forward = false;
	fast_forward_grace_start_time = 0;
#ifdef PROXYSQLFFTO
	ffto_bypassed = false;
	if (m_ffto) {
		m_ffto->on_close();
	}
	m_ffto.reset();
#endif

	//gtid_trxid = 0;
	gtid_hid = -1;
	memset(gtid_buf,0,sizeof(gtid_buf));
	if (session_type == PROXYSQL_SESSION_SQLITE && thread) {
		SQLite3_Session *sqlite_sess = (SQLite3_Session *)thread->gen_args;
		if (sqlite_sess && sqlite_sess->sessdb) {
			sqlite3 *db = sqlite_sess->sessdb->get_db();
			if ((*proxy_sqlite3_get_autocommit)(db)==0) {
				sqlite_sess->sessdb->execute((char *)"COMMIT");
			}
		}
	}
	if (client_myds) {
		if (client_myds->myconn) {
			client_myds->myconn->reset();
		}
	}
}

/**
 * @brief Destructor for the MySQL session.
 */
MySQL_Session::~MySQL_Session() {
#ifdef PROXYSQL31
	pipeline_disown();
#endif
#ifdef PROXYSQL40
	if (admin_prepared_registered) {
		embedded::unregister_admin_mysql_prepared(*this);
		embedded::destroy_mysql_prepared(*this);
		admin_prepared_registered = false;
	}
#endif
	if (session_type == PROXYSQL_SESSION_DUCKDB) {
		embedded::teardown_plugin_mysql(*this);
		embedded::destroy_mysql_prepared(*this);
	}
#ifdef PROXYSQL31
	if (thread) {
		thread->cancel_session_continuation(this);
		thread->leave_waiter(this);
#if PROXYSQL_WORKER_EPOLL
		thread->frontend_epoll.forget(this);
#endif
	}
#endif // PROXYSQL31
	reset();
 // we moved this out to allow CHANGE_USER

	if (locked_on_hostgroup >= 0) {
		thread->status_variables.stvar[st_var_hostgroup_locked]--;
	}

	if (client_myds) {
		if (client_authenticated) {
			switch (session_type) {
#ifdef PROXYSQLCLICKHOUSE
				case PROXYSQL_SESSION_CLICKHOUSE:
					GloClickHouseAuth->decrease_frontend_user_connections(client_myds->myconn->userinfo->username);
					break;
#endif /* PROXYSQLCLICKHOUSE */
				default:
					if (use_ldap_auth == false) {
						GloMyAuth->decrease_frontend_user_connections(
							client_myds->myconn->userinfo->username,
							client_myds->myconn->userinfo->passtype
						);
					} else {
						GloMyLdapAuth->decrease_frontend_user_connections(client_myds->myconn->userinfo->fe_username);
					}
					break;
			}

			if (client_myds->myconn) {
				__sync_fetch_and_sub(
					client_myds->myconn->userinfo->passtype == PASSWORD_TYPE::PRIMARY ?
						&MyHGM->status.client_connections_prim_pass :
						&MyHGM->status.client_connections_addl_pass,
					1
				);
			}
		}

		delete client_myds;
	}
	if (default_schema) {
		free(default_schema);
	}
	if (user_attributes) {
		free(user_attributes);
		user_attributes = NULL;
	}
	proxy_debug(PROXY_DEBUG_NET,1,"Thread=%p, Session=%p -- Shutdown Session %p\n" , this->thread, this, this);
	delete command_counters;
	if (session_type==PROXYSQL_SESSION_MYSQL && connections_handler==false && mirror==false) {
		__sync_fetch_and_sub(&MyHGM->status.client_connections,1);
	}
	assert(qpo);
	delete qpo;
	match_regexes=NULL;
	if (mirror) {
		__sync_sub_and_fetch(&GloMTH->status_variables.mirror_sessions_current,1);
		GloMTH->status_variables.p_gauge_array[p_th_gauge::mirror_concurrency]->Decrement();
	}
	if (proxysql_node_address) {
		delete proxysql_node_address;
		proxysql_node_address = NULL;
	}
}

/**
 * @brief Handles COMMIT or ROLLBACK commands received from the client.
 *
 * The handler_CommitRollback() function processes COMMIT or ROLLBACK commands received from the client. It checks
 * the command type and verifies if the command matches the expected syntax for COMMIT or ROLLBACK. If the command
 * matches, it updates the respective commit or rollback count in the global monitor's status. Additionally, it
 * checks for the presence of an active transaction to determine whether to forward the command or reply with an OK
 * status.
 *
 * If there is an active transaction, the function sets the current hostgroup to the hostgroup of the active transaction
 * and returns false, indicating that the command should be forwarded. If there are no active transactions, the function
 * replies with an OK status and updates the client data stream accordingly.
 *
 * @param pkt Pointer to the packet containing the COMMIT or ROLLBACK command.
 * @return True if the command is successfully handled and replied to, false otherwise.
 *
 * @see MySQL_Session::FindOneActiveTransaction()
 * @see MySQL_Session::current_hostgroup
 * @see MySQL_Session::autocommit
 * @see MySQL_Session::client_myds
 * @see MySQL_Data_Stream::DSS
 * @see MySQL_Protocol::generate_pkt_OK()
 * @see MySQL_Session::RequestEnd()
 */
bool MySQL_Session::handler_CommitRollback(PtrSize_t *pkt) {
	if (pkt->size <= 5) { return false; }
	char c=((char *)pkt->ptr)[5];
	bool ret=false;
	if (c=='c' || c=='C') {
		if (pkt->size==strlen("commit")+5) {
			if (strncasecmp((char *)"commit",(char *)pkt->ptr+5,6)==0) {
				__sync_fetch_and_add(&MyHGM->status.commit_cnt, 1);
				ret=true;
			}
		}
	} else {
		if (c=='r' || c=='R') {
			if (pkt->size==strlen("rollback")+5) {
				if ( strncasecmp((char *)"rollback",(char *)pkt->ptr+5,8)==0 ) {
					__sync_fetch_and_add(&MyHGM->status.rollback_cnt, 1);
					ret=true;
				}
			}
		}
	}

	if (ret==false) {
		return false;	// quick exit
	}
	// in this part of the code (as at release 2.4.3) where we call
	// NumActiveTransactions() with the check_savepoint flag .
	// This to try to handle MySQL bug https://bugs.mysql.com/bug.php?id=107875
	//
	// Since we are limited to forwarding just one 'COMMIT|ROLLBACK', we work under the assumption that we
	// only have one active transaction. Under this premise, we should execute this command under that
	// specific connection, for that, we update 'current_hostgroup' with the first active transaction we are
	// able to find. If more transactions are simultaneously open for the session, more 'COMMIT|ROLLBACK'
	// commands are required to be issued by the client to continue ending transactions.
	int hg = FindOneActiveTransaction(true);
	if (hg != -1) {
		// there is an active transaction, we must forward the request
		current_hostgroup = hg;
		return false;
	} else {
		// there is no active transaction, we will just reply OK
#ifdef PROXYSQL31
		if (reject_query_attributes_for_local_query(pkt)) return true;
#endif
		client_myds->DSS=STATE_QUERY_SENT_NET;
		uint16_t setStatus = 0;
		if (autocommit) setStatus |= SERVER_STATUS_AUTOCOMMIT;
		client_myds->myprot.generate_pkt_OK(true,NULL,NULL,1,0,0,setStatus,0,NULL);
		if (mirror==false) {
			RequestEnd(NULL);
		} else {
			client_myds->DSS=STATE_SLEEP;
			status=WAITING_CLIENT_DATA;
		}
		l_free(pkt->size,pkt->ptr);
		if (c=='c' || c=='C') {
			__sync_fetch_and_add(&MyHGM->status.commit_cnt_filtered, 1);
		} else {
			__sync_fetch_and_add(&MyHGM->status.rollback_cnt_filtered, 1);
		}
		return true;
	}
	return false;
}

/**
 * @brief Handles the SET AUTOCOMMIT command received from the client.
 *
 * The handler_SetAutocommit() function processes the SET AUTOCOMMIT command received from the client.
 * It parses the command to determine the new autocommit value and updates the autocommit status accordingly.
 * Additionally, it checks for the presence of active transactions and handles the forwarding of the command if needed.
 * The function also replies with an OK status to the client after processing the command.
 *
 * @param pkt Pointer to the packet containing the SET AUTOCOMMIT command.
 * @return True if the command is successfully handled and replied to, false otherwise.
 *
 * @see MySQL_Session::autocommit_handled
 * @see MySQL_Session::sending_set_autocommit
 * @see MySQL_Session::current_hostgroup
 * @see MySQL_Session::autocommit
 * @see MySQL_Session::client_myds
 * @see MySQL_Session::NumActiveTransactions()
 * @see MySQL_Data_Stream::DSS
 * @see MySQL_Protocol::generate_pkt_OK()
 * @see MySQL_Session::RequestEnd()
 */
bool MySQL_Session::handler_SetAutocommit(PtrSize_t *pkt) {
	autocommit_handled=false;
	sending_set_autocommit=false;
	size_t sal=strlen("set autocommit");
	char * _ptr = (char *)pkt->ptr;
#ifdef DEBUG
	string nqn = string((char *)CurrentQuery.QueryPointer,CurrentQuery.QueryLength);
	proxy_debug(PROXY_DEBUG_MYSQL_QUERY_PROCESSOR, 5, "Parsing SET command = %s\n", nqn.c_str());
#endif
	if ( pkt->size >= 7+sal) {
		if (strncasecmp((char *)"SET @@session.autocommit",(char *)pkt->ptr+5,strlen((char *)"SET @@session.autocommit"))==0) {
			memmove(_ptr+9, _ptr+19, pkt->size - 19);
			memset(_ptr+pkt->size-10,' ',10);
		}
		if (strncasecmp((char *)"set autocommit",(char *)pkt->ptr+5,sal)==0) {
			void *p = NULL;
			// make a copy
			PtrSize_t _new_pkt;
			_new_pkt.size = pkt->size;
			_new_pkt.ptr = malloc(_new_pkt.size);
			memcpy(_new_pkt.ptr, pkt->ptr, _new_pkt.size);
			_ptr = (char *)_new_pkt.ptr;
			for (int i=5+sal; i < (int)_new_pkt.size; i++) {
				*((char *)_new_pkt.ptr+i) = tolower(*((char *)_new_pkt.ptr+i));
			}
			p = memmem(_ptr+5+sal, pkt->size-5-sal, (void *)"false", 5);
			if (p) {
				memcpy(p,(void *)"0    ",5);
			}
			p = memmem(_ptr+5+sal, pkt->size-5-sal, (void *)"true", 4);
			if (p) {
				memcpy(p,(void *)"1   ",4);
			}
			p = memmem(_ptr+5+sal, pkt->size-5-sal, (void *)"off", 3);
			if (p) {
				memcpy(p,(void *)"0  ",3);
			}
			p = memmem(_ptr+5+sal, pkt->size-5-sal, (void *)"on", 2);
			if (p) {
				memcpy(p,(void *)"1 ",2);
			}
			unsigned int i;
			bool eq=false;
			int fd=-1; // first digit
			for (i=5+sal;i<_new_pkt.size;i++) {
				char c=((char *)_new_pkt.ptr)[i];
				if (c!='0' && c!='1' && c!=' ' && c!='=' && c!='/') {
					free(_new_pkt.ptr);
					return false; // found a not valid char
				}
				if (eq==false) {
					if (c!=' ' && c!='=') {
						free(_new_pkt.ptr);
						return false; // found a not valid char
					}
					if (c=='=') eq=true;
				} else {
					if (c!='0' && c!='1' && c!=' ' && c!='/') {
						free(_new_pkt.ptr);
						return false; // found a not valid char
					}
					if (fd==-1) {
						if (c=='0' || c=='1') { // found first digit
							if (c=='0')
								fd=0;
							else
								fd=1;
						}
					} else {
						if (c=='0' || c=='1') { // found second digit
							free(_new_pkt.ptr);
							return false;
						} else {
							if (c=='/' || c==' ') {
								break;
							}
						}
					}
				}
			}
			if (fd >= 0) { // we can set autocommit
#ifdef PROXYSQL31
				if (reject_query_attributes_for_local_query(pkt)) {
					free(_new_pkt.ptr);
					return true;
				}
#endif
				autocommit_handled=true;
#ifdef DEBUG
			proxy_debug(PROXY_DEBUG_MYSQL_QUERY_PROCESSOR, 5, "Setting autocommit to = %d\n", fd);
#endif
				__sync_fetch_and_add(&MyHGM->status.autocommit_cnt, 1);
				// we immediately process the number of transactions
				unsigned int nTrx=NumActiveTransactions();
				if (fd==1 && autocommit==true) {
					// nothing to do, return OK
					goto __ret_autocommit_OK;
				}
				if (fd==1 && autocommit==false) {
					// in this part of the code (as at release 2.4.3) where we call
					// NumActiveTransactions() with the check_savepoint flag .
					// This to try to handle MySQL bug https://bugs.mysql.com/bug.php?id=107875
					unsigned int nTrx_SP=NumActiveTransactions(true); // check savepoint
					if (nTrx_SP) { // previously we were checking nTrx . Now nTrx_SP
						// there is an active transaction, we need to forward it
						// because this can potentially close the transaction
						autocommit=true;
						client_myds->myconn->set_autocommit(autocommit);
						autocommit_on_hostgroup=FindOneActiveTransaction(true);
						free(_new_pkt.ptr);
						sending_set_autocommit=true;
						return false;
					} else {
						// as there is no active transaction, we do no need to forward it
						// just change internal state
						autocommit=true;
						client_myds->myconn->set_autocommit(autocommit);
						goto __ret_autocommit_OK;
					}
				}

				if (fd==0) {
					autocommit=false;	// we set it, no matter if already set or not
					client_myds->myconn->set_autocommit(autocommit);
					// it turned out I was wrong
					// set autocommit=0 has no effect if there is an acrive transaction
					// therefore, we never forward set autocommit = 0
					goto __ret_autocommit_OK;
				}
__ret_autocommit_OK:
				if (session_type == PROXYSQL_SESSION_MYSQL) { // do not run this if PROXYSQL_SESSION_SQLITE
					client_myds->DSS=STATE_QUERY_SENT_NET;
					uint16_t setStatus = (nTrx ? SERVER_STATUS_IN_TRANS : 0 );
					if (autocommit) setStatus |= SERVER_STATUS_AUTOCOMMIT;
					client_myds->myprot.generate_pkt_OK(true,NULL,NULL,1,0,0,setStatus,0,NULL);
					if (mirror==false) {
						RequestEnd(NULL);
					} else {
						client_myds->DSS=STATE_SLEEP;
						status=WAITING_CLIENT_DATA;
					}
					__sync_fetch_and_add(&MyHGM->status.autocommit_cnt_filtered, 1);
				}
				if (session_type == PROXYSQL_SESSION_MYSQL) {
					// free() only if session_type == PROXYSQL_SESSION_MYSQL
					// because the packet will be freed in
					// handler___status_WAITING_CLIENT_DATA___STATE_SLEEP___MYSQL_COM_QUERY___not_mysql()
					// for all session type other than PROXYSQL_SESSION_MYSQL
					l_free(pkt->size,pkt->ptr);
				}
				free(_new_pkt.ptr);
				return true;
			}
			free(_new_pkt.ptr);
		}
	}
	return false;
}

void MySQL_Session::generate_proxysql_internal_session_json(json &j) {
	char buff[32];
	snprintf(buff, sizeof(buff), "%p", static_cast<void*>(this));
	j["address"] = buff;
	j["version"] = PROXYSQL_VERSION;
	if (thread) {
		snprintf(buff, sizeof(buff), "%p", static_cast<void*>(thread));
		j["thread"] = buff;
	}
	uint64_t age_ms = (thread->curtime - start_time)/1000;
	j["age_ms"] = age_ms;
	j["status"] = status;
	j["autocommit"] = autocommit;
	j["thread_session_id"] = thread_session_id;
	j["current_hostgroup"] = current_hostgroup;
	j["default_hostgroup"] = default_hostgroup;
	j["locked_on_hostgroup"] = locked_on_hostgroup;
	j["autocommit_on_hostgroup"] = autocommit_on_hostgroup;
	j["last_insert_id"] = last_insert_id;
	j["last_HG_affected_rows"] = last_HG_affected_rows;
	j["active_transactions"] = active_transactions;
	j["transaction_time_ms"] = thread->curtime - transaction_started_at;
	j["warning_in_hg"] = warning_in_hg;
	j["wait_timeout"] = this->wait_timeout;
	j["gtid"]["hid"] = gtid_hid;
	j["gtid"]["last"] = ( strlen(gtid_buf) ? gtid_buf : "" );
	json& jqpo = j["qpo"];
	qpo->get_info_json(jqpo);
	j["default_schema"] = ( default_schema ? default_schema : "" );
	j["user_attributes"] = ( user_attributes ? user_attributes : "" );
	j["transaction_persistent"] = transaction_persistent;
	j["fast_forward"] = session_fast_forward;
	if (client_myds != NULL) { // only if client_myds is defined
		client_myds->get_client_myds_info_json(j);
	}
	for (unsigned int i=0; i<mybes->len; i++) {
		MySQL_Backend *_mybe = NULL;
		_mybe=(MySQL_Backend *)mybes->index(i);
		//unsigned int i = _mybe->hostgroup_id;
		j["backends"][i] = {};
		j["backends"][i]["hostgroup_id"] = _mybe->hostgroup_id;
		j["backends"][i]["gtid"] = ( strlen(_mybe->gtid_uuid) ? _mybe->gtid_uuid : "" );
		if (_mybe->server_myds) {
			MySQL_Data_Stream *_myds=_mybe->server_myds;
			snprintf(buff, sizeof(buff), "%p", static_cast<void*>(_myds));
			j["backends"][i]["stream"]["address"] = buff;
			j["backends"][i]["stream"]["questions"] = _myds->statuses.questions;
			j["backends"][i]["stream"]["myconnpoll_get"] = _myds->statuses.myconnpoll_get;
			j["backends"][i]["stream"]["myconnpoll_put"] = _myds->statuses.myconnpoll_put;
			/* when fast_forward is not used, these metrics are always 0. Explicitly disabled
			j["backend"][i]["stream"]["pkts_recv"] = _myds->pkts_recv;
			j["backend"][i]["stream"]["pkts_sent"] = _myds->pkts_sent;
			*/
			j["backends"][i]["stream"]["bytes_recv"] = _myds->bytes_info.bytes_recv;
			j["backends"][i]["stream"]["bytes_sent"] = _myds->bytes_info.bytes_sent;
			j["backends"][i]["stream"]["DSS"] = _myds->DSS;
			if (_myds->myconn) {
				json& jc = j["backends"][i]["conn"];
				_myds->myconn->get_backend_conn_info_json(jc);
			}
		}
	}
}

/**
 * @brief Returns true if 'query' is a 'LOAD DATA [LOW_PRIORITY|CONCURRENT] LOCAL INFILE'
 *   statement, tolerating leading whitespace/comments and any whitespace between keywords.
 * @details Only used to return a descriptive error to the client; the policy itself is
 *   enforced by the connector (see MySQL_Connection::apply_local_infile_policy()).
 */
static bool is_load_data_local_infile(const char* query, size_t len) {
	// Called for every COM_QUERY: reject on the first byte, without the keyword
	// matcher, unless the statement can still start with LOAD (an 'L', or leading
	// whitespace or a comment that the full parser below has to skip).
	if (len < 4) return false;
	const unsigned char first = static_cast<unsigned char>(query[0]);
	if (first != 'L' && first != 'l' && first != '/' && !isspace(first)) return false;
	const char* p = query;
	const char* end = query + len;
	auto skip_ws = [&]() {
		while (p < end) {
			if (isspace(static_cast<unsigned char>(*p))) {
				p++;
			} else if (end - p >= 2 && p[0] == '/' && p[1] == '*' && (end - p < 3 || p[2] != '!')) {
				const char* c = p + 2;
				while (end - c >= 2 && !(c[0] == '*' && c[1] == '/')) c++;
				if (end - c < 2) return;
				p = c + 2;
			} else {
				return;
			}
		}
	};
	auto match = [&](const char* kw) -> bool {
		size_t l = strlen(kw);
		if (static_cast<size_t>(end - p) < l || strncasecmp(p, kw, l) != 0) return false;
		if (p + l < end && (isalnum(static_cast<unsigned char>(p[l])) || p[l] == '_' || p[l] == '$')) return false;
		p += l;
		skip_ws();
		return true;
	};
	skip_ws();
	if (!match("LOAD") || !match("DATA")) return false;
	if (!match("LOW_PRIORITY")) match("CONCURRENT");
	return match("LOCAL") && match("INFILE");
}

static bool is_show_warnings(const char* query, size_t len) {
	return len == 13 && !strncasecmp(query, "SHOW WARNINGS", 13);
}

static bool is_show_warning_count(const char* query, size_t len) {
	return len == 22 && !strncasecmp(query, "SHOW COUNT(*) WARNINGS", 22);
}

bool MySQL_Session::handler_special_queries(PtrSize_t *pkt) {
#ifdef PROXYSQL31
	if (captured_warning_count != 0 || captured_warnings) {
		const char* digest = CurrentQuery.QueryParserArgs.digest_text;
		const char* query = digest ? digest : static_cast<const char*>(pkt->ptr) + 5;
		const size_t len = digest ? strlen(digest) : pkt->size - 5;
		if (!is_show_warnings(query, len) && !is_show_warning_count(query, len)) clear_captured_warnings();
	}
#endif
	bool deprecate_eof_active = client_myds->myconn->options.client_flag & CLIENT_DEPRECATE_EOF;

	if (
		(pkt->size == (SELECT_DB_USER_LEN+5))
		||
		(pkt->size == (SELECT_CHARSET_STATUS_LEN+5))
	) {
#ifdef PROXYSQL31
		if (!query_attrs.empty()) {
			const char* sql = static_cast<const char*>(pkt->ptr) + 5;
			if ((pkt->size == SELECT_DB_USER_LEN + 5 && strncasecmp(sql, SELECT_DB_USER, SELECT_DB_USER_LEN) == 0) ||
				(pkt->size == SELECT_CHARSET_STATUS_LEN + 5 && strncasecmp(sql, SELECT_CHARSET_STATUS, SELECT_CHARSET_STATUS_LEN) == 0)) {
				return reject_query_attributes_for_local_query(pkt);
			}
		}
#endif
		if (handler_special_queries_STATUS(pkt) == true) {
			return true;
		}
	}
	if (pkt->size>(5+18) && strncasecmp((char *)"PROXYSQL INTERNAL ",(char *)pkt->ptr+5,18)==0) {
#ifdef PROXYSQL31
		if (reject_query_attributes_for_local_query(pkt)) return true;
#endif
		return_proxysql_internal(pkt);
		return true;
	}
	if (locked_on_hostgroup == -1) {
		if (handler_SetAutocommit(pkt) == true) {
			return true;
		}
		if (handler_CommitRollback(pkt) == true) {
			return true;
		}
	}

	//handle 2564
	if (pkt->size==SELECT_VERSION_COMMENT_LEN+5 && *((char *)(pkt->ptr)+4)==(char)0x03 && strncmp((char *)SELECT_VERSION_COMMENT,(char *)pkt->ptr+5,pkt->size-5)==0) {
#ifdef PROXYSQL31
		if (reject_query_attributes_for_local_query(pkt)) return true;
#endif
		// FIXME: this doesn't return AUTOCOMMIT or IN_TRANS
		PtrSize_t pkt_2;
		if (deprecate_eof_active) {
			pkt_2.size=PROXYSQL_VERSION_COMMENT_WITH_OK_LEN;
			pkt_2.ptr=l_alloc(pkt_2.size);
			memcpy(pkt_2.ptr,PROXYSQL_VERSION_COMMENT_WITH_OK,pkt_2.size);
		} else {
			pkt_2.size=PROXYSQL_VERSION_COMMENT_LEN;
			pkt_2.ptr=l_alloc(pkt_2.size);
			memcpy(pkt_2.ptr,PROXYSQL_VERSION_COMMENT,pkt_2.size);
		}
		status=WAITING_CLIENT_DATA;
		client_myds->DSS=STATE_SLEEP;
		client_myds->PSarrayOUT->add(pkt_2.ptr,pkt_2.size);
		if (mirror==false) {
			RequestEnd(NULL);
		}
		l_free(pkt->size,pkt->ptr);
		return true;
	}
	if (pkt->size==strlen((char *)"select USER()")+5 && strncmp((char *)"select USER()",(char *)pkt->ptr+5,pkt->size-5)==0) {
#ifdef PROXYSQL31
		if (reject_query_attributes_for_local_query(pkt)) return true;
#endif
		// FIXME: this doesn't return AUTOCOMMIT or IN_TRANS
		char *query1=(char *)"SELECT \"%s\" AS 'USER()'";
		char *query2=(char *)malloc(strlen(query1)+strlen(client_myds->myconn->userinfo->username)+10);
		sprintf(query2,query1,client_myds->myconn->userinfo->username);
		char *error;
		int cols;
		int affected_rows;
		SQLite3_result *resultset;
		GloAdmin->admindb->execute_statement(query2, &error , &cols , &affected_rows , &resultset);
		SQLite3_to_MySQL(resultset, error, affected_rows, &client_myds->myprot, false, deprecate_eof_active);
		delete resultset;
		free(query2);
		if (mirror==false) {
			RequestEnd(NULL);
		}
		l_free(pkt->size,pkt->ptr);
		return true;
	}
	// MySQL client check command for dollars quote support, starting at version '8.1.0'. See #4300.
	if ((pkt->size == strlen("SELECT $$") + 5) && strncasecmp("SELECT $$", (char*)pkt->ptr + 5, pkt->size - 5) == 0) {
#ifdef PROXYSQL31
		if (reject_query_attributes_for_local_query(pkt)) return true;
#endif
		const char* server_version = mysql_thread___server_version;
#ifdef PROXYSQL31
		if (!client_myds->frontend_server_version().empty()) {
			server_version = client_myds->frontend_server_version().c_str();
		}
#endif
		pair<int,const char*> err_info { get_dollar_quote_error(server_version) };

		client_myds->DSS=STATE_QUERY_SENT_NET;
		client_myds->myprot.generate_pkt_ERR(true, NULL, NULL, 1, err_info.first, (char *)"HY000", err_info.second, true);
		client_myds->DSS=STATE_SLEEP;
		status=WAITING_CLIENT_DATA;

		if (mirror==false) {
			RequestEnd(NULL);
		}
		l_free(pkt->size,pkt->ptr);

		return true;
	}
	if (locked_on_hostgroup >= 0 && (strncasecmp((char *)"SET ",(char *)pkt->ptr+5,4)==0)) {
		// this is a circuit breaker, we will send everything to the backend
		//
		// also note that in the current implementation we stop tracking variables:
		// this becomes a problem if mysql-set_query_lock_on_hostgroup is
		// disabled while a session is already locked
		return false;
	}
	if ((pkt->size < 60) && (pkt->size > 38) && (strncasecmp((char *)"SET SESSION character_set_server",(char *)pkt->ptr+5,32)==0) ) { // issue #601
		char *idx=NULL;
		char *p=(char *)pkt->ptr+37;
		idx=(char *)memchr(p,'=',pkt->size-37);
		if (idx) { // we found =
			PtrSize_t pkt_2;
			pkt_2.size=5+strlen((char *)"SET NAMES ")+pkt->size-1-(idx-(char *)pkt->ptr);
			pkt_2.ptr=l_alloc(pkt_2.size);
			mysql_hdr Hdr;
			memcpy(&Hdr,pkt->ptr,sizeof(mysql_hdr));
			Hdr.pkt_length=pkt_2.size-5;
			memcpy((char *)pkt_2.ptr+4,(char *)pkt->ptr+4,1);
			memcpy(pkt_2.ptr,&Hdr,sizeof(mysql_hdr));
			memcpy((char *)pkt_2.ptr+5, "SET NAMES ", sizeof("SET NAMES ") - 1);
			memcpy((char *)pkt_2.ptr+15,idx+1,pkt->size-1-(idx-(char *)pkt->ptr));
			l_free(pkt->size,pkt->ptr);
			pkt->size=pkt_2.size;
			pkt->ptr=pkt_2.ptr;
			// Fix 'use-after-free': To change the pointer of the 'PtrSize_t' being processed by
			// 'MySQL_Session::handler' we are forced to update 'MySQL_Session::CurrentQuery'.
			CurrentQuery.QueryPointer = static_cast<unsigned char*>(pkt_2.ptr);
			CurrentQuery.QueryLength = pkt_2.size;
		}
	}
	if ((pkt->size < 60) && (pkt->size > 39) && (strncasecmp((char *)"SET SESSION character_set_results",(char *)pkt->ptr+5,33)==0) ) { // like the above
		char *idx=NULL;
		char *p=(char *)pkt->ptr+38;
		idx=(char *)memchr(p,'=',pkt->size-38);
		if (idx) { // we found =
			PtrSize_t pkt_2;
			pkt_2.size=5+strlen((char *)"SET NAMES ")+pkt->size-1-(idx-(char *)pkt->ptr);
			pkt_2.ptr=l_alloc(pkt_2.size);
			mysql_hdr Hdr;
			memcpy(&Hdr,pkt->ptr,sizeof(mysql_hdr));
			Hdr.pkt_length=pkt_2.size-5;
			memcpy((char *)pkt_2.ptr+4,(char *)pkt->ptr+4,1);
			memcpy(pkt_2.ptr,&Hdr,sizeof(mysql_hdr));
			memcpy((char *)pkt_2.ptr+5, "SET NAMES ", sizeof("SET NAMES ") - 1);
			memcpy((char *)pkt_2.ptr+15,idx+1,pkt->size-1-(idx-(char *)pkt->ptr));
			l_free(pkt->size,pkt->ptr);
			pkt->size=pkt_2.size;
			pkt->ptr=pkt_2.ptr;
			// Fix 'use-after-free': To change the pointer of the 'PtrSize_t' being processed by
			// 'MySQL_Session::handler' we are forced to update 'MySQL_Session::CurrentQuery'.
			CurrentQuery.QueryPointer = static_cast<unsigned char*>(pkt_2.ptr);
			CurrentQuery.QueryLength = pkt_2.size;
		}
	}
	if (
		(pkt->size < 100) && (pkt->size > 15) && (strncasecmp((char *)"SET NAMES ",(char *)pkt->ptr+5,10)==0)
		&&
		(memchr((const void *)((char *)pkt->ptr+5),',',pkt->size-15)==NULL) // there is no comma
	) {
		char *unstripped=strndup((char *)pkt->ptr+15,pkt->size-15);
		char *csname=trim_spaces_and_quotes_in_place(unstripped);
		//unsigned int charsetnr = 0;
		const MARIADB_CHARSET_INFO * c;
		char * collation_name_unstripped = NULL;
		char * collation_name = NULL;
		if (strcasestr(csname," COLLATE ")) {
			collation_name_unstripped = strcasestr(csname," COLLATE ") + strlen(" COLLATE ");
			collation_name = trim_spaces_and_quotes_in_place(collation_name_unstripped);
			char *_s1=index(csname,' ');
			char *_s2=index(csname,'\'');
			char *_s3=index(csname,'"');
			char *_s = NULL;
			if (_s1) {
				_s = _s1;
			}
			if (_s2) {
				if (_s) {
					if (_s2 < _s) {
						_s = _s2;
					}
				} else {
					_s = _s2;
				}
			}
			if (_s3) {
				if (_s) {
					if (_s3 < _s) {
						_s = _s3;
					}
				} else {
					_s = _s3;
				}
			}
			if (_s) {
				*_s = '\0';
			}

			_s1 = index(collation_name,' ');
			_s2 = index(collation_name,'\'');
			_s3 = index(collation_name,'"');
			_s = NULL;
			if (_s1) {
				_s = _s1;
			}
			if (_s2) {
				if (_s) {
					if (_s2 < _s) {
						_s = _s2;
					}
				} else {
					_s = _s2;
				}
			}
			if (_s3) {
				if (_s) {
					if (_s3 < _s) {
						_s = _s3;
					}
				} else {
					_s = _s3;
				}
			}
			if (_s) {
				*_s = '\0';
			}

			c = proxysql_find_charset_collate_names(csname,collation_name);
		} else {
			c = proxysql_find_charset_name(csname);
		}
		free(unstripped);
		if (c) {
#ifdef PROXYSQL31
			if (reject_query_attributes_for_local_query(pkt)) return true;
#endif
			client_myds->DSS=STATE_QUERY_SENT_NET;
			client_myds->myconn->set_charset(c->nr, NAMES);
			unsigned int nTrx=NumActiveTransactions();
			uint16_t setStatus = (nTrx ? SERVER_STATUS_IN_TRANS : 0 );
			if (autocommit) setStatus |= SERVER_STATUS_AUTOCOMMIT;
			client_myds->myprot.generate_pkt_OK(true,NULL,NULL,1,0,0,setStatus,0,NULL);
			if (mirror==false) {
				RequestEnd(NULL);
			} else {
				client_myds->DSS=STATE_SLEEP;
				status=WAITING_CLIENT_DATA;
			}
			l_free(pkt->size,pkt->ptr);
			__sync_fetch_and_add(&MyHGM->status.frontend_set_names, 1);
			return true;
		}
	}
	// if query digest is disabled, warnings in ProxySQL are also deactivated,
	// resulting in an empty response being sent to the client.
	if (is_show_warnings(static_cast<const char*>(pkt->ptr) + 5, pkt->size - 5) &&
		CurrentQuery.QueryParserArgs.digest_text == nullptr) {
#ifdef PROXYSQL31
		if (reject_query_attributes_for_local_query(pkt)) return true;
#endif
#ifdef PROXYSQL31
		if (send_captured_warnings(pkt)) return true;
#endif
		SQLite3_result* resultset = new SQLite3_result(3);
		resultset->add_column_definition(SQLITE_TEXT, "Level");
		resultset->add_column_definition(SQLITE_TEXT, "Code");
		resultset->add_column_definition(SQLITE_TEXT, "Message");
		SQLite3_to_MySQL(resultset, NULL, 0, &client_myds->myprot, false, deprecate_eof_active);
		delete resultset;
		if (mirror == false) {
			RequestEnd(NULL);
		} else {
			client_myds->DSS=STATE_SLEEP;
			status=WAITING_CLIENT_DATA;
		}
		l_free(pkt->size, pkt->ptr);
		return true;
	}
	// if query digest is disabled, warnings in ProxySQL are also deactivated,
	// resulting in zero warning count sent to the client.
	if (is_show_warning_count(static_cast<const char*>(pkt->ptr) + 5, pkt->size - 5) &&
		CurrentQuery.QueryParserArgs.digest_text == nullptr) {
#ifdef PROXYSQL31
		if (reject_query_attributes_for_local_query(pkt)) return true;
#endif
#ifdef PROXYSQL31
		if (!captured_warning_count.has_value()) return send_captured_warnings(pkt);
#endif
		SQLite3_result* resultset = new SQLite3_result(1);
		resultset->add_column_definition(SQLITE_TEXT, "@@session.warning_count");
		char* pta[1];
#ifdef PROXYSQL31
		const auto count = std::to_string(*captured_warning_count);
		pta[0] = (char*)count.c_str();
#else
		pta[0] = (char*)"0";
#endif
		resultset->add_row(pta);
		SQLite3_to_MySQL(resultset, NULL, 0, &client_myds->myprot, false, deprecate_eof_active);
		delete resultset;
		client_myds->DSS = STATE_SLEEP;
		status = WAITING_CLIENT_DATA;
		if (mirror == false) {
			RequestEnd(NULL);
		}
		l_free(pkt->size, pkt->ptr);
		return true;
	}

	// Handle SHOW STATUS LIKE 'Ssl_version%'
	if ((pkt->size >= SHOW_STATUS_LIKE_SSL_VERSION_LEN + 5) && (strncasecmp(SHOW_STATUS_LIKE_SSL_VERSION, (char*)pkt->ptr + 5, SHOW_STATUS_LIKE_SSL_VERSION_LEN) == 0)) {
#ifdef PROXYSQL31
		if (reject_query_attributes_for_local_query(pkt)) return true;
#endif
		SQLite3_result* resultset = new SQLite3_result(2);
		resultset->add_column_definition(SQLITE_TEXT, "Variable_name");
		resultset->add_column_definition(SQLITE_TEXT, "Value");

		const char* ssl_version = "";
		if (client_myds->encrypted && client_myds->ssl) {
			ssl_version = SSL_get_version(client_myds->ssl);
		}

		char* pta[2];
		pta[0] = (char*)"Ssl_version";
		pta[1] = (char*)ssl_version;
		resultset->add_row(pta);

		bool deprecate_eof_active = client_myds->myconn->options.client_flag & CLIENT_DEPRECATE_EOF;
		SQLite3_to_MySQL(resultset, NULL, 0, &client_myds->myprot, false, deprecate_eof_active);
		delete resultset;

		if (mirror == false) {
			RequestEnd(NULL);
		}
		l_free(pkt->size, pkt->ptr);
		return true;
	}

	// 'LOAD DATA LOCAL INFILE' is unsupported. We report an specific error to inform clients about this fact. For more context see #833.
	if ( (pkt->size > 5) && is_load_data_local_infile((char *)pkt->ptr+5, pkt->size-5) ) {
		if (mysql_thread___enable_load_data_local_infile == false) {
			client_myds->DSS=STATE_QUERY_SENT_NET;
			string errmsg = "Unsupported 'LOAD DATA LOCAL INFILE' command";
			client_myds->myprot.generate_pkt_ERR(true,NULL,NULL,1,1047,(char *)"08S01", errmsg.c_str(), true);
			if (mirror==false) {
				MyHGM->add_mysql_errors(current_hostgroup, (char *)"", 0, client_myds->myconn->userinfo->username, (client_myds->addr.addr ? client_myds->addr.addr : (char *)"unknown" ), client_myds->myconn->userinfo->schemaname, 1047, (char *)errmsg.c_str());
				RequestEnd(NULL, 1047, errmsg.c_str());
			} else {
				client_myds->DSS=STATE_SLEEP;
				status=WAITING_CLIENT_DATA;
			}
			l_free(pkt->size,pkt->ptr);
			return true;
		} else {
			if (mysql_thread___verbose_query_error) {
				proxy_warning(
					"Command '%.*s' refers to file in ProxySQL instance, NOT on client side!\n",
					static_cast<int>(pkt->size - sizeof(mysql_hdr) - 1),
					static_cast<char*>(pkt->ptr) + 5
				);
			} else {
				proxy_warning(
					"Command 'LOAD DATA LOCAL INFILE' refers to file in ProxySQL instance, NOT on client side!\n"
				);
			}
		}
	}

	return false;
}

void MySQL_Session::handler___status_WAITING_CLIENT_DATA___STATE_SLEEP___MYSQL_COM_QUERY___create_mirror_session() {
	if (pkt.size < 15*1024*1024 && (qpo->mirror_hostgroup >= 0 || qpo->mirror_flagOUT >= 0)) {
		// check if there are too many mirror sessions in queue
		if (thread->mirror_queue_mysql_sessions->len >= (unsigned int)mysql_thread___mirror_max_queue_length) {
			return;
		}
		// at this point, we will create the new session
		// we will later decide if queue it or sent it immediately

//		int i=0;
//		for (i=0;i<100;i++) {
		MySQL_Session *newsess=NULL;
		if (thread->mirror_queue_mysql_sessions_cache->len==0) {
			newsess=new MySQL_Session();
			newsess->client_myds = new MySQL_Data_Stream();
			newsess->client_myds->DSS=STATE_SLEEP;
			newsess->client_myds->sess=newsess;
			newsess->client_myds->fd=0;
			newsess->client_myds->myds_type=MYDS_FRONTEND;
			newsess->client_myds->PSarrayOUT= new PtrSizeArray();
			newsess->thread_session_id=__sync_fetch_and_add(&glovars.thread_id,1);
			if (newsess->thread_session_id==0) {
				newsess->thread_session_id=__sync_fetch_and_add(&glovars.thread_id,1);
			}
			newsess->status=WAITING_CLIENT_DATA;
			MySQL_Connection *myconn=new MySQL_Connection;
			newsess->client_myds->attach_connection(myconn);
			newsess->client_myds->myprot.init(&newsess->client_myds, newsess->client_myds->myconn->userinfo, newsess);
			newsess->mirror=true;
			newsess->client_myds->destroy_queues();
		} else {
			newsess=(MySQL_Session *)thread->mirror_queue_mysql_sessions_cache->remove_index_fast(0);
		}
		newsess->client_myds->myconn->userinfo->set(client_myds->myconn->userinfo);
		newsess->to_process=1;
		newsess->default_hostgroup=default_hostgroup;
		if (qpo->mirror_hostgroup>= 0) {
			newsess->mirror_hostgroup=qpo->mirror_hostgroup; // in the new session we copy the mirror hostgroup
		} else {
			newsess->mirror_hostgroup=default_hostgroup; // copy the default
		}
		newsess->mirror_flagOUT=qpo->mirror_flagOUT; // in the new session we copy the mirror flagOUT
		if (newsess->default_schema==NULL) {
			newsess->default_schema=strdup(default_schema);
		} else {
			if (strcmp(newsess->default_schema,default_schema)) {
				free(newsess->default_schema);
				newsess->default_schema=strdup(default_schema);
			}
		}
		newsess->mirrorPkt.size=pkt.size;
		newsess->mirrorPkt.ptr=l_alloc(newsess->mirrorPkt.size);
		memcpy(newsess->mirrorPkt.ptr,pkt.ptr,pkt.size);
#ifdef PROXYSQL31
		newsess->query_attrs = query_attrs; // the mirrored query runs with the same attributes (#6762)
#endif

		if (thread->mirror_queue_mysql_sessions->len==0) {
			// there are no sessions in the queue, we try to execute immediately
			// Only mysql_thread___mirror_max_concurrency mirror session can run in parallel
			if (__sync_add_and_fetch(&GloMTH->status_variables.mirror_sessions_current,1) > (unsigned int)mysql_thread___mirror_max_concurrency ) {
				// if the limit is reached, we queue it instead
				__sync_sub_and_fetch(&GloMTH->status_variables.mirror_sessions_current,1);
				thread->mirror_queue_mysql_sessions->add(newsess);
			}	else {
				GloMTH->status_variables.p_gauge_array[p_th_gauge::mirror_concurrency]->Increment();
				thread->register_session(thread,newsess);
				newsess->handler(); // execute immediately
				//newsess->to_process=0;
				if (newsess->status==WAITING_CLIENT_DATA) { // the mirror session has completed
					thread->unregister_session(thread->mysql_sessions->len-1);
					unsigned int l = (unsigned int)mysql_thread___mirror_max_concurrency;
					if (thread->mirror_queue_mysql_sessions->len*0.3 > l) l=thread->mirror_queue_mysql_sessions->len*0.3;
					if (thread->mirror_queue_mysql_sessions_cache->len <= l) {
						bool to_cache=true;
						if (newsess->mybe) {
							if (newsess->mybe->server_myds) {
								to_cache=false;
							}
						}
						if (to_cache) {
							__sync_sub_and_fetch(&GloMTH->status_variables.mirror_sessions_current,1);
							GloMTH->status_variables.p_gauge_array[p_th_gauge::mirror_concurrency]->Decrement();
							thread->mirror_queue_mysql_sessions_cache->add(newsess);
						} else {
							delete newsess;
						}
					} else {
						delete newsess;
					}
				}
			}
		} else {
			thread->mirror_queue_mysql_sessions->add(newsess);
		}
	}
}

/**
 * @brief Handles the process of pinging the server again in the PINGING_SERVER status.
 *
 * The handler_again___status_PINGING_SERVER() function is responsible for managing the re-pinging process
 * when the session status is set to PINGING_SERVER. It asserts the existence of the server connection's data stream
 * and connection. It then performs an asynchronous ping operation on the server connection and processes the result.
 * Depending on the ping result, it either returns -1 to indicate a termination or continues with further actions.
 *
 * @return -1 if the session should be terminated, 0 otherwise.
 *
 * @see MySQL_Session::mybe
 * @see MySQL_Backend::server_myds
 * @see MySQL_Data_Stream
 * @see MySQL_Connection
 * @see MySQL_Connection::async_ping()
 * @see MySQL_Connection::compute_unknown_transaction_status()
 * @see MySQL_Data_Stream::return_MySQL_Connection_To_Pool()
 * @see MySQL_Data_Stream::destroy_MySQL_Connection_From_Pool()
 * @see MySQL_Session::set_status()
 * @see ProxySQL_MySQL_Error_Counter::p_update_mysql_error_counter()
 */
int MySQL_Session::handler_again___status_PINGING_SERVER() {
	assert(mybe->server_myds->myconn);
	MySQL_Data_Stream *myds=mybe->server_myds;
	MySQL_Connection *myconn=myds->myconn;
	int rc=myconn->async_ping(myds->revents);
	if (rc==0) {
		myconn->async_state_machine=ASYNC_IDLE;
		myconn->compute_unknown_transaction_status();
		//if (mysql_thread___multiplexing && (myconn->reusable==true) && myds->myconn->IsActiveTransaction()==false && myds->myconn->MultiplexDisabled()==false) {
		// due to issue #2096 we disable the global check on mysql_thread___multiplexing
		if ((myconn->reusable==true) && myds->myconn->IsActiveTransaction()==false && myds->myconn->MultiplexDisabled()==false) {
			myds->return_MySQL_Connection_To_Pool();
		} else {
			myds->destroy_MySQL_Connection_From_Pool(true);
		}
		if (mybe->server_myds) {
			delete mybe->server_myds;
			mybe->server_myds=NULL;
		}
		set_status(session_status___NONE);
			return -1;
	} else {
		if (rc==-1 || rc==-2) {
			if (rc==-2) {
				unsigned long long us = mysql_thread___ping_timeout_server*1000;
				us += thread->curtime;
				us -= myds->wait_until;
				proxy_error("Ping timeout during ping on %s:%d after %lluus (timeout %dms)\n", myconn->parent->address, myconn->parent->port, us, mysql_thread___ping_timeout_server);
				MyHGM->p_update_mysql_error_counter(p_mysql_error_type::proxysql, myconn->parent->myhgc->hid, myconn->parent->address, myconn->parent->port, ER_PROXYSQL_PING_TIMEOUT);
			} else { // rc==-1
				int myerr=mysql_errno(myconn->mysql);
				detected_broken_connection(__FILE__ , __LINE__ , __func__ , "during ping", myconn, myerr, mysql_error(myconn->mysql) , true);
				MyHGM->p_update_mysql_error_counter(p_mysql_error_type::mysql, myconn->parent->myhgc->hid, myconn->parent->address, myconn->parent->port, myerr);
			}
			myds->destroy_MySQL_Connection_From_Pool(false);
			myds->fd=0;
			if (mybe->server_myds) {
				delete mybe->server_myds;
				mybe->server_myds=NULL;
			}
			return -1;
		} else {
			// rc==1 , nothing to do for now
			if (myds->mypolls==NULL) {
				thread->mypolls.add(POLLIN|POLLOUT, myds->fd, myds, thread->curtime);
			}
		}
	}
	return 0;
}

/**
 * @brief Handles the process of resetting the connection in the RESETTING_CONNECTION status.
 *
 * The handler_again___status_RESETTING_CONNECTION() function manages the resetting of the connection when
 * the session status is set to RESETTING_CONNECTION. It asserts the existence of the server connection's data stream
 * and connection. It then performs an asynchronous change user operation on the server connection and processes the result.
 * Depending on the result of the change user operation, it either returns -1 to indicate termination or continues with further actions.
 *
 * @return -1 if the session should be terminated, 0 otherwise.
 *
 * @see MySQL_Session::mybe
 * @see MySQL_Backend::server_myds
 * @see MySQL_Data_Stream
 * @see MySQL_Connection
 * @see MySQL_Connection::async_change_user()
 * @see MySQL_Data_Stream::return_MySQL_Connection_To_Pool()
 * @see MySQL_Session::set_status()
 * @see ProxySQL_MySQL_Error_Counter::p_update_mysql_error_counter()
 */
// Pass-through authentication backend probe (spec §6).
//
// NON-BLOCKING: the backend connect is delegated to the existing
// CONNECTING_SERVER path. There is no synchronous mysql_real_connect and no
// one-shot probe handle. The client's captured cleartext was placed on
// userinfo->password by PPHR_passthrough_init (stage 5); a pooled backend
// connection is acquired here, that userinfo (credential included) is copied
// onto it, and async_connect drives mysql_real_connect_start/_cont through the
// session event loop. The backend's OK/ERR IS the credential verdict -- there
// is no separate "probe".
//
// Two-phase, driven by passthrough_connect_in_flight:
//   Phase A (first entry, flag false): run the pre-checks (username allowlist
//     is enforced earlier in PPHR_verify_password; here: rate limiting,
//     in-flight cap), acquire a FRESH pooled connection, copy the borrowed
//     credential onto it, kick off async_connect, push this status onto
//     previous_status, set the flag, and transition to CONNECTING_SERVER.
//     CONNECTING_SERVER resumes here on success.
//   Phase B (re-entry after CONNECTING_SERVER success, flag true): insert the
//     verified credential into GloMyPTAuthCache, enforce the frontend
//     per-user / global connection caps, send the client the OK packet, and go
//     to WAITING_CLIENT_DATA.
//
// Why a FRESH connection (ff=true to get_MyConn_from_pool): the pool reuses
// connections by USERNAME only (requires_CHANGE_USER compares username,
// match_tracked_options compares client flags -- neither checks the password).
// A reused connection authenticated for 'alice' with password X would silently
// satisfy a pass-through request for 'alice' with a WRONG password Y, never
// validating Y. ff=true skips the reuse arms and forces the create-new
// connection path (MySrvConnList::get_random_MyConn, the `ff==false` guard at
// the reuse block), so connect_start runs mysql_real_connect_start with the
// borrowed credential -- a genuine verdict.
//
// On any failure the client receives a generic "Access denied for user" ERR
// (no backend leakage) and the session tears down. Backend-connect failures
// are caught by the divert in handler_again___status_CONNECTING_SERVER (gated
// on passthrough_connect_in_flight), which records the rate-limit failure and
// drives the same generic-ERR + teardown via fail_session.
int MySQL_Session::handler_again___status_AUTHENTICATING_BACKEND_FOR_CLIENT() {
	const char *username =
		(client_myds && client_myds->myconn && client_myds->myconn->userinfo)
			? (const char*)client_myds->myconn->userinfo->username
			: NULL;
	// The borrowed cleartext lives on the dedicated passthrough_cleartext
	// field (captured by PPHR_passthrough_init at stage 5). It MUST NOT be
	// read from userinfo->password: process_pkt_handshake_response's epilogue
	// overwrites userinfo->password with "" while auth is in progress, so by
	// the time this handler runs userinfo->password is empty even though the
	// cleartext is valid. Phase A copies this cleartext onto the backend
	// connection's userinfo->password at probe-acquire time (after that
	// epilogue has run), where it becomes the auth password for
	// mysql_real_connect_start. On probe success, Phase B also writes it back
	// onto the client userinfo->password so the rest of the session (query
	// routing, multiplexing) authenticates consistently.
	const char *cleartext =
		(client_myds) ? client_myds->passthrough_cleartext : NULL;

	/**
	 * @brief Audit-log hostgroup snapshot at handler entry.
	 *
	 * Captured early so failure paths that abort BEFORE the target
	 * hostgroup is fully resolved (missing username, lockout, inflight
	 * cap) still emit a stable @c hostgroup field in the audit entry.
	 * For those early aborts the value is the session's
	 * @c default_hostgroup (synthesized for the unknown-user case in
	 * PPHR_verify_password; the empty-pw row's HG otherwise). Spec §7.4
	 * wants this field always present.
	 */
	const int audit_hg = default_hostgroup;

	// Scrub + free the borrowed cleartext. Called on every exit path (success
	// and failure) so the cleartext never lingers in heap memory after the
	// probe resolves. Also clears auth_in_progress.
	auto scrub_cleartext = [&]() {
		if (client_myds && client_myds->passthrough_cleartext) {
			OPENSSL_cleanse(client_myds->passthrough_cleartext,
				strlen(client_myds->passthrough_cleartext));
			free(client_myds->passthrough_cleartext);
			client_myds->passthrough_cleartext = NULL;
		}
		if (client_myds) {
			client_myds->auth_in_progress = 0;
		}
	};

	auto fail_session = [&](const char* reason) -> int {
		// Clear the in-flight marker so a later CONNECTING_SERVER on this
		// (about-to-be-destroyed) session doesn't divert. Also release the
		// in-flight probe slot if we acquired one (release_inflight is
		// idempotent-safe: it's only called here on Phase-A failures, before
		// the slot is implicitly released by the divert on Phase-B failures).
		passthrough_connect_in_flight = false;
		scrub_cleartext();
	const uint8_t _pid = (client_myds ? client_myds->pkt_sid : 0) + 1;
		if (client_myds) {
			// Move the client data stream into a DSS state that
			// generate_pkt_ERR accepts BEFORE generating the packet.
			// generate_pkt_ERR(send=true) asserts on client_myds->DSS and
			// crashes the process for any state outside its accepted set.
			// At this point the client DS is still in the state left by the
			// caching_sha2 full-auth exchange (STATE_SSL_INIT on the default
			// require_tls=true path, STATE_SERVER_HANDSHAKE otherwise), since
			// process_pkt_handshake_response returned early while
			// auth_in_progress != 0 and never advanced DSS. Mirror the normal
			// wrong-credentials handshake path: set the DSS first, then ERR.
			client_myds->setDSS_STATE_QUERY_SENT_NET();
			client_myds->myprot.generate_pkt_ERR(true, NULL, NULL, _pid, 1045,
				(char*)"28000",
				(char*)"Access denied for user", true);
			// Flush the ERR over the (possibly TLS) client connection BEFORE
			// the -1 teardown. fail_session returns -1 directly from the
			// AUTHENTICATING_BACKEND_FOR_CLIENT dispatch, bypassing handler()'s
			// wrong_pass epilogue that normally flushes an auth-failure ERR.
			// generate_pkt_ERR only queues the packet onto PSarrayOUT; without
			// an explicit flush a TLS client sees the socket close mid-stream
			// and reports errno 2026 instead of the 1045 we generated. Mirror
			// the wrong_pass epilogue explicitly so the ERR reaches the client
			// over the encrypted channel before close.
			client_myds->array2buffer_full();
			client_myds->write_to_net();
		}
		// Operator-visible signal on every probe failure, with severity
		// matched to the failure class. Under credential-stuffing/scanning
		// traffic an attacker can churn unique usernames at line rate; keep
		// the signal but drop the LEVEL for the "expected under attack"
		// categories so they don't dominate the warning log.
		//   WARNING -- infra problems an operator needs to look at
		//              (no hostgroup, no healthy backend, transport failure)
		//   INFO    -- access-control rejections normal under hostile traffic
		//              (lockouts, inflight cap, missing credentials, backend
		//               credential rejection)
		const char* p_user =
			(client_myds && client_myds->myconn && client_myds->myconn->userinfo
				&& client_myds->myconn->userinfo->username)
				? (const char*)client_myds->myconn->userinfo->username : "?";
		const char* p_addr =
			(client_myds && client_myds->addr.addr)
				? client_myds->addr.addr : "?";
		const bool infra_failure =
			reason != NULL
			&& (strstr(reason, "no hostgroup") != NULL
				|| strstr(reason, "no healthy backend") != NULL
				|| strstr(reason, "transport") != NULL);
		if (infra_failure) {
			proxy_warning(
				"pass-through auth FAILED for user='%s' from client='%s' "
				"hg=%d: %s\n",
				p_user, p_addr, audit_hg, reason ? reason : "unspecified");
		} else {
			proxy_info(
				"pass-through auth denied for user='%s' from client='%s' "
				"hg=%d: %s\n",
				p_user, p_addr, audit_hg, reason ? reason : "unspecified");
		}

		// Audit log -- failure path. Spec §7.4: username + IP come from the
		// session automatically; hostgroup is threaded via the hostgroup-aware
		// overload of log_audit_entry. extra_info carries the internal failure
		// reason for operator triage.
		if (GloMyLogger) {
			GloMyLogger->log_audit_entry(
				PROXYSQL_MYSQL_AUTH_PASSTHROUGH_FAIL, this, NULL,
				const_cast<char*>(reason ? reason : "passthrough auth failed"),
				audit_hg);
		}
		return -1;
	};

	// ─────────────────────────────────────────────────────────────────────
	// Phase B: resumed after CONNECTING_SERVER reported a successful backend
	// connect. The borrowed credential just authenticated against the backend,
	// so it is valid: cache it, enforce the frontend connection caps, and
	// complete the client handshake.
	// ─────────────────────────────────────────────────────────────────────
	if (passthrough_connect_in_flight) {
		// Failure channel: CONNECTING_SERVER set this flag instead of taking
		// its own ERR path (which would forward the backend's message and
		// leave the session alive). Drive the single generic-ERR + teardown
		// disposition. The rate-limit failure and counter bumps were already
		// applied by the divert; here we only clear the flags and tear down.
		if (passthrough_connect_failed) {
			const char *reason = passthrough_connect_fail_reason
				? passthrough_connect_fail_reason
				: "backend connect failed";
			passthrough_connect_failed = false;
			passthrough_connect_fail_reason = NULL;
			// release_inflight was NOT done by the divert (to keep that path
			// simple); release it here as part of teardown. fail_session also
			// clears passthrough_connect_in_flight.
			GloMyPTAuthCache->release_inflight();
			return fail_session(reason);
		}
		if (username == NULL || username[0] == '\0'
			|| cleartext == NULL || cleartext[0] == '\0'
			|| GloMyPTAuthCache == NULL) {
			// Defensive: CONNECTING_SERVER should not resume us without a
			// verified credential, but if it did, fail cleanly rather than
			// cache an empty secret.
			GloMyPTAuthCache->release_inflight();
			return fail_session("missing username or cleartext on resume");
		}

		const std::string user_key(username);

		// Cache the verified credential. The cleartext (from
		// passthrough_cleartext) was just used to auth the backend and is now
		// proven valid.
		GloMyPTAuthCache->insert(user_key, cleartext, audit_hg);

		// Mark the session: the credential on userinfo came from pass-through
		// (now in the cache). Authorizes the §8.4 eviction hook to invalidate
		// it on a future backend 1045 during real query traffic.
		passthrough_credential = true;

		// Restore the verified cleartext onto the client userinfo->password.
		// process_pkt_handshake_response's epilogue set this to "" (because the
		// verifier returned false while auth_in_progress was set); now that the
		// backend authenticated successfully we overwrite it with the real
		// cleartext and recompute the hash, so the rest of the session (query
		// routing, multiplexing, change-user checks) authenticates consistently.
		client_myds->myconn->userinfo->clear_password();
		client_myds->myconn->userinfo->password = strdup(cleartext);
		client_myds->myconn->userinfo->set(NULL, NULL, NULL, NULL);

		// Ensure userinfo->schemaname is non-NULL, mirroring the normal
		// handshake-completion path. A pass-through client that connected
		// WITHOUT selecting a database reaches WAITING_CLIENT_DATA with
		// schemaname == NULL; that is latent until the backend connection
		// identity changes and handler_again___verify_backend_user_schema runs
		// strcmp(client_schemaname, server_schemaname) -- strcmp(NULL, ...)
		// SIGSEGVs. set_schemaname is NULL-safe: when len==0 it falls back to
		// mysql_thread___default_schema.
		if (client_myds->myconn->userinfo->schemaname == NULL) {
			client_myds->myconn->userinfo->set_schemaname(
				default_schema, default_schema ? strlen(default_schema) : 0);
		}

		// Return the authed backend connection to the pool. It is valid and
		// reusable; the client's first query re-acquires through the normal
		// lazy CONNECTING_SERVER path with the now-cached credential. Keeping
		// it bound would hold a backend connection for an idle session.
		//
		// The backend connection's userinfo was seeded in Phase A from the
		// client userinfo at a moment when the client schemaname could still be
		// NULL (the handshake epilogue that sets it may not have run yet for
		// the empty-pw / no-DB cases). A NULL schemaname on a pooled connection
		// crashes SQL3_Free_Connections / stats_mysql_free_connections, which
		// strdup userinfo->schemaname unconditionally. Ensure it is non-NULL on
		// the backend conn before returning it, mirroring the client-side guard
		// above (NULL-safe: len==0 falls back to mysql_thread___default_schema).
		if (mybe && mybe->server_myds && mybe->server_myds->myconn) {
			MySQL_Connection *backend_conn = mybe->server_myds->myconn;
			MySQL_Connection_userinfo *bui = backend_conn->userinfo;
			if (bui && bui->schemaname == NULL) {
				bui->set_schemaname(
					default_schema, default_schema ? strlen(default_schema) : 0);
			}
			mybe->server_myds->return_MySQL_Connection_To_Pool();
		}

		// Frontend per-user connection accounting + max_connections
		// enforcement (mirrors the normal handshake-completion path). Two
		// pass-through sub-cases:
		//   - empty-pw row: user lives in creds_frontends, so
		//     increase_frontend_user_connections enforces its per-user limit
		//     and writes the user's max into mc_max.
		//   - unknown user: no row; increase returns 0 and leaves mc_max at
		//     the -1 sentinel. We MUST NOT treat that 0 as "limit exhausted"
		//     or every unknown-user pass-through is spuriously rejected. The
		//     global mysql-max_connections gate (max_connections_reached)
		//     still applies to both. client_authenticated is set true only
		//     after the gate passes, so the destructor's decrement (gated on
		//     client_authenticated) stays symmetric with the increment here.
		{
			int mc_max = -1;
			const int free_users = GloMyAuth->increase_frontend_user_connections(
				client_myds->myconn->userinfo->username,
				client_myds->myconn->userinfo->passtype,
				&mc_max);
			const bool row_backed = (mc_max >= 0); // present in creds_frontends
			const bool per_user_ok = (!row_backed) || (free_users > 0);
			if (max_connections_reached == true || !per_user_ok) {
				if (row_backed && free_users > 0) {
					// increase reserved a slot (room existed); roll it back.
					GloMyAuth->decrease_frontend_user_connections(
						client_myds->myconn->userinfo->username,
						client_myds->myconn->userinfo->passtype);
				}
				GloMyPTAuthCache->release_inflight();
				return fail_session(
					max_connections_reached
						? "frontend mysql-max_connections reached"
						: "frontend max_user_connections reached");
			}
			client_authenticated = true;
			__sync_fetch_and_add(
				client_myds->myconn->userinfo->passtype == PASSWORD_TYPE::PRIMARY
					? &MyHGM->status.client_connections_prim_pass
					: &MyHGM->status.client_connections_addl_pass,
				1);
		}

		// Hand the client its auth-OK packet and clear the in-flight markers.
		const uint8_t _pid = client_myds->pkt_sid + 1;
		client_myds->DSS = STATE_CLIENT_HANDSHAKE;
		client_myds->myprot.generate_pkt_OK(true, NULL, NULL, _pid, 0, 0, 2, 0, NULL);
		client_myds->DSS = STATE_CLIENT_AUTH_OK;
		passthrough_connect_in_flight = false;
		GloMyPTAuthCache->release_inflight();
		// Scrub the borrowed cleartext now that it's been written onto
		// userinfo->password and the probe is fully resolved.
		scrub_cleartext();

		GloMyPTAuthCache->bump_probes_ok();

		if (GloMyLogger) {
			GloMyLogger->log_audit_entry(
				PROXYSQL_MYSQL_AUTH_PASSTHROUGH_OK, this, NULL, NULL, audit_hg);
		}

		set_status(WAITING_CLIENT_DATA);
		return 0;
	}

	// ─────────────────────────────────────────────────────────────────────
	// Phase A: first entry. Validate, pre-check, acquire a FRESH pooled
	// backend connection, seed it with the borrowed credential, and hand off
	// to CONNECTING_SERVER for the non-blocking connect.
	// ─────────────────────────────────────────────────────────────────────

	if (username == NULL || username[0] == '\0'
		|| cleartext == NULL || cleartext[0] == '\0'
		|| GloMyPTAuthCache == NULL) {
		return fail_session("missing username or cleartext");
	}

	const std::string user_key(username);
	const std::string ip_key(
		(client_myds && client_myds->addr.addr) ? client_myds->addr.addr : "");

	// Per-user / per-IP rate limiting (spec §7.2). Evaluate BOTH gates before
	// any return so the lockouts_user and lockouts_ip metrics each fire
	// whenever their gate would have tripped. No failure is recorded against
	// the failure deques here (we don't extend a lockout indefinitely); only
	// an actual backend rejection bumps record_failure (in the CONNECTING_SERVER
	// divert).
	const bool user_locked = GloMyPTAuthCache->would_lockout_user(user_key,
			mysql_thread___passthrough_auth_max_failures_per_user,
			mysql_thread___passthrough_auth_failure_window_s);
	const bool ip_locked = GloMyPTAuthCache->would_lockout_ip(ip_key,
			mysql_thread___passthrough_auth_max_failures_per_ip,
			mysql_thread___passthrough_auth_failure_window_s);
	if (user_locked) GloMyPTAuthCache->bump_lockouts_user();
	if (ip_locked)   GloMyPTAuthCache->bump_lockouts_ip();
	if (user_locked) return fail_session("per-user lockout");
	if (ip_locked)   return fail_session("per-ip lockout");

	// Global in-flight probe cap (spec §7.3). Bounds concurrent pass-through
	// backend connects. The slot is released on every exit path: Phase-A
	// failures via fail_session (which calls release_inflight), Phase-B
	// success/failure above (explicit release_inflight), and the CONNECTING_SERVER
	// divert on a credential/transport verdict (which drives fail_session).
	if (!GloMyPTAuthCache->try_acquire_inflight(
			mysql_thread___passthrough_auth_max_inflight_probes)) {
		GloMyPTAuthCache->bump_inflight_cap_rejects();
		return fail_session("inflight probe cap reached");
	}
	// fail_session does not know whether we hold an inflight slot, so release
	// it explicitly on every Phase-A failure path below. (On success the handoff
	// to CONNECTING_SERVER keeps the slot held until Phase B releases it.)

	// Empty-password row case: default_hostgroup was populated by
	// PPHR_5passwordTrue from the row. Unknown-user case: default_hostgroup
	// was synthesized from mysql-passthrough_default_hg in PPHR_verify_password.
	const int target_hg = default_hostgroup;
	current_hostgroup = target_hg;

	// Resolve / create the backend entry for the target hostgroup.
	mybe = find_or_create_backend(target_hg);
	if (mybe == NULL || mybe->server_myds == NULL) {
		GloMyPTAuthCache->release_inflight();
		return fail_session("no hostgroup");
	}

	// Acquire a FRESH pooled connection (ff=true forces the create-new path,
	// skipping username-only reuse -- see the function header comment). A
	// fresh connection has fd == -1, so connect_start runs
	// mysql_real_connect_start with the borrowed credential below.
	MySQL_Connection *mc = MyHGM->get_MyConn_from_pool(
		mybe->hostgroup_id, this, true /*ff*/, NULL, 0, -1,
		MySQLBackendAuthType::PASSWORD);
	if (mc == NULL) {
		// Pool throttle fired or no backend. Pass-through does not retry
		// (a credential verdict requires a reachable backend; retrying just
		// adds load). Fail fast; the client can reconnect.
		GloMyPTAuthCache->release_inflight();
		return fail_session("no healthy backend");
	}
	mybe->server_myds->attach_connection(mc);

	// Bump probes_attempted ONLY after every local gate has passed and we're
	// about to make a real network call to the backend. The invariant
	//   probes_attempted ≈ probes_ok + probes_failed_credentials + probes_failed_transport
	// (modulo concurrent in-flight) only holds if this bump fires at the same
	// gate as the credential/transport classification in the divert.
	GloMyPTAuthCache->bump_probes_attempted();

	// Seed the backend connection with the client userinfo (username/schema),
	// then OVERWRITE the backend conn's password with the borrowed cleartext.
	// We cannot simply copy client userinfo->password because the
	// process_pkt_handshake_response epilogue left it "" (auth still in
	// progress); the real credential lives in passthrough_cleartext. Setting
	// it on the backend conn's userinfo->password makes connect_start() use it
	// as the auth password in mysql_real_connect_start (see
	// MySQL_Connection::connect_start, the auth_password block). This mirrors
	// the normal acquire path at
	// handler___client_DSS_QUERY_SENT___server_DSS_NOT_INITIALIZED__get_connection,
	// which copies userinfo (including a real password) before connect.
	mc->userinfo->set(client_myds->myconn->userinfo);
	mc->userinfo->clear_password();
	mc->userinfo->password = strdup(cleartext);
	mc->userinfo->set(NULL, NULL, NULL, NULL); // recompute hash

	// Kick off the async state machine. The fd is registered with the poll
	// set by CONNECTING_SERVER itself (see handler_again___status_CONNECTING_SERVER,
	// the `if (myds->mypolls==NULL)` block after async_connect), exactly as the
	// normal acquire path relies on -- so we don't add it here.
	mc->handler(0);
	mybe->server_myds->fd = mc->fd;
	mybe->server_myds->DSS = STATE_MARIADB_CONNECTING;
	mc->reusable = true;

	// Mark Phase A done and arrange to resume here after CONNECTING_SERVER.
	passthrough_connect_in_flight = true;
	previous_status.push(AUTHENTICATING_BACKEND_FOR_CLIENT);

	// Hand off to the non-blocking connect path. On success CONNECTING_SERVER
	// pops previous_status (AUTHENTICATING_BACKEND_FOR_CLIENT) and resumes us
	// in Phase B. On a credential/transport failure the divert in
	// CONNECTING_SERVER (gated on passthrough_connect_in_flight) records the
	// failure and drives fail_session.
	set_status(CONNECTING_SERVER);
	return 0;
}

int MySQL_Session::handler_again___status_RESETTING_CONNECTION() {
	assert(mybe->server_myds->myconn);
	MySQL_Data_Stream *myds=mybe->server_myds;
	MySQL_Connection *myconn=myds->myconn;
	if (myds->mypolls==NULL) {
		thread->mypolls.add(POLLIN|POLLOUT, myds->fd, myds, thread->curtime);
	}
#ifdef PROXYSQL40
	const char *backend_username = myconn->userinfo != nullptr
		? myconn->userinfo->username : nullptr;
	const MySQLBackendAuthPolicy policy =
		resolve_mysql_backend_auth_policy(*GloMyAuth, backend_username);
	if (!myconn->can_reset_for_backend_auth_policy(policy)) {
		myds->destroy_MySQL_Connection_From_Pool(false);
		myds->fd = 0;
		delete mybe->server_myds;
		mybe->server_myds = NULL;
		while (!previous_status.empty()) previous_status.pop();
		set_status(session_status___NONE);
		return -1;
	}
#endif // PROXYSQL40
	myds->DSS=STATE_MARIADB_QUERY;
	// we recreate local_stmts : see issue #752
	delete myconn->local_stmts;
	myconn->local_stmts=new MySQL_STMTs_local_v14(false); // false by default, it is a backend
	int rc=myconn->async_change_user(myds->revents);
	if (rc==0) {
		__sync_fetch_and_add(&MyHGM->status.backend_change_user, 1);
		//myds->myconn->userinfo->set(client_myds->myconn->userinfo);
		myds->myconn->reset();
		myds->DSS = STATE_MARIADB_GENERIC;
		myconn->async_state_machine=ASYNC_IDLE;
//		if (mysql_thread___multiplexing && (myconn->reusable==true) && myds->myconn->IsActiveTransaction()==false && myds->myconn->MultiplexDisabled()==false) {
			myds->return_MySQL_Connection_To_Pool();
//		} else {
		if (mybe->server_myds) {
			delete mybe->server_myds;
			mybe->server_myds=NULL;
		}
		set_status(session_status___NONE);
		return -1;
	} else {
		if (rc==-1 || rc==-2) {
			if (rc==-2) {
				proxy_error("Change user timeout during COM_CHANGE_USER on %s , %d\n", myconn->parent->address, myconn->parent->port);
				MyHGM->p_update_mysql_error_counter(p_mysql_error_type::mysql, myconn->parent->myhgc->hid, myconn->parent->address, myconn->parent->port, ER_PROXYSQL_CHANGE_USER_TIMEOUT);
			} else { // rc==-1
				int myerr=mysql_errno(myconn->mysql);
				MyHGM->p_update_mysql_error_counter(
					p_mysql_error_type::mysql,
					myconn->parent->myhgc->hid,
					myconn->parent->address,
					myconn->parent->port,
					( myerr ? myerr : ER_PROXYSQL_OFFLINE_SRV )
				);
				if (myerr != 0) {
					proxy_error("Detected an error during COM_CHANGE_USER on (%d,%s,%d) , FD (Conn:%d , MyDS:%d) : %d, %s\n", myconn->parent->myhgc->hid, myconn->parent->address, myconn->parent->port, myds->fd, myds->myconn->fd, myerr, mysql_error(myconn->mysql));
				} else {
					proxy_error(
						"Detected an error during COM_CHANGE_USER on (%d,%s,%d) , FD (Conn:%d , MyDS:%d) : %d, %s\n",
						myconn->parent->myhgc->hid,
						myconn->parent->address,
						myconn->parent->port,
						myds->fd,
						myds->myconn->fd,
						ER_PROXYSQL_OFFLINE_SRV,
						"Detected offline server prior to statement execution"
					);
				}
			}
			myds->destroy_MySQL_Connection_From_Pool(false);
			myds->fd=0;
			//delete mybe->server_myds;
			//mybe->server_myds=NULL;
			RequestEnd(myds); //fix bug #682
			return -1;
		} else {
			// rc==1 , nothing to do for now
			if (myds->mypolls==NULL) {
				thread->mypolls.add(POLLIN|POLLOUT, myds->fd, myds, thread->curtime);
			}
		}
	}
	return 0;
}

/**
 * @brief Initiates a new thread to kill the connection associated with the session.
 *
 * The handler_again___new_thread_to_kill_connection() function creates a new thread to execute the query
 * needed to kill the connection associated with the session. It first retrieves the data stream of the server connection.
 * If the connection exists and is associated with a MySQL instance, and if it has not been marked for killing before,
 * the function prepares the necessary information for the kill operation and spawns a new thread to execute it.
 * The kill operation is performed asynchronously in the new thread.
 *
 * @note This function is used to handle the situation where the session is in the process of resetting the connection,
 * and the connection needs to be forcibly terminated.
 *
 * @see MySQL_Session::mybe
 * @see MySQL_Backend::server_myds
 * @see MySQL_Data_Stream
 * @see MySQL_Connection
 * @see MySQL_Connection_userinfo
 * @see KillArgs
 * @see kill_query_thread
 */
void MySQL_Session::handler_again___new_thread_to_kill_connection() {
	MySQL_Data_Stream *myds=mybe->server_myds;
	if (myds->myconn && myds->myconn->mysql) {
		if (myds->killed_at==0) {
			myds->wait_until=0;
			myds->killed_at=thread->curtime;
			//fprintf(stderr,"Expired: %llu, %llu\n", mybe->server_myds->wait_until, thread->curtime);
			MySQL_Connection_userinfo *ui=client_myds->myconn->userinfo;
			char *auth_password=NULL;
			if (ui->password) {
				if (ui->password[0]=='*') { // we don't have the real password, let's pass sha1
					auth_password=ui->sha1_pass;
				} else {
					auth_password=ui->password;
				}
			}

			MySQL_Connection *connection = myds->myconn;
			KillArgs *ka = nullptr;
#ifdef PROXYSQL40
			if (connection->backend_auth_type() == MySQLBackendAuthType::AWS_IAM) {
				const char *database_user = connection->userinfo != nullptr &&
					connection->userinfo->username != nullptr
						? connection->userinfo->username : "";
				const std::string region_copy = connection->aws_iam_region();
				const char *region = region_copy.c_str();
				ka = new KillArgs(
					const_cast<char *>(database_user), nullptr,
					connection->parent->address, connection->parent->port,
					connection->parent->myhgc->hid, connection->mysql->thread_id,
					KILL_QUERY, connection->parent->use_ssl, thread,
					connection->connected_host_details.ip,
					MySQLBackendAuthType::AWS_IAM, connection->parent->address,
					region, database_user,
					std::chrono::steady_clock::now() + std::chrono::seconds(5));
			} else
#endif // PROXYSQL40
			{
				ka = new KillArgs(
					ui->username, auth_password, connection->parent->address,
					connection->parent->port, connection->parent->myhgc->hid,
					connection->mysql->thread_id, KILL_QUERY,
					connection->parent->use_ssl, thread,
					connection->connected_host_details.ip);
#ifdef PROXYSQL40
				ka->native_password_sha1 = auth_password && auth_password == ui->sha1_pass;
#endif
			}
			pthread_attr_t attr;
			pthread_attr_init(&attr);
			pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
			pthread_attr_setstacksize (&attr, 256*1024);
			pthread_t pt;
			if (pthread_create(&pt, &attr, &kill_query_thread, ka) != 0) {
				// LCOV_EXCL_START
				proxy_error("Thread creation\n");
				assert(0);
				// LCOV_EXCL_STOP
			}
		}
	}
}

// NEXT_IMMEDIATE is a legacy macro used inside handler() to immediately jump
// to handler_again
#define NEXT_IMMEDIATE(new_st) do { set_status(new_st); goto handler_again; } while (0)
// NEXT_IMMEDIATE_NEW is a new macro to use *outside* handler().
// handler() should check the return code of the function it calls, and if
// true should jump to handler_again
#define NEXT_IMMEDIATE_NEW(new_st) do { set_status(new_st); return true; } while (0)

/**
 * @brief Verifies and synchronizes the multi-statement capability between client and server connections.
 *
 * The handler_again___verify_backend_multi_statement() function verifies whether the multi-statement capability
 * of the client connection matches that of the server connection. If there is a mismatch, it synchronizes the
 * capability by updating the server connection's options accordingly.
 *
 * @return Always returns false.
 *
 * @see MySQL_Session::client_myds
 * @see MySQL_Session::mybe
 * @see MySQL_Data_Stream
 * @see MySQL_Connection
 */
bool MySQL_Session::handler_again___verify_backend_multi_statement() {
	if ((client_myds->myconn->options.client_flag & CLIENT_MULTI_STATEMENTS) != (mybe->server_myds->myconn->options.client_flag & CLIENT_MULTI_STATEMENTS)) {

		if (client_myds->myconn->options.client_flag & CLIENT_MULTI_STATEMENTS)
			mybe->server_myds->myconn->options.client_flag |= CLIENT_MULTI_STATEMENTS;
		else
			mybe->server_myds->myconn->options.client_flag &= ~CLIENT_MULTI_STATEMENTS;

		// Sets the previous status of the MySQL session according to the current status.
		set_previous_status_mode3();
		NEXT_IMMEDIATE_NEW(SETTING_MULTI_STMT);
	}
	return false;
}

/**
 * @brief Sets the previous status of the MySQL session according to the current status, with an option to allow EXECUTE statements.
 *
 * This method updates the previous status of the MySQL session based on its current status. It employs a switch statement
 * to determine the current status and then pushes the corresponding status value onto the `previous_status` stack. If the
 * `allow_execute` parameter is set to true and the current status is `PROCESSING_STMT_EXECUTE`, the method pushes this status
 * onto the stack; otherwise, it skips pushing the status for EXECUTE statements. If the current status does not match any known
 * status value (which should not occur under normal circumstances), the method asserts to indicate a programming error.
 * It currently works with only 3 possible status:
 * - PROCESSING_QUERY
 * - PROCESSING_STMT_PREPARE
 * - PROCESSING_STMT_EXECUTE
 *
 * @param allow_execute A boolean value indicating whether to allow the status of EXECUTE statements to be pushed onto the
 * `previous_status` stack. If set to true, the method will include EXECUTE statements in the session's status history.
 *
 * @return void.
 * @note This method assumes that the `status` member variable has been properly initialized with one of the predefined
 * status values.
 * @note This method is primarily used to maintain a history of the session's previous states for later reference or
 * recovery purposes.
 * @note The lcov exclude-block directives wrapping the `assert(0)` below
 * remove that line from coverage analysis -- the condition should never
 * occur during normal execution and is only there as a safeguard against
 * programming errors. (The literal directive strings are deliberately not
 * spelled out in this comment because lcov's geninfo scans every source
 * line for them and treats the doc occurrence as a real exclude marker,
 * which double-opens the exclude block on the next assert and breaks
 * coverage capture for the whole file with a "overlapping exclude
 * directives" error.)
 */
void MySQL_Session::set_previous_status_mode3(bool allow_execute) {
	switch(status) {
		case PROCESSING_QUERY:
			previous_status.push(PROCESSING_QUERY);
			break;
		case PROCESSING_STMT_PREPARE:
			previous_status.push(PROCESSING_STMT_PREPARE);
			break;
		case PROCESSING_STMT_EXECUTE:
			if (allow_execute == true) {
				previous_status.push(PROCESSING_STMT_EXECUTE);
				break;
			}
		default:
			// LCOV_EXCL_START
			assert(0); // Assert to indicate an unexpected status value
			break;
			// LCOV_EXCL_STOP
	}
}

/**
 * @brief Verifies and sets the init_connect option for the server connection.
 *
 * The handler_again___verify_init_connect() function checks if the init_connect option has been sent
 * to the server connection. If not, it sets the option to true and sets the init_connect queries
 * based on the attributes defined for the hostgroup. It then updates the status for handling the
 * init_connect setting.
 *
 * @return Always returns false.
 *
 * @see MySQL_Session::mybe
 * @see MySQL_Data_Stream
 * @see MySQL_Connection
 */
bool MySQL_Session::handler_again___verify_init_connect() {
	if (mybe->server_myds->myconn->options.init_connect_sent==false) {
		// we needs to set it to true
		mybe->server_myds->myconn->options.init_connect_sent=true;
		const char * tmp_init_connect = mysql_thread___init_connect;
		// This thread's copy: a concurrent reload replaces the hostgroup's own.
		const HostgroupStrings* hg_strings =
			thread->hostgroup_strings_for(mybe->server_myds->myconn->parent->myhgc->hid);
		if (hg_strings != nullptr && !hg_strings->init_connect.empty()) {
			// mysql_hostgroup_attributes takes priority
			tmp_init_connect = hg_strings->init_connect.c_str();
		}
		if (tmp_init_connect) {
			// we send init connect queries only if set
			mybe->server_myds->myconn->options.init_connect=strdup(tmp_init_connect);
			// Sets the previous status of the MySQL session according to the current status.
			set_previous_status_mode3();
			NEXT_IMMEDIATE_NEW(SETTING_INIT_CONNECT);
		}
	}
	return false;
}

/**
 * @brief Verifies and sets the session_track_gtids option for the backend connection.
 *
 * The handler_again___verify_backend_session_track_gtids() function verifies whether the backend
 * connection supports session_track_gtids and sets the option accordingly based on the client's
 * request. If the backend does not support session_track_gtids, the function returns false.
 * If the backend supports session_track_gtids, it sets the option to OWN_GTID if the client
 * requests GTIDs or if the option is not configured yet. Otherwise, it sets the option to OFF.
 * The function then updates the backend's session_track_gtids setting and switches the status
 * to handle the session_track_gtids setting.
 *
 * @return True if the session_track_gtids option is set for the backend connection, false otherwise.
 *
 * @see MySQL_Session::mybe
 * @see MySQL_Data_Stream
 * @see MySQL_Connection
 */
bool MySQL_Session::handler_again___verify_backend_session_track_gtids() {
	bool ret = false;
	proxy_debug(PROXY_DEBUG_MYSQL_CONNECTION, 5, "Session %p , client: %s , backend: %s\n", this, client_myds->myconn->options.session_track_gtids, mybe->server_myds->myconn->options.session_track_gtids);
	// we first verify that the backend supports it
	// if backend is old (or if it is not mysql) ignore this setting
	if ((mybe->server_myds->myconn->mysql->server_capabilities & CLIENT_SESSION_TRACKING) == 0
		|| (mybe->server_myds->myconn->mysql->server_capabilities & CLIENT_DEPRECATE_EOF) == 0
		|| mysql_thread___enable_server_deprecate_eof == false) {
		return ret;
	}

	uint32_t b_int = mybe->server_myds->myconn->options.session_track_gtids_int;
	uint32_t f_int = client_myds->myconn->options.session_track_gtids_int;

	// we need to precompute and hardcode the values for OFF and OWN_GTID
	// for performance reason we hardcoded the values
	// OFF = 114160514
	if (
		(b_int == 114160514) // OFF
		||
		(b_int == 0) // not configured yet
	) {
		if (strcmp(mysql_thread___default_session_track_gtids, (char *)"OWN_GTID")==0) {
			// backend connection doesn't have session_track_gtids enabled
			ret = true;
		} else {
			if (f_int != 0 && f_int != 114160514) {
				// client wants GTID
				ret = true;
			}
		}
	}

	if (ret) {
		// we deprecated handler_again___verify_backend__generic_variable
		// and moved the logic here
		if (mybe->server_myds->myconn->options.session_track_gtids) { // reset current value
			free(mybe->server_myds->myconn->options.session_track_gtids);
			mybe->server_myds->myconn->options.session_track_gtids = NULL;
		}
		// because the only two possible values are OWN_GTID and OFF
		// and because we don't mind receiving GTIDs , if we reach here
		// it means we are setting it to OWN_GTID, either because the client
		// wants it, or because it is the default
		// therefore we hardcode "OWN_GTID"
		mybe->server_myds->myconn->options.session_track_gtids = strdup((char *)"OWN_GTID");
		mybe->server_myds->myconn->options.session_track_gtids_int =
			SpookyHash::Hash32((char *)"OWN_GTID", strlen((char *)"OWN_GTID"), 10);
		// we now switch status to set session_track_gtids
		// Sets the previous status of the MySQL session according to the current status.
		set_previous_status_mode3();
		NEXT_IMMEDIATE_NEW(SETTING_SESSION_TRACK_GTIDS);
	}
	return ret;
}

bool MySQL_Session::handler_again___verify_backend_session_track_variables() {
	int mode = mysql_thread___session_track_variables;

	// skip enabling session variable tracking in the following cases
	if (mode == session_track_variables::DISABLED) {
		return false;
	}
	if ((mybe->server_myds->myconn->mysql->server_capabilities & CLIENT_SESSION_TRACKING) == 0
		|| (mybe->server_myds->myconn->mysql->server_capabilities & CLIENT_DEPRECATE_EOF) == 0) {
		return false;
	}
	if (!mysql_thread___enable_server_deprecate_eof && mode != session_track_variables::ENFORCED) {
		return false;
	}

	// enable session tracking
	if (mybe->server_myds->myconn->options.session_track_variables_sent == false) {
		mybe->server_myds->myconn->options.session_track_variables_sent = true;
		set_previous_status_mode3();
		NEXT_IMMEDIATE_NEW(SETTING_SESSION_TRACK_VARIABLES);
	}
	if (mybe->server_myds->myconn->options.session_track_state_sent == false) {
		mybe->server_myds->myconn->options.session_track_state_sent = true;
		set_previous_status_mode3();
		NEXT_IMMEDIATE_NEW(SETTING_SESSION_TRACK_STATE);
	}

	return false;
}

bool MySQL_Session::handler_again___verify_multiple_variables(MySQL_Connection* myconn) {
	for (auto i = 0; i < SQL_NAME_LAST_LOW_WM; i++) {
		auto client_hash = client_myds->myconn->var_hash[i];
#ifdef DEBUG
		if (GloVars.global.gdbg) {
			switch (i) {
				case SQL_CHARACTER_SET:
				case SQL_SET_NAMES:
				case SQL_CHARACTER_SET_RESULTS:
				case SQL_CHARACTER_SET_CONNECTION:
				case SQL_CHARACTER_SET_CLIENT:
				case SQL_COLLATION_CONNECTION:
					proxy_debug(PROXY_DEBUG_MYSQL_CONNECTION, 7, "Session %p , variable %s has value %s\n" , this, mysql_tracked_variables[i].set_variable_name , client_myds->myconn->variables[i].value);
				default:
					break;
			}
		}
#endif // DEBUG
		if (client_hash) {
			auto server_hash = myconn->var_hash[i];
			if (client_hash != server_hash) {
				if(!myconn->var_absent[i] && mysql_variables.verify_variable(this, i)) {
					return true;
				}
			}
		}
	}
	MySQL_Connection *c_con = client_myds->myconn;
	vector<uint32_t>::const_iterator it_c = c_con->dynamic_variables_idx.begin();  // client connection iterator
	for ( ; it_c != c_con->dynamic_variables_idx.end() ; it_c++) {
		auto i = *it_c;
		auto client_hash = c_con->var_hash[i];
		auto server_hash = myconn->var_hash[i];
		if (client_hash != server_hash) {
			if(
				!myconn->var_absent[i]
				&&
				mysql_variables.verify_variable(this, i)
			) {
				return true;
			}
		}
	}
	return false;
}

bool mysql_user_variable_must_classify_and_sync_policy(
	int mode, int set_parser_algorithm, int query_processor_parser,
	bool plain_text_com_query, bool connection_bound_fallback,
	bool tracking_latched) {
	return mysql_user_variable_tracking_can_stage(
		mode, set_parser_algorithm, query_processor_parser,
		plain_text_com_query, connection_bound_fallback) || tracking_latched;
}

bool MySQL_Session::accepts_new_user_variable_assignments() const {
	return mysql_user_variable_tracking_can_stage(
		mysql_thread___user_variable_tracking,
		mysql_thread___set_parser_algorithm,
		mysql_thread___query_processor_parser,
		true,
		locked_on_hostgroup >= 0 || user_variable_backend_authoritative);
}

bool MySQL_Session::must_classify_and_sync_user_variables() const {
	return mysql_user_variable_must_classify_and_sync_policy(
		mysql_thread___user_variable_tracking,
		mysql_thread___set_parser_algorithm,
		mysql_thread___query_processor_parser,
		true,
		locked_on_hostgroup >= 0 || user_variable_backend_authoritative,
		user_variable_tracking_latched);
}

bool MySQL_Session::handler_again___verify_backend_user_variables(MySQL_Connection* myconn) {
	if (!must_classify_and_sync_user_variables()) {
		return false;
	}

	const MySQL_User_Variable_State& desired = client_myds->myconn->user_variables;
	UserVariableLiteralContext unresolved_context;
	if (desired.unresolved_context(unresolved_context)) {
		set_previous_status_mode3();
		NEXT_IMMEDIATE_NEW(SETTING_USER_VARIABLE_CONTEXT);
	}
	unsigned int not_matching = 0;
	const unsigned int matches = myconn->user_variables.count_matches(desired, not_matching);
	if (
		matches == desired.size() && not_matching == 0 &&
		!myconn->user_variables.has_names_absent_from(desired)
	) {
		return false;
	}

	constexpr size_t query_packet_overhead = sizeof(mysql_hdr) + 1;
	// The handshake does not advertise the server's max_allowed_packet, and
	// options.max_allowed_pkt is normally unset on backend connections. Use
	// the proxy's query limit in that case, as for ordinary client queries;
	// a smaller actual server limit is reported by the replay error path.
#ifdef PROXYSQL31
	const uint32_t packet_limit = myconn->options.max_allowed_pkt
		? myconn->options.max_allowed_pkt : mysql_thread___max_allowed_packet;
#else
	const uint32_t packet_limit = myconn->options.max_allowed_pkt;
#endif
	const MySQL_User_Variable_Replay_Packet_Budget packet_budget =
		mysql_user_variable_replay_packet_budget(packet_limit, query_packet_overhead);
	if (packet_budget.status == MySQL_User_Variable_Replay_Packet_Budget_Status::PACKET_LIMIT_TOO_SMALL) {
		handler_again___fail_user_variable_replay(
			mybe->server_myds,
			ER_NET_PACKET_TOO_LARGE,
			"08S01",
			"Backend packet limit is too small to replay tracked user variables"
		);
		return true;
	}
	const MySQL_User_Variable_Replay_Plan plan = desired.build_replay_plan(
		myconn->user_variables, packet_budget.max_query_bytes);
	if (plan.status == MySQL_User_Variable_Replay_Status::UNRESOLVED_CONTEXT) {
		handler_again___fail_user_variable_replay(mybe->server_myds,
			ER_UNKNOWN_ERROR, "HY000", "Unresolved user-variable literal context");
		return true;
	}
	if (plan.status == MySQL_User_Variable_Replay_Status::ASSIGNMENT_TOO_LARGE) {
		handler_again___fail_user_variable_replay(
			mybe->server_myds,
			ER_NET_PACKET_TOO_LARGE,
			"08S01",
			"Got a packet bigger than 'max_allowed_packet' bytes"
		);
		return true;
	}
	if (plan.batches.empty()) {
		return false;
	}

	set_previous_status_mode3();
	user_variable_replay_batches = plan.batches;
	user_variable_replay_batch_index = 0;
	NEXT_IMMEDIATE_NEW(SETTING_USER_VARIABLES);
}

void MySQL_Session::handler_again___fail_user_variable_replay(
	MySQL_Data_Stream* myds, unsigned int error_code, const char* sqlstate, const char* error_message) {
	proxy_debug(PROXY_DEBUG_MYSQL_CONNECTION, 5, "REPLAY_FAILURE\n");
	thread->status_variables.stvar[st_var_user_variable_replay_failures]++;
	client_myds->myprot.generate_pkt_ERR(
		true, NULL, NULL, client_myds->pkt_sid + 1, error_code, (char*)sqlstate, error_message, true
	);
	RequestEnd(myds, error_code, error_message);
	if (myds->myconn) {
		myds->destroy_MySQL_Connection_From_Pool(false);
		myds->fd = 0;
	}
	user_variable_replay_batches.clear();
	user_variable_replay_batch_index = 0;
	while (!previous_status.empty()) {
		previous_status.pop();
	}
}


/**
 * @brief Verifies and sets the ldap_user_variable option for the backend connection.
 *
 * The handler_again___verify_ldap_user_variable() function verifies whether the ldap_user_variable
 * option needs to be set for the backend connection. If the ldap_user_variable_sent flag is false
 * or if ldap_user_variable_value is NULL, the function sets the option to true. If the backend
 * connection already has ldap_user_variable_sent set to true and the ldap_user_variable_value
 * differs from the client's frontend username, the function resets the ldap_user_variable settings
 * and sets the option to true. Finally, if the option needs to be set, the function updates the
 * backend's ldap_user_variable settings and switches the status to handle the ldap_user_variable setting.
 *
 * @return Always returns false.
 *
 * @see MySQL_Session::mybe
 * @see MySQL_Data_Stream
 * @see MySQL_Connection
 */
bool MySQL_Session::handler_again___verify_ldap_user_variable() {
	bool ret = false;
	if (mybe->server_myds->myconn->options.ldap_user_variable_sent==false) {
		ret = true;
	}
	if (mybe->server_myds->myconn->options.ldap_user_variable_value == NULL) {
		ret = true;
	}
	if (ret==false) {
		if (mybe->server_myds->myconn->options.ldap_user_variable_sent) {
			if (client_myds && client_myds->myconn) {
				if (client_myds->myconn->userinfo) {
					if (client_myds->myconn->userinfo->fe_username) {
		 				if (strcmp(mybe->server_myds->myconn->options.ldap_user_variable_value,client_myds->myconn->userinfo->fe_username)) {
							ret = true;
							free(mybe->server_myds->myconn->options.ldap_user_variable);
							mybe->server_myds->myconn->options.ldap_user_variable = NULL;
							free(mybe->server_myds->myconn->options.ldap_user_variable_value);
							mybe->server_myds->myconn->options.ldap_user_variable_value = NULL;
							mybe->server_myds->myconn->options.ldap_user_variable_sent = false;
						}
					}
				}
			}
		}
	}
	if (ret) {
		// we needs to set it to true
		mybe->server_myds->myconn->options.ldap_user_variable_sent=true;
		if (mysql_thread___ldap_user_variable) {
			// we send ldap user variable  query only if set
			mybe->server_myds->myconn->options.ldap_user_variable=strdup(mysql_thread___ldap_user_variable);
			// Sets the previous status of the MySQL session according to the current status.
			set_previous_status_mode3();
			NEXT_IMMEDIATE_NEW(SETTING_LDAP_USER_VARIABLE);
		}
	}
	return false;
}

static bool enforce_autocommit_on_reads(int locked_on_hostgroup) {
	// Locked sessions copy the backend's autocommit status after each successful
	// query to respect forwarded SET statements (#3549).
	return locked_on_hostgroup >= 0 || mysql_thread___enforce_autocommit_on_reads;
}

bool MySQL_Session::handler_again___verify_backend_autocommit() {
	if (sending_set_autocommit) {
		// if sending_set_autocommit==true, the next query proxysql is going
		// to run defines autocommit, for example:
		// * SET autocommit=1 , or
		// * SET sql_mode='', autocommit=1
		// for this reason, matching autocommit beforehand is not required
		// and we return
		//
		// Nonetheless, we need to set autocommit in backend's MySQL_Connection
		MySQL_Connection *mc = mybe->server_myds->myconn;
		mc->set_autocommit(autocommit);
		mc->options.last_set_autocommit = ( mc->options.autocommit ? 1 : 0 );
		if (autocommit==1) {
			// due to  MySQL bug https://bugs.mysql.com/bug.php?id=107875 related to
			// SAVEPOINT and autocommit=0 , if we send autocommit=1 we need to drop
			// the flag related to savepoint
			mc->set_status(false, STATUS_MYSQL_CONNECTION_HAS_SAVEPOINT);
		}
		return false;
	}
	proxy_debug(PROXY_DEBUG_MYSQL_CONNECTION, 5, "Session %p , client: %d , backend: %d\n", this, client_myds->myconn->options.autocommit, mybe->server_myds->myconn->options.autocommit);
	if (autocommit != mybe->server_myds->myconn->IsAutoCommit()) {
		// see case #485
		if (!enforce_autocommit_on_reads(locked_on_hostgroup) && autocommit == false) {
			// enforce_autocommit_on_reads is disabled
			// we need to check if it is a SELECT not FOR UPDATE
			if (CurrentQuery.can_run_with_backend_autocommit()==false) {
				// Sets the previous status of the MySQL session according to the current status.
				set_previous_status_mode3();
				NEXT_IMMEDIATE_NEW(CHANGING_AUTOCOMMIT);
			}
		} else {
			// in every other cases, enforce autocommit
			// Sets the previous status of the MySQL session according to the current status.
			set_previous_status_mode3();
			NEXT_IMMEDIATE_NEW(CHANGING_AUTOCOMMIT);
		}
	} else {
		if (autocommit == false) { // also IsAutoCommit==false
			if (!enforce_autocommit_on_reads(locked_on_hostgroup)) {
				if (
					mybe->server_myds->myconn->IsActiveTransaction() == false
					&&
					// another edge case related to MySQL bug https://bugs.mysql.com/bug.php?id=107875
					// about autocommit=0 and SAVEPOINT
					mybe->server_myds->myconn->AutocommitFalse_AndSavepoint() == false
				) {
					if (CurrentQuery.can_run_with_backend_autocommit()==true) {
						// client wants autocommit=0
						// enforce_autocommit_on_reads=false
						// there is no transaction
						// this seems to be the first query, and a SELECT not FOR UPDATE
						// we will switch back to autcommit=1
						// (also for a prepared read, which would otherwise run with the
						// backend's autocommit=0 left by an earlier statement)
						if (status == PROCESSING_QUERY || status == PROCESSING_STMT_EXECUTE) {
							previous_status.push(status);
							NEXT_IMMEDIATE_NEW(CHANGING_AUTOCOMMIT);
						}
					}
				}
			}
		}
	}
	return false;
}

bool MySQL_Session::handler_again___verify_backend_user_schema() {
	MySQL_Data_Stream *myds=mybe->server_myds;
#ifdef PROXYSQL40
	const MySQLBackendAuthPolicy& requested_policy =
		resolved_backend_auth_policy_for_session(*this);
	if (requested_policy.type == MySQLBackendAuthType::INVALID) {
		fail_invalid_backend_auth_policy(
			myds, requested_policy.database_user.c_str(),
			requested_policy.failure_code.c_str());
		return true;
	}
#endif // PROXYSQL40
	proxy_debug(PROXY_DEBUG_MYSQL_CONNECTION, 5, "Session %p , client: %s , backend: %s\n", this, client_myds->myconn->userinfo->username, mybe->server_myds->myconn->userinfo->username);
	proxy_debug(PROXY_DEBUG_MYSQL_CONNECTION, 5, "Session %p , client: %s , backend: %s\n", this, client_myds->myconn->userinfo->schemaname, mybe->server_myds->myconn->userinfo->schemaname);
	if (client_myds->myconn->userinfo->hash!=mybe->server_myds->myconn->userinfo->hash) {
		if (strcmp(client_myds->myconn->userinfo->username,myds->myconn->userinfo->username)) {
			// Sets the previous status of the MySQL session according to the current status.
			set_previous_status_mode3();
			mybe->server_myds->wait_until = thread->curtime + mysql_thread___connect_timeout_server*1000;   // max_timeout
			NEXT_IMMEDIATE_NEW(CHANGING_USER_SERVER);
		}
		if (strcmp(client_myds->myconn->userinfo->schemaname,myds->myconn->userinfo->schemaname)) {
			// Sets the previous status of the MySQL session according to the current status.
			set_previous_status_mode3();
			NEXT_IMMEDIATE_NEW(CHANGING_SCHEMA);
		}
	}
	// if we reach here, the username is the same
#ifdef PROXYSQL40
	const MySQLBackendAuthType requested_type = requested_policy.type;
	if (myds->myconn->requires_CHANGE_USER(
		client_myds->myconn, requested_type)) {
#else
	if (myds->myconn->requires_CHANGE_USER(client_myds->myconn)) {
#endif // PROXYSQL40
		// if we reach here, even if the username is the same,
		// the backend connection has some session variable set
		// that the client never asked for
		// because we can't unset variables, we will reset the connection

		// Sets the previous status of the MySQL session according to the current status.
		set_previous_status_mode3();
		mybe->server_myds->wait_until = thread->curtime + mysql_thread___connect_timeout_server*1000;   // max_timeout
		NEXT_IMMEDIATE_NEW(CHANGING_USER_SERVER);
	}
	return false;
}

bool MySQL_Session::handler_again___status_SETTING_INIT_CONNECT(int *_rc) {
	bool ret=false;
	assert(mybe->server_myds->myconn);
	MySQL_Data_Stream *myds=mybe->server_myds;
	MySQL_Connection *myconn=myds->myconn;
	myds->DSS=STATE_MARIADB_QUERY;
	enum session_status st=status;
	if (myds->mypolls==NULL) {
		thread->mypolls.add(POLLIN|POLLOUT, mybe->server_myds->fd, mybe->server_myds, thread->curtime);
	}
	int rc=myconn->async_send_simple_command(myds->revents,myconn->options.init_connect,strlen(myconn->options.init_connect));
	if (rc==0) {
		myds->revents|=POLLOUT;	// we also set again POLLOUT to send a query immediately!
		//myds->free_mysql_real_query();
		myds->DSS = STATE_MARIADB_GENERIC;
		st=previous_status.top();
		previous_status.pop();
		NEXT_IMMEDIATE_NEW(st);
	} else {
		if (rc==-1 || rc==-2) {
			// the command failed
			int myerr=mysql_errno(myconn->mysql);
			MyHGM->p_update_mysql_error_counter(
				p_mysql_error_type::mysql,
				myconn->parent->myhgc->hid,
				myconn->parent->address,
				myconn->parent->port,
				( myerr ? myerr : ER_PROXYSQL_OFFLINE_SRV )
			);
			if (myerr >= 2000 || myerr == 0) {
				bool retry_conn=false;
				// client error, serious
				detected_broken_connection(__FILE__ , __LINE__ , __func__ , "while setting INIT CONNECT", myconn, myerr, mysql_error(myconn->mysql));
							//if ((myds->myconn->reusable==true) && ((myds->myprot.prot_status & SERVER_STATUS_IN_TRANS)==0)) {
							if (rc != -2) { // see PMC-10003
								if ((myds->myconn->reusable==true) && myds->myconn->IsActiveTransaction()==false && myds->myconn->MultiplexDisabled()==false) {
									retry_conn=true;
							}
				}
				myds->destroy_MySQL_Connection_From_Pool(false);
				myds->fd=0;
				if (rc==-2) {
					// Here we handle PMC-10003
					// and we terminate the session
					retry_conn=false;
				}
				if (retry_conn) {
					myds->DSS=STATE_NOT_INITIALIZED;
					//previous_status.push(PROCESSING_QUERY);
					NEXT_IMMEDIATE_NEW(CONNECTING_SERVER);
				}
				*_rc=-1;	// an error happened, we should destroy the Session
				return ret;
			} else {
				proxy_warning("Error while setting INIT CONNECT on %s:%d hg %d : %d, %s\n", myconn->parent->address, myconn->parent->port, current_hostgroup, myerr, mysql_error(myconn->mysql));
					// we won't go back to PROCESSING_QUERY
				st=previous_status.top();
				previous_status.pop();
				char sqlstate[10];
				snprintf(sqlstate, sizeof(sqlstate), "%s", mysql_sqlstate(myconn->mysql));
				client_myds->myprot.generate_pkt_ERR(true,NULL,NULL,1,mysql_errno(myconn->mysql),sqlstate,mysql_error(myconn->mysql));
					myds->destroy_MySQL_Connection_From_Pool(true);
					myds->fd=0;
				status=WAITING_CLIENT_DATA;
				client_myds->DSS=STATE_SLEEP;
			}
		} else {
			// rc==1 , nothing to do for now
		}
	}
	return ret;
}

bool MySQL_Session::handler_again___status_SETTING_LDAP_USER_VARIABLE(int *_rc) {
	bool ret=false;
	assert(mybe->server_myds->myconn);
	MySQL_Data_Stream *myds=mybe->server_myds;
	MySQL_Connection *myconn=myds->myconn;
	myds->DSS=STATE_MARIADB_QUERY;
	enum session_status st=status;

	if (
		(GloMyLdapAuth==NULL) || (use_ldap_auth==false)
		||
		(client_myds==NULL || client_myds->myconn==NULL || client_myds->myconn->userinfo==NULL)
	) { // nothing to do
		myds->revents|=POLLOUT;	// we also set again POLLOUT to send a query immediately!
		//myds->free_mysql_real_query();
		myds->DSS = STATE_MARIADB_GENERIC;
		st=previous_status.top();
		previous_status.pop();
		NEXT_IMMEDIATE_NEW(st);
	}

	if (myds->mypolls==NULL) {
		thread->mypolls.add(POLLIN|POLLOUT, mybe->server_myds->fd, mybe->server_myds, thread->curtime);
	}
	int rc;
	if (myconn->async_state_machine == ASYNC_IDLE) {
		char *fe=client_myds->myconn->userinfo->fe_username;
		char *a = (char *)"SET @%s:='%s'";
		if (fe == NULL) {
			fe = (char *)"unknown";
		}
		if (myconn->options.ldap_user_variable_value) {
			free(myconn->options.ldap_user_variable_value);
		}
		myconn->options.ldap_user_variable_value = strdup(fe);
		char *buf = (char *)malloc(strlen(fe)+strlen(a)+strlen(myconn->options.ldap_user_variable));
		sprintf(buf,a,myconn->options.ldap_user_variable,fe);
		rc = myconn->async_send_simple_command(myds->revents,buf,strlen(buf));
		free(buf);
	} else { // if async_state_machine is not ASYNC_IDLE , arguments are ignored
		rc = myconn->async_send_simple_command(myds->revents,(char *)"", 0);
	}
	if (rc==0) {
		myds->revents|=POLLOUT;	// we also set again POLLOUT to send a query immediately!
		//myds->free_mysql_real_query();
		myds->DSS = STATE_MARIADB_GENERIC;
		st=previous_status.top();
		previous_status.pop();
		NEXT_IMMEDIATE_NEW(st);
	} else {
		if (rc==-1) {
			// the command failed
			int myerr=mysql_errno(myconn->mysql);
			MyHGM->p_update_mysql_error_counter(
				p_mysql_error_type::mysql,
				myconn->parent->myhgc->hid,
				myconn->parent->address,
				myconn->parent->port,
				( myerr ? myerr : ER_PROXYSQL_OFFLINE_SRV )
			);
			if (myerr >= 2000 || myerr == 0) {
				bool retry_conn=false;
				// client error, serious
				detected_broken_connection(__FILE__ , __LINE__ , __func__ , "while setting LDAP USER VARIABLE", myconn, myerr, mysql_error(myconn->mysql));
				if ((myds->myconn->reusable==true) && myds->myconn->IsActiveTransaction()==false && myds->myconn->MultiplexDisabled()==false) {
					retry_conn=true;
				}
				myds->destroy_MySQL_Connection_From_Pool(false);
				myds->fd=0;
				if (retry_conn) {
					myds->DSS=STATE_NOT_INITIALIZED;
					NEXT_IMMEDIATE_NEW(CONNECTING_SERVER);
				}
				*_rc=-1;	// an error happened, we should destroy the Session
				return ret;
			} else {
				proxy_warning("Error while setting LDAP USER VARIABLE: %s:%d hg %d : %d, %s\n", myconn->parent->address, myconn->parent->port, current_hostgroup, myerr, mysql_error(myconn->mysql));
				// we won't go back to PROCESSING_QUERY
				st=previous_status.top();
				previous_status.pop();
				char sqlstate[10];
				snprintf(sqlstate, sizeof(sqlstate), "%s", mysql_sqlstate(myconn->mysql));
				client_myds->myprot.generate_pkt_ERR(true,NULL,NULL,1,mysql_errno(myconn->mysql),sqlstate,mysql_error(myconn->mysql));
				myds->destroy_MySQL_Connection_From_Pool(true);
				myds->fd=0;
				status=WAITING_CLIENT_DATA;
				client_myds->DSS=STATE_SLEEP;
			}
		} else {
			// rc==1 , nothing to do for now
		}
	}
	return ret;
}

bool MySQL_Session::handler_again___status_SETTING_SQL_LOG_BIN(int *_rc) {
	bool ret=false;
	assert(mybe->server_myds->myconn);
	MySQL_Data_Stream *myds=mybe->server_myds;
	MySQL_Connection *myconn=myds->myconn;
	myds->DSS=STATE_MARIADB_QUERY;
	enum session_status st=status;
	if (myds->mypolls==NULL) {
		thread->mypolls.add(POLLIN|POLLOUT, mybe->server_myds->fd, mybe->server_myds, thread->curtime);
	}
	char *query=NULL;
	unsigned long query_length=0;
	if (myconn->async_state_machine==ASYNC_IDLE) {
		char *q=(char *)"SET SQL_LOG_BIN=%s";
		query=(char *)malloc(strlen(q)+8);
		sprintf(query,q,mysql_variables.client_get_value(this, SQL_SQL_LOG_BIN));
		query_length=strlen(query);
	}
	int rc=myconn->async_send_simple_command(myds->revents,query,query_length);
	if (query) {
		free(query);
		query=NULL;
	}
	if (rc==0) {
		if (!strcmp("0", mysql_variables.client_get_value(this, SQL_SQL_LOG_BIN)) || !strcasecmp("OFF",  mysql_variables.client_get_value(this, SQL_SQL_LOG_BIN))) {
			// Pay attention here. STATUS_MYSQL_CONNECTION_SQL_LOG_BIN0 sets sql_log_bin to ZERO:
			//   - sql_log_bin=0 => true
			//   - sql_log_bin=1 => false
			myconn->set_status(true, STATUS_MYSQL_CONNECTION_SQL_LOG_BIN0);
		} else if (!strcmp("1", mysql_variables.client_get_value(this, SQL_SQL_LOG_BIN)) || !strcasecmp("ON",  mysql_variables.client_get_value(this, SQL_SQL_LOG_BIN))) {
			myconn->set_status(false, STATUS_MYSQL_CONNECTION_SQL_LOG_BIN0);
		}
		myds->revents|=POLLOUT; // we also set again POLLOUT to send a query immediately!
		myds->DSS = STATE_MARIADB_GENERIC;
		st=previous_status.top();
		previous_status.pop();
		NEXT_IMMEDIATE_NEW(st);
	} else {
		if (rc==-1) {
			// the command failed
			int myerr=mysql_errno(myconn->mysql);
			MyHGM->p_update_mysql_error_counter(
				p_mysql_error_type::mysql,
				myconn->parent->myhgc->hid,
				myconn->parent->address,
				myconn->parent->port,
				( myerr ? myerr : ER_PROXYSQL_OFFLINE_SRV )
			);
			if (myerr >= 2000 || myerr == 0) {
				bool retry_conn=false;
				// client error, serious
				detected_broken_connection(__FILE__ , __LINE__ , __func__ , "while setting SQL_LOG_BIN", myconn, myerr, mysql_error(myconn->mysql));
				if ((myds->myconn->reusable==true) && myds->myconn->IsActiveTransaction()==false && myds->myconn->MultiplexDisabled()==false) {
					retry_conn=true;
				}
				myds->destroy_MySQL_Connection_From_Pool(false);
				myds->fd=0;
				if (retry_conn) {
					myds->DSS=STATE_NOT_INITIALIZED;
					NEXT_IMMEDIATE_NEW(CONNECTING_SERVER);
				}
				*_rc=-1;        // an error happened, we should destroy the Session
				return ret;
			} else {
				proxy_warning("Error while setting SQL_LOG_BIN: %s:%d hg %d : %d, %s\n", myconn->parent->address, myconn->parent->port, current_hostgroup, myerr, mysql_error(myconn->mysql));
				// we won't go back to PROCESSING_QUERY
				st=previous_status.top();
				previous_status.pop();
				char sqlstate[10];
				snprintf(sqlstate, sizeof(sqlstate), "%s", mysql_sqlstate(myconn->mysql));
				client_myds->myprot.generate_pkt_ERR(true,NULL,NULL,1,mysql_errno(myconn->mysql),sqlstate,mysql_error(myconn->mysql));
				myds->destroy_MySQL_Connection_From_Pool(true);
				myds->fd=0;
				RequestEnd(myds);
			}
		} else {
			// rc==1 , nothing to do for now
		}
	}
	return ret;
}

bool MySQL_Session::handler_again___status_CHANGING_CHARSET(int *_rc) {
	assert(mybe->server_myds->myconn);
	MySQL_Data_Stream *myds=mybe->server_myds;
	MySQL_Connection *myconn=myds->myconn;

	/* Validate that server can support client's charset */
	if (!validate_charset(this, SQL_CHARACTER_SET_CLIENT, *_rc)) {
		return false;
	}

	myds->DSS=STATE_MARIADB_QUERY;
	enum session_status st=status;
	if (myds->mypolls==NULL) {
		thread->mypolls.add(POLLIN|POLLOUT, mybe->server_myds->fd, mybe->server_myds, thread->curtime);
	}

	mysql_variables.client_set_value(this, SQL_CHARACTER_SET, mysql_variables.client_get_value(this, SQL_CHARACTER_SET_CLIENT));
	int charset = atoi(mysql_variables.client_get_value(this, SQL_CHARACTER_SET_CLIENT));
	int rc=myconn->async_set_names(myds->revents, charset);

	if (rc==0) {
		__sync_fetch_and_add(&MyHGM->status.backend_set_names, 1);
		myds->DSS = STATE_MARIADB_GENERIC;
		st=previous_status.top();
		previous_status.pop();
		NEXT_IMMEDIATE_NEW(st);
	} else {
		if (rc==-1) {
			// the command failed
			int myerr=mysql_errno(myconn->mysql);
			MyHGM->p_update_mysql_error_counter(
				p_mysql_error_type::mysql,
				myconn->parent->myhgc->hid,
				myconn->parent->address,
				myconn->parent->port,
				( myerr ? myerr : ER_PROXYSQL_OFFLINE_SRV )
			);
			if (myerr >= 2000 || myerr == 0) {
				if (myerr == 2019) {
					proxy_error(
						"Client trying to set a charset/collation (%u) not supported by backend (%s:%d). Changing it to %s\n",
						charset, myconn->parent->address, myconn->parent->port, mysql_tracked_variables[SQL_CHARACTER_SET].default_value
					);
				}
				bool retry_conn=false;
				// client error, serious
				detected_broken_connection(__FILE__ , __LINE__ , __func__ , "during SET NAMES", myconn, myerr, mysql_error(myconn->mysql));
				if ((myds->myconn->reusable==true) && myds->myconn->IsActiveTransaction()==false && myds->myconn->MultiplexDisabled()==false) {
					retry_conn=true;
				}
				myds->destroy_MySQL_Connection_From_Pool(false);
				myds->fd=0;
				if (retry_conn) {
					myds->DSS=STATE_NOT_INITIALIZED;
					//previous_status.push(PROCESSING_QUERY);
					NEXT_IMMEDIATE_NEW(CONNECTING_SERVER);
				}
				*_rc=-1;
				return false;
			} else {
				proxy_warning("Error during SET NAMES: %d, %s\n", myerr, mysql_error(myconn->mysql));
				// we won't go back to PROCESSING_QUERY
				st=previous_status.top();
				previous_status.pop();
				char sqlstate[10];
				snprintf(sqlstate, sizeof(sqlstate), "%s", mysql_sqlstate(myconn->mysql));
				client_myds->myprot.generate_pkt_ERR(true,NULL,NULL,1,mysql_errno(myconn->mysql),sqlstate,mysql_error(myconn->mysql));
				myds->destroy_MySQL_Connection_From_Pool(true);
				myds->fd=0;
				RequestEnd(myds);
			}
		} else {
			// rc==1 , nothing to do for now
		}
	}
	return false;
}

bool MySQL_Session::handler_again___status_SETTING_GENERIC_VARIABLE(int *_rc, const char *var_name, const char *var_value, bool no_quote, bool set_transaction) {
	const bool optimizer_switch = var_name == mysql_tracked_variables[SQL_OPTIMIZER_SWITCH].set_variable_name;
	bool ret = false;
	assert(mybe->server_myds->myconn);
	MySQL_Data_Stream *myds=mybe->server_myds;
	MySQL_Connection *myconn=myds->myconn;
	myds->DSS=STATE_MARIADB_QUERY;
	enum session_status st=status;
	if (myds->mypolls==NULL) {
		thread->mypolls.add(POLLIN|POLLOUT, mybe->server_myds->fd, mybe->server_myds, thread->curtime);
	}
	char *query=NULL;
	unsigned long query_length=0;
	if (myconn->async_state_machine==ASYNC_IDLE) {
		char *q = NULL;
		if (set_transaction==false) {
			if (no_quote) {
				q=(char *)"SET %s=%s";
			} else {
				q=(char *)"SET %s='%s'"; // default
				if (var_value[0] && var_value[0]=='@') {
					q=(char *)"SET %s=%s";}
				if (strncasecmp(var_value,(char *)"CONCAT",6)==0)
					q=(char *)"SET %s=%s";
				if (strncasecmp(var_value,(char *)"IFNULL",6)==0)
					q=(char *)"SET %s=%s";
				if (strncasecmp(var_value,(char *)"REPLACE",7)==0)
					q=(char *)"SET %s=%s";
				if (var_value[0] && var_value[0]=='(') { // the value is a subquery
					q=(char *)"SET %s=%s";
				}
			}
		} else {
			// NOTE: for now, only SET SESSION is supported
			// the calling function is already passing "SESSION TRANSACTION"
			q=(char *)"SET %s %s";
		}
		query=(char *)malloc(strlen(q)+strlen(var_name)+strlen(var_value));
		if (strncasecmp("tx_isolation", var_name, 12) == 0) {
			// MySQL 8.0+ uses `transaction_isolation`; `tx_isolation` was
			// deprecated in 8.0 and removed in 8.4 (so MySQL 9.x also
			// requires the modern name). MariaDB (any version, including
			// 11.x where atoi(server_version) >= 11) keeps `tx_isolation`,
			// so the major-version check must exclude MariaDB explicitly.
			const char *sv = mybe->server_myds->myconn->mysql->server_version;
			bool is_mariadb = (sv != NULL && strstr(sv, "MariaDB") != NULL);
			int sv_major = (sv != NULL) ? atoi(sv) : 0;
			if (!is_mariadb && sv_major >= 8) {
				sprintf(query,q,"transaction_isolation", var_value);
			} else {
				sprintf(query,q,"tx_isolation", var_value);
			}
		} else if (strncasecmp("tx_read_only", var_name, 12) == 0) {
			// Same MariaDB / MySQL 9.x consideration as `tx_isolation` above.
			const char *sv = mybe->server_myds->myconn->mysql->server_version;
			bool is_mariadb = (sv != NULL && strstr(sv, "MariaDB") != NULL);
			int sv_major = (sv != NULL) ? atoi(sv) : 0;
			if (!is_mariadb && sv_major >= 8) {
				sprintf(query,q,"transaction_read_only", var_value);
			} else {
				sprintf(query,q,"tx_read_only", var_value);
			}
		} else if (strncasecmp("aurora_read_replica_read_committed", var_name, 34) == 0) {
			// If aurora_read_replica_read_committed is set, isolation level is
			// internally reset so that it will be set again.
			// This solves the weird behavior in AWS Aurora related to isolation level
			// as described in
			// https://docs.aws.amazon.com/AmazonRDS/latest/AuroraUserGuide/AuroraMySQL.Reference.html#AuroraMySQL.Reference.IsolationLevels
			// Basically, to change isolation level you must first set
			// aurora_read_replica_read_committed , and then isolation level
			mysql_variables.server_reset_value(this, SQL_ISOLATION_LEVEL);
			sprintf(query,q,var_name, var_value);
		} else {
			sprintf(query,q,var_name, var_value);
		}
		query_length=strlen(query);
	}
	int rc=myconn->async_send_simple_command(myds->revents,query,query_length);
	if (query) {
		free(query);
		query=NULL;
	}
	if (rc==0) {
		if (optimizer_switch) {
			mysql_variables.server_set_value(this, SQL_OPTIMIZER_SWITCH,
				mysql_variables.client_get_value(this, SQL_OPTIMIZER_SWITCH));
		}
		myds->revents|=POLLOUT;	// we also set again POLLOUT to send a query immediately!
		myds->DSS = STATE_MARIADB_GENERIC;
		st=previous_status.top();
		previous_status.pop();

		if (strcasecmp("transaction isolation level", var_name) == 0) {
			mysql_variables.server_reset_value(this, SQL_NEXT_ISOLATION_LEVEL);
			mysql_variables.client_reset_value(this, SQL_NEXT_ISOLATION_LEVEL);
		} else if (strcasecmp("transaction read", var_name) == 0) {
			mysql_variables.server_reset_value(this, SQL_NEXT_TRANSACTION_READ);
			mysql_variables.client_reset_value(this, SQL_NEXT_TRANSACTION_READ);
		}

		NEXT_IMMEDIATE_NEW(st);
	} else {
		if (rc==-1) {
			// the command failed
			int myerr=mysql_errno(myconn->mysql);
			MyHGM->p_update_mysql_error_counter(
				p_mysql_error_type::mysql,
				myconn->parent->myhgc->hid,
				myconn->parent->address,
				myconn->parent->port,
				( myerr ? myerr : ER_PROXYSQL_OFFLINE_SRV )
			);
			if (myerr >= 2000 || myerr == 0) {
				bool retry_conn=false;
				// client error, serious
				std::string action = "while setting ";
				action += var_name;
				detected_broken_connection(__FILE__ , __LINE__ , __func__ , action.c_str(), myconn, myerr, mysql_error(myconn->mysql));
				//if ((myds->myconn->reusable==true) && ((myds->myprot.prot_status & SERVER_STATUS_IN_TRANS)==0)) {
				if ((myds->myconn->reusable==true) && myds->myconn->IsActiveTransaction()==false && myds->myconn->MultiplexDisabled()==false) {
					retry_conn=true;
				}
				myds->destroy_MySQL_Connection_From_Pool(false);
				myds->fd=0;
				if (retry_conn) {
					myds->DSS=STATE_NOT_INITIALIZED;
					NEXT_IMMEDIATE_NEW(CONNECTING_SERVER);
				}
				*_rc=-1;	// an error happened, we should destroy the Session
				return ret;
			} else {
				proxy_warning("Error while setting %s to \"%s\" on %s:%d hg %d :  %d, %s\n", var_name, var_value, myconn->parent->address, myconn->parent->port, current_hostgroup, myerr, mysql_error(myconn->mysql));
				if (!optimizer_switch && (
					(myerr == 1064) // You have an error in your SQL syntax
					||
					(myerr == 1193) // variable is not found
					||
					(myerr == 1210) // Incorrect arguments to SET
					||
					(myerr == 1231) // Variable can't be set to the value
					||
					(myerr == 1651) // Query cache is disabled
					||
					(is_perm_track_err(myerr, var_name)) // Special permitted tracking errors (~= '1193')
				)) {
					int idx = SQL_NAME_LAST_HIGH_WM;
					for (int i=0; i<SQL_NAME_LAST_HIGH_WM; i++) {
						if (strcasecmp(mysql_tracked_variables[i].set_variable_name, var_name) == 0) {
							idx = i;
							break;
						}
					}
					if (idx >= 0 && idx < SQL_NAME_LAST_HIGH_WM) {
						myconn->var_absent[idx] = true;

						myds->myconn->async_free_result();
						myconn->compute_unknown_transaction_status();

						myds->revents|=POLLOUT;	// we also set again POLLOUT to send a query immediately!
						myds->DSS = STATE_MARIADB_GENERIC;
						st=previous_status.top();
						previous_status.pop();
						NEXT_IMMEDIATE_NEW(st);
					}
				}

				// we won't go back to PROCESSING_QUERY
				st=previous_status.top();
				previous_status.pop();
				char sqlstate[10];
				snprintf(sqlstate, sizeof(sqlstate), "%s", mysql_sqlstate(myconn->mysql));
				client_myds->myprot.generate_pkt_ERR(true,NULL,NULL,1,mysql_errno(myconn->mysql),sqlstate,mysql_error(myconn->mysql));
				int myerr=mysql_errno(myconn->mysql);
				switch (myerr) {
					case 1231:
/*
						too complicated code?
						if (mysql_thread___multiplexing && (myconn->reusable==true) && myconn->IsActiveTransaction()==false && myconn->MultiplexDisabled()==false) {
							myds->DSS=STATE_NOT_INITIALIZED;
							if (mysql_thread___autocommit_false_not_reusable && myconn->IsAutoCommit()==false) {
								if (mysql_thread___reset_connection_algorithm == 2) {
									create_new_session_and_reset_connection(myds);
								} else {
									myds->destroy_MySQL_Connection_From_Pool(true);
								}
							} else {
								myds->return_MySQL_Connection_To_Pool();
							}
						} else {
							myconn->async_state_machine=ASYNC_IDLE;
							myds->DSS=STATE_MARIADB_GENERIC;
						}
						break;
*/
					default:
						myds->destroy_MySQL_Connection_From_Pool(true);
						break;
				}
				myds->fd=0;
				RequestEnd(myds);
				ret=true;
			}
		} else {
			// rc==1 , nothing to do for now
		}
	}
	return ret;
}

bool MySQL_Session::handler_again___status_SETTING_MULTI_STMT(int *_rc) {
	assert(mybe->server_myds->myconn);
	MySQL_Data_Stream *myds=mybe->server_myds;
	MySQL_Connection *myconn=myds->myconn;
	enum session_status st=status;
	bool ret = false;

	if (myds->mypolls==NULL) {
		thread->mypolls.add(POLLIN|POLLOUT, mybe->server_myds->fd, mybe->server_myds, thread->curtime);
	}
	int rc=myconn->async_set_option(myds->revents, myconn->options.client_flag & CLIENT_MULTI_STATEMENTS);
	if (rc==0) {
		myds->DSS = STATE_MARIADB_GENERIC;
		st=previous_status.top();
		previous_status.pop();
		NEXT_IMMEDIATE_NEW(st);
	} else {
		if (rc==-1) {
			// the command failed
			int myerr=mysql_errno(myconn->mysql);
			MyHGM->p_update_mysql_error_counter(
				p_mysql_error_type::mysql,
				myconn->parent->myhgc->hid,
				myconn->parent->address,
				myconn->parent->port,
				( myerr ? myerr : ER_PROXYSQL_OFFLINE_SRV )
			);
			if (myerr >= 2000 || myerr == 0) {
				bool retry_conn=false;
				// client error, serious
				detected_broken_connection(__FILE__ , __LINE__ , __func__ , "while setting MYSQL_OPTION_MULTI_STATEMENTS", myconn, myerr, mysql_error(myconn->mysql));
				//if ((myds->myconn->reusable==true) && ((myds->myprot.prot_status & SERVER_STATUS_IN_TRANS)==0)) {
				if ((myds->myconn->reusable==true) && myds->myconn->IsActiveTransaction()==false && myds->myconn->MultiplexDisabled()==false) {
					retry_conn=true;
				}
				myds->destroy_MySQL_Connection_From_Pool(false);
				myds->fd=0;
				if (retry_conn) {
					myds->DSS=STATE_NOT_INITIALIZED;
					NEXT_IMMEDIATE_NEW(CONNECTING_SERVER);
				}
				*_rc=-1; // an error happened, we should destroy the Session
				return ret;
			} else {
				proxy_warning("Error during MYSQL_OPTION_MULTI_STATEMENTS : %d, %s\n", myerr, mysql_error(myconn->mysql));
				// we won't go back to PROCESSING_QUERY
				st=previous_status.top();
				previous_status.pop();
				char sqlstate[10];
				snprintf(sqlstate, sizeof(sqlstate), "%s", mysql_sqlstate(myconn->mysql));
				client_myds->myprot.generate_pkt_ERR(true,NULL,NULL,1,mysql_errno(myconn->mysql),sqlstate,mysql_error(myconn->mysql));
				myds->destroy_MySQL_Connection_From_Pool(true);
				myds->fd=0;
				RequestEnd(myds);
			}
		} else {
			// rc==1 , nothing to do for now
		}
	}
	return ret;
}

// MariaDB has no SESSION_TRACK_GTIDS. Its equivalent of OWN_GTID is tracking the
// 'last_gtid' system variable, reported in the OK packet of each committed
// transaction. The expression adds it to the tracked variables without dropping
// the ones already tracked: '*' already includes it, and CONCAT() with '*' fails.
static const char MARIADB_TRACK_LAST_GTID[] =
	"IF(@@session.session_track_system_variables='*'"
	" OR FIND_IN_SET('last_gtid',@@session.session_track_system_variables),"
	"@@session.session_track_system_variables,"
	"CONCAT_WS(',',NULLIF(@@session.session_track_system_variables,''),'last_gtid'))";

bool MySQL_Session::handler_again___status_SETTING_SESSION_TRACK_GTIDS(int *_rc) {
	bool ret=false;
	assert(mybe->server_myds->myconn);
	const char *server_version = mybe->server_myds->myconn->mysql->server_version;
	if (server_version != nullptr && strstr(server_version, "MariaDB") != nullptr) {
		ret = handler_again___status_SETTING_GENERIC_VARIABLE(_rc, (char *)"session_track_system_variables", MARIADB_TRACK_LAST_GTID, true);
	} else {
		ret = handler_again___status_SETTING_GENERIC_VARIABLE(_rc, (char *)"SESSION_TRACK_GTIDS", mybe->server_myds->myconn->options.session_track_gtids, true);
	}
	return ret;
}

bool MySQL_Session::handler_again___status_SETTING_SESSION_TRACK_VARIABLES(int *_rc) {
	bool ret=false;
	assert(mybe->server_myds->myconn);
	ret = handler_again___status_SETTING_GENERIC_VARIABLE(_rc, (char *)"session_track_system_variables", "*", false);
	return ret;
}

bool MySQL_Session::handler_again___status_SETTING_SESSION_TRACK_STATE(int *_rc) {
	bool ret=false;
	assert(mybe->server_myds->myconn);
	ret = handler_again___status_SETTING_GENERIC_VARIABLE(_rc, (char *)"session_track_state_change", "ON", false);
	return ret;
}

bool MySQL_Session::handler_again___status_CHANGING_SCHEMA(int *_rc) {
	bool ret=false;
	//fprintf(stderr,"CHANGING_SCHEMA\n");
	assert(mybe->server_myds->myconn);
	MySQL_Data_Stream *myds=mybe->server_myds;
	MySQL_Connection *myconn=myds->myconn;
	myds->DSS=STATE_MARIADB_QUERY;
	enum session_status st=status;
	if (myds->mypolls==NULL) {
		thread->mypolls.add(POLLIN|POLLOUT, mybe->server_myds->fd, mybe->server_myds, thread->curtime);
	}
	int rc=myconn->async_select_db(myds->revents);
	if (rc==0) {
		__sync_fetch_and_add(&MyHGM->status.backend_init_db, 1);
		myds->myconn->userinfo->set(client_myds->myconn->userinfo);
		myds->DSS = STATE_MARIADB_GENERIC;
		st=previous_status.top();
		previous_status.pop();
		NEXT_IMMEDIATE_NEW(st);
	} else {
		if (rc==-1) {
			// the command failed
			int myerr=mysql_errno(myconn->mysql);
			MyHGM->p_update_mysql_error_counter(
				p_mysql_error_type::mysql,
				myconn->parent->myhgc->hid,
				myconn->parent->address,
				myconn->parent->port,
				( myerr ? myerr : ER_PROXYSQL_OFFLINE_SRV )
			);
			if (myerr >= 2000 || myerr == 0) {
				bool retry_conn=false;
				// client error, serious
				detected_broken_connection(__FILE__ , __LINE__ , __func__ , "during INIT_DB", myconn, myerr, mysql_error(myconn->mysql));
				//if ((myds->myconn->reusable==true) && ((myds->myprot.prot_status & SERVER_STATUS_IN_TRANS)==0)) {
				if ((myds->myconn->reusable==true) && myds->myconn->IsActiveTransaction()==false && myds->myconn->MultiplexDisabled()==false) {
					retry_conn=true;
				}
				myds->destroy_MySQL_Connection_From_Pool(false);
				myds->fd=0;
				if (retry_conn) {
					myds->DSS=STATE_NOT_INITIALIZED;
					NEXT_IMMEDIATE_NEW(CONNECTING_SERVER);
				}
				*_rc=-1; // an error happened, we should destroy the Session
				return ret;
			} else {
				proxy_warning("Error during INIT_DB: %d, %s\n", myerr, mysql_error(myconn->mysql));
				// we won't go back to PROCESSING_QUERY
				st=previous_status.top();
				previous_status.pop();
				char sqlstate[10];
				snprintf(sqlstate, sizeof(sqlstate), "%s", mysql_sqlstate(myconn->mysql));
				client_myds->myprot.generate_pkt_ERR(true,NULL,NULL,1,mysql_errno(myconn->mysql),sqlstate,mysql_error(myconn->mysql));
				myds->destroy_MySQL_Connection_From_Pool(true);
				myds->fd=0;
				RequestEnd(myds);
			}
		} else {
			// rc==1 , nothing to do for now
		}
	}
	return false;
}

bool MySQL_Session::handler_again___status_CONNECTING_SERVER(int *_rc) {
	unsigned long long curtime=monotonic_time();
	thread->atomic_curtime=curtime;
	if (mirror) {
		mybe->server_myds->connect_retries_on_failure=0; // no try for mirror
		mybe->server_myds->wait_until=thread->curtime+mysql_thread___connect_timeout_server*1000;
		pause_until=0;
	}
	if (mybe->server_myds->max_connect_time) {
		if (thread->curtime >= mybe->server_myds->max_connect_time) {
#ifdef PROXYSQL40
			MySQL_Connection *timed_out_connection = mybe->server_myds->myconn;
			if (timed_out_connection != nullptr &&
				timed_out_connection->backend_auth_type() == MySQLBackendAuthType::AWS_IAM) {
				record_aws_iam_backend_connection(false);
				const char *database_user = timed_out_connection->userinfo != nullptr &&
					timed_out_connection->userinfo->username != nullptr
						? timed_out_connection->userinfo->username : "";
				const std::string region_copy = timed_out_connection->aws_iam_region();
				const char *region = region_copy.c_str();
				proxy_error(
					"AWS IAM backend connection failure user='%s' hostgroup=%u endpoint='%s'"
					" region='%s' category='backend_connect' code='timeout' request_id=''\n",
					database_user, timed_out_connection->parent->myhgc->hid,
					timed_out_connection->parent->address, region);
				timed_out_connection->connect_cont(MYSQL_WAIT_TIMEOUT);
				static const char generic_error[] = "Unable to connect to backend";
				client_myds->setDSS_STATE_QUERY_SENT_NET();
				client_myds->myprot.generate_pkt_ERR(
					true, NULL, NULL, 1, 9002, (char *)"HY000", generic_error, true);
				RequestEnd(mybe->server_myds, 9002, generic_error);
				while (!previous_status.empty()) previous_status.pop();
				mybe->server_myds->destroy_MySQL_Connection_From_Pool(false);
				aws_iam_connect_token_key = AwsIamTokenKey {};
				aws_iam_connect_token_generation = 0;
				aws_iam_fresh_token_retry_attempted = false;
				mybe->server_myds->max_connect_time = 0;
				NEXT_IMMEDIATE_NEW(WAITING_CLIENT_DATA);
			}
#endif // PROXYSQL40
			if (mirror) {
				PROXY_TRACE();
			}

			string errmsg {};
			const string session_info { session_fast_forward ? "for 'fast_forward' session " : "" };
			const uint64_t query_time = (thread->curtime - CurrentQuery.start_time)/1000;

			string_format(
				"Max connect timeout reached while reaching hostgroup %d %safter %llums",
				errmsg, current_hostgroup, session_info.c_str(), query_time
			);

			if (thread) {
				thread->status_variables.stvar[st_var_max_connect_timeout_err]++;
			}
			client_myds->myprot.generate_pkt_ERR(true,NULL,NULL,1,9001,(char *)"HY000", errmsg.c_str(), true);
			MyHGM->add_mysql_errors(current_hostgroup, (char *)"", 0, client_myds->myconn->userinfo->username, (client_myds->addr.addr ? client_myds->addr.addr : (char *)"unknown" ), client_myds->myconn->userinfo->schemaname, 9001, (char *)errmsg.c_str());
			RequestEnd(mybe->server_myds, 9001, errmsg.c_str());

			string hg_status {};
			generate_status_one_hostgroup(current_hostgroup, hg_status);
			proxy_error("%s . HG status: %s\n", errmsg.c_str(), hg_status.c_str());

			while (previous_status.size()) {
				previous_status.pop();
			}
			if (mybe->server_myds->myconn) {
				// NOTE-3404: Created connection never reached 'connect_cont' phase, due to that internal
				// structures of 'mysql->net' are not fully initialized.  This induces a leak of the 'fd'
				// associated with the socket opened by the library. To prevent this, we need to call
				// `mysql_real_connect_cont` through `connect_cont`. This way we ensure a proper cleanup of
				// all the resources when 'mysql_close' is later called. For more context see issue #3404.
				mybe->server_myds->myconn->connect_cont(MYSQL_WAIT_TIMEOUT);
				mybe->server_myds->destroy_MySQL_Connection_From_Pool(false);
				if (mirror) {
					PROXY_TRACE();
					NEXT_IMMEDIATE_NEW(WAITING_CLIENT_DATA);
				}
			}
			mybe->server_myds->max_connect_time=0;
			NEXT_IMMEDIATE_NEW(WAITING_CLIENT_DATA);
		}
	}
	if (mybe->server_myds->myconn==NULL) {
#ifdef PROXYSQL31
		// The scheduler has selected this waiter and checked its deadline.
		// Take a compatible slot before trying another physical checkout.
		// Leave the queue untouched on a miss, including the worker's turn.
		if (mysql_thread___backend_pipeline_shadow && thread->pipeline_mode_for(current_hostgroup) == 1 && waiter_node.session &&
		    pipeline_shadow.stage == decltype(pipeline_shadow)::Checkout &&
		    !thread->pipelines.empty() && pipeline_try_join()) {
			thread->leave_waiter(this);
			hostgroup_pool_wait.finish(thread->curtime);
			pause_until = 0;
			const auto resume = previous_status.top();
			previous_status.pop();
			NEXT_IMMEDIATE_NEW(resume);
		}
#endif
		handler___client_DSS_QUERY_SENT___server_DSS_NOT_INITIALIZED__get_connection();
#ifdef PROXYSQL40
		if (status != CONNECTING_SERVER) {
			return true;
		}
#endif // PROXYSQL40
	}
	if (mybe->server_myds->myconn==NULL) {
		if (mirror) {
			PROXY_TRACE();
			NEXT_IMMEDIATE_NEW(WAITING_CLIENT_DATA);
		}
	}

	// NOTE-connect_retries_delay: This check alone is not enough for imposing
	// 'mysql_thread___connect_retries_delay'. In case of 'async_connect' failing, 'pause_until' should also
	// be set to 'mysql_thread___connect_retries_delay'. Complementary NOTE below.
	if (mybe->server_myds->myconn==NULL) {
#ifdef PROXYSQL31
        if (established_checkout_unavailable) {
            *_rc = 1;
            return false;
        }
#endif
#ifdef PROXYSQL31
		// Exhaustion is not a network failure. The first normal retry
		// atomically checks for capacity and subscribes the local head.
		if (scheduler_managed && waiter_node.eligible)
			pause_until = 0;
		else
#endif
			pause_until = thread->curtime + mysql_thread___connect_retries_delay * 1000;
		*_rc=1;
		return false;
	} else {
		MySQL_Data_Stream *myds=mybe->server_myds;
		MySQL_Connection *myconn=myds->myconn;
		int rc;
		if (default_hostgroup<0) {
			// we are connected to a Admin module backend
			// we pretend to set a user variable to disable multiplexing
			myconn->set_status(true, STATUS_MYSQL_CONNECTION_USER_VARIABLE);
		}
		enum session_status st=status;
		if (mybe->server_myds->myconn->async_state_machine==ASYNC_IDLE) {
#ifdef PROXYSQL40
			if (mybe->server_myds->myconn->backend_auth_type() ==
				MySQLBackendAuthType::AWS_IAM) {
				aws_iam_connect_token_key = AwsIamTokenKey {};
				aws_iam_connect_token_generation = 0;
				aws_iam_fresh_token_retry_attempted = false;
			}
#endif // PROXYSQL40
			if (handle_session_track_capabilities() == false) {
				pause_until = thread->curtime + mysql_thread___connect_retries_delay*1000;
				return false;
			}

			st=previous_status.top();
			previous_status.pop();
			NEXT_IMMEDIATE_NEW(st);
		}
		assert(st==status);
		unsigned long long curtime=monotonic_time();

		assert(myconn->async_state_machine!=ASYNC_IDLE);
		if (mirror) {
			PROXY_TRACE();
		}
		rc=myconn->async_connect(myds->revents);
		if (myds->mypolls==NULL) {
			// connection yet not in mypolls
			myds->assign_fd_from_mysql_conn();
			thread->mypolls.add(POLLIN|POLLOUT, mybe->server_myds->fd, mybe->server_myds, curtime);
			if (mirror) {
				PROXY_TRACE();
			}
		} else {
			myds->sync_connecting_fd();
		}
		switch (rc) {
			case 0:
#ifdef PROXYSQL40
				if (myconn->backend_auth_type() == MySQLBackendAuthType::AWS_IAM) {
					record_aws_iam_backend_connection(true);
					aws_iam_connect_token_key = AwsIamTokenKey {};
					aws_iam_connect_token_generation = 0;
					aws_iam_fresh_token_retry_attempted = false;
				}
#endif // PROXYSQL40
				myds->myds_type=MYDS_BACKEND;
				// The thread loop flags the stream when the socket of a refused address reports
				// POLLERR/POLLHUP. The connection is now up on another one: a stale flag would
				// stop a fast_forward session from writing to it (as in PgSQL_Session).
				myds->net_failure=false;
				myds->DSS=STATE_MARIADB_GENERIC;
				status=WAITING_CLIENT_DATA;
				st=previous_status.top();
				previous_status.pop();
				myds->wait_until=0;

				if (handle_session_track_capabilities() == false) {
					previous_status.push(st);
					pause_until = thread->curtime + mysql_thread___connect_retries_delay * 1000;
					set_status(CONNECTING_SERVER);
					return false;
				}

				// NOTE: Even if a connection has correctly been created, since the CLIENT_DEPRECATE_EOF
				// capability isn't always enforced to match for backend conns (no direct propagation), a
				// mismatch can take place after the creation. Right now this is only true for
				// 'CLIENT_DEPRECATE_EOF' since the other capabilities are propagated from client.
				if (!client_myds->myconn->match_ff_req_options(mybe->server_myds->myconn)) {
					if (myds->connect_retries_on_failure > 0) {
						proxy_info(
							"Failed to obtain suitable connection for fast-forward; server lacks the required capabilities"
								"   hostgroup=%d client_flags=%u server_capabilities=%lu\n",
							current_hostgroup,
							client_myds->myconn->options.client_flag,
							mybe->server_myds->myconn->mysql->server_capabilities
						);

						const MySrvC* parent { myconn->parent };
						MyHGM->p_update_mysql_error_counter(
							p_mysql_error_type::proxysql, parent->myhgc->hid, parent->address, parent->port,
							ER_PROXYSQL_FAST_FORWARD_CONN_CREATE
						);
						myds->connect_retries_on_failure--;
						myds->destroy_MySQL_Connection_From_Pool(false);

						// We are still in 'FAST_FORWARD' and we require a new connection, since we are
						// moving to 'CONNECTING_SERVER' the previous status shouldn't be consumed.
						previous_status.push(st);

						// NOTE-connect_retries_delay: In case of failure to connect, if
						// 'mysql_thread___connect_retries_delay' is set, we impose a delay in the session
						// processing via 'pause_until'. Complementary NOTE above.
						if (mysql_thread___connect_retries_delay) {
							pause_until = thread->curtime + mysql_thread___connect_retries_delay*1000;
							set_status(CONNECTING_SERVER);

							return false;
						}

						NEXT_IMMEDIATE_NEW(CONNECTING_SERVER);
					} else {
						char buf[256] = { 0 };
						cstr_format(buf,
							"Fast-forward connection attempt failed; server lacks the required capabilities"
								"   hostgroup=%d client_flags=%u server_capabilities=%lu\n",
							current_hostgroup,
							client_myds->myconn->options.client_flag,
							mybe->server_myds->myconn->mysql->server_capabilities
						);

						client_myds->myprot.generate_pkt_ERR(true, NULL, NULL, 1, 1815, (char *)"HY000", buf, true);

						while (previous_status.size()) {
							st=previous_status.top();
							previous_status.pop();
						}

						myds->destroy_MySQL_Connection_From_Pool(true);
						myds->max_connect_time=0;

						NEXT_IMMEDIATE_NEW(WAITING_CLIENT_DATA);
					}
				}

				if (session_fast_forward==true) {
					// we have a successful connection and session_fast_forward enabled
					// set DSS=STATE_SLEEP or it will believe it have to use MARIADB client library
					myds->DSS=STATE_SLEEP;
					myds->myconn->send_quit = false;
					myds->myconn->reusable = false;
					// In a 'fast_forward' session after we disable compression for the fronted connection
					// after we have adquired a backend connection, this is, the 'FAST_FORWARD' session status
					// is reached, and the 1-1 connection relationship is established. We can safely do this
					// due two main reasons:
					//   1. The client and backend have to agree on compression, i.e. if the client connected without
					//   compression using fast-forward to a backend connections expected to have compression, it results
					//   in a fallback to a connection without compression, as it's expected by protocol. In this case we do
					//   not require to compress the data received from the backend.
					//   2. The client and backend have agreed in using compression, in this case, the data received from
					//   the backend is already compressed, so we are only required to forward the data to the client.
					// In both cases, we do not require to perform any specials actions for the received data,
					// so we completely disable the compression flag for the client connection.
					client_myds->myconn->set_status(false, STATUS_MYSQL_CONNECTION_COMPRESSION);
				}
				NEXT_IMMEDIATE_NEW(st);
				break;
			case -1:
			case -2:
			{
				current_query_user_variable_safe = false;
				current_query_user_variable_unsafe_fallback = false;
				current_query_user_variable_context_change = false;
				// The connection already counted the error (its failure/timeout state, or the offline abort).
#ifdef PROXYSQL40
				const unsigned int connect_errno = mysql_errno(myconn->mysql);
				if (myconn->backend_auth_type() == MySQLBackendAuthType::AWS_IAM) {
					record_aws_iam_backend_connection(false);
					const AwsIamTokenKey failed_key = aws_iam_connect_token_key;
					const uint64_t failed_generation =
						aws_iam_connect_token_generation;
					const unsigned int failed_hostgroup = myconn->parent->myhgc->hid;
					AwsIamTokenSourceLease invalidation_source;
					if (connect_errno == ER_ACCESS_DENIED_ERROR &&
						!aws_iam_fresh_token_retry_attempted &&
						failed_generation != 0 &&
						!failed_key.endpoint.empty() && failed_key.port != 0 &&
						!failed_key.region.empty() &&
						!failed_key.database_user.empty()) {
						invalidation_source = acquire_global_aws_iam_token_source();
					}
					if (invalidation_source) {
						proxy_error(
							"AWS IAM backend connection failure user='%s' hostgroup=%u endpoint='%s'"
							" region='%s' category='backend_auth_rejected' code='' request_id=''\n",
							failed_key.database_user.c_str(), failed_hostgroup,
							failed_key.endpoint.c_str(), failed_key.region.c_str());
						invalidation_source->invalidate(
							failed_key, failed_generation);
						myds->connect_retries_on_failure = 0;
						myds->destroy_MySQL_Connection_From_Pool(false);
						aws_iam_connect_token_key = AwsIamTokenKey {};
						aws_iam_connect_token_generation = 0;
						aws_iam_fresh_token_retry_attempted = true;
						NEXT_IMMEDIATE_NEW(CONNECTING_SERVER);
					}
					if (connect_errno == ER_ACCESS_DENIED_ERROR &&
						aws_iam_fresh_token_retry_attempted) {
						proxy_error(
							"AWS IAM backend connection failure user='%s' hostgroup=%u endpoint='%s'"
							" region='%s' category='backend_auth_rejected' code='' request_id=''"
							" hint='verify_system_clock_for_sigv4_clock_skew'\n",
							failed_key.database_user.c_str(), failed_hostgroup,
							failed_key.endpoint.c_str(), failed_key.region.c_str());
					} else {
						proxy_error(
							"AWS IAM backend connection failure user='%s' hostgroup=%u endpoint='%s'"
							" region='%s' category='backend_connect' code='' request_id=''\n",
							failed_key.database_user.c_str(), failed_hostgroup,
							failed_key.endpoint.c_str(), failed_key.region.c_str());
					}
					static const char generic_error[] = "Unable to connect to backend";
					client_myds->setDSS_STATE_QUERY_SENT_NET();
					client_myds->myprot.generate_pkt_ERR(
						true, NULL, NULL, 1, 9002, (char *)"HY000", generic_error, true);
					RequestEnd(myds, 9002, generic_error);
					while (!previous_status.empty()) previous_status.pop();
					myds->destroy_MySQL_Connection_From_Pool(false);
					aws_iam_connect_token_key = AwsIamTokenKey {};
					aws_iam_connect_token_generation = 0;
					aws_iam_fresh_token_retry_attempted = false;
					myds->max_connect_time = 0;
					NEXT_IMMEDIATE_NEW(WAITING_CLIENT_DATA);
				}
#endif // PROXYSQL40
				/*
				 * Pass-through divert (spec §6.4).
				 *
				 * When CONNECTING_SERVER fails while servicing a pass-through
				 * auth (passthrough_connect_in_flight), the failure is a
				 * credential verdict (1045/1698/1130) or a transport failure.
				 * Neither may take CONNECTING_SERVER's default failure path:
				 *   - the default ERR forwards the backend's actual message
				 *     (mysql_error), leaking backend topology -- spec §6.4
				 *     mandates a generic "Access denied" with no leakage;
				 *   - the default path transitions to WAITING_CLIENT_DATA
				 *     without tearing down, leaving a rejected client's
				 *     session alive;
				 *   - retrying a credential verdict to another backend is
				 *     pointless (same bad password).
				 *
				 * So: classify the errno, record the rate-limit failure for
				 * credential-class errors only (transport failures must NOT
				 * lock out -- spec §6.2), bump the matching counter, hand the
				 * disposition back to the pass-through handler via the
				 * passthrough_connect_failed channel (which drives the generic
				 * ERR + teardown in ONE place), and resume it. This is the
				 * load-bearing no-leak / single-dispath point for backend
				 * verdicts during pass-through.
				 */
				if (passthrough_connect_in_flight
					&& GloMyPTAuthCache != NULL
					&& client_myds && client_myds->myconn
					&& client_myds->myconn->userinfo
					&& client_myds->myconn->userinfo->username) {
					const unsigned int pt_errno = mysql_errno(myconn->mysql);
					const std::string pt_user(
						(const char*)client_myds->myconn->userinfo->username);
					const std::string pt_ip(
						(client_myds->addr.addr) ? client_myds->addr.addr : "");
					const bool credential_failure =
						(pt_errno == ER_ACCESS_DENIED_ERROR             /* 1045 */
						 || pt_errno == ER_ACCESS_DENIED_NO_PASSWORD_ERROR /* 1698 */
						 || pt_errno == ER_HOST_NOT_PRIVILEGED);          /* 1130 */
					if (credential_failure) {
						GloMyPTAuthCache->record_failure(pt_user, pt_ip,
							mysql_thread___passthrough_auth_failure_map_cap,
							{ mysql_thread___passthrough_auth_max_failures_per_user,
							  mysql_thread___passthrough_auth_max_failures_per_ip,
							  static_cast<uint32_t>(mysql_thread___passthrough_auth_failure_window_s) });
						GloMyPTAuthCache->bump_probes_failed_credentials();
						passthrough_connect_fail_reason =
							"backend rejected probe (credentials)";
					} else {
						GloMyPTAuthCache->bump_probes_failed_transport();
						passthrough_connect_fail_reason =
							"backend probe transport failure";
					}
					/*
					 * Destroy the failed backend connection. Pass-through
					 * acquired it as a fresh connection (ff=true); on failure
					 * it is not reusable, so drop it without COM_QUIT (the
					 * credential was borrowed and may be invalid).
					 */
					myds->destroy_MySQL_Connection_From_Pool(false);
					/*
					 * Hand the disposition to the pass-through handler. Pop
					 * the resume target we pushed in Phase A (it is the
					 * top of previous_status) and transition back so Phase B
					 * drives the generic ERR + teardown.
					 */
					passthrough_connect_failed = true;
					// Resume the pass-through handler so Phase B drives the
					// generic ERR + teardown. Phase A pushed
					// AUTHENTICATING_BACKEND_FOR_CLIENT as the resume target;
					// pop and re-enter it. If the stack is unexpectedly empty
					// (defensive: should not happen), fall back to clearing the
					// in-flight markers and going to WAITING_CLIENT_DATA so we
					// never loop back into CONNECTING_SERVER under pass-through.
					if (previous_status.size()) {
						enum session_status pt_st = previous_status.top();
						previous_status.pop();
						NEXT_IMMEDIATE_NEW(pt_st);
					}
					passthrough_connect_in_flight = false;
					passthrough_connect_failed = false;
					GloMyPTAuthCache->release_inflight();
					NEXT_IMMEDIATE_NEW(WAITING_CLIENT_DATA);
				}
				int myerr=mysql_errno(myconn->mysql);
				/*
				 * Pass-through cache invalidation (spec §8.4).
				 *
				 * This must be tied to the backend 1045 verdict itself, not to
				 * whether CONNECTING_SERVER has retry budget left. With
				 * retries disabled or exhausted, stale pass-through cache
				 * entries still need to be evicted so the next client connect
				 * re-probes instead of continuing to fast-auth against the old
				 * cleartext.
				 */
				if (myerr == ER_ACCESS_DENIED_ERROR
					&& GloMyPTAuthCache != NULL
					&& mysql_thread___passthrough_auth_enabled
					&& passthrough_credential
					&& client_myds && client_myds->myconn
					&& client_myds->myconn->userinfo
					&& client_myds->myconn->userinfo->username) {
					const bool was_present = GloMyPTAuthCache->evict(std::string(
						(const char*)client_myds->myconn->userinfo->username));
					if (was_present) {
						GloMyPTAuthCache->bump_cache_invalidations();
					}
				}
				if (myds->connect_retries_on_failure >0 ) {
					myds->connect_retries_on_failure--;
					switch (myerr) {
						case 1226: // ER_USER_LIMIT_REACHED , User '%s' has exceeded the '%s' resource (current value: %ld)
							goto __exit_handler_again___status_CONNECTING_SERVER_with_err;
							break;
						default:
							break;
					}
					if (mirror) {
						PROXY_TRACE();
					}
					myds->destroy_MySQL_Connection_From_Pool(false);
					// NOTE-connect_retries_delay: In case of failure to connect, if
					// 'mysql_thread___connect_retries_delay' is set, we impose a delay in the session
					// processing via 'pause_until'. Complementary NOTE above.
					if (mysql_thread___connect_retries_delay) {
						pause_until=thread->curtime+mysql_thread___connect_retries_delay*1000;
						set_status(CONNECTING_SERVER);
						return false;
					}
					NEXT_IMMEDIATE_NEW(CONNECTING_SERVER);
				} else {
__exit_handler_again___status_CONNECTING_SERVER_with_err:
					int myerr=mysql_errno(myconn->mysql);
					string errmsg = "";
					if (myerr) {
						char sqlstate[10];
						errmsg = string(mysql_error(myconn->mysql));
						snprintf(sqlstate, sizeof(sqlstate), "%s", mysql_sqlstate(myconn->mysql));
						// Connector/C 3.4 rejects client error codes in server ERR packets.
						// Report exhausted backend connection attempts as a ProxySQL error,
						// keeping the original diagnostic and genuine server errors intact.
						const int frontend_error = (IS_MYSQL_ERROR(myerr) || IS_MARIADB_ERROR(myerr))
							? 9002 : myerr;
						client_myds->myprot.generate_pkt_ERR(true,NULL,NULL,1,frontend_error,sqlstate, errmsg.c_str(), true);
					} else {
						errmsg = "Max connect failure while reaching hostgroup " + to_string(current_hostgroup);
						client_myds->myprot.generate_pkt_ERR(true,NULL,NULL,1,9002,(char *)"HY000", errmsg.c_str(), true);
						if (thread) {
							thread->status_variables.stvar[st_var_max_connect_timeout_err]++;
						}
					}
					if (session_fast_forward == SESSION_FORWARD_TYPE_NONE) {
						// see bug #979
						MyHGM->add_mysql_errors(current_hostgroup, (char *)"", 0, client_myds->myconn->userinfo->username, (client_myds->addr.addr ? client_myds->addr.addr : (char *)"unknown" ), client_myds->myconn->userinfo->schemaname, 9002, (char *)errmsg.c_str());
						RequestEnd(myds, 9002, errmsg.c_str());
					}
					while (previous_status.size()) {
						st=previous_status.top();
						previous_status.pop();
					}
					if (mirror) {
						PROXY_TRACE();
					}
					myds->destroy_MySQL_Connection_From_Pool( myerr ? true : false );
					myds->max_connect_time=0;
					NEXT_IMMEDIATE_NEW(WAITING_CLIENT_DATA);
				}
				break;
			}
			case 1: // continue on next loop
			default:
				break;
		}
	}
	return false;
}
bool MySQL_Session::handler_again___status_CHANGING_USER_SERVER(int *_rc) {
	assert(mybe->server_myds->myconn);
	MySQL_Data_Stream *myds=mybe->server_myds;
	MySQL_Connection *myconn=myds->myconn;
	myds->DSS=STATE_MARIADB_QUERY;
	enum session_status st=status;
	if (myds->mypolls==NULL) {
		thread->mypolls.add(POLLIN|POLLOUT, mybe->server_myds->fd, mybe->server_myds, thread->curtime);
	}
#ifdef PROXYSQL40
	const MySQLBackendAuthPolicy& requested_policy =
		resolved_backend_auth_policy_for_session(*this);
	const MySQLBackendAuthType requested_type = requested_policy.type;
	if (requested_type == MySQLBackendAuthType::INVALID) {
		fail_invalid_backend_auth_policy(
			myds, requested_policy.database_user.c_str(),
			requested_policy.failure_code.c_str());
		NEXT_IMMEDIATE_NEW(WAITING_CLIENT_DATA);
	}
	if (myconn->backend_auth_type() == MySQLBackendAuthType::AWS_IAM ||
		requested_type == MySQLBackendAuthType::AWS_IAM) {
		myds->destroy_MySQL_Connection_From_Pool(false);
		myds->fd = 0;
		myds->DSS = STATE_NOT_INITIALIZED;
		NEXT_IMMEDIATE_NEW(CONNECTING_SERVER);
	}
#endif // PROXYSQL40
	// we recreate local_stmts : see issue #752
	delete myconn->local_stmts;
	myconn->local_stmts=new MySQL_STMTs_local_v14(false); // false by default, it is a backend
	if (mysql_thread___connect_timeout_server_max) {
		if (mybe->server_myds->max_connect_time==0) {
			mybe->server_myds->max_connect_time=thread->curtime+mysql_thread___connect_timeout_server_max*1000;
		}
	}
	int rc=myconn->async_change_user(myds->revents);
	if (rc==0) {
		__sync_fetch_and_add(&MyHGM->status.backend_change_user, 1);
		myds->myconn->userinfo->set(client_myds->myconn->userinfo);
		myds->myconn->reset();
		myds->DSS = STATE_MARIADB_GENERIC;
		st = previous_status.top();
		previous_status.pop();
		NEXT_IMMEDIATE_NEW(st);
	} else {
		if (rc==-1) {
			// the command failed
			int myerr=mysql_errno(myconn->mysql);
			MyHGM->p_update_mysql_error_counter(
				p_mysql_error_type::mysql,
				myconn->parent->myhgc->hid,
				myconn->parent->address,
				myconn->parent->port,
				( myerr ? myerr : ER_PROXYSQL_OFFLINE_SRV )
			);
			if (myerr >= 2000 || myerr == 0) {
				bool retry_conn=false;
				// client error, serious
				detected_broken_connection(__FILE__ , __LINE__ , __func__ , "during CHANGE_USER", myconn, myerr, mysql_error(myconn->mysql));
				if ((myds->myconn->reusable==true) && myds->myconn->IsActiveTransaction()==false && myds->myconn->MultiplexDisabled()==false) {
					retry_conn=true;
				}
				myds->destroy_MySQL_Connection_From_Pool(false);
				myds->fd=0;
				if (retry_conn) {
					myds->DSS=STATE_NOT_INITIALIZED;
					NEXT_IMMEDIATE_NEW(CONNECTING_SERVER);
				}
				*_rc=-1;
				return false;
			} else {
				proxy_warning("Error during change user: %d, %s\n", myerr, mysql_error(myconn->mysql));
					// we won't go back to PROCESSING_QUERY
				st=previous_status.top();
				previous_status.pop();
				char sqlstate[10];
				snprintf(sqlstate, sizeof(sqlstate), "%s", mysql_sqlstate(myconn->mysql));
				client_myds->myprot.generate_pkt_ERR(true,NULL,NULL,1,mysql_errno(myconn->mysql),sqlstate,mysql_error(myconn->mysql));
				myds->destroy_MySQL_Connection_From_Pool(true);
				myds->fd=0;
				RequestEnd(myds); //fix bug #682
			}
		} else {
			if (rc==-2) {
				bool retry_conn=false;
				proxy_error("Change user timeout during COM_CHANGE_USER on %s , %d\n", myconn->parent->address, myconn->parent->port);
				MyHGM->p_update_mysql_error_counter(p_mysql_error_type::mysql, myconn->parent->myhgc->hid, myconn->parent->address, myconn->parent->port, ER_PROXYSQL_CHANGE_USER_TIMEOUT);
				if ((myds->myconn->reusable==true) && myds->myconn->IsActiveTransaction()==false && myds->myconn->MultiplexDisabled()==false) {
					retry_conn=true;
				}
				myds->destroy_MySQL_Connection_From_Pool(false);
				myds->fd=0;
				if (retry_conn) {
					myds->DSS=STATE_NOT_INITIALIZED;
					NEXT_IMMEDIATE_NEW(CONNECTING_SERVER);
				}
				*_rc=-1;
				return false;
			} else {
				// rc==1 , nothing to do for now
			}
		}
	}
	return false;
}

bool MySQL_Session::handler_again___status_CHANGING_AUTOCOMMIT(int *_rc) {
	//fprintf(stderr,"CHANGING_AUTOCOMMIT\n");
	assert(mybe->server_myds->myconn);
	MySQL_Data_Stream *myds=mybe->server_myds;
	MySQL_Connection *myconn=myds->myconn;
	myds->DSS=STATE_MARIADB_QUERY;
	enum session_status st=status;
	if (myds->mypolls==NULL) {
		thread->mypolls.add(POLLIN|POLLOUT, mybe->server_myds->fd, mybe->server_myds, thread->curtime);
	}
	bool ac = autocommit;
	if (autocommit == false && !committing_tracked_set) { // also IsAutoCommit==false
		if (!enforce_autocommit_on_reads(locked_on_hostgroup)) {
			if (mybe->server_myds->myconn->IsAutoCommit() == false) {
				if (mybe->server_myds->myconn->IsActiveTransaction() == false) {
					if (CurrentQuery.can_run_with_backend_autocommit()==true) {
						// client wants autocommit=0
						// enforce_autocommit_on_reads=false
						// there is no transaction
						// this seems to be the first query, and a SELECT not FOR UPDATE
						// we will switch back to autcommit=1
						ac = true;
					}
				} else {
					st=previous_status.top();
					previous_status.pop();
					myds->DSS = STATE_MARIADB_GENERIC;
					NEXT_IMMEDIATE_NEW(st);
				}
			}
		}
	}
	// Preserve intermediate OFF->ON transitions even if this backend started
	// with autocommit enabled inside an explicit transaction.
	static char commit_sql[] = "SET autocommit=0,autocommit=1";
	int rc = committing_tracked_set
		? myconn->async_send_simple_command(myds->revents, commit_sql, sizeof(commit_sql) - 1, true)
		: myconn->async_set_autocommit(myds->revents, ac);
	if (rc==0) {
		st=previous_status.top();
		previous_status.pop();
		myds->DSS = STATE_MARIADB_GENERIC;
		if (committing_tracked_set) {
			assert(pending_tracked_set);
			mysql_variables.apply_set_plan(this, pending_tracked_set->session_variables);
			client_myds->myconn->user_variables = std::move(pending_tracked_set->user_variables);
			user_variable_tracking_latched = true;
			thread->status_variables.stvar[st_var_user_variable_assignments_tracked] +=
				pending_tracked_set->assignments;
			pending_tracked_set.reset();
			// Only the implicit commit reached this backend. All other desired
			// values, including a final autocommit=0, remain deferred.
			myconn->set_autocommit(true);
			myconn->options.last_set_autocommit = 1;
			myconn->set_status(false, STATUS_MYSQL_CONNECTION_HAS_SAVEPOINT);
			handler_rc0_RefreshActiveTransactions(myconn);
			gtid_hid = -1;
			handler_rc0_Process_GTID(myconn);
			uint16_t set_status = NumActiveTransactions() ? SERVER_STATUS_IN_TRANS : 0;
			if (autocommit) set_status |= SERVER_STATUS_AUTOCOMMIT;
			client_myds->myprot.generate_pkt_OK(true, NULL, NULL, 1, 0, 0, set_status, 0, NULL);
			RequestEnd(myds);
			finishQuery(myds, myconn, false);
			return false;
		}
		NEXT_IMMEDIATE_NEW(st);
	} else {
		if (rc==-1) {
			// Failed transaction effects must not publish the staged SET.
			pending_tracked_set.reset();
			// the command failed
			int myerr=mysql_errno(myconn->mysql);
			MyHGM->p_update_mysql_error_counter(
				p_mysql_error_type::mysql,
				myconn->parent->myhgc->hid,
				myconn->parent->address,
				myconn->parent->port,
				( myerr ? myerr : ER_PROXYSQL_OFFLINE_SRV )
			);
			if (myerr >= 2000 || myerr == 0) {
				bool retry_conn=false;
				// client error, serious
				detected_broken_connection(__FILE__ , __LINE__ , __func__ , "during SET AUTOCOMMIT", myconn, myerr, mysql_error(myconn->mysql));
				if (!committing_tracked_set && (myds->myconn->reusable==true) && myds->myconn->IsActiveTransaction()==false && myds->myconn->MultiplexDisabled()==false) {
					retry_conn=true;
				}
				myds->destroy_MySQL_Connection_From_Pool(false);
				myds->fd=0;
				if (retry_conn) {
					myds->DSS=STATE_NOT_INITIALIZED;
					NEXT_IMMEDIATE_NEW(CONNECTING_SERVER);
				}
				*_rc=-1;
				return false;
			} else {
				proxy_warning("Error during SET AUTOCOMMIT: %d, %s\n", myerr, mysql_error(myconn->mysql));
					// we won't go back to PROCESSING_QUERY
				st=previous_status.top();
				previous_status.pop();
				char sqlstate[10];
				snprintf(sqlstate, sizeof(sqlstate), "%s", mysql_sqlstate(myconn->mysql));
				client_myds->myprot.generate_pkt_ERR(true,NULL,NULL,1,mysql_errno(myconn->mysql),sqlstate,mysql_error(myconn->mysql));
					myds->destroy_MySQL_Connection_From_Pool(true);
					myds->fd=0;
				if (committing_tracked_set) {
					if (transaction_persistent_hostgroup == current_hostgroup) {
						transaction_persistent_hostgroup = -1;
					}
					active_transactions = NumActiveTransactions();
					if (active_transactions == 0) transaction_started_at = 0;
				}
				RequestEnd(myds);
				status=WAITING_CLIENT_DATA;
				client_myds->DSS=STATE_SLEEP;
			}
		} else {
			// rc==1 , nothing to do for now
		}
	}
	return false;
}

// this function was inline inside MySQL_Session::get_pkts_from_client
// where:
// status = WAITING_CLIENT_DATA
// client_myds->DSS = STATE_SLEEP
// enum_mysql_command = _MYSQL_COM_STMT_PREPARE
//
// all break were replaced with a return
void MySQL_Session::handler___status_WAITING_CLIENT_DATA___STATE_SLEEP___MYSQL_COM_STMT_PREPARE(PtrSize_t& pkt) {
	if (session_type != PROXYSQL_SESSION_MYSQL) { // only MySQL module supports prepared statement!!
		l_free(pkt.size,pkt.ptr);
		client_myds->setDSS_STATE_QUERY_SENT_NET();
		client_myds->myprot.generate_pkt_ERR(true,NULL,NULL,1,1045,(char *)"28000",(char *)"Command not supported");
		client_myds->DSS=STATE_SLEEP;
		status=WAITING_CLIENT_DATA;
		return;
	} else {
		if (mysql_thread___enable_load_data_local_infile == false && pkt.size > 5
			&& is_load_data_local_infile((char *)pkt.ptr+5, pkt.size-5)) {
			l_free(pkt.size,pkt.ptr);
			client_myds->setDSS_STATE_QUERY_SENT_NET();
			client_myds->myprot.generate_pkt_ERR(true,NULL,NULL,1,1047,(char *)"08S01",(char *)"Unsupported 'LOAD DATA LOCAL INFILE' command");
			client_myds->DSS=STATE_SLEEP;
			status=WAITING_CLIENT_DATA;
			return;
		}
		thread->status_variables.stvar[st_var_frontend_stmt_prepare]++;
		thread->status_variables.stvar[st_var_queries]++;
		// if we reach here, we are not on MySQL module
		bool rc_break=false;
		bool lock_hostgroup = false;

		// Note: CurrentQuery sees the query as sent by the client.
		// shortly after, the packets it used to contain the query will be deallocated
		// Note2 : we call the next function as if it was _MYSQL_COM_QUERY
		// because the offset will be identical
		CurrentQuery.begin((unsigned char *)pkt.ptr,pkt.size,true);

		timespec begint;
		timespec endt;
		if (thread->variables.stats_time_query_processor) {
			clock_gettime(CLOCK_THREAD_CPUTIME_ID,&begint);
		}
		qpo= GloMyQPro->process_query(this,pkt.ptr,pkt.size,&CurrentQuery);
		if (thread->variables.stats_time_query_processor) {
			clock_gettime(CLOCK_THREAD_CPUTIME_ID,&endt);
			thread->status_variables.stvar[st_var_query_processor_time] = thread->status_variables.stvar[st_var_query_processor_time] +
				(endt.tv_sec*1000000000+endt.tv_nsec) -
				(begint.tv_sec*1000000000+begint.tv_nsec);
		}
		assert(qpo);	// GloMyQPro->process_mysql_query() should always return a qpo
		// TODO(plugin-query-hook): inject pre-execution hook dispatch
		// here, after CurrentQuery is populated and before the query
		// is committed for backend execution. The chassis ABI surface
		// (proxysql_has_configured_plugin_query_hook +
		// proxysql_dispatch_configured_plugin_query_hook in
		// include/ProxySQL_PluginManager.h) is in place; this is the
		// missing data-plane integration. See ProxySQL_Plugin.h's
		// "STATUS (chassis ABI 2 — initial baseline)" comment for
		// the full scope. Same injection pattern needed at line ~5398
		// (this same source file) and the PgSQL COM_QUERY entry.
		// setting 'prepared' to prevent fetching results from the cache if the digest matches
		rc_break=handler___status_WAITING_CLIENT_DATA___STATE_SLEEP___MYSQL_COM_QUERY_qpo(&pkt, &lock_hostgroup, ps_type_prepare_stmt);
		if (rc_break==true) {
			return;
		}
		if (mysql_thread___set_query_lock_on_hostgroup == 1) { // algorithm introduced in 2.0.6
			if (locked_on_hostgroup < 0) {
				if (lock_hostgroup) {
					// we are locking on hostgroup now
					locked_on_hostgroup = current_hostgroup;
				}
			}
			if (locked_on_hostgroup >= 0) {
				if (current_hostgroup != locked_on_hostgroup) {
					client_myds->DSS=STATE_QUERY_SENT_NET;
					int l = CurrentQuery.QueryLength;
					char *end = (char *)"";
					if (l>256) {
						l=253;
						end = (char *)"...";
					}
					string nqn = string((char *)CurrentQuery.QueryPointer,l);
					char *err_msg = (char *)"Session trying to reach HG %d while locked on HG %d . Rejecting query: %s";
					char *buf = (char *)malloc(strlen(err_msg)+strlen(nqn.c_str())+strlen(end)+64);
					snprintf(buf, strlen(err_msg)+strlen(nqn.c_str())+strlen(end)+64, err_msg, current_hostgroup, locked_on_hostgroup, nqn.c_str());
					client_myds->myprot.generate_pkt_ERR(true,NULL,NULL,client_myds->pkt_sid+1,9005,(char *)"HY000",buf, true);
					thread->status_variables.stvar[st_var_hostgroup_locked_queries]++;
					RequestEnd(NULL, 9005, buf);
					free(buf);
					l_free(pkt.size,pkt.ptr);
					return;
				}
			}
		}
		mybe=find_or_create_backend(current_hostgroup);
		if (client_myds->myconn->local_stmts==NULL) {
			client_myds->myconn->local_stmts=new MySQL_STMTs_local_v14(true);
		}
		uint64_t hash=client_myds->myconn->local_stmts->compute_hash(
			(char *)client_myds->myconn->userinfo->username,
			(char *)client_myds->myconn->userinfo->schemaname,
			(char *)CurrentQuery.QueryPointer,
			CurrentQuery.QueryLength
		);
		MySQL_STMT_Global_info *stmt_info=NULL;
		// we first lock GloStmt
		GloMyStmt->wrlock();
		stmt_info=GloMyStmt->find_prepared_statement_by_hash(hash);
		if (stmt_info) {
			// the prepared statement exists in GloMyStmt
			// for this reason, we do not need to prepare it again, and we can already reply to the client
			// we will now generate a unique stmt and send it to the client
			uint32_t new_stmt_id=client_myds->myconn->local_stmts->generate_new_client_stmt_id(stmt_info->statement_id);
			CurrentQuery.stmt_client_id=new_stmt_id;

			// When first_comment_parsing is set to 1 (before query rules) or 3 (before_and_after query rules),
			// query rules may strip the min_gtid annotation during STMT_PREPARE. Persist it per client
			// statement ID so that STMT_EXECUTE can restore the original routing constraint.
			// For more context, refer to https://github.com/sysown/proxysql/issues/5384
			int first_comment_parsing = mysql_thread___query_processor_first_comment_parsing;
			if (first_comment_parsing == 1 || first_comment_parsing == 3) {
				client_myds->myconn->local_stmts->set_client_min_gtid(new_stmt_id, qpo->min_gtid);
			}

			client_myds->setDSS_STATE_QUERY_SENT_NET();
			client_myds->myprot.generate_STMT_PREPARE_RESPONSE(client_myds->pkt_sid+1,stmt_info,new_stmt_id);
			LogQuery(NULL);
			l_free(pkt.size,pkt.ptr);
			client_myds->DSS=STATE_SLEEP;
			status=WAITING_CLIENT_DATA;
			CurrentQuery.set_end_time(thread->curtime);
			CurrentQuery.end();
		} else {
			mybe=find_or_create_backend(current_hostgroup);
			status=PROCESSING_STMT_PREPARE;
			mybe->server_myds->connect_retries_on_failure=mysql_thread___connect_retries_on_failure;
			mybe->server_myds->wait_until=0;
			pause_until=0;
			mybe->server_myds->killed_at=0;
			mybe->server_myds->kill_type=0;
			mybe->server_myds->mysql_real_query.init(&pkt); // fix memory leak for PREPARE in prepared statements #796
			mybe->server_myds->statuses.questions++;
			client_myds->setDSS_STATE_QUERY_SENT_NET();
		}
		GloMyStmt->unlock();
		return; // make sure to not return before unlocking GloMyStmt
	}
}

// this function was inline inside MySQL_Session::get_pkts_from_client
// where:
// status = WAITING_CLIENT_DATA
// client_myds->DSS = STATE_SLEEP
// enum_mysql_command = _MYSQL_COM_STMT_EXECUTE
//
// all break were replaced with a return
#ifdef PROXYSQL31
/**
 * @brief Updates the MySQL header of a command packet that was shrunk in place.
 * A command reassembled from several protocol packets keeps the 0xFFFFFF it started with.
 */
static void mysql_pkt_update_payload_length(PtrSize_t& pkt) {
	const size_t payload = pkt.size - sizeof(mysql_hdr);
	if (payload < 0xFFFFFF) {
		mysql_hdr hdr;
		memcpy(&hdr, pkt.ptr, sizeof(mysql_hdr));
		hdr.pkt_length = payload;
		memcpy(pkt.ptr, &hdr, sizeof(mysql_hdr));
	}
}
#endif // PROXYSQL31

static bool is_exact_last_insert_id_read(const char* query, size_t length) {
	return query && (
		(length == SELECT_LAST_INSERT_ID_LEN && strncasecmp(query, SELECT_LAST_INSERT_ID, length) == 0) ||
		(length == SELECT_VARIABLE_IDENTITY_LEN && strncasecmp(query, SELECT_VARIABLE_IDENTITY, length) == 0));
}

// Serve the exact forms that can use the frontend's tracked insert ID.
bool MySQL_Session::try_execute_local_last_insert_id(PtrSize_t& pkt, uint32_t client_stmt_id) {
	auto* stmt = CurrentQuery.stmt_info;
	if (!is_exact_last_insert_id_read(stmt->query, stmt->query_length)) return false;

	// This value is specific to the session, even when execution goes to MySQL.
	qpo->cache_ttl = 0;
	const auto* execute = static_cast<const unsigned char*>(pkt.ptr);
	// A parameterless COM_STMT_EXECUTE is 14 bytes with no cursor and one iteration.
	if (pkt.size != 14 || execute[9] != 0 || execute[10] != 1 ||
		execute[11] != 0 || execute[12] != 0 || execute[13] != 0) {
		return false;
	}
	// Keep the backend chosen by the normal routing path whenever it is needed.
	if (!mysql_thread___multiplexing || !autocommit || locked_on_hostgroup >= 0 ||
		transaction_persistent_hostgroup >= 0 || NumActiveTransactions() != 0 ||
		qpo->create_new_conn || qpo->multiplex == 0 || qpo->min_gtid ||
		qpo->gtid_from_hostgroup >= 0 || qpo->max_lag_ms >= 0) {
		return false;
	}
	const auto* backend = find_backend(current_hostgroup);
	if (backend && backend->server_myds && backend->server_myds->myconn) {
		auto* conn = backend->server_myds->myconn;
		// In particular, keep the backend's native value during the auto-increment delay.
		if (!conn->reusable || conn->MultiplexDisabled()) return false;
	}

	// Use the original prepare metadata for the binary result.
	pthread_rwlock_rdlock(&stmt->rwlock_);
	const MYSQL_FIELD* field = stmt->num_columns == 1 && stmt->fields ? stmt->fields[0] : nullptr;
	if (stmt->num_params != 0 || !field || field->type != MYSQL_TYPE_LONGLONG) {
		pthread_rwlock_unlock(&stmt->rwlock_);
		return false;
	}
	auto* ds = client_myds;
	auto& protocol = ds->myprot;
	const bool deprecate_eof = ds->myconn->options.client_flag & CLIENT_DEPRECATE_EOF;
	constexpr uint16_t server_status = SERVER_STATUS_AUTOCOMMIT;
	uint8_t sid = 1;
	ds->DSS = STATE_QUERY_SENT_DS;
	protocol.generate_pkt_column_count(true, nullptr, nullptr, sid++, 1);
	protocol.generate_pkt_field(true, nullptr, nullptr, sid++, field->db, field->table,
		field->org_table, field->name, field->org_name, field->charsetnr, field->length,
		field->type, field->flags, field->decimals, false, 0, nullptr);
	pthread_rwlock_unlock(&stmt->rwlock_);
	ds->DSS = STATE_COLUMN_DEFINITION;
	if (!deprecate_eof) protocol.generate_pkt_EOF(true, nullptr, nullptr, sid++, 0, server_status);

	// Binary row: a zero header, a zero NULL bitmap, and a little-endian LONGLONG.
	constexpr unsigned int payload_size = 2 + sizeof(uint64_t);
	mysql_hdr row_header {};
	row_header.pkt_id = sid++;
	row_header.pkt_length = payload_size;
	constexpr unsigned int row_size = sizeof(mysql_hdr) + payload_size;
	auto* row = static_cast<unsigned char*>(l_alloc(row_size));
	memcpy(row, &row_header, sizeof(row_header));
	auto* payload = row + sizeof(mysql_hdr);
	payload[0] = payload[1] = 0;
	for (unsigned int i = 0; i < sizeof(uint64_t); ++i) {
		payload[2 + i] = static_cast<unsigned char>(last_insert_id >> (8 * i));
	}
	ds->PSarrayOUT->add(row, row_size);
	ds->DSS = STATE_ROW;
	if (deprecate_eof) {
		protocol.generate_pkt_OK(true, nullptr, nullptr, sid, 0, 0, server_status, 0, nullptr, true);
	} else {
		protocol.generate_pkt_EOF(true, nullptr, nullptr, sid, 0, server_status);
	}
	ds->DSS = STATE_SLEEP;
	status = PROCESSING_STMT_EXECUTE;
	CurrentQuery.rows_sent = 1;
	LogQuery(nullptr);
	RequestEnd(nullptr);
	SLDH->reset(client_stmt_id);
	l_free(pkt.size, pkt.ptr);
	return true;
}

void MySQL_Session::handler___status_WAITING_CLIENT_DATA___STATE_SLEEP___MYSQL_COM_STMT_EXECUTE(PtrSize_t& pkt) {
#ifdef PROXYSQL31
	CurrentQuery.stmt_cache_valid = false;
#endif
	CurrentQuery.stmt_meta = nullptr;
	// Query_Info::begin() is not called for COM_STMT_EXECUTE: clear the flag a
	// previous multi-result execute left set.
	CurrentQuery.multi_result = false;
	if (pkt.size < 14) {
		l_free(pkt.size, pkt.ptr);
		client_myds->setDSS_STATE_QUERY_SENT_NET();
		client_myds->myprot.generate_pkt_ERR(true, NULL, NULL, 1, 1210, (char *)"HY000", (char *)"Malformed COM_STMT_EXECUTE");
		client_myds->DSS = STATE_SLEEP;
		status = WAITING_CLIENT_DATA;
		return;
	}
	if (session_type != PROXYSQL_SESSION_MYSQL) { // only MySQL module supports prepared statement!!
		l_free(pkt.size,pkt.ptr);
		client_myds->setDSS_STATE_QUERY_SENT_NET();
		client_myds->myprot.generate_pkt_ERR(true,NULL,NULL,1,1045,(char *)"28000",(char *)"Command not supported");
		client_myds->DSS=STATE_SLEEP;
		status=WAITING_CLIENT_DATA;
		return;
	} else {
		// if we reach here, we are on MySQL module
		bool rc_break=false;
		bool lock_hostgroup = false;
		thread->status_variables.stvar[st_var_frontend_stmt_execute]++;
		thread->status_variables.stvar[st_var_queries]++;
		uint32_t client_stmt_id=0;
		uint64_t stmt_global_id=0;
		memcpy(&client_stmt_id,(char *)pkt.ptr+5,sizeof(uint32_t));
		CurrentQuery.stmt_client_id=client_stmt_id;
		MySQL_STMTs_local_v14::client_stmt_t *client_stmt =
			client_myds->myconn->local_stmts->find_client_stmt(client_stmt_id);
		if (client_stmt) stmt_global_id = client_stmt->global_id;
		if (stmt_global_id == 0) {
			l_free(pkt.size,pkt.ptr);
			client_myds->setDSS_STATE_QUERY_SENT_NET();
			string err_msg = "Unknown prepared statement handler (" + to_string(client_stmt_id) + ") given to mysql_stmt_precheck";
			client_myds->myprot.generate_pkt_ERR(true,NULL,NULL,1,1243,(char *)"HY000", err_msg.c_str());
			client_myds->DSS=STATE_SLEEP;
			status=WAITING_CLIENT_DATA;
			return;
		}
		CurrentQuery.stmt_global_id=stmt_global_id;
		// now we get the statement information
		MySQL_STMT_Global_info *stmt_info=NULL;
		stmt_info=GloMyStmt->find_prepared_statement_by_stmt_id(stmt_global_id);
		if (stmt_info==NULL) {
			// we couldn't find it
			l_free(pkt.size,pkt.ptr);
			client_myds->setDSS_STATE_QUERY_SENT_NET();
			string err_msg = "Unknown prepared statement handler (" + to_string(client_stmt_id) + ") given to mysql_stmt_precheck";
			client_myds->myprot.generate_pkt_ERR(true,NULL,NULL,1,1243,(char *)"HY000", err_msg.c_str());
			client_myds->DSS=STATE_SLEEP;
			status=WAITING_CLIENT_DATA;
			return;
		}
		CurrentQuery.stmt_info=stmt_info;
		CurrentQuery.start_time=thread->curtime;
		CurrentQuery.logged=false; // COM_STMT_EXECUTE does not call Query_Info::begin()

		timespec begint;
		timespec endt;
		if (thread->variables.stats_time_query_processor) {
			clock_gettime(CLOCK_THREAD_CPUTIME_ID,&begint);
		}
		qpo= GloMyQPro->process_query(this,NULL,0,&CurrentQuery);
		if (qpo->max_lag_ms >= 0) {
			thread->status_variables.stvar[st_var_queries_with_max_lag_ms]++;
		}
		if (thread->variables.stats_time_query_processor) {
			clock_gettime(CLOCK_THREAD_CPUTIME_ID,&endt);
			thread->status_variables.stvar[st_var_query_processor_time] = thread->status_variables.stvar[st_var_query_processor_time] +
				(endt.tv_sec*1000000000+endt.tv_nsec) -
				(begint.tv_sec*1000000000+begint.tv_nsec);
		}
		assert(qpo);	// GloMyQPro->process_mysql_query() should always return a qpo
		auto reject_execute = [&](const char *message, unsigned int code = 1210) {
			client_myds->setDSS_STATE_QUERY_SENT_NET();
			client_myds->myprot.generate_pkt_ERR(true, NULL, NULL, 1, code, (char *)"HY000", message, true);
			status = PROCESSING_STMT_EXECUTE;
			LogQuery(NULL, code, message);
			RequestEnd(NULL, code, message);
			// No decoded metadata owns this packet yet. Keep it alive through
			// logging, and consume LongData even for a rejected execution.
			SLDH->reset(client_stmt_id);
			l_free(pkt.size, pkt.ptr);
		};
#ifdef PROXYSQL31
		// A client that negotiated CLIENT_QUERY_ATTRIBUTES sends a parameter count, and a name
		// after each parameter type (#6762). The packet is rewritten in place to the layout used
		// without the capability, so everything below is unchanged. Query attributes on a
		// prepared statement (more parameters than the statement has) are not supported: they
		// are refused rather than dropped.
		if (client_myds->myconn->options.client_flag & CLIENT_QUERY_ATTRIBUTES) {
			size_t new_size = pkt.size;
			const mysql_stmt_execute_attrs_rc qa_rc = mysql_stmt_execute_to_legacy_layout(
				static_cast<unsigned char*>(pkt.ptr), &new_size, stmt_info->num_params);
			if (qa_rc == mysql_stmt_execute_attrs_rc::HAS_ATTRIBUTES) {
				reject_execute("ProxySQL Error: query attributes are not supported with prepared statements",
					ER_PROXYSQL_QUERY_ATTRIBUTES_STMT);
				return;
			} else if (qa_rc == mysql_stmt_execute_attrs_rc::MALFORMED) {
				reject_execute("Malformed COM_STMT_EXECUTE");
				return;
			}
			pkt.size = new_size;
			mysql_pkt_update_payload_length(pkt);
		}
#endif // PROXYSQL31
		const unsigned char *execute_bytes = (const unsigned char *)pkt.ptr;
		const unsigned char *effective_types = nullptr;
		// Types for a first execution sent without types whose parameters are all NULL (#6779).
		// Used for this execution only: they are not stored as the statement's types.
		std::vector<unsigned char> null_types;
		// Only locate the raw type block. NULL bits, lengths and parameter values
		// are opaque to cache key construction. Retain types even on noncached
		// executions, including LongData, for a later new_params_bound_flag=0.
		bool valid_types = true;
		if (stmt_info->num_params) {
			size_t flag_offset = 14 + (stmt_info->num_params + 7) / 8;
			size_t types_size = size_t(stmt_info->num_params) * 2;
			auto &types = client_stmt->param_types;
			if (pkt.size <= flag_offset || execute_bytes[flag_offset] > 1) {
				valid_types = false;
			} else if (execute_bytes[flag_offset]) {
				if (pkt.size - flag_offset - 1 < types_size) {
					valid_types = false;
				} else {
					types.assign(execute_bytes + flag_offset + 1, execute_bytes + flag_offset + 1 + types_size);
				}
			} else if (types.size() != types_size
				&& !MySQL_Protocol::stmt_execute_all_null_types(execute_bytes, pkt.size, stmt_info->num_params, null_types)) {
				// No types sent and none known: the values cannot be decoded. MySQL 8.4 refuses
				// this too ("Incorrect arguments to mysqld_stmt_execute").
				valid_types = false;
			}
			if (valid_types) effective_types = null_types.empty() ? types.data() : null_types.data();
		}
		if (!valid_types) {
			reject_execute("Missing COM_STMT_EXECUTE parameter types");
			return;
		}
		// Decode values only for a backend miss (or parameter logging on a hit).
		auto decode_binds = [&]() -> bool {
			stmt_execute_metadata_t *stmt_meta = sess_STMTs_meta->find(stmt_global_id);
			bool found = stmt_meta != nullptr;
			stmt_meta = client_myds->myprot.get_binds_from_pkt(pkt, stmt_info, &stmt_meta, effective_types);
			if (!stmt_meta) {
				reject_execute("Error in prepared statement execution");
				return false;
			}
			if (!found) sess_STMTs_meta->insert(stmt_global_id, stmt_meta);
			CurrentQuery.stmt_meta = stmt_meta;
			return true;
		};

		// When first_comment_parsing is set to 1 (before query rules) or 3 (before_and_after query rules),
		// query rules may strip the min_gtid annotation during STMT_PREPARE. So we persist it per client
		// statement ID and restore it during STMT_EXECUTE.
		// For more context, refer to https://github.com/sysown/proxysql/issues/5384
		int first_comment_parsing = mysql_thread___query_processor_first_comment_parsing;
		if (!qpo->min_gtid && (first_comment_parsing == 1 || first_comment_parsing == 3)) {
			const char *saved_min_gtid = client_myds->myconn->local_stmts->find_client_min_gtid(client_stmt_id);
			if (saved_min_gtid) {
				qpo->min_gtid = strdup(saved_min_gtid);
			}
		}

		rc_break=handler___status_WAITING_CLIENT_DATA___STATE_SLEEP___MYSQL_COM_QUERY_qpo(&pkt, &lock_hostgroup, ps_type_execute_stmt);
		if (rc_break==true) {
			SLDH->reset(client_stmt_id);
			return;
		}
		if (mysql_thread___set_query_lock_on_hostgroup == 1) { // algorithm introduced in 2.0.6
			if (locked_on_hostgroup < 0) {
				if (lock_hostgroup) {
					// we are locking on hostgroup now
					locked_on_hostgroup = current_hostgroup;
				}
			}
			if (locked_on_hostgroup >= 0) {
				if (current_hostgroup != locked_on_hostgroup) {
					client_myds->DSS=STATE_QUERY_SENT_NET;
					//int l = CurrentQuery.QueryLength;
					int l = CurrentQuery.stmt_info->query_length;
					char *end = (char *)"";
					if (l>256) {
						l=253;
						end = (char *)"...";
					}
					string nqn = string((char *)CurrentQuery.stmt_info->query,l);
					char *err_msg = (char *)"Session trying to reach HG %d while locked on HG %d . Rejecting query: %s";
					char *buf = (char *)malloc(strlen(err_msg)+strlen(nqn.c_str())+strlen(end)+64);
					snprintf(buf, strlen(err_msg)+strlen(nqn.c_str())+strlen(end)+64, err_msg, current_hostgroup, locked_on_hostgroup, nqn.c_str());
					client_myds->myprot.generate_pkt_ERR(true,NULL,NULL,client_myds->pkt_sid+1,9005,(char *)"HY000",buf, true);
					thread->status_variables.stvar[st_var_hostgroup_locked_queries]++;
					RequestEnd_and_free_pkt(&pkt, 9005, buf);
					free(buf);
					SLDH->reset(client_stmt_id);
					return;
				}
			}
		}
		if (try_execute_local_last_insert_id(pkt, client_stmt_id)) return;
#ifdef PROXYSQL31
		// Initial prototype: ordinary executions only; no cursor, LongData,
		// transaction, locked session or causal-read requirement. Keep the
		// existing query-rule TTL, soft refresh and admission policies.
		uint32_t iterations = 0;
		memcpy(&iterations, execute_bytes + 10, sizeof(iterations));
		if (qpo->cache_ttl > 0 && execute_bytes[9] == 0 && iterations == 1
			&& !SLDH->has_data(client_stmt_id) && autocommit && NumActiveTransactions() == 0
			&& locked_on_hostgroup < 0 && !qpo->min_gtid && qpo->max_lag_ms < 0 && qpo->gtid_from_hostgroup < 0
			&& stmt_info->is_select_NOT_for_update && !stmt_info->has_cache_locking_tokens) {
			// The global statement hash includes exact SQL, username and schema.
			// Skip packet header, command and client-local statement ID. All other
			// execute bytes participate unchanged, plus the effective type block.
			SpookyHash hash;
			hash.Init(stmt_info->hash, pkt.size);
			hash.Update(execute_bytes + 9, pkt.size - 9);
			if (effective_types) hash.Update(effective_types, size_t(stmt_info->num_params) * 2);
			// Parameter interpretation and result bytes also depend on tracked
			// session settings. Hash values, not their 32-bit comparison hashes.
			// Only the low-index variables have configured defaults; dynamic
			// variables above that boundary remain unset until explicitly tracked.
			for (unsigned int i = 0; i < SQL_NAME_LAST_HIGH_WM; ++i) {
				const char* value = client_myds->myconn->variables[i].value;
				if (!value && i < SQL_NAME_LAST_LOW_WM) value = mysql_thread___default_variables[i];
				const size_t length = value ? strlen(value) + 1 : 0;
				hash.Update(&length, sizeof(length));
				if (length) hash.Update(value, length);
			}
			CurrentQuery.stmt_cache_key[0] = 0x5053434143484501ULL; // Binary cache domain/version, not SQL.
			CurrentQuery.stmt_cache_key[1] = current_hostgroup;
			hash.Final(&CurrentQuery.stmt_cache_key[2], &CurrentQuery.stmt_cache_key[3]);
			CurrentQuery.stmt_cache_valid = true;
			uint32_t result_length = 0;
			unsigned char *result = GloMyQC->get(
				client_myds->myconn->userinfo->hash,
				(const unsigned char *)CurrentQuery.stmt_cache_key, sizeof(CurrentQuery.stmt_cache_key),
				&result_length, thread->curtime/1000, qpo->cache_ttl,
				client_myds->myconn->options.client_flag & CLIENT_DEPRECATE_EOF, &CurrentQuery.rows_sent);
			if (result) {
				if (mysql_thread___eventslog_stmt_parameters > 0 && !decode_binds()) {
					free(result);
					return;
				}
				client_myds->buffer2resultset(result, result_length);
				free(result);
				client_myds->PSarrayOUT->copy_add(client_myds->resultset, 0, client_myds->resultset->len);
				while (client_myds->resultset->len) client_myds->resultset->remove_index(client_myds->resultset->len-1, NULL);
				current_hostgroup = -1;
				status = PROCESSING_STMT_EXECUTE;
				LogQuery(NULL);
				if (CurrentQuery.stmt_meta) cleanup_stmt_execute();
				else l_free(pkt.size, pkt.ptr);
				RequestEnd(NULL);
				return;
			}
		}
#endif // PROXYSQL31
		if (!decode_binds()) return;
		mybe=find_or_create_backend(current_hostgroup);
		status=PROCESSING_STMT_EXECUTE;
		mybe->server_myds->connect_retries_on_failure=mysql_thread___connect_retries_on_failure;
		mybe->server_myds->wait_until=0;
		mybe->server_myds->killed_at=0;
		mybe->server_myds->kill_type=0;
#ifdef PROXYSQL31
		if (unlikely(mysql_thread___backend_pipeline_shadow)) pipeline_shadow_begin();
#endif
		client_myds->setDSS_STATE_QUERY_SENT_NET();
	}
}

// this function was inline inside MySQL_Session::get_pkts_from_client
// ClickHouse doesn't support COM_INIT_DB , so we replace it
// with a COM_QUERY running USE
void MySQL_Session::handler___status_WAITING_CLIENT_DATA___STATE_SLEEP___MYSQL_COM_INIT_DB_replace_CLICKHOUSE(PtrSize_t& pkt) {
	PtrSize_t _new_pkt;
	_new_pkt.ptr=malloc(pkt.size+4); // USE + space
	memcpy(_new_pkt.ptr , pkt.ptr, 4);
	unsigned char *_c=(unsigned char *)_new_pkt.ptr;
	_c+=4; *_c=0x03;
	_c+=1; *_c='U';
	_c+=1; *_c='S';
	_c+=1; *_c='E';
	_c+=1; *_c=' ';
	memcpy((char *)_new_pkt.ptr+9 , (char *)pkt.ptr+5, pkt.size-5);
	l_free(pkt.size,pkt.ptr);
	pkt.size+=4;
	pkt.ptr = _new_pkt.ptr;
}

// this function was inline inside MySQL_Session::get_pkts_from_client
// where:
// status = WAITING_CLIENT_DATA
// client_myds->DSS = STATE_SLEEP
// enum_mysql_command = _MYSQL_COM_QUERY
// it processes the session not MYSQL_SESSION
// Make sure that handler_function() doesn't free the packet
void MySQL_Session::handler___status_WAITING_CLIENT_DATA___STATE_SLEEP___MYSQL_COM_QUERY___not_mysql(PtrSize_t& pkt) {
	switch (session_type) {
		case PROXYSQL_SESSION_ADMIN:
		case PROXYSQL_SESSION_STATS:
		// this is processed by the admin module
			handler_function(this, (void *)GloAdmin, &pkt);
			l_free(pkt.size,pkt.ptr);
			break;
		case PROXYSQL_SESSION_SQLITE:
			handler_function(this, (void *)GloSQLite3Server, &pkt);
			l_free(pkt.size,pkt.ptr);
			break;
		case PROXYSQL_SESSION_DUCKDB:
			handler_function(this, nullptr, &pkt);
			l_free(pkt.size,pkt.ptr);
			break;
#ifdef PROXYSQLCLICKHOUSE
		case PROXYSQL_SESSION_CLICKHOUSE:
			handler_function(this, (void *)GloClickHouseServer, &pkt);
			l_free(pkt.size,pkt.ptr);
			break;
#endif /* PROXYSQLCLICKHOUSE */
		default:
			// LCOV_EXCL_START
			assert(0);
			// LCOV_EXCL_STOP
	}
}


// this function was inline inside MySQL_Session::get_pkts_from_client
// where:
// status = WAITING_CLIENT_DATA
// client_myds->DSS = STATE_SLEEP
// enum_mysql_command = _MYSQL_COM_QUERY
// it searches for SQL injection
// it returns true if it detected an SQL injection
bool MySQL_Session::handler___status_WAITING_CLIENT_DATA___STATE_SLEEP___MYSQL_COM_QUERY_detect_SQLi() {
	if (client_myds->com_field_list == false) {
		if (qpo->firewall_whitelist_mode != WUS_OFF) {
			struct libinjection_sqli_state state;
			int issqli;
			const char * input = (char *)CurrentQuery.QueryPointer;
			size_t slen = CurrentQuery.QueryLength;
			libinjection_sqli_init(&state, input, slen, FLAG_SQL_MYSQL);
			issqli = libinjection_is_sqli(&state);
			if (issqli) {
				bool allow_sqli = false;
				allow_sqli = GloMyQPro->whitelisted_sqli_fingerprint(state.fingerprint);
				if (allow_sqli) {
					thread->status_variables.stvar[st_var_mysql_whitelisted_sqli_fingerprint]++;
				} else {
					thread->status_variables.stvar[st_var_automatic_detected_sqli]++;
					char * username = client_myds->myconn->userinfo->username;
					char * client_address = client_myds->addr.addr;
					proxy_error("SQLinjection detected with fingerprint of '%s' from client %s@%s . Query listed below:\n", state.fingerprint, username, client_address);
					fwrite(CurrentQuery.QueryPointer, CurrentQuery.QueryLength, 1, stderr);
					fprintf(stderr,"\n");
					RequestEnd(NULL);
					return true;
				}
			}
		}
	}
	return false;
}


bool mysql_multi_packet_append_ok(uint64_t accumulated_size, uint64_t pkt_size) {
	if (pkt_size < sizeof(mysql_hdr)) {
		return false;
	}
	return accumulated_size + (pkt_size - sizeof(mysql_hdr)) <= MYSQL_MAX_MULTI_PACKET_SIZE + sizeof(mysql_hdr);
}

// this function was inline inside MySQL_Session::get_pkts_from_client
// where:
// status = WAITING_CLIENT_DATA
// client_myds->DSS = STATE_SLEEP_MULTI_PACKET
//
// replacing the single goto with return true
bool MySQL_Session::handler___status_WAITING_CLIENT_DATA___STATE_SLEEP_MULTI_PACKET(PtrSize_t& pkt) {
	if (client_myds->multi_pkt.ptr==NULL) {
		// not initialized yet
		client_myds->multi_pkt.ptr=pkt.ptr;
		client_myds->multi_pkt.size=pkt.size;
	} else {
		PtrSize_t tmp_pkt;
		tmp_pkt.ptr=client_myds->multi_pkt.ptr;
		tmp_pkt.size=client_myds->multi_pkt.size;
		client_myds->multi_pkt.size = pkt.size + tmp_pkt.size-sizeof(mysql_hdr);
		client_myds->multi_pkt.ptr = l_alloc(client_myds->multi_pkt.size);
		memcpy(client_myds->multi_pkt.ptr, tmp_pkt.ptr, tmp_pkt.size);
		memcpy((char *)client_myds->multi_pkt.ptr + tmp_pkt.size , (char *)pkt.ptr+sizeof(mysql_hdr) , pkt.size-sizeof(mysql_hdr)); // the header is not copied
		l_free(tmp_pkt.size , tmp_pkt.ptr);
		l_free(pkt.size , pkt.ptr);
	}
	if (pkt.size==(0xFFFFFF+sizeof(mysql_hdr))) { // there are more packets
		//goto __get_pkts_from_client;
		return true;
	} else {
		// no more packets, move everything back to pkt and proceed
		pkt.ptr=client_myds->multi_pkt.ptr;
		pkt.size=client_myds->multi_pkt.size;
		client_myds->multi_pkt.size=0;
		client_myds->multi_pkt.ptr=NULL;
		client_myds->DSS=STATE_SLEEP;
	}
	return false;
}


// this function was inline inside MySQL_Session::get_pkts_from_client
// where:
// status = WAITING_CLIENT_DATA
// client_myds->DSS = STATE_SLEEP
// enum_mysql_command in a large list of possible values
// the most common values for enum_mysql_command are handled from the calling function
// here we only process the not so common ones
// we return false if the enum_mysql_command is not found
bool MySQL_Session::handler___status_WAITING_CLIENT_DATA___STATE_SLEEP___MYSQL_COM__various(PtrSize_t* pkt, bool* wrong_pass) {
	if (session_type == PROXYSQL_SESSION_DUCKDB && embedded::handle_mysql_prepared(*this, *pkt)) return true;
#ifdef PROXYSQL40
	if ((session_type == PROXYSQL_SESSION_ADMIN || session_type == PROXYSQL_SESSION_STATS) &&
	    embedded::handle_admin_mysql_prepared(*this, *pkt, admin_prepared_registered))
		return true;
#endif
	unsigned char c;
	c=*((unsigned char *)pkt->ptr+sizeof(mysql_hdr));
	switch ((enum_mysql_command)c) {
		case _MYSQL_COM_CHANGE_USER:
			handler___status_WAITING_CLIENT_DATA___STATE_SLEEP___MYSQL_COM_CHANGE_USER(pkt, wrong_pass);
			break;
		case _MYSQL_COM_PING:
			handler___status_WAITING_CLIENT_DATA___STATE_SLEEP___MYSQL_COM_PING(pkt);
			break;
		case _MYSQL_COM_SET_OPTION:
			handler___status_WAITING_CLIENT_DATA___STATE_SLEEP___MYSQL_COM_SET_OPTION(pkt);
			break;
		case _MYSQL_COM_STATISTICS:
			handler___status_WAITING_CLIENT_DATA___STATE_SLEEP___MYSQL_COM_STATISTICS(pkt);
			break;
		case _MYSQL_COM_INIT_DB:
			handler___status_WAITING_CLIENT_DATA___STATE_SLEEP___MYSQL_COM_INIT_DB(pkt);
			break;
		case _MYSQL_COM_FIELD_LIST:
			handler___status_WAITING_CLIENT_DATA___STATE_SLEEP___MYSQL_COM_FIELD_LIST(pkt);
			break;
		case _MYSQL_COM_PROCESS_KILL:
			handler___status_WAITING_CLIENT_DATA___STATE_SLEEP___MYSQL_COM_PROCESS_KILL(pkt);
			break;
		case _MYSQL_COM_RESET_CONNECTION:
			handler___status_WAITING_CLIENT_DATA___STATE_SLEEP___MYSQL_COM_RESET_CONNECTION(pkt);
			break;
		case _MYSQL_COM_REFRESH:
			handler___status_WAITING_CLIENT_DATA___STATE_SLEEP___MYSQL_COM_REFRESH(pkt);
			break;
		default:
			return false;
			break;
	}
	return true;
}


// this function was inline inside MySQL_Session::get_pkts_from_client
// where:
// status = NONE or default
//
// this is triggered when proxysql receives a packet when doesn't expect any
// for example while it is supposed to be sending resultset to client
void MySQL_Session::handler___status_NONE_or_default(PtrSize_t& pkt) {
	char buf[INET6_ADDRSTRLEN];
	switch (client_myds->client_addr->sa_family) {
		case AF_INET: {
			struct sockaddr_in *ipv4 = (struct sockaddr_in *)client_myds->client_addr;
			inet_ntop(client_myds->client_addr->sa_family, &ipv4->sin_addr, buf, INET_ADDRSTRLEN);
			break;
		}
		case AF_INET6: {
			struct sockaddr_in6 *ipv6 = (struct sockaddr_in6 *)client_myds->client_addr;
			inet_ntop(client_myds->client_addr->sa_family, &ipv6->sin6_addr, buf, INET6_ADDRSTRLEN);
			break;
		}
		default:
			snprintf(buf, sizeof(buf), "localhost");
			break;
		}
	const char *user =
		(client_myds->myconn && client_myds->myconn->userinfo && client_myds->myconn->userinfo->username)
		? client_myds->myconn->userinfo->username : "unknown";
	const unsigned long backend_id =
		(mybe && mybe->server_myds && mybe->server_myds->myconn)
		? mybe->server_myds->myconn->get_mysql_thread_id() : 0;
	if (pkt.size == 5) {
		unsigned char c=*((unsigned char *)pkt.ptr+sizeof(mysql_hdr));
		if (c==_MYSQL_COM_QUIT) {
			proxy_error("Unexpected COM_QUIT from client %s , user '%s' , hostgroup %d , connection %lu . Session_status: %d , client_status: %d Disconnecting it\n", buf, user, current_hostgroup, backend_id, status, client_myds->status);
			if (GloMyLogger) { GloMyLogger->log_audit_entry(PROXYSQL_MYSQL_AUTH_QUIT, this, NULL); }
			proxy_debug(PROXY_DEBUG_MYSQL_COM, 5, "Got COM_QUIT packet\n");
			l_free(pkt.size,pkt.ptr);
			if (thread) {
				thread->status_variables.stvar[st_var_unexpected_com_quit]++;
			}
			return;
		}
	}
	proxy_error2(10001, "Unexpected packet from client %s , user '%s' , hostgroup %d , connection %lu . Session_status: %d , client_status: %d Disconnecting it\n", buf, user, current_hostgroup, backend_id, status, client_myds->status);
	if (thread) {
		thread->status_variables.stvar[st_var_unexpected_packet]++;
	}
	return;
}

// this function was inline inside MySQL_Session::get_pkts_from_client
// where:
// status = WAITING_CLIENT_DATA
void MySQL_Session::handler___status_WAITING_CLIENT_DATA___default() {
	proxy_debug(PROXY_DEBUG_MYSQL_CONNECTION, 5, "Statuses: WAITING_CLIENT_DATA - STATE_UNKNOWN\n");
	if (mirror==false) {
		char buf[INET6_ADDRSTRLEN];
		switch (client_myds->client_addr->sa_family) {
			case AF_INET: {
				struct sockaddr_in *ipv4 = (struct sockaddr_in *)client_myds->client_addr;
				inet_ntop(client_myds->client_addr->sa_family, &ipv4->sin_addr, buf, INET_ADDRSTRLEN);
				break;
			}
			case AF_INET6: {
				struct sockaddr_in6 *ipv6 = (struct sockaddr_in6 *)client_myds->client_addr;
				inet_ntop(client_myds->client_addr->sa_family, &ipv6->sin6_addr, buf, INET6_ADDRSTRLEN);
				break;
			}
			default:
			snprintf(buf, sizeof(buf), "localhost");
				break;
		}
		// PMC-10001: A unexpected packet has been received from client. This error has two potential causes:
		//  * Bug: ProxySQL state machine wasn't in the correct state when a legitimate client packet was received.
		//  * Client error: The client incorrectly sent a packet breaking MySQL protocol.
		const char *user =
			(client_myds->myconn && client_myds->myconn->userinfo && client_myds->myconn->userinfo->username)
			? client_myds->myconn->userinfo->username : "unknown";
		const unsigned long backend_id =
			(mybe && mybe->server_myds && mybe->server_myds->myconn)
			? mybe->server_myds->myconn->get_mysql_thread_id() : 0;
		proxy_error2(10001, "Unexpected packet from client %s , user '%s' , hostgroup %d , connection %lu . Session_status: %d , client_status: %d Disconnecting it\n", buf, user, current_hostgroup, backend_id, status, client_myds->status);
	}
}

int MySQL_Session::GPFC_Statuses2(bool& wrong_pass, PtrSize_t& pkt) {
	int handler_ret = 0;
	switch (status) {
		case WAITING_CLIENT_DATA:
			// this case should handled directly into get_pkts_from_client()
			assert(0);
			break;
		case CONNECTING_CLIENT:
			switch (client_myds->DSS) {
				case STATE_SERVER_HANDSHAKE:
					handler___status_CONNECTING_CLIENT___STATE_SERVER_HANDSHAKE(&pkt, &wrong_pass);
					break;
				case STATE_SSL_INIT:
					handler___status_CONNECTING_CLIENT___STATE_SERVER_HANDSHAKE(&pkt, &wrong_pass);
					break;
				default:
					proxy_error("Detected not valid state client state: %d\n", client_myds->DSS);
					handler_ret = -1; //close connection
					return handler_ret;
					break;
			}
			break;
		case FAST_FORWARD:
#ifdef PROXYSQLFFTO
			observe_ffto_client_packet(pkt);
#endif
			mybe->server_myds->PSarrayOUT->add(pkt.ptr, pkt.size);
			/*
			 * Fast Forward Grace Close Logic:
			 * In fast forward mode, ProxySQL forwards packets without buffering them.
			 * If the backend connection closes unexpectedly while client data is still
			 * being sent, we risk data loss. To mitigate this, we implement a grace
			 * period where the session remains open until all pending client output
			 * buffers are drained or a timeout (mysql_thread___fast_forward_grace_close_ms)
			 * is reached.
			 *
			 * This logic detects backend closure, starts the grace timer, and waits
			 * for buffers to empty before closing the session.
			 */
			// Detect if backend closed during fast forward
			if (mybe->server_myds->status == MYSQL_SERVER_STATUS_OFFLINE_HARD || mybe->server_myds->fd == -1) {
				if (!backend_closed_in_fast_forward) {
					backend_closed_in_fast_forward = true;
					fast_forward_grace_start_time = thread->curtime;
				}
			}
			if (backend_closed_in_fast_forward) {
				if (
					( mybe->server_myds == nullptr || ( mybe->server_myds && mybe->server_myds->PSarrayIN->len == 0 ) )
					&&
					(client_myds->PSarrayOUT->len == 0 && (client_myds->queueOUT.head - client_myds->queueOUT.tail) == 0)
				) {
					// buffers empty, close
					handler_ret = -1;
				} else if (thread->curtime - fast_forward_grace_start_time > (unsigned long long)mysql_thread___fast_forward_grace_close_ms * 1000) {
					// timeout, close
					handler_ret = -1;
				}
			}
			break;
		// This state is required because it covers the following situation:
		//  1. A new connection is created by a client and the 'FAST_FORWARD' mode is enabled.
		//  2. The first packet received for this connection isn't a whole packet, i.e, it's either
		//     split into multiple packets, or it doesn't fit 'queueIN' size (typically
		//     QUEUE_T_DEFAULT_SIZE).
		//  3. Session is still in 'CONNECTING_SERVER' state, BUT further packets remain to be received
		//     from the initial split packet.
		//
		//  Because of this, packets received during 'CONNECTING_SERVER' when the previous state is
		//  'FAST_FORWARD' should be pushed to 'PSarrayOUT'.
		case CONNECTING_SERVER:
			if (previous_status.empty() == false && previous_status.top() == FAST_FORWARD) {
#ifdef PROXYSQLFFTO
				observe_ffto_client_packet(pkt);
#endif
				mybe->server_myds->PSarrayOUT->add(pkt.ptr, pkt.size);
				break;
			}
		case session_status___NONE:
		default:
			handler___status_NONE_or_default(pkt);
			handler_ret = -1;
			return handler_ret;
			break;
	}
	return handler_ret;
}

#ifdef PROXYSQLFFTO
void MySQL_Session::observe_ffto_client_packet(const PtrSize_t& pkt) {
	if (!pkt.ptr || pkt.size == 0) return;
	if (!mysql_thread___ffto_enabled || ffto_bypassed) return;

	std::size_t current_buffered = m_ffto ? m_ffto->get_buffered_size() : 0;
	if (current_buffered + pkt.size > (size_t)mysql_thread___ffto_max_buffer_size) {
		ffto_bypassed = true;
		if (m_ffto) {
			m_ffto->on_close();
		}
		m_ffto.reset();
		return;
	}

	if (!m_ffto) {
		m_ffto = std::make_unique<MySQLFFTO>(this);
	}
	if (m_ffto) {
		m_ffto->on_client_data((const char*)pkt.ptr, pkt.size);
	}
}
#endif

void MySQL_Session::GPFC_DetectedMultiPacket_SetDDS() {
	// this is handled only for real traffic, not mirror
	switch (client_myds->DSS) { // real traffic only
		case STATE_SLEEP:
			client_myds->DSS=STATE_SLEEP_MULTI_PACKET;
			break;
		case STATE_SLEEP_MULTI_PACKET:
			break;
		default:
			// LCOV_EXCL_START
			assert(0);
			break;
			// LCOV_EXCL_STOP
	}
}

#ifdef PROXYSQL31
bool MySQL_Session::GPFC_QueryAttributes(PtrSize_t& pkt, uint8_t last_packet_id) {
	unsigned char* payload = static_cast<unsigned char*>(pkt.ptr) + sizeof(mysql_hdr) + 1;
	const size_t payload_len = pkt.size - sizeof(mysql_hdr) - 1;
	uint64_t count = 0;
	size_t block_len = 0;
	if (mysql_query_attributes_parse(payload, payload_len, &count, &block_len) == false) {
		// Same disposition as a malformed COM_STMT_EXECUTE: an error, and the connection stays
		// usable. Nothing was sent to a backend. MySQL reports the same error.
		proxy_warning("Malformed query attributes in a COM_QUERY from client %s:%d\n",
			(client_myds->addr.addr ? client_myds->addr.addr : "unknown"), client_myds->addr.port);
		l_free(pkt.size, pkt.ptr);
		client_myds->setDSS_STATE_QUERY_SENT_NET();
		client_myds->myprot.generate_pkt_ERR(true, nullptr, nullptr, last_packet_id + 1,
			ER_MALFORMED_PACKET, "HY000", "Malformed communication packet", true);
		client_myds->DSS = STATE_SLEEP;
		status = WAITING_CLIENT_DATA;
		return false;
	}
	if (count > 0) {
		// Kept byte for byte: order, names, types, NULLs and values reach the backend unchanged.
		query_attrs.assign(reinterpret_cast<const char*>(payload), block_len);
	}
	// From here on the packet is an ordinary COM_QUERY: command byte, then the SQL text. Every
	// reader of the SQL (special queries, query rules, digests, rewrites, logging) is unchanged.
	memmove(payload, payload + block_len, payload_len - block_len);
	pkt.size -= block_len;
	mysql_pkt_update_payload_length(pkt);
	return true;
}

bool MySQL_Session::GPFC_QueryAttributes_Restore(PtrSize_t& pkt) {
	if ((client_myds->myconn->options.client_flag & CLIENT_QUERY_ATTRIBUTES) == 0) {
		return true; // nothing was removed
	}
	// The parameter header is mandatory once the capability is negotiated: a query without
	// attributes carries a count of 0 and a parameter set count of 1.
	static const char no_params[] = { 0x00, 0x01 };
	const char* block = query_attrs.empty() ? no_params : query_attrs.data();
	const size_t block_len = query_attrs.empty() ? sizeof(no_params) : query_attrs.size();
	constexpr size_t cmd_end = sizeof(mysql_hdr) + 1;
	if (pkt.size < cmd_end || block_len > std::numeric_limits<unsigned int>::max() - pkt.size) {
		return false;
	}
	PtrSize_t restored {};
	restored.size = pkt.size + block_len;
	restored.ptr = l_alloc(restored.size);
	unsigned char* out = static_cast<unsigned char*>(restored.ptr);
	const unsigned char* in = static_cast<const unsigned char*>(pkt.ptr);
	memcpy(out, in, cmd_end);
	memcpy(out + cmd_end, block, block_len);
	memcpy(out + cmd_end + block_len, in + cmd_end, pkt.size - cmd_end);
	l_free(pkt.size, pkt.ptr);
	pkt = restored;
	mysql_pkt_update_payload_length(pkt);
	query_attrs.clear();
	return true;
}

bool MySQL_Session::query_attributes_for_backend(const char* query_ptr, const char** attrs, size_t* len) const {
	if (query_attrs.empty() || status != PROCESSING_QUERY) return false;
	if (mybe == NULL || mybe->server_myds == NULL) return false;
	if (query_ptr == NULL || query_ptr != mybe->server_myds->mysql_real_query.QueryPtr) return false;
	*attrs = query_attrs.data();
	*len = query_attrs.size();
	return true;
}
#endif // PROXYSQL31

int MySQL_Session::GPFC_WaitingClientData_FastForwardSession(PtrSize_t& pkt) {
	int handler_ret = 0;
	// If this is a 'fast_forward' session that hasn't yet received a backend connection, we don't
	// forward 'COM_QUIT' packets, since this will make the act of obtaining a connection pointless.
	// Instead, we intercept the 'COM_QUIT' packet and end the 'MySQL_Session'.
	// A packet with an empty payload has no command byte; it is forwarded as is.
	if (mysql_command_packet_size_ok(pkt.size) && *(static_cast<unsigned char*>(pkt.ptr)+sizeof(mysql_hdr)) == _MYSQL_COM_QUIT) {
		proxy_debug(PROXY_DEBUG_MYSQL_COM, 5, "Got COM_QUIT packet\n");
		if (GloMyLogger) { GloMyLogger->log_audit_entry(PROXYSQL_MYSQL_AUTH_QUIT, this, NULL); }
		l_free(pkt.size,pkt.ptr);
		handler_ret = -1;
		return handler_ret;
	}

	mybe=find_or_create_backend(current_hostgroup); // set a backend
	mybe->server_myds->reinit_queues();             // reinitialize the queues in the myds . By default, they are not active
#ifdef PROXYSQLFFTO
	observe_ffto_client_packet(pkt);
#endif
	mybe->server_myds->PSarrayOUT->add(pkt.ptr, pkt.size); // move the first packet
	previous_status.push(FAST_FORWARD); // next status will be FAST_FORWARD . Now we need a connection

	// If this is a 'fast_forward' session, we impose the 'connect_timeout' prior to actually getting the
	// connection from the 'connection_pool'. This is used to ensure that we kill the session if
	// 'CONNECTING_SERVER' isn't completed before this timeout expiring. For example, if 'max_connections'
	// is reached for the target hostgroup.
	if (mybe->server_myds->max_connect_time == 0) {
		uint64_t connect_timeout =
			mysql_thread___connect_timeout_server < mysql_thread___connect_timeout_server_max ?
				mysql_thread___connect_timeout_server_max : mysql_thread___connect_timeout_server;
		mybe->server_myds->max_connect_time = thread->curtime + connect_timeout * 1000;
	}
	// Impose the same connection retrying policy as done for regular connections during
	// 'MYSQL_CON_QUERY'.
	mybe->server_myds->connect_retries_on_failure = mysql_thread___connect_retries_on_failure;
	// 'CurrentQuery' isn't used for 'FAST_FORWARD' but we update it for using it as a session
	// startup time for when a fast_forward session has attempted to obtain a connection.
	CurrentQuery.start_time=thread->curtime;

	//NEXT_IMMEDIATE(CONNECTING_SERVER);  // we create a connection . next status will be FAST_FORWARD
	// we can't use NEXT_IMMEDIATE() inside get_pkts_from_client()
	// instead we set status to CONNECTING_SERVER and return 0
	// when we exit from get_pkts_from_client() we expect the label "handler_again"
	set_status(CONNECTING_SERVER);

	return handler_ret;
}


void MySQL_Session::GPFC_PreparedStatements(PtrSize_t& pkt, unsigned char c) {
	if (session_type == PROXYSQL_SESSION_DUCKDB && embedded::handle_mysql_prepared(*this, pkt)) return;
#ifdef PROXYSQL40
	if ((session_type == PROXYSQL_SESSION_ADMIN || session_type == PROXYSQL_SESSION_STATS) &&
	    embedded::handle_admin_mysql_prepared(*this, pkt, admin_prepared_registered))
		return;
#endif
	switch ((enum_mysql_command)c) {
		case _MYSQL_COM_STMT_PREPARE:
			if (GloMyLdapAuth) {
				if (session_type==PROXYSQL_SESSION_MYSQL) {
					if (mysql_thread___add_ldap_user_comment && strlen(mysql_thread___add_ldap_user_comment)) {
						add_ldap_comment_to_pkt(&pkt);
					}
				}
			}
			handler___status_WAITING_CLIENT_DATA___STATE_SLEEP___MYSQL_COM_STMT_PREPARE(pkt);
			break;
		case _MYSQL_COM_STMT_EXECUTE:
			handler___status_WAITING_CLIENT_DATA___STATE_SLEEP___MYSQL_COM_STMT_EXECUTE(pkt);
			break;
		case _MYSQL_COM_STMT_RESET:
			handler___status_WAITING_CLIENT_DATA___STATE_SLEEP___MYSQL_COM_STMT_RESET(pkt);
			break;
		case _MYSQL_COM_STMT_CLOSE:
			handler___status_WAITING_CLIENT_DATA___STATE_SLEEP___MYSQL_COM_STMT_CLOSE(pkt);
			break;
		case _MYSQL_COM_STMT_SEND_LONG_DATA:
			handler___status_WAITING_CLIENT_DATA___STATE_SLEEP___MYSQL_COM_STMT_SEND_LONG_DATA(pkt);
			break;
		default:
			// LCOV_EXCL_START
			assert(0);
			break;
			// LCOV_EXCL_STOP
	}
}

int MySQL_Session::GPFC_Replication_SwitchToFastForward(PtrSize_t& pkt, unsigned char c) {
	if (session_type != PROXYSQL_SESSION_MYSQL) { // only MySQL module supports replication!!
		l_free(pkt.size,pkt.ptr);
		client_myds->setDSS_STATE_QUERY_SENT_NET();
		client_myds->myprot.generate_pkt_ERR(true,NULL,NULL,1,1045,(char *)"28000",(char *)"Command not supported");
		client_myds->DSS=STATE_SLEEP;
		status=WAITING_CLIENT_DATA;
		return 0;
	}

	// Replication owns the connection after this handoff. Further queued client
	// commands violate that protocol and cannot be replayed as normal traffic.
	// Close before the handoff requeues this packet and changes session state.
	if (client_myds->PSarrayIN->len) {
		static std::atomic<time_t> last_warning{0};
		const time_t now = time(NULL);
		time_t previous = last_warning.load(std::memory_order_relaxed);
		if (now - previous >= 10 && last_warning.compare_exchange_strong(
			previous, now, std::memory_order_relaxed)) {
			proxy_warning("Closing client with pipelined replication command %u from %s:%d\n",
				(unsigned int)c, client_myds->addr.addr ? client_myds->addr.addr : "", client_myds->addr.port);
		}
		l_free(pkt.size, pkt.ptr);
		pkt = {};
		return -1;
	}

	// In this switch we handle commands that download binlog events from MySQL
	// servers. For these commands a lot of the features provided by ProxySQL
	// aren't useful, like multiplexing, query parsing, etc. For this reason,
	// ProxySQL enables fast_forward when it receives these commands. 
	{
		// we use a switch to write the command in the info message
		std::string q = "Received command ";
		switch ((enum_mysql_command)c) {
			case _MYSQL_COM_BINLOG_DUMP:
				q += "MYSQL_COM_BINLOG_DUMP";
				break;
			case _MYSQL_COM_BINLOG_DUMP_GTID:
				q += "MYSQL_COM_BINLOG_DUMP_GTID";
				break;
			case _MYSQL_COM_REGISTER_SLAVE:
				q += "MYSQL_COM_REGISTER_SLAVE";
				break;
			default:
				assert(0);
				break;
		};
		// we add the client details in the info message
		if (client_myds && client_myds->addr.addr) {
			q += " from client " + std::string(client_myds->addr.addr) + ":" + std::to_string(client_myds->addr.port);
		}
		q += " . Changing session fast_forward to true";
		proxy_info("%s\n", q.c_str());
	}
	return enter_permanent_fast_forward(pkt, previous_hostgroup);
}

int MySQL_Session::enter_permanent_fast_forward(PtrSize_t& pkt, int destination_hostgroup) {
	session_fast_forward = SESSION_FORWARD_TYPE_PERMANENT;

	if (client_myds->PSarrayIN->len) {
		proxy_error("UNEXPECTED PACKET FROM CLIENT -- PLEASE REPORT A BUG\n");
		assert(0);
	}
	client_myds->PSarrayIN->add(pkt.ptr, pkt.size);

	// The following code prepares the session as if it was configured with fast
	// forward before receiving the command. This way the state machine will
	// handle the command automatically.
	current_hostgroup = destination_hostgroup;
	mybe = find_or_create_backend(current_hostgroup); // set a backend
	mybe->server_myds->reinit_queues(); // reinitialize the queues in the myds . By default, they are not active
	// We reinitialize the 'wait_until' since this session shouldn't wait for processing as
	// we are now transitioning to 'FAST_FORWARD'.
	mybe->server_myds->wait_until = 0;

	if (mybe->server_myds->DSS==STATE_NOT_INITIALIZED) {
		// NOTE: This section is entirely borrowed from 'STATE_SLEEP' for 'session_fast_forward'.
		// Check comments there for extra information.
		// =============================================================================
		if (mybe->server_myds->max_connect_time == 0) {
			uint64_t connect_timeout =
				mysql_thread___connect_timeout_server < mysql_thread___connect_timeout_server_max ?
					mysql_thread___connect_timeout_server_max : mysql_thread___connect_timeout_server;
			mybe->server_myds->max_connect_time = thread->curtime + connect_timeout * 1000;
		}
		mybe->server_myds->connect_retries_on_failure = mysql_thread___connect_retries_on_failure;
		CurrentQuery.start_time=thread->curtime;
		// =============================================================================

		// we don't have a connection
		previous_status.push(FAST_FORWARD); // next status will be FAST_FORWARD
		set_status(CONNECTING_SERVER); // now we need a connection
	} else {
		bool match_tracked {
			// If DSS **IS** initialized, we **MUST** have a connection
			mybe->server_myds->DSS != STATE_NOT_INITIALIZED
			// Due to the first condition it's safe check the conn tracked options. Matching capabilities are
			// mandatory for fast-forward transitions, otherwise session should be terminated.
			&& client_myds->myconn->match_ff_req_options(mybe->server_myds->myconn)
		};

		// If a connection has been already acquired, but it doesn't match the required capabilities, the
		// mismatch should be reported, and session should be killed.
		if (!match_tracked) {
			proxy_info(
				"Failed to switch to fast-forward; session connection lacks the required capabilities"
				"   hostgroup=%d client_flags=%u server_capabilities=%lu\n",
				current_hostgroup,
				client_myds->myconn->options.client_flag,
				mybe->server_myds->myconn->mysql->server_capabilities
			);
			mybe->server_myds->destroy_MySQL_Connection_From_Pool(false);
			mybe->server_myds->fd=0;

			return -1;
		}

		// In case of having a connection, we need to make user to reset the state machine
		// for current server 'MySQL_Data_Stream', setting it outside of any state handled
		// by 'mariadb' library. Otherwise 'MySQL_Thread' will threat this
		// 'MySQL_Data_Stream' as library handled.
		mybe->server_myds->DSS = STATE_READY;
		// myds needs to have encrypted value set correctly
		{
			MySQL_Data_Stream * myds = mybe->server_myds;
			MySQL_Connection * myconn = myds->myconn;
			assert(myconn != NULL);
			// PMC-10005
			// if backend connection uses SSL we will set
			// encrypted = true and we will start using the SSL structure
			// directly from P_MARIADB_TLS structure.
			MYSQL *mysql = myconn->mysql;
			if (mysql && myconn->ret_mysql) {
				if (mysql->options.use_ssl == 1) {
					P_MARIADB_TLS * matls = (P_MARIADB_TLS *)mysql->net.pvio->ctls;
					if (matls != NULL) {
						myds->encrypted = true;
						myds->ssl = (SSL *)matls->ssl;
						myds->rbio_ssl = BIO_new(BIO_s_mem());
						myds->wbio_ssl = BIO_new(BIO_s_mem());
						SSL_set_bio(myds->ssl, myds->rbio_ssl, myds->wbio_ssl);
					} else {
						// if mysql->options.use_ssl == 1 but matls == NULL
						// it means that ProxySQL tried to use SSL to connect to the backend
						// but the backend didn't support SSL
					}
				}
			}
		}
		set_status(FAST_FORWARD); // we can set status to FAST_FORWARD
	}

	// Issue #5556: Clean up idle backends from other hostgroups.
	// When transitioning to FAST_FORWARD, only the active backend (mybe) is
	// needed. Any other backends from different hostgroups are now idle and
	// will never be used again. If left alive, they can receive POLLIN events
	// (e.g. from MySQL wait_timeout) which causes a crash in handler() because
	// ASYNC_IDLE is not handled in the switch-case.
	{
		unsigned int i = 0;
		while (i < mybes->len) {
			MySQL_Backend* _mybe = (MySQL_Backend*)mybes->index(i);
			if (_mybe != mybe) {
				if (_mybe->server_myds && _mybe->server_myds->myconn) {
					proxy_info(
						"Cleaning up idle backend from hostgroup %d during FAST_FORWARD transition\n",
						_mybe->hostgroup_id
					);
					_mybe->server_myds->destroy_MySQL_Connection_From_Pool(false);
				}
				mybes->remove_index_fast(i);
				_mybe->reset();
				delete _mybe;
			} else {
				i++;
			}
		}
	}

	return 0;
}

void MySQL_Session::GPFC_QueryRule_FinalizeFastForwardHandoff() {
#ifndef PROXYSQL31
	pending_user_variable_set.reset();
#endif

	CurrentQuery.set_end_time(thread->curtime);
	CurrentQuery.end();
	CurrentQuery.MyComQueryCmd = MYSQL_COM_QUERY___NONE;
	CurrentQuery.QueryPointer = nullptr;
	CurrentQuery.QueryLength = 0;
	GloMyQPro->delete_QP_out(qpo);
	qpo->init();
	current_query_user_variable_safe = false;
	current_query_user_variable_unsafe_fallback = false;
	current_query_user_variable_context_change = false;
}

int MySQL_Session::GPFC_QueryRule_SwitchToFastForward(PtrSize_t& pkt) {
	auto reject_transition = [this, &pkt](char* message) {
		char sql_state[] = "HY000";
		client_myds->DSS = STATE_QUERY_SENT_NET;
		client_myds->myprot.generate_pkt_ERR(true, nullptr, nullptr,
			client_myds->pkt_sid + 1, 1815, sql_state, message, true);
		RequestEnd(nullptr, 1815, message);
		l_free(pkt.size, pkt.ptr);
		pkt = {};
		// RequestEnd() only queues the error in PSarrayOUT and the caller
		// returns -1, which makes the caller hand the session back to the
		// thread to be deleted. Flush now, exactly like the wrong-pass epilogue,
		// otherwise the client only observes a bare TCP close. A nonblocking
		// socket can still leave bytes queued (EAGAIN after a partial write);
		// under normal use the ~100-byte error packet fits the send buffer, and
		// keeping the session alive instead of tearing down is NOT possible
		// here without further plumbing: RequestEnd() already freed 'qpo', and
		// returning 0 would make the caller fall through into
		// find_or_create_backend() and touch freed state. See the reviewer
		// discussion on the #6440 comment for the follow-up option.
#ifdef PROXYSQL31
		// An oversized packet is sent as a borrowed span, and TLS output is encrypted at most
		// MySQL_Data_Stream::ssl_write_chunk bytes per write_to_net() call: a fixed number of calls
		// can leave the error unsent behind an earlier response (pipelined client), and
		// array2buffer_full() stages the error only once a borrowed span is fully sent. Keep
		// flushing while the socket takes everything it is given; stop at the first call it does
		// not fully accept.
		for (;;) {
			client_myds->array2buffer_full();
			if (client_myds->queueOUT.head == client_myds->queueOUT.tail &&
				!(client_myds->encrypted && client_myds->ssl_write_len)) {
				break;
			}
			const uint64_t sent_before = client_myds->bytes_info.bytes_sent;
			client_myds->write_to_net();
			// Partly accepted: plaintext left in queueOUT, or ciphertext left in ssl_write_buf
			// (with TLS, queueOUT may still hold the part of a span not yet encrypted).
			if (client_myds->bytes_info.bytes_sent == sent_before ||
				(client_myds->encrypted ? client_myds->ssl_write_len != 0 :
					client_myds->queueOUT.head != client_myds->queueOUT.tail)) {
				break;
			}
		}
		if (client_myds->queueOUT.head != client_myds->queueOUT.tail ||
			(client_myds->encrypted && client_myds->ssl_write_len)) {
#else
		client_myds->array2buffer_full();
		for (int flush_attempt = 0; flush_attempt < 2 &&
			client_myds->queueOUT.head != client_myds->queueOUT.tail; flush_attempt++) {
			client_myds->write_to_net();
		}
		if (client_myds->queueOUT.head != client_myds->queueOUT.tail) {
#endif // PROXYSQL31
			static std::atomic<time_t> gpee_flush_ts{0};
			const time_t flush_now = time(NULL);
			if (flush_now - gpee_flush_ts.load(std::memory_order_relaxed) >= 10) {
				gpee_flush_ts.store(flush_now, std::memory_order_relaxed);
				proxy_warning("Fast-forward rejection for session_id=%u could not be fully flushed to the client before teardown\n",
					thread_session_id);
			}
		}
		return -1;
	};

	if (client_myds->myconn->get_status(STATUS_MYSQL_CONNECTION_COMPRESSION)) {
		char message[] = "Query-rule fast-forward does not support compressed frontend sessions";
		return reject_transition(message);
	}
	if (client_myds->PSarrayIN->len) {
		char message[] = "Query-rule fast-forward does not support pipelined client packets";
		return reject_transition(message);
	}

#ifdef PROXYSQL31
	// Query attributes (#6762). From here on the session relays packets unchanged, to a backend
	// connection that negotiates CLIENT_QUERY_ATTRIBUTES exactly as the client did. This query was
	// split when it was received: it must reach that backend in the client's layout again, with
	// its parameter header, like every query that follows it.
	if (!GPFC_QueryAttributes_Restore(pkt)) {
		char message[] = "Unable to reconstruct COM_QUERY for fast-forward";
		return reject_transition(message);
	}
#endif // PROXYSQL31
	PtrSize_t reconstructed {};
	if (!reconstruct_fast_forward_query(pkt, reconstructed)) {
		char message[] = "Unable to reconstruct COM_QUERY for fast-forward";
		return reject_transition(message);
	}
	GPFC_QueryRule_FinalizeFastForwardHandoff();
	if (reconstructed.ptr != pkt.ptr) {
		l_free(pkt.size, pkt.ptr);
		pkt = reconstructed;
	}

	proxy_info(
		"Switching MySQL COM_QUERY session to permanent fast-forward: session_id=%u hostgroup=%d\n",
		thread_session_id, current_hostgroup);
	return enter_permanent_fast_forward(pkt, current_hostgroup);
}

bool MySQL_Session::GPFC_QueryUSE(PtrSize_t& pkt, int& handler_ret) {
	bool need_break = false;
	// This block was moved from 'handler_special_queries' to support
	// handling of 'USE' statements which are preceded by a comment.
	// For more context check issue: #3493.
	if (session_type != PROXYSQL_SESSION_CLICKHOUSE) {
		const char *qd = CurrentQuery.get_digest_text();
		bool use_db_query = false;

		if (qd != NULL) {
			if (
				(strncasecmp((char *)"USE",qd,3)==0)
				&&
				(
					(strncasecmp((char *)"USE ",qd,4)==0)
					||
					(strncasecmp((char *)"USE`",qd,4)==0)
				)
			) {
				use_db_query = true;
			}
		} else {
			if (pkt.size > (5+4) && strncasecmp((char *)"USE ", (char *)pkt.ptr+5, 4) == 0) {
				use_db_query = true;
			}
		}

		if (use_db_query) {
#ifdef PROXYSQL31
			if (reject_query_attributes_for_local_query(&pkt)) {
				if (mirror) handler_ret = -1;
				return true;
			}
#endif
			handler___status_WAITING_CLIENT_DATA___STATE_SLEEP___MYSQL_COM_QUERY_USE_DB(&pkt);

			if (mirror == false) {
				need_break = true;
				return need_break;
			} else {
				handler_ret = -1;
				return need_break;
			}
		}
	}

	return need_break;
}

int MySQL_Session::get_pkts_from_client(bool& wrong_pass, PtrSize_t& pkt) {
	int handler_ret = 0;
	unsigned char c;

__get_pkts_from_client:

	// implement a more complex logic to run even in case of mirror
	// if client_myds , this is a regular client
	// if client_myds == NULL , it is a mirror
	//     process mirror only status==WAITING_CLIENT_DATA
	for (unsigned int j=0; j< ( client_myds->PSarrayIN ? client_myds->PSarrayIN->len : 0)  || (mirror==true && status==WAITING_CLIENT_DATA) ;) {
		// Client pipelining (#5930): a client may send several commands without
		// waiting for the responses (e.g. MariaDB Connector/J batches). MySQL
		// processes them sequentially from the socket; ProxySQL used to treat any
		// packet received while a command was in flight as unexpected and to close
		// the connection. The packet is now left in PSarrayIN (FIFO) and processed
		// once the command in flight completes and the session is back to
		// WAITING_CLIENT_DATA (see handler()). A COM_QUIT received while busy keeps
		// the previous behaviour: the connection is closed immediately.
		if (mirror==false && client_pkts_must_be_deferred()) {
			const PtrSize_t* nxt_pkt = client_myds->PSarrayIN->index(0);
			const bool is_com_quit = nxt_pkt->size == sizeof(mysql_hdr) + 1
				&& *(static_cast<unsigned char*>(nxt_pkt->ptr) + sizeof(mysql_hdr)) == _MYSQL_COM_QUIT;
			if (is_com_quit == false) {
				proxy_debug(PROXY_DEBUG_MYSQL_CONNECTION, 5,
					"Session=%p , client_myds=%p . Deferring %u packet(s) from client while session is in status %d\n",
					this, client_myds, client_myds->PSarrayIN->len, status);
				return 0;
			}
		}
		if (mirror==false) {
			client_myds->PSarrayIN->remove_index(0,&pkt);
		}

#ifdef PROXYSQL31
		// Reassembly retains the first packet's header, and the stream may already
		// have queued another command. Read the current physical packet's sequence.
		const uint8_t last_packet_id = pkt.size >= sizeof(mysql_hdr)
			? static_cast<const mysql_hdr*>(pkt.ptr)->pkt_id : 0;
#endif
		switch (status) {
			case WAITING_CLIENT_DATA:
				if (pkt.size==(0xFFFFFF+sizeof(mysql_hdr))) { // we are handling a multi-packet
					GPFC_DetectedMultiPacket_SetDDS();
				}
				switch (client_myds->DSS) {
					case STATE_SLEEP_MULTI_PACKET:
						// Bound the reassembled message before growing it: no limit applied while
						// continuation packets kept coming, and the 32-bit size wrapped after ~4GiB,
						// so the next allocation was smaller than the copy into it (GHSA-w9p8-gf9c-hffr).
						if (client_myds->multi_pkt.ptr != NULL &&
							mysql_multi_packet_append_ok(client_myds->multi_pkt.size, pkt.size) == false) {
							proxy_warning("Closing client connection from %s: multi-packet message larger than %llu bytes\n",
								(client_myds->addr.addr ? client_myds->addr.addr : "unknown"),
								(unsigned long long)MYSQL_MAX_MULTI_PACKET_SIZE);
							l_free(pkt.size, pkt.ptr);
							l_free(client_myds->multi_pkt.size, client_myds->multi_pkt.ptr);
							client_myds->multi_pkt.ptr = NULL;
							client_myds->multi_pkt.size = 0;
							handler_ret = -1;
							return handler_ret;
						}
						if (handler___status_WAITING_CLIENT_DATA___STATE_SLEEP_MULTI_PACKET(pkt)) {
							// if handler___status_WAITING_CLIENT_DATA___STATE_SLEEP_MULTI_PACKET
							// returns true it meansa we need to reiterate
							goto __get_pkts_from_client;
						}
						// Note: the above function can change DSS to STATE_SLEEP
						// in that case we don't break from the witch but continue
						if (client_myds->DSS!=STATE_SLEEP) // if DSS==STATE_SLEEP , we continue
							break;
					case STATE_SLEEP:	// only this section can be executed ALSO by mirror
						command_counters->incr(thread->curtime/1000000);
						if (transaction_persistent_hostgroup==-1) {
							if (mysql_thread___set_query_lock_on_hostgroup == 0) { // behavior before 2.0.6
								current_hostgroup=default_hostgroup;
							} else {
								if (locked_on_hostgroup==-1) {
									current_hostgroup = default_hostgroup;
								} else {
									current_hostgroup = locked_on_hostgroup;
								}
							}
						}
						proxy_debug(PROXY_DEBUG_MYSQL_CONNECTION, 5, "Session=%p , client_myds=%p . Statuses: WAITING_CLIENT_DATA - STATE_SLEEP\n", this, client_myds);

						if (session_fast_forward) { // if it is fast forward
							handler_ret = GPFC_WaitingClientData_FastForwardSession(pkt);
							return handler_ret;
						}
						// A packet with an empty payload has no command byte: reading it went one
						// byte past the allocation, and the stale byte picked the command handler,
						// which could then underflow 'pkt.size - 5' (GHSA-w9p8-gf9c-hffr).
						if (mysql_command_packet_size_ok(pkt.size) == false) {
							proxy_warning("Closing client connection from %s: command packet without payload\n",
								(client_myds->addr.addr ? client_myds->addr.addr : "unknown"));
							l_free(pkt.size, pkt.ptr);
							handler_ret = -1;
							return handler_ret;
						}
						c=*((unsigned char *)pkt.ptr+sizeof(mysql_hdr));

#ifdef PROXYSQL31
						// Query attributes (#6762). A mirror session got its copy from the session
						// it mirrors, and receives a packet that was already split.
						if (mirror == false) {
							if (unlikely(query_attrs.empty() == false)) {
								query_attrs.clear(); // they belong to the previous command
							}
							query_attrs_fresh_conn_tried = false;
							command_last_packet_id = last_packet_id;
							if (c == _MYSQL_COM_QUERY
								&& (client_myds->myconn->options.client_flag & CLIENT_QUERY_ATTRIBUTES)) {
								if (GPFC_QueryAttributes(pkt, last_packet_id) == false) {
									break; // malformed: the error was sent, the command is not processed
								}
							}
						}
#endif // PROXYSQL31

						/*if (client_myds != NULL && client_myds->is_postgres == true) {
							if (session_type == PROXYSQL_SESSION_ADMIN || session_type == PROXYSQL_SESSION_STATS) {
								c = *((unsigned char*)pkt.ptr + 0);
								if (c == 'Q') {
									handler___status_WAITING_CLIENT_DATA___STATE_SLEEP___MYSQL_COM_QUERY___not_mysql(pkt);
								}
								else if (c == 'X') {
									//proxy_debug(PROXY_DEBUG_MYSQL_COM, 5, "Got COM_QUIT packet\n");
									//if (GloMyLogger) { GloMyLogger->log_audit_entry(PROXYSQL_MYSQL_AUTH_QUIT, this, NULL); }
									l_free(pkt.size, pkt.ptr);
									handler_ret = -1;
									return handler_ret;
								}
								else {
									proxy_error("Experimental feature");
									//assert(0);
								}
							}
							else {
								proxy_error("Experimental feature");
								assert(0);
							}
							break;
						}*/


						if (session_type == PROXYSQL_SESSION_CLICKHOUSE) {
							if ((enum_mysql_command)c == _MYSQL_COM_INIT_DB) {
								handler___status_WAITING_CLIENT_DATA___STATE_SLEEP___MYSQL_COM_INIT_DB_replace_CLICKHOUSE(pkt);
								c=*((unsigned char *)pkt.ptr+sizeof(mysql_hdr));
							}
						}
						client_myds->com_field_list=false; // default
						if (c == _MYSQL_COM_FIELD_LIST) {
							if (session_type == PROXYSQL_SESSION_MYSQL) {
								MySQL_Protocol *myprot=&client_myds->myprot;
								bool rcp = myprot->generate_COM_QUERY_from_COM_FIELD_LIST(&pkt);
								if (rcp) {
									// all went well
									c=*((unsigned char *)pkt.ptr+sizeof(mysql_hdr));
									client_myds->com_field_list=true;
								} else {
									// parsing failed, proxysql will return not suppported command
								}
							}
						}
						switch ((enum_mysql_command)c) {
							case _MYSQL_COM_QUERY:
								{
									const char* schemaname { client_myds->myconn->userinfo->schemaname };
									const char* recv_query { static_cast<char*>(pkt.ptr) + 5 };
									const uint32_t recv_query_sz { pkt.size - 5 };

									proxy_debug(PROXY_DEBUG_MYSQL_COM, 5, "Processing received query"
										"   session=%p session_type=%d schemaname=\"%s\" query=\"%.*s\"\n",
										this, session_type, schemaname ? schemaname : "", recv_query_sz, recv_query
									);
								}

								__sync_add_and_fetch(&thread->status_variables.stvar[st_var_queries],1);
								if (session_type == PROXYSQL_SESSION_MYSQL) {
									bool rc_break=false;
									bool lock_hostgroup = false;
									if (session_fast_forward == SESSION_FORWARD_TYPE_NONE) {
										// Note: CurrentQuery sees the query as sent by the client.
										// shortly after, the packets it used to contain the query will be deallocated
										CurrentQuery.begin((unsigned char *)pkt.ptr,pkt.size,true);
									}
									rc_break=handler_special_queries(&pkt);
									if (rc_break==true) {
										if (mirror==false) {
											// track also special queries
											//RequestEnd(NULL);
											// we moved this inside handler_special_queries()
											// because a pointer was becoming invalid
											break;
										} else {
											handler_ret = -1;
											return handler_ret;
										}
									}
									timespec begint;
									timespec endt;
									if (thread->variables.stats_time_query_processor) {
										clock_gettime(CLOCK_THREAD_CPUTIME_ID,&begint);
									}
									qpo= GloMyQPro->process_query(this,pkt.ptr,pkt.size,&CurrentQuery);
									if (thread->variables.stats_time_query_processor) {
										clock_gettime(CLOCK_THREAD_CPUTIME_ID,&endt);
										thread->status_variables.stvar[st_var_query_processor_time]=thread->status_variables.stvar[st_var_query_processor_time] +
											(endt.tv_sec*1000000000+endt.tv_nsec) -
											(begint.tv_sec*1000000000+begint.tv_nsec);
									}
									// TODO(plugin-query-hook): inject pre-execution
									// hook dispatch here for the COM_QUERY codepath,
									// after CurrentQuery is populated. See
									// ProxySQL_Plugin.h "STATUS (chassis ABI 2 —
									// initial baseline)".
									assert(qpo);	// GloMyQPro->process_mysql_query() should always return a qpo
#ifdef PROXYSQL31
									// The result of a query can depend on its attributes, and the cache
									// key is the SQL text only: such a query is neither served from the
									// result cache nor stored in it (#6762).
									if (unlikely(query_attrs.empty() == false)) {
										qpo->cache_ttl = 0;
									}
#endif // PROXYSQL31

									{
										bool need_break = GPFC_QueryUSE(pkt, handler_ret);
										if (handler_ret == -1) {
											return handler_ret;
										} else if (need_break == true) {
											break;
										}
									}

									if (qpo->max_lag_ms >= 0) {
										thread->status_variables.stvar[st_var_queries_with_max_lag_ms]++;
									}
									rc_break=handler___status_WAITING_CLIENT_DATA___STATE_SLEEP___MYSQL_COM_QUERY_qpo(&pkt, &lock_hostgroup);
									if (mirror==false && rc_break==false) {
										if (mysql_thread___automatic_detect_sqli) {
											if (handler___status_WAITING_CLIENT_DATA___STATE_SLEEP___MYSQL_COM_QUERY_detect_SQLi()) {
												handler_ret = -1;
												return handler_ret;
											}
										}
										// AI-based anomaly detection now lives in the genai
										// plugin and runs through the plugin query hook
										// below; the in-core PROXYSQLGENAI block was removed
										// in Step 3 of the GenAI plugin carve-out.

										// Plugin pre-execution query hook (Step 2 ABI extension).
										// Gated on PROXYSQL40 because the chassis types
										// (ProxySQL_PluginProtocol, ProxySQL_PluginQueryHook*)
										// are only declared when ProxySQL_Plugin.h is compiled
										// with PROXYSQL40 defined — v3.0/v3.1 dbg builds set
										// neither and would fail to compile this block.
#ifdef PROXYSQL40
										// Lock-free fast path: skip the dispatch entirely when no
										// plugin has registered a hook for the MySQL protocol.
										if (proxysql_has_configured_plugin_query_hook(ProxySQL_PluginProtocol::mysql)) {
											const char* hook_user = "";
											const char* hook_addr = "";
											const char* hook_schema = "";
											if (client_myds && client_myds->myconn && client_myds->myconn->userinfo) {
												if (client_myds->myconn->userinfo->username)
													hook_user = client_myds->myconn->userinfo->username;
												if (client_myds->myconn->userinfo->schemaname)
													hook_schema = client_myds->myconn->userinfo->schemaname;
											}
											if (client_myds && client_myds->addr.addr)
												hook_addr = client_myds->addr.addr;
											ProxySQL_PluginQueryHookPayload hook_payload {
												hook_user, hook_addr, hook_schema,
												(const char*)CurrentQuery.QueryPointer,
												static_cast<uint32_t>(CurrentQuery.QueryLength)
											};
											ProxySQL_PluginQueryHookResult hook_result {
												ProxySQL_PluginQueryHookAction::allow, std::string()
											};
											if (proxysql_dispatch_configured_plugin_query_hook(
													ProxySQL_PluginProtocol::mysql, hook_payload, hook_result) &&
												hook_result.action == ProxySQL_PluginQueryHookAction::deny) {
												const char* msg = hook_result.message.empty() ?
													"Query blocked by plugin" : hook_result.message.c_str();
												client_myds->DSS = STATE_QUERY_SENT_NET;
												client_myds->myprot.generate_pkt_ERR(true, NULL, NULL, 1, 1313,
													(char*)"HY000", (char*)msg, true);
												RequestEnd(NULL, 1313, msg);
												handler_ret = -1;
												return handler_ret;
											}
										}
#endif /* PROXYSQL40 */
									}
									if (rc_break==true) {
										if (mirror==false) {
											break;
										} else {
											handler_ret = -1;
											return handler_ret;
										}
									}
									if (mirror==false) {
										handler___status_WAITING_CLIENT_DATA___STATE_SLEEP___MYSQL_COM_QUERY___create_mirror_session();
									}

									if (autocommit_on_hostgroup>=0) {
									}
									if (mysql_thread___set_query_lock_on_hostgroup == 1) { // algorithm introduced in 2.0.6
										if (locked_on_hostgroup < 0) {
											if (lock_hostgroup) {
												// we are locking on hostgroup now
												if ( qpo->destination_hostgroup >= 0 ) {
													if (transaction_persistent_hostgroup == -1) {
														current_hostgroup=qpo->destination_hostgroup;
													}
												}
												locked_on_hostgroup = current_hostgroup;
												thread->status_variables.stvar[st_var_hostgroup_locked]++;
												thread->status_variables.stvar[st_var_hostgroup_locked_set_cmds]++;
											}
										}
										if (locked_on_hostgroup >= 0) {
											if (current_hostgroup != locked_on_hostgroup) {
												client_myds->DSS=STATE_QUERY_SENT_NET;
												int l = CurrentQuery.QueryLength;
												char *end = (char *)"";
												if (l>256) {
													l=253;
													end = (char *)"...";
												}
												string nqn = string((char *)CurrentQuery.QueryPointer,l);
												char *err_msg = (char *)"Session trying to reach HG %d while locked on HG %d . Rejecting query: %s";
												char *buf = (char *)malloc(strlen(err_msg)+strlen(nqn.c_str())+strlen(end)+64);
snprintf(buf, strlen(err_msg)+strlen(nqn.c_str())+strlen(end)+64, err_msg, current_hostgroup, locked_on_hostgroup, nqn.c_str());
												client_myds->myprot.generate_pkt_ERR(true,NULL,NULL,client_myds->pkt_sid+1,9005,(char *)"HY000",buf, true);
												thread->status_variables.stvar[st_var_hostgroup_locked_queries]++;
												RequestEnd(NULL, 9005, buf);
												free(buf);
												l_free(pkt.size,pkt.ptr);
												break;
											}
										}
									}
									if (mirror == false && session_type == PROXYSQL_SESSION_MYSQL &&
										client_myds->com_field_list == false &&
										qpo->switch_to_fast_forward) {
										handler_ret = GPFC_QueryRule_SwitchToFastForward(pkt);
										if (handler_ret != 0) {
											return handler_ret;
										}
										break;
									}
									mybe=find_or_create_backend(current_hostgroup);
									status=PROCESSING_QUERY;
									// set query retries
									mybe->server_myds->query_retries_on_failure=mysql_thread___query_retries_on_failure;
									// if a number of retries is set in mysql_query_rules, that takes priority
									if (qpo) {
										if (qpo->retries >= 0) {
											mybe->server_myds->query_retries_on_failure=qpo->retries;
										}
									}
									mybe->server_myds->connect_retries_on_failure=mysql_thread___connect_retries_on_failure;
									mybe->server_myds->wait_until=0;
									pause_until=0;
									if (mysql_thread___default_query_delay) {
										pause_until=thread->curtime+mysql_thread___default_query_delay*1000;
									}
									if (qpo) {
										if (qpo->delay > 0) {
											if (pause_until==0)
												pause_until=thread->curtime;
											pause_until+=qpo->delay*1000;
										}
									}


									proxy_debug(PROXY_DEBUG_MYSQL_COM, 5, "Received query to be processed with MariaDB Client library\n");
									mybe->server_myds->killed_at=0;
									mybe->server_myds->kill_type=0;
									if (GloMyLdapAuth) {
										if (session_type==PROXYSQL_SESSION_MYSQL) {
											if (mysql_thread___add_ldap_user_comment && strlen(mysql_thread___add_ldap_user_comment)) {
												add_ldap_comment_to_pkt(&pkt);
											}
										}
									}
									mybe->server_myds->mysql_real_query.init(&pkt);
#ifdef PROXYSQL31
									if (unlikely(mysql_thread___backend_pipeline_shadow)) pipeline_shadow_begin();
#endif
									mybe->server_myds->statuses.questions++;
									client_myds->setDSS_STATE_QUERY_SENT_NET();
								} else {
									handler___status_WAITING_CLIENT_DATA___STATE_SLEEP___MYSQL_COM_QUERY___not_mysql(pkt);
								}
								break;
							case _MYSQL_COM_STMT_PREPARE:
							case _MYSQL_COM_STMT_EXECUTE:
							case _MYSQL_COM_STMT_RESET:
							case _MYSQL_COM_STMT_CLOSE:
							case _MYSQL_COM_STMT_SEND_LONG_DATA:
								GPFC_PreparedStatements(pkt, c);
								break;
							case _MYSQL_COM_BINLOG_DUMP:
							case _MYSQL_COM_BINLOG_DUMP_GTID:
							case _MYSQL_COM_REGISTER_SLAVE:
								handler_ret = GPFC_Replication_SwitchToFastForward(pkt, c);
								if (handler_ret) { return handler_ret; }
								break;
							case _MYSQL_COM_QUIT:
								proxy_debug(PROXY_DEBUG_MYSQL_COM, 5, "Got COM_QUIT packet\n");
								if (GloMyLogger) { GloMyLogger->log_audit_entry(PROXYSQL_MYSQL_AUTH_QUIT, this, NULL); }
								l_free(pkt.size,pkt.ptr);
								handler_ret = -1;
								return handler_ret;
								break;
							default:
								// in this switch we only handle the most common commands.
								// The not common commands are handled by "default" , that
								// calls the following function
								// handler___status_WAITING_CLIENT_DATA___STATE_SLEEP___MYSQL_COM__various
								if (handler___status_WAITING_CLIENT_DATA___STATE_SLEEP___MYSQL_COM__various(&pkt, &wrong_pass)==false) {
									// If even this cannot find the command, we return an error to the client
									proxy_error("RECEIVED AN UNKNOWN COMMAND: %d -- PLEASE REPORT A BUG\n", c);
									l_free(pkt.size,pkt.ptr);
									handler_ret = -1; // immediately drop the connection
									return handler_ret;
								}
								break;
						}
						break;
					default:
						handler___status_WAITING_CLIENT_DATA___default();
						handler_ret = -1;
						return handler_ret;
						break;
				}
				break;
			default:
				handler_ret = GPFC_Statuses2(wrong_pass, pkt);
				if (handler_ret != 0) {
					return handler_ret;
				}
		}
	}
	return handler_ret;
}
// end of MySQL_Session::get_pkts_from_client()

/**
 * @brief Handler for processing query errors and checking backend connection status.
 *
 * This function handles query errors and checks the status of the backend connection.
 * It evaluates the server status and takes appropriate actions based on specific conditions.
 *
 * @param myds Pointer to the MySQL data stream associated with the session.
 *
 * @return Returns an integer status code indicating the result of the error handling:
 * - 0: No action required, query processing can continue.
 * - 1: Retry required due to backend connection status, query processing needs to be retried.
 * - -1: Error encountered, query processing cannot continue.
 */

int MySQL_Session::handler_ProcessingQueryError_CheckBackendConnectionStatus(MySQL_Data_Stream *myds) {
	MySQL_Connection *myconn = myds->myconn;
	// the query failed
	if (myconn->IsServerOffline()) {
		// Set maximum connect time if connect timeout is configured
		if (mysql_thread___connect_timeout_server_max) {
			myds->max_connect_time=thread->curtime+mysql_thread___connect_timeout_server_max*1000;
		}

		// Variables to track retry and error conditions
		bool retry_conn=false;
		if (myconn->server_status==MYSQL_SERVER_STATUS_SHUNNED_REPLICATION_LAG) {
			thread->status_variables.stvar[st_var_backend_lagging_during_query]++;
			proxy_error("Detected a lagging server during query: %s, %d, session_id:%u\n", myconn->parent->address, myconn->parent->port, this->thread_session_id);
			MyHGM->p_update_mysql_error_counter(p_mysql_error_type::proxysql, myconn->parent->myhgc->hid, myconn->parent->address, myconn->parent->port, ER_PROXYSQL_LAGGING_SRV);
		} else if (myconn->server_status == MYSQL_SERVER_STATUS_ONLINE && myconn->parent->myhgc->online_servers_within_threshold() == false) {
			//proxy_error("Number of online servers detected in a hostgroup exceeds the configured maximum online servers. %s, %d, hostgroup:%u, num_online_servers:%u, max_online_servers:%u, session_id:%u\n",
			//	myconn->parent->address, myconn->parent->port, myconn->parent->myhgc->hid, num_online_servers, myconn->parent->myhgc->attributes.max_num_online_servers, this->thread_session_id);
			myconn->parent->myhgc->log_num_online_server_count_error();
		} else {
			thread->status_variables.stvar[st_var_backend_offline_during_query]++;
			proxy_error("Detected an offline server during query: %s, %d, session_id:%u\n", myconn->parent->address, myconn->parent->port, this->thread_session_id);
			MyHGM->p_update_mysql_error_counter(p_mysql_error_type::proxysql, myconn->parent->myhgc->hid, myconn->parent->address, myconn->parent->port, ER_PROXYSQL_OFFLINE_SRV);
		}

		// Retry the query if retries are allowed and conditions permit
		if (myds->query_retries_on_failure > 0) {
			myds->query_retries_on_failure--;
			if (CurrentQuery.multi_result==false && (myds->myconn->reusable==true) && myds->myconn->IsActiveTransaction()==false && myds->myconn->MultiplexDisabled()==false) {
				if (myds->myconn->MyRS && myds->myconn->MyRS->transfer_started) {
				// transfer to frontend has started, we cannot retry
				} else {
					retry_conn=true;
					proxy_warning("Retrying query.\n");
				}
			}
		}

		// Destroy MySQL connection from pool and reset file descriptor
		myds->destroy_MySQL_Connection_From_Pool(false);
		myds->fd=0;
		if (retry_conn) {
#ifdef PROXYSQL31
			// A buffered response may already have advanced the frontend sequence.
			client_myds->pkt_sid = command_last_packet_id;
#endif
			myds->DSS=STATE_NOT_INITIALIZED;
			// Sets the previous status of the MySQL session according to the current status.
			set_previous_status_mode3();
			return 1;
		}
		return -1;
	}
	return 0;
}

void MySQL_Session::SetQueryTimeout(const MySQL_Connection* myconn) {
	mybe->server_myds->wait_until=0;
	if (qpo) {
		if (qpo->timeout > 0) {
			unsigned long long qr_timeout=qpo->timeout;
			mybe->server_myds->wait_until=thread->curtime;
			mybe->server_myds->wait_until+=qr_timeout*1000;
		}
	}
	// Per-hostgroup override from mysql_hostgroup_attributes.hostgroup_settings.default_query_timeout.
	// Beats mysql-default_query_timeout but loses to a query rule timeout set above. Single load
	// so the value tested is the value applied; admin reload may write the field concurrently.
	// The chain is guarded defensively even though SetQueryTimeout's call site keeps it populated.
	const int32_t hg_default_query_timeout_ms =
		(myconn && myconn->parent && myconn->parent->myhgc)
			? myconn->parent->myhgc->attributes.default_query_timeout
			: -1;
	if (mybe->server_myds->wait_until == 0 && hg_default_query_timeout_ms > 0) {
		mybe->server_myds->wait_until =
			thread->curtime + static_cast<unsigned long long>(hg_default_query_timeout_ms) * 1000;
	}
	if (mysql_thread___default_query_timeout) {
		if (mybe->server_myds->wait_until==0) {
			mybe->server_myds->wait_until=thread->curtime;
			unsigned long long def_query_timeout=mysql_thread___default_query_timeout;
			mybe->server_myds->wait_until+=def_query_timeout*1000;
		}
	}
}

// this function used to be inline.
// now it returns:
// true: NEXT_IMMEDIATE(st) needs to be called
// false: continue
bool MySQL_Session::handler_rc0_PROCESSING_STMT_PREPARE(enum session_status& st, MySQL_Data_Stream *myds, bool& prepared_stmt_with_no_params) {
	thread->status_variables.stvar[st_var_backend_stmt_prepare]++;
	GloMyStmt->wrlock();
	uint32_t client_stmtid=0;
	uint64_t global_stmtid;
	//bool is_new;
	MySQL_STMT_Global_info *stmt_info=NULL;
	stmt_info=GloMyStmt->add_prepared_statement(
		(char *)client_myds->myconn->userinfo->username,
		(char *)client_myds->myconn->userinfo->schemaname,
		(char *)CurrentQuery.QueryPointer,
		CurrentQuery.QueryLength,
		CurrentQuery.QueryParserArgs.first_comment,
		CurrentQuery.mysql_stmt,
		false);
	stmt_info->set_digest(CurrentQuery.QueryParserArgs.digest_text, CurrentQuery.QueryParserArgs.digest,
		CurrentQuery.MyComQueryCmd);
	global_stmtid=stmt_info->statement_id;
	myds->myconn->local_stmts->backend_insert(global_stmtid,CurrentQuery.mysql_stmt);
	// We only perform the generation for a new 'client_stmt_id' when there is no previous status, this
	// is, when 'PROCESSING_STMT_PREPARE' is reached directly without transitioning from a previous status
	// like 'PROCESSING_STMT_EXECUTE'. The same condition needs to hold for setting 'stmt_client_id',
	// otherwise we could be resetting it's current value from the previous state.
	if (previous_status.size() == 0) {
		client_stmtid=client_myds->myconn->local_stmts->generate_new_client_stmt_id(global_stmtid);
		CurrentQuery.stmt_client_id=client_stmtid;
	}
	CurrentQuery.mysql_stmt=NULL;

	// When first_comment_parsing is set to 1 (before query rules) or 3 (before_and_after query rules),
	// query rules may strip the min_gtid annotation during STMT_PREPARE. Persist it per client
	// statement ID so that STMT_EXECUTE can restore the original routing constraint.
	// For more context, refer to https://github.com/sysown/proxysql/issues/5384
	int first_comment_parsing = mysql_thread___query_processor_first_comment_parsing;
	if (previous_status.size() == 0 && (first_comment_parsing == 1 || first_comment_parsing == 3)) {
		client_myds->myconn->local_stmts->set_client_min_gtid(client_stmtid, qpo->min_gtid);
	}

	st=status;
	size_t sts=previous_status.size();
	if (sts) {
		myds->myconn->async_state_machine=ASYNC_IDLE;
		myds->DSS=STATE_MARIADB_GENERIC;
		st=previous_status.top();
		previous_status.pop();
		GloMyStmt->unlock();
		return true;
		//NEXT_IMMEDIATE(st);
	} else {
		client_myds->myprot.generate_STMT_PREPARE_RESPONSE(client_myds->pkt_sid+1,stmt_info,client_stmtid);
		if (stmt_info->num_params == 0) {
			prepared_stmt_with_no_params = true;
		}
		LogQuery(myds);
		GloMyStmt->unlock();
	}
	return false;
}


// this function used to be inline
void MySQL_Session::handler_rc0_PROCESSING_STMT_EXECUTE(MySQL_Data_Stream *myds) {
	thread->status_variables.stvar[st_var_backend_stmt_execute]++;
	PROXY_TRACE2();
	// After several results the statement handle describes the last one, not
	// the statement: do not use it to update the statement's metadata.
	if (CurrentQuery.mysql_stmt && CurrentQuery.multi_result == false) {
		// See issue #1574. Metadata needs to be updated in case of need also
		// during STMT_EXECUTE, so a failure in the prepared statement
		// metadata cache is only hit once. This way we ensure that the next
		// 'PREPARE' will be answered with the properly updated metadata.
		/********************************************************************/
		// Lock the global statement manager
		GloMyStmt->wrlock();
		// Update the global prepared statement metadata
		MySQL_STMT_Global_info *stmt_info = GloMyStmt->find_prepared_statement_by_stmt_id(CurrentQuery.stmt_global_id, false);
		stmt_info->update_metadata(CurrentQuery.mysql_stmt);
		// Unlock the global statement manager
		GloMyStmt->unlock();
		/********************************************************************/
	}
	MySQL_Stmt_Result_to_MySQL_wire(CurrentQuery.mysql_stmt, myds->myconn);
	LogQuery(myds);
	cleanup_stmt_execute();
}

void MySQL_Session::cleanup_stmt_execute() {
	if (CurrentQuery.stmt_meta) {
		// free for all the buffer types in which we allocate.
		// This must happen before SLDH->reset(): a parameter sent via
		// COM_STMT_SEND_LONG_DATA points to the SLDH buffer instead of a buffer
		// allocated by get_binds_from_pkt(), even for temporal types. That buffer
		// is owned (and freed) by SLDH, so freeing it here too is a double-free.
		for (int i = 0; i < CurrentQuery.stmt_meta->num_params; i++) {
			enum enum_field_types buffer_type =
				CurrentQuery.stmt_meta->binds[i].buffer_type;

			if (
				(buffer_type == MYSQL_TYPE_TIME) ||
				(buffer_type == MYSQL_TYPE_DATE) ||
				(buffer_type == MYSQL_TYPE_TIMESTAMP) ||
				(buffer_type == MYSQL_TYPE_DATETIME)
			) {
				void *buffer = CurrentQuery.stmt_meta->binds[i].buffer;
				unsigned long *long_data_size = NULL;
				my_bool *long_data_is_null = NULL;
				if (buffer && buffer != SLDH->get(CurrentQuery.stmt_meta->stmt_id, i, &long_data_size, &long_data_is_null)) {
					free(buffer);
				}
			}
			// The stmt_execute_metadata_t is cached in sess_STMTs_meta and reused
			// across executes. For every non-TIME parameter, binds[i].buffer does
			// NOT own memory: it aliases either the STMT_EXECUTE packet freed
			// below (stmt_meta->pkt) or an SLDH long-data buffer freed below via
			// SLDH->reset(). Leaving those pointers set makes them dangle until the
			// next get_binds_from_pkt() re-points them. That re-point normally
			// happens before use, but when a session spans multiple hostgroups the
			// STMT_EXECUTE takes the lazy-prepare re-entrant path, opening a window
			// where the cached, dangling binds can be consumed against freed memory
			// (issue #5883). Null every buffer here so no dangling alias survives.
			CurrentQuery.stmt_meta->binds[i].buffer = NULL;
		}

		if (CurrentQuery.stmt_meta->pkt) {
			uint32_t stmt_global_id=0;
			memcpy(&stmt_global_id,(char *)(CurrentQuery.stmt_meta->pkt)+5,sizeof(uint32_t));
			SLDH->reset(stmt_global_id);
			free(CurrentQuery.stmt_meta->pkt);
			CurrentQuery.stmt_meta->pkt=NULL;
		}
	}
	CurrentQuery.mysql_stmt=NULL;
}

// this function used to be inline.
// now it returns:
// true: NEXT_IMMEDIATE(CONNECTING_SERVER) needs to be called
// false: continue
bool MySQL_Session::handler_minus1_ClientLibraryError(MySQL_Data_Stream *myds, int myerr, char **errmsg) {
	MySQL_Connection *myconn = myds->myconn;
	bool retry_conn=false;
	// client error, serious
	detected_broken_connection(__FILE__ , __LINE__ , __func__ , "running query", myconn, myerr, mysql_error(myconn->mysql) , true);
	if (myds->query_retries_on_failure > 0) {
		myds->query_retries_on_failure--;
		// A result of a multi-result request was already sent: never retry it.
		if (CurrentQuery.multi_result==false && (myds->myconn->reusable==true) && myds->myconn->IsActiveTransaction()==false && myds->myconn->MultiplexDisabled()==false) {
			if (myds->myconn->MyRS && myds->myconn->MyRS->transfer_started) {
			// transfer to frontend has started, we cannot retry
			} else {
				if (myds->myconn->mysql->server_status & SERVER_MORE_RESULTS_EXIST) {
					// transfer to frontend has started, because this is, at least,
					// the second resultset coming from the server
					// we cannot retry
					proxy_warning("Disabling query retry because SERVER_MORE_RESULTS_EXIST is set\n");
				} else {
					retry_conn=true;
					proxy_warning("Retrying query.\n");
				}
			}
		}
	}
	myds->destroy_MySQL_Connection_From_Pool(false);
	myds->fd=0;
	if (retry_conn) {
#ifdef PROXYSQL31
		// A buffered response may already have advanced the frontend sequence.
		client_myds->pkt_sid = command_last_packet_id;
#endif
		myds->DSS=STATE_NOT_INITIALIZED;
		// Sets the previous status of the MySQL session according to the current status.
		set_previous_status_mode3();
		if (*errmsg) {
			free(*errmsg);
			*errmsg = NULL;
		}
		return true;
	}
	if (*errmsg) {
		free(*errmsg);
		*errmsg = NULL;
	}
	return false;
}


// this function was inline
void MySQL_Session::handler_minus1_LogErrorDuringQuery(MySQL_Connection *myconn, int myerr, char *errmsg) {
	if (mysql_thread___verbose_query_error) {
		proxy_warning("Error during query on (%d,%s,%d,%lu) , user \"%s@%s\" , schema \"%s\" , %d, %s . digest_text = \"%s\"\n", myconn->parent->myhgc->hid, myconn->parent->address, myconn->parent->port, myconn->get_mysql_thread_id(), client_myds->myconn->userinfo->username, (client_myds->addr.addr ? client_myds->addr.addr : (char *)"unknown" ), client_myds->myconn->userinfo->schemaname, myerr, ( errmsg ? errmsg : mysql_error(myconn->mysql)), CurrentQuery.QueryParserArgs.digest_text );
	} else {
		proxy_warning("Error during query on (%d,%s,%d,%lu): %d, %s\n", myconn->parent->myhgc->hid, myconn->parent->address, myconn->parent->port, myconn->get_mysql_thread_id(), myerr, ( errmsg ? errmsg : mysql_error(myconn->mysql)));
	}
	MyHGM->add_mysql_errors(myconn->parent->myhgc->hid, myconn->parent->address, myconn->parent->port, client_myds->myconn->userinfo->username, (client_myds->addr.addr ? client_myds->addr.addr : (char *)"unknown" ), client_myds->myconn->userinfo->schemaname, myerr, (char *)( errmsg ? errmsg : mysql_error(myconn->mysql)));
}


// this function used to be inline.
// now it returns:
// true:
//		if handler_ret == -1 : return
//		if handler_ret == 0 : NEXT_IMMEDIATE(CONNECTING_SERVER) needs to be called
// false: continue
bool MySQL_Session::handler_minus1_HandleErrorCodes(MySQL_Data_Stream *myds, int myerr, char **errmsg, int& handler_ret) {
	bool retry_conn=false;
	MySQL_Connection * myconn = myds->myconn;
	handler_ret = 0; // default
	switch (myerr) {
		case 1317:  // Query execution was interrupted
			if (killed==true) { // this session is being kiled
				handler_ret = -1;
				return true;
			}
			if (myds->killed_at) {
				// we intentionally killed the query
				break;
			}
			break;
		case 1047: // WSREP has not yet prepared node for application use
		case 1053: // Server shutdown in progress
			myconn->parent->connect_error(myerr);
			if (myds->query_retries_on_failure > 0) {
				myds->query_retries_on_failure--;
				// A result of a multi-result request was already sent: never retry it.
				if (CurrentQuery.multi_result==false && (myds->myconn->reusable==true) && myds->myconn->IsActiveTransaction()==false && myds->myconn->MultiplexDisabled()==false) {
					retry_conn=true;
					proxy_warning("Retrying query.\n");
				}
			}
			switch (myerr) {
				case 1047: // WSREP has not yet prepared node for application use
				case 1053: // Server shutdown in progress
					myds->destroy_MySQL_Connection_From_Pool(false);
					break;
				default:
					if (mysql_thread___reset_connection_algorithm == 2 && myds->myconn->healthy) {
						create_new_session_and_reset_connection(myds);
					} else {
						myds->destroy_MySQL_Connection_From_Pool(true);
					}
					break;
			}
			myconn = myds->myconn;
			myds->fd=0;
			if (retry_conn) {
				myds->DSS=STATE_NOT_INITIALIZED;
				// Sets the previous status of the MySQL session according to the current status.
				set_previous_status_mode3(false);
				if (*errmsg) {
					free(*errmsg);
					*errmsg = NULL;
				}
				return true; // it will call NEXT_IMMEDIATE(CONNECTING_SERVER);
				//NEXT_IMMEDIATE(CONNECTING_SERVER);
			}
			//handler_ret = -1;
			//return handler_ret;
			break;
		case 1153: // ER_NET_PACKET_TOO_LARGE
			proxy_warning("Error ER_NET_PACKET_TOO_LARGE during query on (%d,%s,%d,%lu): %d, %s\n", myconn->parent->myhgc->hid, myconn->parent->address, myconn->parent->port, myconn->get_mysql_thread_id(), myerr, mysql_error(myconn->mysql));
			break;
		default:
			break; // continue normally
	}
	return false;
}

// this function used to be inline.
void MySQL_Session::handler_minus1_GenerateErrorMessage(MySQL_Data_Stream *myds, MySQL_Connection *myconn, bool& wrong_pass) {
	switch (status) {
		case PROCESSING_QUERY:
			if (myconn) {
				MySQL_Result_to_MySQL_wire(myconn->mysql, myconn->MyRS, myconn->warning_count, myds);
			} else {
				MySQL_Result_to_MySQL_wire(NULL, NULL, 0, myds);
			}
			break;
		case PROCESSING_STMT_PREPARE:
			{
				char sqlstate[10];
				if (myconn && myconn->mysql) {
					snprintf(sqlstate, sizeof(sqlstate), "%s", mysql_sqlstate(myconn->mysql));
					client_myds->myprot.generate_pkt_ERR(true,NULL,NULL,client_myds->pkt_sid+1,mysql_errno(myconn->mysql),sqlstate,(char *)mysql_stmt_error(myconn->query.stmt));
					GloMyLogger->log_audit_entry(PROXYSQL_MYSQL_AUTH_CLOSE, this, NULL);
				} else {
					client_myds->myprot.generate_pkt_ERR(true,NULL,NULL,client_myds->pkt_sid+1, 2013, (char *)"HY000" ,(char *)"Lost connection to MySQL server during query");
					GloMyLogger->log_audit_entry(PROXYSQL_MYSQL_AUTH_CLOSE, this, NULL);
				}
				client_myds->pkt_sid++;
				if (previous_status.size()) {
					// an STMT_PREPARE failed
					// we have a previous status, probably STMT_EXECUTE,
					//    but returning to that status is not safe after STMT_PREPARE failed
					// for this reason we exit immediately
					wrong_pass=true;
				}
			}
			break;
		case PROCESSING_STMT_EXECUTE:
			{
				char sqlstate[10];
				if (myconn && myconn->mysql) {
					if (myconn->MyRS) {
						PROXY_TRACE2();
						myds->sess->handler_rc0_PROCESSING_STMT_EXECUTE(myds);
					} else {
						snprintf(sqlstate, sizeof(sqlstate), "%s", mysql_sqlstate(myconn->mysql));
						client_myds->myprot.generate_pkt_ERR(true,NULL,NULL,client_myds->pkt_sid+1,mysql_errno(myconn->mysql),sqlstate,(char *)mysql_stmt_error(myconn->query.stmt));
					}
				} else {
					client_myds->myprot.generate_pkt_ERR(true,NULL,NULL,client_myds->pkt_sid+1, 2013, (char *)"HY000" ,(char *)"Lost connection to MySQL server during query");
				}
				client_myds->pkt_sid++;
			}
			break;
		default:
			// LCOV_EXCL_START
			assert(0);
			break;
			// LCOV_EXCL_STOP
	}
}

// this function was inline
void MySQL_Session::handler_minus1_HandleBackendConnection(MySQL_Data_Stream *myds, MySQL_Connection *myconn) {
	if (myds->myconn) {
		myds->myconn->reduce_auto_increment_delay_token();
		// Failed statements can leave a transaction open without setting IN_TRANS (#6611).
		if (transaction_persistent && transaction_persistent_hostgroup == -1 && myconn->IsActiveTransaction())
			transaction_persistent_hostgroup = current_hostgroup;
		if (mysql_thread___multiplexing && (myds->myconn->reusable==true) && myds->myconn->IsActiveTransaction()==false && myds->myconn->MultiplexDisabled()==false) {
			myds->DSS=STATE_NOT_INITIALIZED;
			if (mysql_thread___autocommit_false_not_reusable && myds->myconn->IsAutoCommit()==false) {
				if (mysql_thread___reset_connection_algorithm == 2 && myds->myconn->healthy) {
					create_new_session_and_reset_connection(myds);
				} else {
					myds->destroy_MySQL_Connection_From_Pool(true);
				}
			} else {
				myds->return_MySQL_Connection_To_Pool();
			}
		} else {
			myconn->async_state_machine=ASYNC_IDLE;
			myds->DSS=STATE_MARIADB_GENERIC;
		}
	}
}

// this function was inline
#ifdef PROXYSQL31
bool MySQL_Session::warning_prediction(MySQL_Connection* conn, int observed) {
	const auto* stmt = CurrentQuery.stmt_info;
	const char* digest = stmt ? stmt->digest_text : CurrentQuery.QueryParserArgs.digest_text;
	const auto identity = conn->userinfo->hash;
	const uint32_t context = identity ^ (identity >> 32) ^ conn->var_hash[SQL_SQL_MODE] ^
		(conn->parent->myhgc->hid * 2654435761u);
	return mysql_query_classification_cache().warning_prediction(digest, context, thread->curtime / 1000000, observed);
}

// Observe fresh COM_QUERY and COM_STMT_EXECUTE requests. Pinned sessions keep their backend
// and never enter SQL classification, even when the matched rule says allow.
// Only a client that negotiated it can send several statements at once. A digest cut at
// its length limits does not show whether another one follows.
static bool may_hold_more_statements(const char* digest, unsigned long long query_length, unsigned long client_flag) {
	if (!(client_flag & CLIENT_MULTI_STATEMENTS)) return false;
	const size_t length = strlen(digest);
	const char* semicolon = strchr(digest, ';');
	return (semicolon && semicolon != digest + length - 1) ||
		length + 1 >= (size_t)mysql_thread___query_digests_max_digest_length ||
		query_length > (unsigned long long)mysql_thread___query_digests_max_query_length;
}

void MySQL_Session::pipeline_shadow_begin() {
	using namespace backend_pipeline;
	// Only this worker can fill its batches. A queue on another worker
	// or in another hostgroup is not evidence of local checkout pressure.
	pipeline_shadow = {};
	const int mode = thread->pipeline_mode_for(current_hostgroup);
	if (!mode || (mode == 1 && (thread->waiter_lists.empty() ||
	    thread->waiter_lists.empty(current_hostgroup)))) return;
	if (!mysql_thread___multiplexing || session_type != PROXYSQL_SESSION_MYSQL || mirror ||
	    !qpo || qpo->multiplex == 0 || qpo->sticky_conn > 0 || locked_on_hostgroup >= 0 ||
	    transaction_persistent_hostgroup >= 0 || session_fast_forward != SESSION_FORWARD_TYPE_NONE ||
	    mybe->server_myds->DSS != STATE_NOT_INITIALIZED) return;
	if (has_any_backend()) return;

	auto* counts = thread->status_variables.stvar;
	++counts[st_var_pipeline_evaluated];
	if (!qpo->pipeline.allows(current_hostgroup) || qpo->create_new_conn || qpo->min_gtid ||
	    qpo->gtid_from_hostgroup >= 0 || qpo->max_lag_ms >= 0 ||
	    qpo->mirror_hostgroup >= 0 || qpo->mirror_flagOUT >= 0 || !query_attrs.empty() ||
	    qpo->delay > 0 || mysql_thread___default_query_delay ||
	    client_myds->com_field_list || use_ldap_auth || passthrough_credential || default_hostgroup < 0) {
		++counts[st_var_pipeline_reject_policy];
		return;
	}
	auto* client = client_myds->myconn;
	if (!autocommit || sending_set_autocommit ||
	    pending_tracked_set || committing_tracked_set || user_variable_backend_authoritative ||
	    client->var_hash[SQL_NEXT_ISOLATION_LEVEL] ||
	    client->var_hash[SQL_NEXT_TRANSACTION_READ] || current_query_user_variable_unsafe_fallback) {
		++counts[st_var_pipeline_reject_state];
		return;
	}
	// Admission reuses the query digest and existing multiplexing facts.
	const auto* stmt = CurrentQuery.stmt_info;
	const auto* digest_text = stmt ? stmt->digest_text : CurrentQuery.QueryParserArgs.digest_text;
	if (!digest_text || !CurrentQuery.is_select_NOT_for_update() ||
	    (!stmt && may_hold_more_statements(digest_text, CurrentQuery.QueryLength, client->options.client_flag)) ||
	    MySQL_Connection::has_session_dependent_read_facts(digest_text, stmt)) {
		++counts[st_var_pipeline_reject_sql];
		return;
	}
	pipeline_shadow.stage = decltype(pipeline_shadow)::Checkout;
}

static bool pipeline_skip_variable(int i) {
	// CHARACTER_ACTION records how the charset was set, not its effective value.
	return i == SQL_CHARACTER_ACTION || i == SQL_NAME_LAST_LOW_WM;
}

static bool pipeline_matches_backend(MySQL_Thread* worker, MySQL_Connection* client, MySQL_Connection* server,
                                     MySQLBackendAuthType auth) {
	// A batch starts after normal connection setup, so its backend is
	// already initialized. Apply the ordinary exact checkout predicate.
	if (!server->mysql || server->MultiplexDisabled() ||
	    !server->IsAutoCommit() || server->IsActiveTransaction() ||
	    !server->userinfo || !client->userinfo ||
	    !client->userinfo->schemaname || !server->userinfo->schemaname) return false;
	return worker->matches_cached_backend(server, client, auth);
}

static uint64_t pipeline_history_key(const MySQL_Connection& conn, uint64_t digest,
                                     const MySQL_Query_Processor_Output& policy) {
	return backend_pipeline::history_key(conn, policy.pipeline, digest, MyHGM->servers_table_version_relaxed(),
		GloMTH->get_global_version(), conn.options.client_flag,
		SQL_NAME_LAST_HIGH_WM, pipeline_skip_variable);
}

static bool pipeline_policy_allows(MySrvC* server, int current_hostgroup, backend_pipeline::Policy policy) {
	using backend_pipeline::Warnings;
	auto* hg = server->myhgc;
	const auto mode = policy.warnings;
	if (!mysql_thread___multiplexing ||
	    !hg->attributes.multiplex || hg->hid != static_cast<unsigned>(current_hostgroup) ||
	    server->get_status() != MYSQL_SERVER_STATUS_ONLINE) return false;
	if (mode == Warnings::Ignore)
		return !hg->handle_warnings_enabled() && !mysql_thread___log_mysql_warnings_enabled;
	return mode == Warnings::Capture && hg->handle_warnings_enabled() && mysql_thread___query_digests;
}

// Leaving the original request for a setup command rules out an immediate match.
void MySQL_Session::pipeline_shadow_check(MySQL_Connection* conn, bool before_sync) {
	using Stage = decltype(pipeline_shadow);
	auto& observation = pipeline_shadow;
	auto* counts = thread->status_variables.stvar;
	if (before_sync) {
		observation.before_sync();
		return;
	}
	auto* server = conn->parent;
	auto* hg = server->myhgc;
	observation.policy = hg->effective_pipeline_policy(thread->pipeline_policy_for(hg->hid));
	if (!thread->pipeline_mode_for(current_hostgroup) || !pipeline_policy_allows(server, current_hostgroup, observation.policy)) {
		++counts[st_var_pipeline_reject_policy];
		observation = {};
		return;
	}
#ifdef PROXYSQL40
	const auto auth = resolved_backend_auth_policy_for_session(*this).type;
#else
	constexpr auto auth = MySQLBackendAuthType::PASSWORD;
#endif
	const bool matches = auth == MySQLBackendAuthType::PASSWORD &&
		pipeline_matches_backend(thread, client_myds->myconn, conn, auth);
	const auto* stmt = CurrentQuery.stmt_info;
	const uint64_t digest = stmt ? stmt->digest : CurrentQuery.QueryParserArgs.digest;
	if (!matches) {
		++counts[st_var_pipeline_reject_state];
		observation = {};
		return;
	}
	if (stmt && !observation.prepared(CurrentQuery.mysql_stmt != nullptr, counts + st_var_pipeline_evaluated)) return;
	observation.key = pipeline_history_key(*conn, digest, *qpo);
	observation.start(thread->pipeline_history, hg->hid, qpo->pipeline.admission, monotonic_time(),
		counts + st_var_pipeline_evaluated);
}

bool MySQL_Session::pipeline_can_join(MySQL_Connection* conn, backend_pipeline::Warnings warnings, uint64_t& key) {
	// The worker driver only knows how to forward complete result sets.
	// Keep the live path restricted to the existing SELECT classification;
	// OK-only commands must continue through ordinary execution.
	if (!CurrentQuery.is_select_NOT_for_update()) return false;
	const auto policy = conn->parent->myhgc->effective_pipeline_policy(thread->pipeline_policy_for(current_hostgroup));
	if (policy.warnings != warnings ||
	    !pipeline_policy_allows(conn->parent, current_hostgroup, policy)) return false;
#ifdef PROXYSQL40
	const auto auth = resolved_backend_auth_policy_for_session(*this).type;
#else
	constexpr auto auth = MySQLBackendAuthType::PASSWORD;
#endif
	// A collecting lease passed the backend-state checks at dispatch and
	// has not sent any commands yet. Only the new client's match is needed.
	auto* client = client_myds->myconn;
	if (auth != MySQLBackendAuthType::PASSWORD || !client->userinfo->schemaname ||
	    !thread->matches_cached_backend(conn, client, auth)) return false;
	const auto* stmt = CurrentQuery.stmt_info;
	const auto digest = stmt ? stmt->digest : CurrentQuery.QueryParserArgs.digest;
	key = pipeline_history_key(*conn, digest, *qpo);
	return thread->pipeline_history.ready(key, monotonic_time(),
			policy, qpo->pipeline.admission);
}

void MySQL_Session::pipeline_shadow_result(MySQL_Connection* conn, int rc) {
	auto* counts = thread->status_variables.stvar;
	pipeline_shadow.result(rc == 0 && conn->mysql && !mysql_errno(conn->mysql) && conn->MyRS,
		counts + st_var_pipeline_evaluated);
}
#endif // PROXYSQL31

/**
 * @brief Run a MySQL query on the current session.
 *
 * This function executes a MySQL query on the current session based on its status.
 * The query execution is asynchronous and handled by the specified MySQL connection.
 * It returns the result code of the asynchronous query execution.
 *
 * @param myds Pointer to the MySQL data stream associated with the session.
 * @param myconn Pointer to the MySQL connection used to execute the query.
 *
 * @return Returns an integer status code indicating the result of the query execution,
 * as returned by async_query():
 * - 0: Query execution completed successfully.
 * - -1: Query execution failed.
 * - 1: Query execution in progress.
 * - 2: Processing a multi-statement query, control needs to be transferred to MySQL_Session.
 * - 3: In the middle of processing a multi-statement query.
 */
int MySQL_Session::RunQuery(MySQL_Data_Stream *myds, MySQL_Connection *myconn) {
	PROXY_TRACE2();
	int rc = 0;
	switch (status) {
		case PROCESSING_QUERY:
			rc=myconn->async_query(myds->revents, myds->mysql_real_query.QueryPtr,myds->mysql_real_query.QuerySize);
			break;
		case PROCESSING_STMT_PREPARE:
			rc=myconn->async_query(myds->revents, (char *)CurrentQuery.QueryPointer,CurrentQuery.QueryLength,&CurrentQuery.mysql_stmt);
			break;
		case PROCESSING_STMT_EXECUTE:
			PROXY_TRACE2();
			rc=myconn->async_query(myds->revents, (char *)CurrentQuery.QueryPointer,CurrentQuery.QueryLength,&CurrentQuery.mysql_stmt, CurrentQuery.stmt_meta);
			break;
		default:
			// LCOV_EXCL_START
			assert(0);
			break;
			// LCOV_EXCL_STOP
	}
	return rc;
}

// this function was inline
void MySQL_Session::handler___status_WAITING_CLIENT_DATA() {
// NOTE: Maintenance of 'multiplex_delayed' has been moved to 'housekeeping_before_pkts'. The previous impl
}


// this function was inline
/**
 * @brief Process the GTID received from the MySQL connection when the handler return code is 0.
 *
 * This function is responsible for processing the GTID (Global Transaction Identifier)
 * received from the MySQL connection when the handler return code is 0. It extracts
 * the GTID and transaction ID from the MySQL connection and performs additional
 * actions if necessary based on the configuration.
 *
 * @param myconn A pointer to the MySQL_Connection object from which to extract the GTID.
 *               This object contains the necessary information about the connection.
 *
 * @return None.
 */
void MySQL_Session::handler_rc0_Process_GTID(MySQL_Connection *myconn) {
	if (myconn->get_gtid(mybe->gtid_uuid,&mybe->gtid_trxid)) {
		// An untrackable value (#6465) stays in mybe->gtid_uuid so causal
		// routing fails closed on it, but it is not a GTID: it is neither
		// recorded as executed nor forwarded to the client. The client gets
		// no GTID rather than the previous one.
		const bool trackable = strcmp(mybe->gtid_uuid, SESSION_GTID_UNTRACKABLE) != 0;
		if (trackable && mysql_thread___update_gtid_from_ok) {
			MyHGM->update_gtid_from_ok(myconn->parent, mybe->gtid_uuid);
		}
		if (mysql_thread___client_session_track_gtid) {
			if (trackable) {
				gtid_hid = current_hostgroup;
				memcpy(gtid_buf,mybe->gtid_uuid,sizeof(gtid_buf));
			} else {
				gtid_hid = -1;
				gtid_buf[0] = '\0';
			}
		}
	}
}

void MySQL_Session::handler_rc0_Process_Variables(MySQL_Connection *myconn) {
	std::unordered_map<string, string> var_map;

	if(myconn->get_variables(var_map)) {
		std::string variable;
		std::string value;
		if (client_myds && client_myds->myconn &&
			client_myds->myconn->user_variables.size() != 0) {
			for (const auto& entry : var_map) {
				if (mysql_user_variable_is_replay_context_name(
					entry.first.data(), entry.first.size())) {
					myconn->set_status(true, STATUS_MYSQL_CONNECTION_USER_VARIABLE);
					user_variable_backend_authoritative = true;
					break;
				}
			}
		}

		for (int idx = 0 ; idx < SQL_NAME_LAST_HIGH_WM ; idx++) {
			variable = mysql_tracked_variables[idx].set_variable_name;

			auto itr = var_map.find(variable);
			if(itr != var_map.end()) {
				value = itr->second;
				proxy_debug(PROXY_DEBUG_MYSQL_CONNECTION, 7, "Session=%p, backend=%p. Notification for session_track_system_variables: variable=%s, value=%s\n", this, this->mybe, variable.c_str(), value.c_str());

				const MARIADB_CHARSET_INFO *ci = NULL;
				if (variable == "character_set_results" || variable == "character_set_connection" ||
						variable == "character_set_client" || variable == "character_set_database") {
					ci = proxysql_find_charset_name(value.c_str());
				}
				else if (variable == "collation_connection") {
					ci = proxysql_find_charset_collate(value.c_str());
				}

				if (ci) {
					value = std::to_string(ci->nr);
				}

				const bool explicit_database_charset = client_myds->myconn->user_variable_database_charset_explicit;
				mysql_variables.client_set_value(this, idx, value);
				if (idx == SQL_CHARACTER_SET_DATABASE) {
					client_myds->myconn->user_variable_database_charset_explicit = explicit_database_charset;
				}
				mysql_variables.server_set_value(this, idx, value.c_str());
			}
		}
	}
}

void MySQL_Session::handler_KillConnectionIfNeeded() {
	if ( // two conditions
		// If the server connection is in a non-idle state (ASYNC_IDLE), and the current time is greater than or equal to mybe->server_myds->wait_until
		// This indicates that the server is taking too long to respond.
		(mybe->server_myds->myconn && mybe->server_myds->myconn->async_state_machine!=ASYNC_IDLE && mybe->server_myds->wait_until && thread->curtime >= mybe->server_myds->wait_until)
		||
		// If the session has been marked as killed by an admin.
		(killed==true)
	) { // Logging and Action
		// we only log in case on timing out here. Logging for 'killed' is done in the places that hold that contextual information.
		if (mybe->server_myds->myconn && (mybe->server_myds->myconn->async_state_machine != ASYNC_IDLE) && mybe->server_myds->wait_until && (thread->curtime >= mybe->server_myds->wait_until)) {
			std::string query {};

			if (CurrentQuery.stmt_info == NULL) { // text protocol
				query = std::string { mybe->server_myds->myconn->query.ptr, mybe->server_myds->myconn->query.length };
			} else { // prepared statement
				query = std::string { CurrentQuery.stmt_info->query, CurrentQuery.stmt_info->query_length };
			}

			std::string client_addr { "" };
			int client_port = 0;

			if (client_myds) {
				client_addr = client_myds->addr.addr ? client_myds->addr.addr : "";
				client_port = client_myds->addr.port;
			}
			// it logs a warning message indicating the query that caused the timeout, along with client details.
			proxy_warning(
				"Killing connection %s:%d because query '%s' from client '%s':%d timed out.\n",
				mybe->server_myds->myconn->parent->address,
				mybe->server_myds->myconn->parent->port,
				query.c_str(),
				client_addr.c_str(),
				client_port
			);
		}
		// it calls handler_again___new_thread_to_kill_connection() to initiate the killing of the connection associated with the session that timed out.
		handler_again___new_thread_to_kill_connection();
	}
}

void MySQL_Session::handler_rc0_RefreshActiveTransactions(MySQL_Connection* myconn) {
	if ((myconn->mysql->server_status & SERVER_STATUS_IN_TRANS) == 0) { // there is no transaction on the backend connection
		active_transactions = NumActiveTransactions(); // we check all the hostgroups/backends
		if (active_transactions == 0)
			transaction_started_at = 0; // reset it
	}
}

bool MySQL_Session::client_pkts_must_be_deferred() const {
	if (mirror || session_fast_forward != SESSION_FORWARD_TYPE_NONE || client_authenticated == false) {
		return false;
	}
	switch (status) {
		case WAITING_CLIENT_DATA:
		case CONNECTING_CLIENT:
		case FAST_FORWARD:
		case session_status___NONE:
			return false;
		case CONNECTING_SERVER:
			// see GPFC_Statuses2(): packets of a split first packet in fast forward
			return previous_status.empty() || previous_status.top() != FAST_FORWARD;
		default:
			return true;
	}
}

bool MySQL_Session::client_may_pipeline() const {
	if (mirror || session_fast_forward != SESSION_FORWARD_TYPE_NONE || client_authenticated == false) {
		return false;
	}
	return status == WAITING_CLIENT_DATA || client_pkts_must_be_deferred();
}

#ifdef PROXYSQL31
Session_Run_Result MySQL_Session::run_step(Pool_Acquire_Mode mode, bool io_only) {
    // Readiness has already been consumed by MySQL's poll scan.
    if (io_only) return Session_Run_Result::WaitIO;
#if PROXYSQL_WORKER_EPOLL
    if (!waiter_frontend_alive(*this)) return Session_Run_Result::Close;
#endif
    pool_acquire_mode = mode;
    established_checkout_unavailable = false;
    scheduler_managed = true;
    yield_after_release = false;
    to_process = 1;
    const int rc = handler();
    scheduler_managed = false;
    pool_acquire_mode = Pool_Acquire_Mode::Normal;
    if (rc == -1 || !healthy || killed) {
        healthy = false;
        to_process = 0;
        return Session_Run_Result::Close;
    }
    if (rc == 1) {
        to_process = 0;
        return Session_Run_Result::Runnable;
    }
    if (established_checkout_unavailable) {
        to_process = 1;
        return Session_Run_Result::EstablishedUnavailable;
    }
    to_process = 0;
    return waiter_node.session ? Session_Run_Result::WaitBackend : Session_Run_Result::WaitIO;
}

void MySQL_Session::note_backend_release(unsigned int hostgroup) {
    if (scheduler_managed && thread && thread->waiter_lists.head(hostgroup))
        yield_after_release = true;
}
#endif

int MySQL_Session::handler() {
	int rc = handler_pass();
	// Execute the client packets deferred while a command was in flight (#5930).
	// Every pass consumes at least one packet: in WAITING_CLIENT_DATA
	// get_pkts_from_client() never defers.
	while (
		rc == 0 && status == WAITING_CLIENT_DATA && mirror == false && killed == false && healthy
		&& client_myds && client_myds->PSarrayIN && client_myds->PSarrayIN->len
	) {
#ifdef PROXYSQL31
        // handler_pass() has completed cleanup and attempted the current reply.
        // Let the scheduler serve an older waiter before another client command.
        if (scheduler_managed && yield_after_release) return 1;
#endif
		proxy_debug(PROXY_DEBUG_MYSQL_CONNECTION, 5,
			"Session=%p , client_myds=%p . Processing %u deferred packet(s) from client\n",
			this, client_myds, client_myds->PSarrayIN->len);
		rc = handler_pass();
	}
	return rc;
}

int MySQL_Session::handler_pass() {
	int handler_ret = 0;
	bool prepared_stmt_with_no_params = false;
	bool wrong_pass=false;
	if (to_process==0) return 0; // this should be redundant if the called does the same check
	proxy_debug(PROXY_DEBUG_NET,1,"Thread=%p, Session=%p -- Processing session %p\n" , this->thread, this, this);
	//unsigned int j;
	//unsigned char c;

//	FIXME: Sessions without frontend are an ugly hack
	if (session_fast_forward == SESSION_FORWARD_TYPE_NONE) {
	if (client_myds==NULL) {
		// if we are here, probably we are trying to ping backends
		proxy_debug(PROXY_DEBUG_MYSQL_CONNECTION, 5, "Processing session %p without client_myds\n", this);
		assert(mybe);
		assert(mybe->server_myds);
		goto handler_again;
	} else {
		if (mirror==true) {
			if (mirrorPkt.ptr) { // this is the first time we call handler()
				pkt.ptr=mirrorPkt.ptr;
				pkt.size=mirrorPkt.size;
				mirrorPkt.ptr=NULL; // this will prevent the copy to happen again
			} else {
				if (status==WAITING_CLIENT_DATA) {
					// we are being called a second time with WAITING_CLIENT_DATA
					handler_ret = 0;
					return handler_ret;
				}
			}
		}
	}
	}

	// housekeeping_before_pkts() performs tasks only if hgs_expired_conns.size() is not 0
	if (hgs_expired_conns.size() != 0)
		housekeeping_before_pkts();
	// The function get_pkts_from_client() is called to retrieve packets from the client, passing a reference to wrong_pass and the pkt variable.
	handler_ret = get_pkts_from_client(wrong_pass, pkt);
	// If get_pkts_from_client() returns a non-zero value, indicating an error, the function returns that value immediately.
	if (handler_ret != 0) {
		return handler_ret;
	}

handler_again:

	switch (status) {
		case WAITING_CLIENT_DATA:
			// housekeeping
			handler___status_WAITING_CLIENT_DATA();
			// In-core check_genai_events() poll-loop hook removed in Step 4
			// of the GenAI plugin carve-out -- the async-genai socketpair
			// protocol it monitored is gone with the GENAI:/LLM: prefix
			// handlers.  Plugins that need their own per-session polling
			// hook will get one through a future ABI extension; today the
			// only consumer (the genai plugin) handles everything inline
			// from the query hook.
			break;
		case FAST_FORWARD:
			if (mybe->server_myds->mypolls==NULL) {
				// register the mysql_data_stream
				thread->mypolls.add(POLLIN|POLLOUT, mybe->server_myds->fd, mybe->server_myds, thread->curtime);
			}
#ifdef PROXYSQLFFTO
			if (mysql_thread___ffto_enabled && !ffto_bypassed && m_ffto) {
				for (unsigned int i = 0; i < mybe->server_myds->PSarrayIN->len; i++) {
					std::size_t current_buffered = m_ffto->get_buffered_size();
					if (current_buffered + mybe->server_myds->PSarrayIN->pdata[i].size > (size_t)mysql_thread___ffto_max_buffer_size) {
						ffto_bypassed = true;
						if (m_ffto) {
							m_ffto->on_close();
						}
						m_ffto.reset();
						break;
					}
					m_ffto->on_server_data(
						(const char*)mybe->server_myds->PSarrayIN->pdata[i].ptr,
						mybe->server_myds->PSarrayIN->pdata[i].size
					);
				}
			}
#endif
			client_myds->PSarrayOUT->copy_add(mybe->server_myds->PSarrayIN, 0, mybe->server_myds->PSarrayIN->len);
			while (mybe->server_myds->PSarrayIN->len) mybe->server_myds->PSarrayIN->remove_index(mybe->server_myds->PSarrayIN->len-1,NULL);
			break;
		case CONNECTING_CLIENT:
			//fprintf(stderr,"CONNECTING_CLIENT\n");
			// FIXME: to implement
			break;
		case AUTHENTICATING_BACKEND_FOR_CLIENT:
			{
				const int rc = handler_again___status_AUTHENTICATING_BACKEND_FOR_CLIENT();
				if (rc == -1) {
					handler_ret = -1;
					return handler_ret;
				}
				// Phase A hands off to CONNECTING_SERVER by changing status, and
				// Phase B exits to WAITING_CLIENT_DATA. In both cases the status
				// is no longer AUTHENTICATING_BACKEND_FOR_CLIENT, so we must loop
				// back immediately (goto handler_again) instead of falling
				// through to the writeout() epilogue. The epilogue would flush a
				// backend data stream whose fd/poll registration is not yet wired
				// (CONNECTING_SERVER does that on its next iteration), crashing in
				// set_pollout() -- observed SIGSEGV in CI mysql84-g4. The
				// CONNECTING_SERVER dispatch arm below uses the same pattern.
				if (status != AUTHENTICATING_BACKEND_FOR_CLIENT) {
					goto handler_again;
				}
			}
			break;
#ifdef PROXYSQL40
		case WAITING_AWS_IAM_TOKEN:
			{
				handler_again___status_WAITING_AWS_IAM_TOKEN();
				if (status != WAITING_AWS_IAM_TOKEN) {
					goto handler_again;
				}
			}
			break;
#endif // PROXYSQL40
		case PINGING_SERVER:
			{
				int rc=handler_again___status_PINGING_SERVER();
				if (rc==-1) { // if the ping fails, we destroy the session
					handler_ret = -1;
					return handler_ret;
				}
			}
			break;

		case RESETTING_CONNECTION:
			{
				int rc = handler_again___status_RESETTING_CONNECTION();
				if (rc==-1) { // we always destroy the session
					handler_ret = -1;
					return handler_ret;
				}
			}
			break;

		case PROCESSING_STMT_PREPARE:
		case PROCESSING_STMT_EXECUTE:
		case PROCESSING_QUERY:
#ifdef PROXYSQL31
			if (pipeline_recipient) break;
			if (mysql_thread___backend_pipeline_shadow && thread->pipeline_mode_for(current_hostgroup) == 1 && pipeline_shadow.stage == decltype(pipeline_shadow)::Checkout &&
			    mybe->server_myds->DSS == STATE_NOT_INITIALIZED && !mybe->server_myds->myconn &&
			    !thread->pipelines.empty() && pipeline_try_join()) break;
#endif
			// Pause Check
			// It checks if pause_until is greater than the current time (thread->curtime).
			// If so, it returns handler_ret immediately, indicating that processing should be paused until a later time.
			if (pause_until > thread->curtime) {
				handler_ret = 0;
				return handler_ret;
			}
			if (mysql_thread___connect_timeout_server_max) {
				if (mybe->server_myds->max_connect_time==0) {
					// set max_connect_time to the current time plus the specified timeout value
					mybe->server_myds->max_connect_time=thread->curtime+(long long)mysql_thread___connect_timeout_server_max*1000;
				}
			} else {
				// set max_connect_time to zero, indicating no timeout
				mybe->server_myds->max_connect_time=0;
			}
			handler_KillConnectionIfNeeded();

			// checks if the backend MySQL server associated with the session has been initialized (STATE_NOT_INITIALIZED)
			if (mybe->server_myds->DSS==STATE_NOT_INITIALIZED) {
				// we don't have a backend yet
				// It saves the current processing status of the session (status) onto the previous_status stack
				// Sets the previous status of the MySQL session according to the current status.
				set_previous_status_mode3();
				// It transitions the session to the CONNECTING_SERVER state immediately.
				NEXT_IMMEDIATE(CONNECTING_SERVER);
			} else {
				MySQL_Data_Stream *myds=mybe->server_myds;
				MySQL_Connection *myconn=myds->myconn;
				MySQL_Connection *client_myconn = client_myds->myconn;
				mybe->server_myds->max_connect_time=0;
				// we insert it in mypolls only if not already there
				if (myds->mypolls==NULL) {
					thread->mypolls.add(POLLIN|POLLOUT, mybe->server_myds->fd, mybe->server_myds, thread->curtime);
				}
#ifdef PROXYSQL31
				// Query attributes (#6762): the query can only be sent to a backend connection that
				// negotiated CLIENT_QUERY_ATTRIBUTES. Otherwise it is refused: sending the SQL alone
				// would run it with different semantics. Checked on the connection actually in use,
				// for every send, so pooled connections and retries are covered. Checked before the
				// connection is synchronized with the session: a connection given back to the pool
				// must not carry state applied for this client, such as a pending SET TRANSACTION
				// characteristic, which ProxySQL stops tracking once it is sent.
				if (unlikely(query_attrs.empty() == false) && status == PROCESSING_QUERY
					&& myconn->async_state_machine == ASYNC_IDLE
					&& myconn->query_attributes_negotiated() == false) {
					// The pool may still hold connections created while
					// mysql-enable_server_query_attributes was off. If this one carries no session
					// state, give it back and ask for a fresh connection, once: it negotiates the
					// capability if the server supports it. A connection bound to this session
					// (transaction, multiplexing disabled) cannot be swapped.
					if (query_attrs_fresh_conn_tried == false && mysql_thread___enable_server_query_attributes
						&& myconn->reusable == true && myconn->IsActiveTransaction() == false
						&& myconn->MultiplexDisabled() == false) {
						// Not qpo->create_new_conn: that also drops the GTID causal-read constraint
						// of the query. get_connection() reads this flag instead.
						query_attrs_fresh_conn_tried = true;
						myds->DSS = STATE_NOT_INITIALIZED;
						myds->return_MySQL_Connection_To_Pool();
						goto handler_again;
					}
					char buf[160];
					snprintf(buf, sizeof(buf),
						"ProxySQL Error: the query carries query attributes, but the backend connection in"
						" hostgroup %d does not support them", current_hostgroup);
					proxy_warning("Query with query attributes refused: the backend connection to %s:%d (hostgroup %d)"
						" did not negotiate CLIENT_QUERY_ATTRIBUTES. See mysql-enable_server_query_attributes\n",
						myconn->parent->address, myconn->parent->port, current_hostgroup);
					client_myds->setDSS_STATE_QUERY_SENT_NET();
					client_myds->myprot.generate_pkt_ERR(true, NULL, NULL, client_myds->pkt_sid + 1,
						ER_PROXYSQL_QUERY_ATTRIBUTES_BACKEND, (char *)"HY000", buf, true);
					MyHGM->add_mysql_errors(current_hostgroup, myconn->parent->address, myconn->parent->port,
						client_myds->myconn->userinfo->username,
						(client_myds->addr.addr ? client_myds->addr.addr : (char *)"unknown"),
						client_myds->myconn->userinfo->schemaname, ER_PROXYSQL_QUERY_ATTRIBUTES_BACKEND, buf);
					RequestEnd(myds, ER_PROXYSQL_QUERY_ATTRIBUTES_BACKEND, buf);
					finishQuery(myds, myconn, false);
					break;
				}
#endif // PROXYSQL31
				if (default_hostgroup>=0) {
#ifdef PROXYSQL31
					if (unlikely(pipeline_shadow.stage == decltype(pipeline_shadow)::Checkout ||
					             pipeline_shadow.stage == decltype(pipeline_shadow)::Verifying))
						pipeline_shadow_check(myconn, true);
#endif
					if (handler_again___verify_backend_user_schema()) {
						goto handler_again;
					}
					if (mirror==false) { // do not care about autocommit and charset if mirror
							proxy_debug(PROXY_DEBUG_MYSQL_CONNECTION, 5, "Session %p , default_HG=%d server_myds DSS=%d , locked_on_HG=%d\n", this, default_hostgroup, mybe->server_myds->DSS, locked_on_hostgroup);
						if (mybe->server_myds->DSS == STATE_READY || mybe->server_myds->DSS == STATE_MARIADB_GENERIC) {
							if (unlikely(myconn->options.init_connect_sent==false)) { // micro-optimization. Perform this check outside handler_again___verify_init_connect()
								if (handler_again___verify_init_connect()) {
									goto handler_again;
								}
							}
							if (use_ldap_auth) {
								if (handler_again___verify_ldap_user_variable()) {
									goto handler_again;
								}
							}
							if (handler_again___verify_backend_autocommit()) {
								goto handler_again;
							}
							if (locked_on_hostgroup == -1 || locked_on_hostgroup_and_all_variables_set == false ) {

								if (unlikely((client_myconn->options.client_flag & CLIENT_MULTI_STATEMENTS) != (myconn->options.client_flag & CLIENT_MULTI_STATEMENTS))) { // micro-optimization. Perform this check outside handler_again___verify_backend_multi_statement
									if (handler_again___verify_backend_multi_statement()) {
										goto handler_again;
									}
								}

								if (handler_again___verify_backend_session_track_gtids()) {
									goto handler_again;
								}

								if (handler_again___verify_backend_session_track_variables()) {
									goto handler_again;
								}

								// Optimize network traffic when we can use 'SET NAMES'
								if (verify_set_names(this)) {
									goto handler_again;
								}

								if (handler_again___verify_multiple_variables(myconn) == true) {
									goto handler_again;
								}

								if (handler_again___verify_backend_user_variables(myconn) == true) {
									goto handler_again;
								}

								if (locked_on_hostgroup != -1) {
									locked_on_hostgroup_and_all_variables_set=true;
								}
							}
						}
						if (status==PROCESSING_STMT_EXECUTE) {
							// It attempts to find the backend statement associated with the current global statement ID (stmt_global_id) in the local statement cache of the connection (myconn).
							CurrentQuery.mysql_stmt=myconn->local_stmts->find_backend_stmt_by_global_id(CurrentQuery.stmt_global_id);
							if (CurrentQuery.mysql_stmt==NULL) {
#ifdef PROXYSQL31
								if (unlikely(pipeline_shadow.stage == decltype(pipeline_shadow)::Verifying))
									pipeline_shadow_check(myconn, false);
#endif
								// the connection does not have the prepared statement metadata
								MySQL_STMT_Global_info *stmt_info=NULL;
								// the connection we too doesn't have the prepared statements prepared
								// we try to create it now
								// In this case, it proceeds to create the prepared statement based on the global statement ID (stmt_global_id).
								// It retrieves the prepared statement information (stmt_info) from a global prepared statement cache (GloMyStmt) using the statement ID.
								stmt_info=GloMyStmt->find_prepared_statement_by_stmt_id(CurrentQuery.stmt_global_id);
								// It updates the CurrentQuery structure with the query information from the prepared statement (stmt_info).
								CurrentQuery.QueryLength=stmt_info->query_length;
								CurrentQuery.QueryPointer=(unsigned char *)stmt_info->query;
								// NOTE: Update 'first_comment' with the 'first_comment' from the retrieved
								// 'stmt_info' from the found prepared statement. 'CurrentQuery' requires its
								// own copy of 'first_comment' because it will later be free by 'QueryInfo::end'.
								if (stmt_info->first_comment) {
									// If the prepared statement contains a first_comment, it updates the first_comment field of CurrentQuery.
									CurrentQuery.QueryParserArgs.first_comment=strdup(stmt_info->first_comment);
								}
								// It pushes the current processing status (PROCESSING_STMT_EXECUTE) onto the previous_status stack to track the previous state transition.
								previous_status.push(PROCESSING_STMT_EXECUTE);
								// It transitions the processing status to PROCESSING_STMT_PREPARE immediately using the NEXT_IMMEDIATE macro.
								NEXT_IMMEDIATE(PROCESSING_STMT_PREPARE);
								//if (CurrentQuery.stmt_global_id!=stmt_info->statement_id) {
								//	PROXY_TRACE();
								//}
							}
						}
					}
				}

				if (myconn->async_state_machine==ASYNC_IDLE) {
					SetQueryTimeout(myconn);
#ifdef PROXYSQL31
					if (unlikely(pipeline_shadow.stage == decltype(pipeline_shadow)::Verifying))
						pipeline_shadow_check(myconn, false);
					if (mysql_thread___backend_pipeline_shadow && thread->pipeline_mode_for(current_hostgroup) == 1 && pipeline_shadow.eligible && pipeline_promote(myconn))
						break;
					auto* hg = myconn->parent->myhgc;
					auto& op = myconn->ordinary;
					op.learn = op.companion = op.direct = op.metadata = false;
					op.error = 0;
					if (hg->effective_capture_warnings(thread->pipeline_defaults.capture_warnings) == 2 &&
					    hg->handle_warnings_enabled() && mysql_thread___query_digests &&
					    !mirror && warning_in_hg < 0 && status != PROCESSING_STMT_PREPARE &&
					    !session_keeps_backend(myconn)) {
						op.learn = true;
						// An interactive file transfer must finish before the next command.
						op.companion = !mysql_thread___enable_load_data_local_infile && warning_prediction(myconn);
						if (op.companion) ++thread->status_variables.stvar[st_var_warning_predictions];
					}
#endif
				}
				int rc;
				// declares two timespec variables begint and endt to store the start and end times of the query execution.
				timespec begint;
				timespec endt;
				// If the stats_time_backend_query flag in the thread's variables is set,
				// it records the start time of the query execution using clock_gettime with CLOCK_THREAD_CPUTIME_ID.
				if (thread->variables.stats_time_backend_query) {
					clock_gettime(CLOCK_THREAD_CPUTIME_ID,&begint);
				}
				// It calls the RunQuery function to execute the query on the backend.
				rc = RunQuery(myds, myconn);
#ifdef PROXYSQL31
				if (unlikely(pipeline_shadow.stage == decltype(pipeline_shadow)::Running) && rc != 1) {
					pipeline_shadow.elapsed = monotonic_time() - pipeline_shadow.started;
					// Successful binary results finish counting rows and bytes in init_with_stmt().
					if (status != PROCESSING_STMT_EXECUTE || rc != 0 || !myconn->MyRS)
						pipeline_shadow_result(myconn, rc);
				}
#endif
				// If the stats_time_backend_query flag is set, it records the end time
				// of the query execution using clock_gettime with CLOCK_THREAD_CPUTIME_ID.
				if (thread->variables.stats_time_backend_query) {
					clock_gettime(CLOCK_THREAD_CPUTIME_ID,&endt);
					// It calculates the duration of the query execution by subtracting the start time (begint) from the end time (endt)
					// and adds it to the stvar_backend_query_time status variable in the thread's status variables.
					thread->status_variables.stvar[st_var_backend_query_time] = thread->status_variables.stvar[st_var_backend_query_time] +
						(endt.tv_sec*1000000000+endt.tv_nsec) -
						(begint.tv_sec*1000000000+begint.tv_nsec);
				}
				gtid_hid = -1;
				if (rc==0) {

#ifndef PROXYSQL31
					if (status == PROCESSING_QUERY && pending_user_variable_set) {
						const std::vector<UserVariableAssignment>& assignments =
							pending_user_variable_set->assignments;
						if (mysql_user_variable_commit_post_ok(
							client_myds->myconn->user_variables,
							myconn->user_variables,
							assignments)) {
							// Temporary v3.0 path (#6507): retries clear this flag.
							current_query_user_variable_safe = true;
							user_variable_tracking_latched = true;
							thread->status_variables.stvar[st_var_user_variable_assignments_tracked] +=
								assignments.size();
						} else {
							current_query_user_variable_safe = false;
							user_variable_backend_authoritative = true;
							thread->status_variables.stvar[st_var_user_variable_fallback_limits]++;
							proxy_debug(PROXY_DEBUG_MYSQL_QUERY_PROCESSOR, 5,
								"User-variable SET tracking fallback reason=RESOURCE_LIMIT\n");
							myconn->set_status(true, STATUS_MYSQL_CONNECTION_USER_VARIABLE);
							if (mysql_thread___set_query_lock_on_hostgroup == 1 &&
								locked_on_hostgroup < 0 && current_hostgroup >= 0) {
								locked_on_hostgroup = current_hostgroup;
								thread->status_variables.stvar[st_var_hostgroup_locked]++;
								thread->status_variables.stvar[st_var_hostgroup_locked_set_cmds]++;
							}
						}
						pending_user_variable_set.reset();
					}
#endif
					if (status == PROCESSING_QUERY &&
						mysql_user_variable_backend_result_requires_binding(
							true,
							current_query_user_variable_unsafe_fallback,
							current_query_user_variable_context_change,
							qpo ? qpo->multiplex : -1)) {
						myconn->set_status(true, STATUS_MYSQL_CONNECTION_USER_VARIABLE);
						user_variable_backend_authoritative = true;
					}

					if (active_transactions != 0) {  // run this only if currently we think there is a transaction
						handler_rc0_RefreshActiveTransactions(myconn);
					}

					handler_rc0_Process_GTID(myconn);

					if (mysql_thread___session_track_variables != session_track_variables::DISABLED) {
						handler_rc0_Process_Variables(myconn);
					}

					// if we are locked on hostgroup, the value of autocommit is copied from the backend connection
					// see bug #3549
					if (locked_on_hostgroup >= 0) {
						assert(myconn != NULL);
						assert(myconn->mysql != NULL);
						autocommit = myconn->mysql->server_status & SERVER_STATUS_AUTOCOMMIT;
					}

					if (mirror == false) {
						// Support for LAST_INSERT_ID()
						if (myconn->mysql->insert_id) {
							last_insert_id=myconn->mysql->insert_id;
						}
						if (myconn->mysql->affected_rows) {
							if (myconn->mysql->affected_rows != ULLONG_MAX) {
								last_HG_affected_rows = current_hostgroup;
								if (mysql_thread___auto_increment_delay_multiplex && myconn->mysql->insert_id) {
									myconn->auto_increment_delay_token = mysql_thread___auto_increment_delay_multiplex + 1;
									__sync_fetch_and_add(&MyHGM->status.auto_increment_delay_multiplex, 1);
								}
							}
						}
					}

					switch (status) {
						case PROCESSING_QUERY:
							MySQL_Result_to_MySQL_wire(myconn->mysql, myconn->MyRS, myconn->warning_count, myconn->myds);
							break;
						case PROCESSING_STMT_PREPARE:
							{
								enum session_status st;
								if (handler_rc0_PROCESSING_STMT_PREPARE(st, myds, prepared_stmt_with_no_params)) {
									NEXT_IMMEDIATE(st);
								}
							}
							break;
						case PROCESSING_STMT_EXECUTE:
							handler_rc0_PROCESSING_STMT_EXECUTE(myds);
							break;
						default:
							// LCOV_EXCL_START
							assert(0);
							break;
							// LCOV_EXCL_STOP
					}

#ifdef PROXYSQL31
					bool capture = myconn->warning_count && warning_in_hg < 0 && !mirror &&
						status != PROCESSING_STMT_PREPARE && myconn->parent->myhgc->effective_capture_warnings(thread->pipeline_defaults.capture_warnings) &&
						!session_keeps_backend(myconn);
					if (myconn->ordinary.learn) {
						warning_prediction(myconn, myconn->warning_count != 0);
						if (myconn->warning_count)
							++thread->status_variables.stvar[myconn->ordinary.companion ? st_var_warning_hits : st_var_warning_reactive];
						// Drain even false positives or a pair in flight during a reload.
						capture = myconn->ordinary.companion || capture;
					}
					if (capture) {
						begin_warning_capture(myds);
						NEXT_IMMEDIATE(SHOW_WARNINGS);
					}
#endif

					if (mysql_thread___log_mysql_warnings_enabled) {
						auto warn_no = mysql_warning_count(myconn->mysql);
						if (warn_no > 0) {
							// Backup actual digest causing the warning before it's destroyed by finishing the request
							const char* digest_text = CurrentQuery.get_digest_text();
							CurrentQuery.show_warnings_prev_query_digest = digest_text == NULL ? "" : digest_text;

							RequestEnd(myds);
							writeout();

							myconn->async_state_machine=ASYNC_IDLE;
							myds->DSS=STATE_MARIADB_GENERIC;

							NEXT_IMMEDIATE(SHOW_WARNINGS);
						}
					}

					RequestEnd(myds);
					finishQuery(myds,myconn,prepared_stmt_with_no_params);
				} else {
					if (rc==-1) {
						current_query_user_variable_safe = false;
						current_query_user_variable_unsafe_fallback = false;
						current_query_user_variable_context_change = false;
						// the query failed
						int myerr=mysql_errno(myconn->mysql);
						char *errmsg = NULL;
						if (myerr == 0) {
							if (CurrentQuery.mysql_stmt) {
								myerr = mysql_stmt_errno(CurrentQuery.mysql_stmt);
								errmsg = strdup(mysql_stmt_error(CurrentQuery.mysql_stmt));
							}
						}
						MyHGM->p_update_mysql_error_counter(p_mysql_error_type::mysql, myconn->parent->myhgc->hid, myconn->parent->address, myconn->parent->port, myerr);
						CurrentQuery.mysql_stmt=NULL; // immediately reset mysql_stmt
						int rc1 = handler_ProcessingQueryError_CheckBackendConnectionStatus(myds);
						if (rc1 == -1) {
							handler_ret = -1;
							return handler_ret;
						} else {
							if (rc1 == 1)
								NEXT_IMMEDIATE(CONNECTING_SERVER);
						}
						if (myerr == 2000 /* CR_UNKNOWN_ERROR */
							&& strcmp(mysql_error(myconn->mysql), "Load data local infile forbidden") == 0) {
							// The connector refused a backend 'LOAD DATA LOCAL INFILE' file request: the
							// feature is disabled (see MySQL_Connection::apply_local_infile_policy()), or the
							// statement doesn't start with 'LOAD' (connector's AUTO mode). The connection isn't broken:
							// report the error to the client, and discard the backend connection since
							// the server may still have pending results.
							proxy_warning(
								"Refused 'LOAD DATA LOCAL INFILE' file request from backend (%d,%s,%d) for user '%s'\n",
								myconn->parent->myhgc->hid, myconn->parent->address, myconn->parent->port,
								client_myds->myconn->userinfo->username
							);
							handler_minus1_GenerateErrorMessage(myds, myconn, wrong_pass);
							myds->destroy_MySQL_Connection_From_Pool(false);
							myds->fd=0;
							RequestEnd(myds, myerr);
							if (errmsg) {
								free(errmsg);
								errmsg = NULL;
							}
						} else if (myerr >= 2000 && myerr < 3000) {
							if (handler_minus1_ClientLibraryError(myds, myerr, &errmsg)) {
								NEXT_IMMEDIATE(CONNECTING_SERVER);
							} else {
								handler_ret = -1;
								return handler_ret;
							}
						} else {
							handler_minus1_LogErrorDuringQuery(myconn, myerr, errmsg);
							if (handler_minus1_HandleErrorCodes(myds, myerr, &errmsg, handler_ret)) {
								if (handler_ret == 0)
									NEXT_IMMEDIATE(CONNECTING_SERVER);
								return handler_ret;
							}
							myconn = myds->myconn;
							handler_minus1_GenerateErrorMessage(myds, myconn, wrong_pass);
#ifdef PROXYSQL31
							if (myconn && myconn->ordinary.companion) {
								begin_warning_capture(myds, myerr);
								NEXT_IMMEDIATE(SHOW_WARNINGS);
							}
#endif
							RequestEnd(myds, myerr);
							handler_minus1_HandleBackendConnection(myds, myconn);
						}
					} else {
						switch (rc) {
							// rc==1 or rc==3, a result is still running
							// start sending to frontend if mysql_thread___threshold_resultset_size is reached
							case 1:
							case 3:
								// Only published results have a frontend writer. Direct text
								// forwarding does not require a decoded connector result.
								if (myconn->MyRS && myconn->MyRS->myprot && myconn->MyRS->resultset_size > (unsigned int) mysql_thread___threshold_resultset_size) {
									myconn->MyRS->stream_resultset(client_myds->PSarrayOUT, CurrentQuery.stmt_info);
								}
								break;
							// rc==2 : a multi-resultset (or multi statement) was detected, and the current statement is completed
							case 2:
								CurrentQuery.multi_result = true;
								if (status == PROCESSING_STMT_EXECUTE) {
									// a prepared CALL returning several results
									MySQL_Stmt_Result_to_MySQL_wire(CurrentQuery.mysql_stmt, myconn);
								} else {
									MySQL_Result_to_MySQL_wire(myconn->mysql, myconn->MyRS, myconn->warning_count, myconn->myds);
								}
								  if (myconn->MyRS) { // we also need to clear MyRS, so that the next staement will recreate it if needed
										if (myconn->MyRS_reuse) {
											delete myconn->MyRS_reuse;
										}
										//myconn->MyRS->reset_pid = false;
										myconn->MyRS_reuse = myconn->MyRS;
										myconn->MyRS=NULL;
									}
									NEXT_IMMEDIATE(status); // PROCESSING_QUERY or PROCESSING_STMT_EXECUTE
								break;
							default:
								break;
						}
					}
				}

				//goto __exit_DSS__STATE_NOT_INITIALIZED;


			}
			break;

		case SETTING_ISOLATION_LEVEL:
		case SETTING_TRANSACTION_READ:
		case SETTING_CHARSET:
		case SETTING_VARIABLE:
		case SETTING_NEXT_ISOLATION_LEVEL:
		case SETTING_NEXT_TRANSACTION_READ:
			{
				int rc = 0;
				if (mysql_variables.update_variable(this, status, rc)) {
					goto handler_again;
				}
				if (rc == -1) {
					handler_ret = -1;
					return handler_ret;
				}
			}
			break;

		case SHOW_WARNINGS:
#ifdef PROXYSQL31
			if (capture_warnings_pending) {
				// A buffered companion can suspend on connector I/O. Return to
				// the worker poll loop, just as for other internal queries.
				handler_capture_warnings(mybe->server_myds, mybe->server_myds->myconn);
				break;
			}
#endif
			if (handler_again___status_SHOW_WARNINGS(mybe->server_myds, prepared_stmt_with_no_params) == true) {
				goto handler_again;
			} else {
				handler_ret = 0; return handler_ret;
			}
			break;

		case CONNECTING_SERVER:
			{
				int rc=0;
				if (handler_again___status_CONNECTING_SERVER(&rc))
					goto handler_again;	// we changed status
			}
			break;
		case session_status___NONE:
			fprintf(stderr,"NONE\n");
		default:
			{
				int rc = 0;
				if (handler_again___multiple_statuses(&rc)) // a sort of catch all
					goto handler_again;	// we changed status
				if (rc==-1) { // we have an error we can't handle
					handler_ret = -1;
					return handler_ret;
				}
			}
			break;
	}


//__exit_DSS__STATE_NOT_INITIALIZED:


#ifdef DEBUG
	if (mybe && mybe->server_myds) {
		if (mybe->server_myds->DSS > STATE_MARIADB_BEGIN && mybe->server_myds->DSS < STATE_MARIADB_END) {
			MySQL_Data_Stream *myds=mybe->server_myds;
			MySQL_Connection *myconn=mybe->server_myds->myconn;
			proxy_debug(PROXY_DEBUG_MYSQL_CONNECTION, 5, "Sess=%p, status=%d, server_myds->DSS==%d , revents==%d , async_state_machine=%d\n", this, status, mybe->server_myds->DSS, myds->revents, myconn->async_state_machine);
		}
	}
#endif /* DEBUG */

	writeout();

	if (wrong_pass==true) {
		client_myds->array2buffer_full();
		client_myds->write_to_net();
		handler_ret = -1;
		return handler_ret;
	}
	handler_ret = 0;
	return handler_ret;
}
// end ::handler()


#ifdef PROXYSQL31
// The next statement runs on this same backend. SHOW WARNINGS works there without a
// copy, and sending one now would change what ROW_COUNT() returns to the client.
bool MySQL_Session::session_keeps_backend(MySQL_Connection* conn) const {
	return locked_on_hostgroup >= 0 || !conn->IsAutoCommit() || warning_backend_needed(conn);
}
#endif

bool MySQL_Session::warning_backend_needed(MySQL_Connection* conn) const {
	return !mysql_thread___multiplexing || !conn->reusable || conn->IsActiveTransaction() ||
		conn->MultiplexDisabled(false) || conn->auto_increment_delay_token > 1;
}

void MySQL_Session::retire_warning_backend(MySQL_Data_Stream* myds, MySQL_Connection* conn, bool session_needs_conn, int error) {
	if (error) MyHGM->p_update_mysql_error_counter(p_mysql_error_type::mysql, conn->parent->myhgc->hid,
		conn->parent->address, conn->parent->port, error);
	if (error) detected_broken_connection(__FILE__, __LINE__, __func__, "running SHOW WARNINGS", conn, error, mysql_error(conn->mysql), true);
	myds->destroy_MySQL_Connection_From_Pool(false);
	myds->fd = 0;
	myds->wait_until = 0;
	myds->DSS = STATE_NOT_INITIALIZED;
	if (transaction_persistent) transaction_persistent_hostgroup = -1;
	if (session_needs_conn) set_unhealthy();
}

#ifdef PROXYSQL31
void MySQL_Session::begin_warning_capture(MySQL_Data_Stream* myds, int error) {
	auto* conn = myds->myconn;
	const char* digest = CurrentQuery.stmt_info ? CurrentQuery.stmt_info->digest_text : CurrentQuery.get_digest_text();
	CurrentQuery.show_warnings_prev_query_digest = digest ? digest : "";
	if (error) {
		captured_warning_count.reset(); // ERR has no wire count
		if (status == PROCESSING_STMT_EXECUTE) cleanup_stmt_execute();
	} else {
		captured_warning_count = conn->warning_count;
	}
	conn->warning_count = 0;
	const bool locked = locked_on_hostgroup >= 0 && qpo->multiplex == -1;
	RequestEnd(myds, error);
	capture_warnings_pending = true;
	capture_backend_needed = warning_backend_needed(conn) || locked;
	writeout();
	myds->DSS = STATE_MARIADB_QUERY;
}

void MySQL_Session::handler_capture_warnings(MySQL_Data_Stream* myds, MySQL_Connection* conn) {
	MYSQL_RES* rows = nullptr;
	const bool timed_out = myds->wait_until && thread->curtime >= myds->wait_until;
	const int rc = timed_out || killed ? -1 : conn->async_query_buffered(myds->revents, "SHOW WARNINGS", rows);
	if (rc == 1) return;
	capture_warnings_pending = false;
	status = WAITING_CLIENT_DATA;
	client_myds->DSS = STATE_SLEEP;
	if (rc == 0 && mysql_num_fields(rows) == 3 && !(conn->mysql->server_status & SERVER_MORE_RESULTS_EXIST)) {
		const bool primary_error = !captured_warning_count;
		if (primary_error) captured_warning_count = mysql_num_rows(rows);
		conn->account_captured_warnings(rows, captured_warning_count != 0 ? this : nullptr, thread->status_variables.stvar);
		if (captured_warning_count != 0 || primary_error) captured_warnings.reset(rows);
		else mysql_free_result(rows);
		if (primary_error) handler_minus1_HandleBackendConnection(myds, conn);
		else finishQuery(myds, conn, false);
	} else {
		if (rows) mysql_free_result(rows);
		// The primary response was already delivered. Preserve its count and
		// retire the connection if the diagnostic response is uncertain.
		const int error = mysql_errno(conn->mysql);
		proxy_warning("Warning capture interrupted on hostgroup %u, error %d%s\n",
			conn->parent->myhgc->hid, error, timed_out ? " (timeout or cancellation)" : "");
		conn->send_quit = false;
		retire_warning_backend(myds, conn, capture_backend_needed, error);
	}
	capture_backend_needed = false;
}
#endif

bool MySQL_Session::handler_again___status_SHOW_WARNINGS(MySQL_Data_Stream* myds, bool prepared_stmt_with_no_params) {
	// Performs a 'SHOW WARNINGS' query over the current backend connection and returns the connection back
	// to the connection pool when finished. Actual logging of received warnings is performed in
	// 'MySQL_Connection' while processing 'ASYNC_USE_RESULT_CONT'.
	MySQL_Connection *myconn=myds->myconn;

	// Setting POLLOUT is required just in case this state has been reached when 'RunQuery' from
	// 'PROCESSING_QUERY' state has immediately return. This is because in case 'mysql_real_query_start'
	// immediately returns with '0' the session is never processed again by 'MySQL_Thread', and 'revents' is
	// never updated with the result of polling through the 'MySQL_Thread::mypolls'.
	myds->revents |= POLLOUT;

	int rc = myconn->async_query(
		myds->revents,(char *)"SHOW WARNINGS", strlen((char *)"SHOW WARNINGS")
	);
	if (rc == 0 || rc == -1) {
		int myerr = 0;
		// Cleanup the connection resulset from 'SHOW WARNINGS' for the next query.
		if (myconn->MyRS != NULL) {
			delete myconn->MyRS;
			myconn->MyRS = NULL;
		}

		if (rc == -1) {
			myerr = mysql_errno(myconn->mysql);
			proxy_error(
				"'SHOW WARNINGS' failed to be executed over backend connection with error: '%d'\n", myerr
			);
		}

		RequestEnd(myds, myerr);
		if (rc == -1 && myerr >= 2000 && myerr < 3000) {
			// A client library error (CR_SERVER_LOST, CR_SERVER_GONE_ERROR, ...): the library has
			// closed its socket. finishQuery() would leave the connection with the session, with
			// an entry in the poll set for a closed descriptor: poll() reports POLLNVAL for it and
			// check_for_invalid_fd() stops the process. Destroy the connection, as every other
			// handler does on such an error.
			// The reply to the client's statement was already sent, and its warnings are lost with
			// the connection: the session no longer needs the connection for them.
			myconn->set_status(false, STATUS_MYSQL_CONNECTION_HAS_WARNINGS);
			warning_in_hg = -1;
			// A session that would have kept this connection after the statement cannot go on
			// without it: close it, as for a backend connection found broken while idle. It
			// keeps the connection for a transaction, for state that disables multiplexing, when
			// the connection is not reusable, and always when multiplexing is disabled globally:
			// then the connection may carry state ProxySQL does not track.
			// It also keeps it after a statement that generated an id, for LAST_INSERT_ID() in
			// the statements that follow (mysql-auto_increment_delay_multiplex): finishQuery()
			// takes one token and keeps the connection while any is left, so above 1 here.
			retire_warning_backend(myds, myconn, warning_backend_needed(myconn), myerr);
			return false;
		}
		finishQuery(myds,myconn,prepared_stmt_with_no_params);

		return false;
	} else {
		return true; // goto handler_again
	}
	return false; // default
}

/**
 * @brief Handle multiple session statuses.
 *
 * This function handles multiple session statuses by invoking specific handler
 * functions corresponding to each status. It checks the current session status
 * and delegates the handling to the appropriate handler function.
 *
 * @param[out] rc Pointer to an integer variable where the return code from the handler function will be stored.
 *
 * @return True if the handling was successful and false otherwise.
 */
bool MySQL_Session::handler_again___status_SETTING_USER_VARIABLE_CONTEXT(int* rc) {
	MySQL_Data_Stream* myds = mybe->server_myds;
	MySQL_Connection* myconn = myds->myconn;
	UserVariableLiteralContext context;
	if (!client_myds->myconn->user_variables.unresolved_context(context)) {
		const auto saved = previous_status.top();
		previous_status.pop();
		NEXT_IMMEDIATE_NEW(saved);
	}
	const auto& schema = context.database_schema;
	if (!schema) {
		handler_again___fail_user_variable_replay(myds, ER_WRONG_DB_NAME, "42000",
			"Invalid database identifier in captured user-variable context");
		return true;
	}
	std::string query = "SELECT ID FROM information_schema.COLLATIONS WHERE COLLATION_NAME=@@collation_server";
	if (context.database_charset) {
		const auto* charset = proxysql_find_charset_nr(context.database_charset);
		if (!charset) {
			handler_again___fail_user_variable_replay(myds, ER_UNKNOWN_CHARACTER_SET, "HY000",
				"Unknown captured database character set");
			return true;
		}
		query = std::string("SELECT ID FROM information_schema.COLLATIONS WHERE COLLATION_NAME=COLLATION(CONVERT('' USING ") + charset->csname + "))";
	} else if (!schema->empty()) {
		const auto* schema_charset = proxysql_find_charset_nr(context.database_schema_charset);
		if (!schema_charset) {
			handler_again___fail_user_variable_replay(myds, ER_UNKNOWN_CHARACTER_SET, "HY000",
				"Unknown captured database-name character set");
			return true;
		}
		static constexpr char hex[] = "0123456789ABCDEF";
		query = "SELECT c.ID FROM information_schema.COLLATIONS c JOIN information_schema.SCHEMATA s ON c.COLLATION_NAME=s.DEFAULT_COLLATION_NAME WHERE s.SCHEMA_NAME=CONVERT(CONVERT(X'";
		for (unsigned char c : *schema) {
			query.push_back(hex[c >> 4]);
			query.push_back(hex[c & 15]);
		}
		query += std::string("' USING ") + schema_charset->csname + ") USING utf8mb4)";
	}
	myds->DSS = STATE_MARIADB_QUERY;
	if (myds->mypolls == nullptr) {
		thread->mypolls.add(POLLIN | POLLOUT, myds->fd, myds, thread->curtime);
	}
	std::string collation;
	const int result = myconn->async_query_scalar(myds->revents, query, collation);
	if (result == 1) return false;
	char* end = nullptr;
	const unsigned long id = strtoul(collation.c_str(), &end, 10);
	const auto* charset = result == 0 && end != collation.c_str() && *end == 0 && id <= UINT32_MAX
		? proxysql_find_charset_nr(id) : nullptr;
	if (!charset) {
		handler_again___fail_user_variable_replay(myds,
			mysql_user_variable_replay_error_code(mysql_errno(myconn->mysql)), "HY000",
			"Unable to resolve the captured user-variable database collation");
		return true;
	}
	client_myds->myconn->user_variables.resolve_context(context, charset->nr);
	myds->DSS = STATE_MARIADB_GENERIC;
	myds->revents |= POLLOUT;
	const auto saved = previous_status.top();
	previous_status.pop();
	NEXT_IMMEDIATE_NEW(saved);
}

bool MySQL_Session::handler_again___status_SETTING_USER_VARIABLES(int* rc) {
	assert(mybe->server_myds->myconn);
	MySQL_Data_Stream* myds = mybe->server_myds;
	MySQL_Connection* myconn = myds->myconn;
	myds->DSS = STATE_MARIADB_QUERY;

	if (user_variable_replay_batch_index >= user_variable_replay_batches.size()) {
		handler_again___fail_user_variable_replay(
			myds, ER_NET_PACKET_TOO_LARGE, "08S01", "Got a packet bigger than 'max_allowed_packet' bytes"
		);
		return true;
	}

	if (myds->mypolls == NULL) {
		thread->mypolls.add(POLLIN | POLLOUT, myds->fd, myds, thread->curtime);
	}
	const MySQL_User_Variable_Replay_Batch& batch =
		user_variable_replay_batches[user_variable_replay_batch_index];
	const int command_rc = myconn->async_send_simple_command(
		myds->revents, const_cast<char*>(batch.sql.c_str()), batch.sql.size(), true
	);
	if (command_rc == 0) {
		const MySQL_User_Variable_Replay_Completion completion = mysql_user_variable_replay_complete(
			myconn->user_variables,
			user_variable_replay_batches,
			user_variable_replay_batch_index,
			true
		);
		thread->status_variables.stvar[st_var_user_variable_replay_commands]++;
		++user_variable_replay_batch_index;
		myds->revents |= POLLOUT;

		if (completion == MySQL_User_Variable_Replay_Completion::CONTINUE_SETTING_USER_VARIABLES) {
			return true;
		}
		if (completion == MySQL_User_Variable_Replay_Completion::RESUME_SAVED_STATUS) {
			myds->DSS = STATE_MARIADB_GENERIC;
			const enum session_status saved_status = previous_status.top();
			previous_status.pop();
			user_variable_replay_batches.clear();
			user_variable_replay_batch_index = 0;
			NEXT_IMMEDIATE_NEW(saved_status);
		}
	}

	if (command_rc == 1) {
		return false;
	}

	const unsigned int error_code = mysql_errno(myconn->mysql);
	const char* sqlstate = error_code ? mysql_sqlstate(myconn->mysql) : "HY000";
	const char* error_message = error_code ? mysql_error(myconn->mysql) : "User-variable replay failed";
	handler_again___fail_user_variable_replay(
		myds, mysql_user_variable_replay_error_code(error_code), sqlstate, error_message);
	*rc = 0;
	return true;
}

bool MySQL_Session::handler_again___multiple_statuses(int *rc) {
	bool ret = false;
	switch(status) {
		case CHANGING_USER_SERVER:
			ret = handler_again___status_CHANGING_USER_SERVER(rc);
			break;
		case CHANGING_AUTOCOMMIT:
			ret = handler_again___status_CHANGING_AUTOCOMMIT(rc);
			break;
		case CHANGING_SCHEMA:
			ret = handler_again___status_CHANGING_SCHEMA(rc);
			break;
		case SETTING_LDAP_USER_VARIABLE:
			ret = handler_again___status_SETTING_LDAP_USER_VARIABLE(rc);
			break;
		case SETTING_INIT_CONNECT:
			ret = handler_again___status_SETTING_INIT_CONNECT(rc);
			break;
		case SETTING_MULTI_STMT:
			ret = handler_again___status_SETTING_MULTI_STMT(rc);
			break;
		case SETTING_SESSION_TRACK_GTIDS:
			ret = handler_again___status_SETTING_SESSION_TRACK_GTIDS(rc);
			break;
		case SETTING_SESSION_TRACK_VARIABLES:
			ret = handler_again___status_SETTING_SESSION_TRACK_VARIABLES(rc);
			break;
		case SETTING_SESSION_TRACK_STATE:
			ret = handler_again___status_SETTING_SESSION_TRACK_STATE(rc);
			break;
		case SETTING_SET_NAMES:
			ret = handler_again___status_CHANGING_CHARSET(rc);
			break;
		case SETTING_USER_VARIABLES:
			ret = handler_again___status_SETTING_USER_VARIABLES(rc);
			break;
		case SETTING_USER_VARIABLE_CONTEXT:
			ret = handler_again___status_SETTING_USER_VARIABLE_CONTEXT(rc);
			break;
		default:
			break;
	}
	return ret;
}

void MySQL_Session::handler___status_CONNECTING_CLIENT___STATE_SERVER_HANDSHAKE_WrongCredentials(PtrSize_t *pkt, bool *wrong_pass) {
	l_free(pkt->size,pkt->ptr);
#ifdef PROXYSQL31
	const MySQLFrontendAuthError frontend_auth_error =
		client_myds->myprot.consume_frontend_auth_error();
#endif
	proxy_debug(PROXY_DEBUG_MYSQL_CONNECTION, 5, "Session=%p , DS=%p . Wrong credentials for frontend: disconnecting\n", this, client_myds);
	*wrong_pass=true;
	// FIXME: this should become close connection
	client_myds->setDSS_STATE_QUERY_SENT_NET();
	char *client_addr=NULL;
	if (client_myds->client_addr && client_myds->myconn->userinfo->username) {
		char buf[512];
		switch (client_myds->client_addr->sa_family) {
			case AF_INET: {
				struct sockaddr_in *ipv4 = (struct sockaddr_in *)client_myds->client_addr;
				if (ipv4->sin_port) {
					inet_ntop(client_myds->client_addr->sa_family, &ipv4->sin_addr, buf, INET_ADDRSTRLEN);
					client_addr = strdup(buf);
				} else {
					client_addr = strdup((char *)"localhost");
				}
				break;
			}
			case AF_INET6: {
				struct sockaddr_in6 *ipv6 = (struct sockaddr_in6 *)client_myds->client_addr;
				inet_ntop(client_myds->client_addr->sa_family, &ipv6->sin6_addr, buf, INET6_ADDRSTRLEN);
				client_addr = strdup(buf);
				break;
			}
			default:
				client_addr = strdup((char *)"localhost");
				break;
		}
	} else {
		client_addr = strdup((char *)"");
	}
	if (client_myds->myconn->userinfo->username) {
		std::string error_message;
		//uint8_t _pid = 2;
		//if (client_myds->switching_auth_stage) _pid+=2;
		//if (is_encrypted) _pid++;
		uint8_t _pid = client_myds->pkt_sid; _pid++;
#ifdef DEBUG
	if (client_myds->myconn->userinfo->password) {
		proxy_debug(PROXY_DEBUG_MYSQL_CONNECTION, 5,
			"Session=%p , DS=%p . Error: Access denied for user '%s'@'%s' , Password='(redacted)'. Disconnecting\n",
			this, client_myds, client_myds->myconn->userinfo->username, client_addr);
	} else {
		proxy_debug(PROXY_DEBUG_MYSQL_CONNECTION, 5, "Session=%p , DS=%p . Error: Access denied for user '%s'@'%s' . No password. Disconnecting\n", this, client_myds, client_myds->myconn->userinfo->username, client_addr);
	}
#endif // DEBUG
#ifdef PROXYSQL31
		if (frontend_auth_error == MySQLFrontendAuthError::CACHING_SHA2_RSA_UNAVAILABLE) {
			string_format(
				"ProxySQL Error: Access denied for user '%s'@'%s': caching_sha2_password RSA key exchange is unavailable; use TLS or configure RSA keys",
				error_message,
				client_myds->myconn->userinfo->username, client_addr
			);
		} else
#endif
		{
			string_format(
				"ProxySQL Error: Access denied for user '%s'@'%s' (using password: %s)",
				error_message,
				client_myds->myconn->userinfo->username, client_addr,
				(client_myds->myconn->userinfo->password ? "YES" : "NO")
			);
		}
		client_myds->myprot.generate_pkt_ERR(true, NULL, NULL, _pid, 1045, "28000", error_message.c_str(), true);
		proxy_error("%s\n", error_message.c_str());
#ifdef PROXYSQL31
		if (frontend_auth_error != MySQLFrontendAuthError::CACHING_SHA2_RSA_UNAVAILABLE)
#endif
		{
			__sync_fetch_and_add(&MyHGM->status.access_denied_wrong_password, 1);
		}
	}
	if (client_addr) {
		free(client_addr);
	}
	GloMyLogger->log_audit_entry(PROXYSQL_MYSQL_AUTH_ERR, this, NULL);
	__sync_add_and_fetch(&MyHGM->status.client_connections_aborted,1);
	client_myds->DSS=STATE_SLEEP;
}

static void send_plugin_mysql_database_error(MySQL_Data_Stream* client, uint8_t sequence,
                                             uint16_t code) {
	client->setDSS_STATE_QUERY_SENT_NET();
	client->myprot.generate_pkt_ERR(true, nullptr, nullptr, sequence, code,
		code == 1049 ? "42000" : "HY000",
		code == 1049 ? "Unknown database" : "Cannot select embedded database");
	client->DSS = STATE_SLEEP;
}

void MySQL_Session::handler___status_CONNECTING_CLIENT___STATE_SERVER_HANDSHAKE(PtrSize_t *pkt, bool *wrong_pass) {
	bool is_encrypted = client_myds->encrypted;
	bool handshake_response_return = client_myds->myprot.process_pkt_handshake_response((unsigned char *)pkt->ptr,pkt->size);
	bool handshake_err = true;

	proxy_debug(PROXY_DEBUG_MYSQL_CONNECTION,8,"Session=%p , DS=%p , handshake_response=%d , switching_auth_stage=%d , is_encrypted=%d , client_encrypted=%d\n", this, client_myds, handshake_response_return, client_myds->switching_auth_stage, is_encrypted, client_myds->encrypted);
	if (handshake_response_return == false) {
		if (client_myds->auth_in_progress != 0) {
			l_free(pkt->size,pkt->ptr);
			proxy_debug(PROXY_DEBUG_MYSQL_CONNECTION,8,"Session=%p , DS=%p . Returning\n", this, client_myds);
			return;
		}
		if (
			(is_encrypted == false) && // the connection was encrypted
			(client_myds->encrypted == true) // client is asking for encryption
		) {
			// use SSL
			proxy_debug(PROXY_DEBUG_MYSQL_CONNECTION,8,"Session=%p , DS=%p . SSL_INIT\n", this, client_myds);
			client_myds->DSS=STATE_SSL_INIT;
			client_myds->rbio_ssl = BIO_new(BIO_s_mem());
			client_myds->wbio_ssl = BIO_new(BIO_s_mem());
			client_myds->ssl = GloVars.get_SSL_new();
			SSL_set_fd(client_myds->ssl, client_myds->fd);
			SSL_set_accept_state(client_myds->ssl);
			SSL_set_bio(client_myds->ssl, client_myds->rbio_ssl, client_myds->wbio_ssl);
			l_free(pkt->size,pkt->ptr);
			proxysql_keylog_attach_callback(GloVars.get_SSL_ctx());
			return;
		}
	}

	if (
		//(client_myds->myprot.process_pkt_handshake_response((unsigned char *)pkt->ptr,pkt->size)==true)
		(handshake_response_return == true)
		&&
		(
#if defined(TEST_AURORA) || defined(TEST_GALERA) || defined(TEST_GROUPREP)
			(default_hostgroup<0 && ( session_type == PROXYSQL_SESSION_ADMIN || session_type == PROXYSQL_SESSION_STATS || session_type == PROXYSQL_SESSION_SQLITE) )
#else
			(default_hostgroup<0 && ( session_type == PROXYSQL_SESSION_ADMIN || session_type == PROXYSQL_SESSION_STATS) )
#endif // TEST_AURORA || TEST_GALERA || TEST_GROUPREP
			||
			(default_hostgroup == 0 && session_type == PROXYSQL_SESSION_CLICKHOUSE)
			||
			//(default_hostgroup>=0 && session_type == PROXYSQL_SESSION_MYSQL)
			(default_hostgroup>=0 && ( session_type == PROXYSQL_SESSION_MYSQL || session_type == PROXYSQL_SESSION_SQLITE || session_type == PROXYSQL_SESSION_DUCKDB ) )
			||
			(
				session_type != PROXYSQL_SESSION_DUCKDB
				&&
				client_myds->encrypted==false
				&&
				strncmp(client_myds->myconn->userinfo->username,mysql_thread___monitor_username,strlen(mysql_thread___monitor_username))==0
			)
		) // Do not delete this line. See bug #492
	)	{
		if (session_type == PROXYSQL_SESSION_ADMIN) {
			if ( (default_hostgroup<0) || (strncmp(client_myds->myconn->userinfo->username,mysql_thread___monitor_username,strlen(mysql_thread___monitor_username))==0) ) {
				if (default_hostgroup==STATS_HOSTGROUP) {
					session_type = PROXYSQL_SESSION_STATS;
				}
			}
		}
		const char* requested_database = client_myds->myconn->userinfo->schemaname;
		l_free(pkt->size,pkt->ptr);
		//if (client_myds->encrypted==false) {
			if (client_myds->myconn->userinfo->schemaname==NULL) {
#ifdef PROXYSQLCLICKHOUSE
				if (session_type == PROXYSQL_SESSION_CLICKHOUSE) {
					if (strlen(default_schema) == 0) {
						free(default_schema);
						default_schema = strdup((char *)"default");
					}
				}
#endif /* PROXYSQLCLICKHOUSE */
				client_myds->myconn->userinfo->set_schemaname(default_schema,strlen(default_schema));
			}
			int free_users=0;
			// -1 sentinel: increase_frontend_user_connections writes *mc only
			// when the user is found in creds_frontends, so a value left at -1
			// after the call means "no mysql_users row for this user" -- used
			// below for the pass-through unknown-user exemption (PR #5810).
			int used_users=-1;
			if (
				( max_connections_reached == false )
				&&
				( session_type == PROXYSQL_SESSION_MYSQL || session_type == PROXYSQL_SESSION_CLICKHOUSE || session_type == PROXYSQL_SESSION_SQLITE || session_type == PROXYSQL_SESSION_DUCKDB)
			) {
			//if (session_type == PROXYSQL_SESSION_MYSQL || session_type == PROXYSQL_SESSION_CLICKHOUSE) {
				client_authenticated=true;
				switch (session_type) {
					case PROXYSQL_SESSION_SQLITE:
					case PROXYSQL_SESSION_DUCKDB:
//#if defined(TEST_AURORA) || defined(TEST_GALERA) || defined(TEST_GROUPREP)
						free_users=1;
						break;
//#endif // TEST_AURORA || TEST_GALERA || TEST_GROUPREP
					case PROXYSQL_SESSION_MYSQL:
						proxy_debug(PROXY_DEBUG_MYSQL_CONNECTION,8,"Session=%p , DS=%p , session_type=PROXYSQL_SESSION_MYSQL\n", this, client_myds);
						if (use_ldap_auth == false) {
							free_users = GloMyAuth->increase_frontend_user_connections(
								client_myds->myconn->userinfo->username,
								client_myds->myconn->userinfo->passtype,
								&used_users
							);
						} else {
							free_users = GloMyLdapAuth->increase_frontend_user_connections(client_myds->myconn->userinfo->fe_username, &used_users);
						}
						break;
#ifdef PROXYSQLCLICKHOUSE
					case PROXYSQL_SESSION_CLICKHOUSE:
						free_users=GloClickHouseAuth->increase_frontend_user_connections(client_myds->myconn->userinfo->username, &used_users);
						break;
#endif /* PROXYSQLCLICKHOUSE */
					default:
						// LCOV_EXCL_START
						assert(0);
						break;
						// LCOV_EXCL_STOP
				}
			} else {
				free_users=1;
			}
			/**
			 * @brief Pass-through unknown-user exemption from per-user
			 * max_connections (PR #5810 finding SLM-1, cache-hit path).
			 *
			 * A cache-hit reconnect for an unknown pass-through user (no
			 * mysql_users row; gated by mysql-passthrough_auth_unknown_users)
			 * completes auth through this normal path just like any other
			 * client. But the user is absent from creds_frontends, so
			 * increase_frontend_user_connections returned 0 free slots and
			 * left used_users at the -1 sentinel. Unknown users have no
			 * per-user limit by design (user_max_connections is synthesized to
			 * 0 = unlimited in PPHR_verify_password), so the `free_users<=0`
			 * "no slots" check below must NOT reject them -- otherwise every
			 * unknown-user cache-hit fails with 1226 ("max_user_connections,
			 * current value: 0"), as seen in
			 * test_passthrough_auth_unknown_user-t [3].
			 *
			 * This mirrors the fresh-probe success path's row_backed /
			 * per_user_ok handling in
			 * handler_again___status_AUTHENTICATING_BACKEND_FOR_CLIENT. The
			 * exemption is scoped tightly: only a pass-through-credentialed
			 * session whose user is genuinely absent from creds_frontends
			 * (used_users == -1). The global mysql-max_connections gate
			 * (max_connections_reached) is left untouched and still applies.
			 */
			if (passthrough_credential && used_users == -1) {
				free_users = 1;
			}
			if (max_connections_reached==true || free_users<=0) {
				proxy_debug(PROXY_DEBUG_MYSQL_CONNECTION,8,"Session=%p , DS=%p , max_connections_reached=%d , free_users=%d\n", this, client_myds, max_connections_reached, free_users);
				client_authenticated=false;
				*wrong_pass=true;
				client_myds->setDSS_STATE_QUERY_SENT_NET();
				//uint8_t _pid = 2;
				//if (client_myds->switching_auth_stage) _pid+=2;
				uint8_t _pid = client_myds->pkt_sid; _pid++;
				if (max_connections_reached==true) {
					proxy_debug(PROXY_DEBUG_MYSQL_CONNECTION, 5, "Session=%p , DS=%p , Too many connections\n", this, client_myds);
					client_myds->myprot.generate_pkt_ERR(true,NULL,NULL,_pid,1040,(char *)"08004", (char *)"Too many connections", true);
					proxy_warning("mysql-max_connections reached. Returning 'Too many connections'\n");
					GloMyLogger->log_audit_entry(PROXYSQL_MYSQL_AUTH_ERR, this, NULL, (char *)"mysql-max_connections reached");
					__sync_fetch_and_add(&MyHGM->status.access_denied_max_connections, 1);
				} else { // see issue #794
					__sync_fetch_and_add(&MyHGM->status.access_denied_max_user_connections, 1);
					proxy_debug(PROXY_DEBUG_MYSQL_CONNECTION, 5, "Session=%p , DS=%p . User '%s' has exceeded the 'max_user_connections' resource (current value: %d)\n", this, client_myds, client_myds->myconn->userinfo->username, used_users);
					char *a=(char *)"User '%s' has exceeded the 'max_user_connections' resource (current value: %d)";
					char *b=(char *)malloc(strlen(a)+strlen(client_myds->myconn->userinfo->username)+16);
					snprintf(b,strlen(a)+strlen(client_myds->myconn->userinfo->username)+16,a,client_myds->myconn->userinfo->username,used_users);
					GloMyLogger->log_audit_entry(PROXYSQL_MYSQL_AUTH_ERR, this, NULL, b);
					client_myds->myprot.generate_pkt_ERR(true,NULL,NULL,2,1226,(char *)"42000", b, true);
					proxy_warning("User '%s' has exceeded the 'max_user_connections' resource (current value: %d)\n",client_myds->myconn->userinfo->username,used_users);
					free(b);
				}
				__sync_add_and_fetch(&MyHGM->status.client_connections_aborted,1);
				client_myds->DSS=STATE_SLEEP;
			} else {
				if (
					( default_hostgroup==ADMIN_HOSTGROUP && strcmp(client_myds->myconn->userinfo->username,(char *)"admin")==0 )
					||
					( default_hostgroup==STATS_HOSTGROUP && strcmp(client_myds->myconn->userinfo->username,(char *)"stats")==0 )
					||
					( default_hostgroup < 0 && strcmp(client_myds->myconn->userinfo->username,(char *)"monitor")==0 )
				) {
					char *client_addr = NULL;
					union {
						struct sockaddr_in in;
						struct sockaddr_in6 in6;
					} custom_sockaddr;
					struct sockaddr *addr=(struct sockaddr *)malloc(sizeof(custom_sockaddr));
					socklen_t addrlen=sizeof(custom_sockaddr);
					memset(addr, 0, sizeof(custom_sockaddr));
					int rc = 0;
					rc = getpeername(client_myds->fd, addr, &addrlen);
					if (rc == 0) {
						char buf[512];
						switch (addr->sa_family) {
							case AF_INET: {
								struct sockaddr_in *ipv4 = (struct sockaddr_in *)addr;
								inet_ntop(addr->sa_family, &ipv4->sin_addr, buf, INET_ADDRSTRLEN);
								client_addr = strdup(buf);
								break;
							}
							case AF_INET6: {
								struct sockaddr_in6 *ipv6 = (struct sockaddr_in6 *)addr;
								inet_ntop(addr->sa_family, &ipv6->sin6_addr, buf, INET6_ADDRSTRLEN);
								client_addr = strdup(buf);
								break;
							}
							default:
								client_addr = strdup((char *)"localhost");
								break;
						}
					} else {
						client_addr = strdup((char *)"");
					}
					//uint8_t _pid = 2;
					//if (client_myds->switching_auth_stage) _pid+=2;
					//if (is_encrypted) _pid++;
					uint8_t _pid = client_myds->pkt_sid; _pid++;
					if (
						(strcmp(client_addr,(char *)"127.0.0.1")==0)
						||
						(strcmp(client_addr,(char *)"localhost")==0)
						||
						(strcmp(client_addr,(char *)"::1")==0)
					) {
						// we are good!
						client_myds->myprot.generate_pkt_OK(true, NULL, NULL, _pid, 0, 0, 2, 0, NULL);
						handshake_err = false;
						GloMyLogger->log_audit_entry(PROXYSQL_MYSQL_AUTH_OK, this, NULL);
						status=WAITING_CLIENT_DATA;
						client_myds->DSS=STATE_CLIENT_AUTH_OK;
					} else {
						char *a=(char *)"User '%s' can only connect locally";
						char *b=(char *)malloc(strlen(a)+strlen(client_myds->myconn->userinfo->username));
						snprintf(b,strlen(a)+strlen(client_myds->myconn->userinfo->username),a,client_myds->myconn->userinfo->username);
						GloMyLogger->log_audit_entry(PROXYSQL_MYSQL_AUTH_ERR, this, NULL, b);
						client_myds->myprot.generate_pkt_ERR(true,NULL,NULL, _pid, 1040,(char *)"42000", b, true);
						free(b);
					}
					free(addr);
					free(client_addr);
				} else {
					uint8_t _pid = 2;
					//if (client_myds->switching_auth_stage) _pid+=2;
					//if (is_encrypted) _pid++;
					_pid = client_myds->pkt_sid; _pid++;
					// If this condition is met, it means that the
					// 'STATE_SERVER_HANDSHAKE' being performed isn't from the start of a
					// connection, but as a consequence of a 'COM_USER_CHANGE' which
					// requires an 'Auth Switch'. Thus, we impose a 'pid' of '3' for the
					// response 'OK' packet. See #3504 for more context.
					// A 'caching_sha2_password' switch (#4618, v3.1+) exchanges a variable
					// number of packets before the OK (fast auth, full auth over TLS or RSA),
					// so it follows the client's sequence id like the initial handshake does.
					const bool switching_user = change_user_auth_switch;
					if (switching_user) {
#ifdef PROXYSQL31
						if (client_myds->switching_auth_sent != AUTH_MYSQL_CACHING_SHA2_PASSWORD) {
							_pid = 3;
						}
#else
						_pid = 3;
#endif // PROXYSQL31
						change_user_auth_switch = 0;
					}
					if (use_ssl == true && is_encrypted == false) {
						*wrong_pass=true;
						GloMyLogger->log_audit_entry(PROXYSQL_MYSQL_AUTH_ERR, this, NULL);

						char *_a=(char *)"ProxySQL Error: Access denied for user '%s' (using password: %s). SSL is required";
						char *_s=(char *)malloc(strlen(_a)+strlen(client_myds->myconn->userinfo->username)+32);
						snprintf(_s, strlen(_a)+strlen(client_myds->myconn->userinfo->username)+32, _a, client_myds->myconn->userinfo->username, (client_myds->myconn->userinfo->password ? "YES" : "NO"));
						client_myds->myprot.generate_pkt_ERR(true,NULL,NULL, _pid, 1045,(char *)"28000", _s, true);
						proxy_error("ProxySQL Error: Access denied for user '%s' (using password: %s). SSL is required\n", client_myds->myconn->userinfo->username, (client_myds->myconn->userinfo->password ? "YES" : "NO"));
						proxy_debug(PROXY_DEBUG_MYSQL_CONNECTION,8,"Session=%p , DS=%p . Access denied for user '%s' (using password: %s). SSL is required\n", this, client_myds, client_myds->myconn->userinfo->username, (client_myds->myconn->userinfo->password ? "YES" : "NO"));
						__sync_add_and_fetch(&MyHGM->status.client_connections_aborted,1);
						free(_s);
						__sync_fetch_and_add(&MyHGM->status.access_denied_wrong_password, 1);
					} else {
						if (session_type == PROXYSQL_SESSION_DUCKDB && !switching_user &&
						    requested_database && *requested_database) {
							const uint16_t code = embedded::plugin_mysql_select_database(
								*this, requested_database, strlen(requested_database));
							if (code) {
								*wrong_pass = true;
								send_plugin_mysql_database_error(client_myds, _pid, code);
								GloMyLogger->log_audit_entry(PROXYSQL_MYSQL_AUTH_ERR, this, NULL);
								__sync_add_and_fetch(&MyHGM->status.client_connections_aborted, 1);
								return;
							}
						}
						// we are good!
						//client_myds->myprot.generate_pkt_OK(true,NULL,NULL, (is_encrypted ? 3 : 2), 0,0,0,0,NULL,false);
						proxy_debug(PROXY_DEBUG_MYSQL_CONNECTION,8,"Session=%p , DS=%p . STATE_CLIENT_AUTH_OK\n", this, client_myds);
						GloMyLogger->log_audit_entry(PROXYSQL_MYSQL_AUTH_OK, this, NULL);
						client_myds->myprot.generate_pkt_OK(true, NULL, NULL, _pid, 0, 0, 2, 0, NULL);
						handshake_err = false;
						status=WAITING_CLIENT_DATA;
						// STATE_CLIENT_AUTH_OK makes the output path enable compression and move
						// to STATE_SLEEP once the OK is flushed -- but only on a connection that
						// is not compressed yet. After a COM_CHANGE_USER 'Auth Switch' the
						// connection already went through that at login, and a compressed one
						// would stay in STATE_CLIENT_AUTH_OK and reject the next command as an
						// unexpected packet. Go straight to STATE_SLEEP, like the COM_CHANGE_USER
						// path that needs no switch does. v3.1+ only; the v3.0 tier keeps the old state.
#ifdef PROXYSQL31
						client_myds->DSS = switching_user ? STATE_SLEEP : STATE_CLIENT_AUTH_OK;
#else
						client_myds->DSS=STATE_CLIENT_AUTH_OK;
#endif // PROXYSQL31
					}
				}
			}
	} else {
		handler___status_CONNECTING_CLIENT___STATE_SERVER_HANDSHAKE_WrongCredentials(pkt, wrong_pass);
	}
	if (mysql_thread___client_host_cache_size) {
		GloMTH->update_client_host_cache(client_myds->client_addr, handshake_err);
	}
}

// Note: as commented in issue #546 and #547 , some clients ignore the status of CLIENT_MULTI_STATEMENTS
// therefore tracking it is not needed, unless in future this should become a security enhancement,
// returning errors to all clients trying to send multi-statements .
// see also #1140
void MySQL_Session::handler___status_WAITING_CLIENT_DATA___STATE_SLEEP___MYSQL_COM_SET_OPTION(PtrSize_t *pkt) {
	gtid_hid=-1;
	char v;
	v=*((char *)pkt->ptr+3);
	proxy_debug(PROXY_DEBUG_MYSQL_COM, 5, "Got COM_SET_OPTION packet , value %d\n", v);
	client_myds->setDSS_STATE_QUERY_SENT_NET();
	unsigned int nTrx=NumActiveTransactions();
	uint16_t setStatus = (nTrx ? SERVER_STATUS_IN_TRANS : 0 );
	if (autocommit) setStatus |= SERVER_STATUS_AUTOCOMMIT;

	bool deprecate_eof_active = client_myds->myconn->options.client_flag & CLIENT_DEPRECATE_EOF;
	if (deprecate_eof_active)
		client_myds->myprot.generate_pkt_OK(true,NULL,NULL,1,0,0,setStatus,0,NULL,true);
	else
		client_myds->myprot.generate_pkt_EOF(true,NULL,NULL,1,0, setStatus );

	if (v==1) { // disabled. MYSQL_OPTION_MULTI_STATEMENTS_OFF == 1
		client_myds->myconn->options.client_flag &= ~CLIENT_MULTI_STATEMENTS;
	} else { // enabled, MYSQL_OPTION_MULTI_STATEMENTS_ON == 0
		client_myds->myconn->options.client_flag |= CLIENT_MULTI_STATEMENTS;
	}
	client_myds->DSS=STATE_SLEEP;
	l_free(pkt->size,pkt->ptr);
}

void MySQL_Session::handler___status_WAITING_CLIENT_DATA___STATE_SLEEP___MYSQL_COM_PING(PtrSize_t *pkt) {
	gtid_hid=-1;
	proxy_debug(PROXY_DEBUG_MYSQL_COM, 5, "Got COM_PING packet\n");
	thread->status_variables.stvar[st_var_frontend_ping]++;
	l_free(pkt->size,pkt->ptr);
	client_myds->setDSS_STATE_QUERY_SENT_NET();
	unsigned int nTrx=NumActiveTransactions();
	uint16_t setStatus = (nTrx ? SERVER_STATUS_IN_TRANS : 0 );
	if (autocommit) setStatus |= SERVER_STATUS_AUTOCOMMIT;
	client_myds->myprot.generate_pkt_OK(true,NULL,NULL,1,0,0,setStatus,0,NULL);
	client_myds->DSS=STATE_SLEEP;
}

void MySQL_Session::handler___status_WAITING_CLIENT_DATA___STATE_SLEEP___MYSQL_COM_FIELD_LIST(PtrSize_t *pkt) {
	if (session_type == PROXYSQL_SESSION_MYSQL) {
		/* FIXME: temporary */
		l_free(pkt->size,pkt->ptr);
		client_myds->setDSS_STATE_QUERY_SENT_NET();
		client_myds->myprot.generate_pkt_ERR(true,NULL,NULL,1,1045,(char *)"28000",(char *)"Command not supported", true);
		client_myds->DSS=STATE_SLEEP;
	} else {
		l_free(pkt->size,pkt->ptr);
		client_myds->setDSS_STATE_QUERY_SENT_NET();
		client_myds->myprot.generate_pkt_ERR(true,NULL,NULL,1,1045,(char *)"28000",(char *)"Command not supported", true);
		client_myds->DSS=STATE_SLEEP;
	}
}

void MySQL_Session::handler___status_WAITING_CLIENT_DATA___STATE_SLEEP___MYSQL_COM_REFRESH(PtrSize_t *pkt) {
	proxy_debug(PROXY_DEBUG_MYSQL_COM, 5, "Got COM_REFRESH packet\n");

	l_free(pkt->size, pkt->ptr);
	client_myds->setDSS_STATE_QUERY_SENT_NET();

	unsigned int nTrx = NumActiveTransactions();
	uint16_t setStatus = (nTrx ? SERVER_STATUS_IN_TRANS : 0);
	if (autocommit)
		setStatus |= SERVER_STATUS_AUTOCOMMIT;

	client_myds->myprot.generate_pkt_OK(true, NULL, NULL, 1, 0, 0, setStatus, 0, NULL);
	client_myds->DSS=STATE_SLEEP;
}

void MySQL_Session::handler___status_WAITING_CLIENT_DATA___STATE_SLEEP___MYSQL_COM_PROCESS_KILL(PtrSize_t *pkt) {
	l_free(pkt->size,pkt->ptr);
	client_myds->setDSS_STATE_QUERY_SENT_NET();
	client_myds->myprot.generate_pkt_ERR(true,NULL,NULL,1,9003,(char *)"28000",(char *)"Command not supported");
	client_myds->DSS=STATE_SLEEP;
}

void MySQL_Session::handler___status_WAITING_CLIENT_DATA___STATE_SLEEP___MYSQL_COM_INIT_DB(PtrSize_t *pkt) {
	gtid_hid=-1;
	proxy_debug(PROXY_DEBUG_MYSQL_COM, 5, "Got COM_INIT_DB packet\n");
	if (session_type == PROXYSQL_SESSION_MYSQL) {
		__sync_fetch_and_add(&MyHGM->status.frontend_init_db, 1);
		client_myds->myconn->user_variable_database_charset_explicit = false;
		const char* charset = mysql_variables.client_get_value(this, SQL_CHARACTER_SET_CLIENT);
		client_myds->myconn->userinfo->set_schemaname((char *)pkt->ptr+sizeof(mysql_hdr)+1,
			pkt->size-sizeof(mysql_hdr)-1, charset && *charset ? strtoul(charset, nullptr, 10) : default_charset);
		l_free(pkt->size,pkt->ptr);
		client_myds->setDSS_STATE_QUERY_SENT_NET();
		unsigned int nTrx=NumActiveTransactions();
		uint16_t setStatus = (nTrx ? SERVER_STATUS_IN_TRANS : 0 );
		if (autocommit) setStatus |= SERVER_STATUS_AUTOCOMMIT;
		client_myds->myprot.generate_pkt_OK(true,NULL,NULL,1,0,0,setStatus,0,NULL);
		GloMyLogger->log_audit_entry(PROXYSQL_MYSQL_INITDB, this, NULL);
		client_myds->DSS=STATE_SLEEP;
	} else {
		constexpr size_t payload_offset = sizeof(mysql_hdr) + 1;
		if (session_type == PROXYSQL_SESSION_DUCKDB && pkt->size >= payload_offset) {
			const auto* database = static_cast<const char*>(pkt->ptr) + payload_offset;
			const uint16_t code = embedded::plugin_mysql_select_database(
				*this, database, pkt->size - payload_offset);
			if (code) {
				l_free(pkt->size, pkt->ptr);
				send_plugin_mysql_database_error(client_myds, 1, code);
				return;
			}
		}
		if (session_type == PROXYSQL_SESSION_DUCKDB && client_myds && client_myds->myconn &&
		    client_myds->myconn->userinfo && pkt->size > payload_offset) {
			const char* charset = mysql_variables.client_get_value(this, SQL_CHARACTER_SET_CLIENT);
			client_myds->myconn->userinfo->set_schemaname((char *)pkt->ptr+sizeof(mysql_hdr)+1,
				pkt->size-sizeof(mysql_hdr)-1, charset && *charset ? strtoul(charset, nullptr, 10) : default_charset);
		}
		l_free(pkt->size,pkt->ptr);
		client_myds->setDSS_STATE_QUERY_SENT_NET();
		unsigned int nTrx=NumActiveTransactions();
		uint16_t setStatus = (nTrx ? SERVER_STATUS_IN_TRANS : 0 );
		if (autocommit) setStatus |= SERVER_STATUS_AUTOCOMMIT;
		client_myds->myprot.generate_pkt_OK(true,NULL,NULL,1,0,0,setStatus,0,NULL);
		client_myds->DSS=STATE_SLEEP;
	}
}

// this function was introduced due to isseu #718
// some application (like the one written in Perl) do not use COM_INIT_DB , but COM_QUERY with USE dbname
void MySQL_Session::handler___status_WAITING_CLIENT_DATA___STATE_SLEEP___MYSQL_COM_QUERY_USE_DB(PtrSize_t *pkt) {
	gtid_hid=-1;
	proxy_debug(PROXY_DEBUG_MYSQL_COM, 5, "Got COM_QUERY with USE dbname\n");
	if (session_type == PROXYSQL_SESSION_MYSQL) {
		__sync_fetch_and_add(&MyHGM->status.frontend_use_db, 1);
		string nq=string((char *)pkt->ptr+sizeof(mysql_hdr)+1,pkt->size-sizeof(mysql_hdr)-1);
		MySQL_Set_Stmt_Parser parser(nq);
		string errmsg = "";
		string schemaname = parser.parse_USE_query(errmsg);
		if (schemaname != "") {
			client_myds->myconn->user_variable_database_charset_explicit = false;
			const char* charset = mysql_variables.client_get_value(this, SQL_CHARACTER_SET_CLIENT);
			client_myds->myconn->userinfo->set_schemaname((char *)schemaname.c_str(), schemaname.length(),
				charset && *charset ? strtoul(charset, nullptr, 10) : default_charset);
			if (mirror==false) {
				RequestEnd(NULL);
			}
			l_free(pkt->size,pkt->ptr);
			client_myds->setDSS_STATE_QUERY_SENT_NET();
			unsigned int nTrx=NumActiveTransactions();
			uint16_t setStatus = (nTrx ? SERVER_STATUS_IN_TRANS : 0 );
			if (autocommit) setStatus |= SERVER_STATUS_AUTOCOMMIT;
			client_myds->myprot.generate_pkt_OK(true,NULL,NULL,1,0,0,setStatus,0,NULL);
			GloMyLogger->log_audit_entry(PROXYSQL_MYSQL_INITDB, this, NULL);
		} else {
			l_free(pkt->size,pkt->ptr);
			client_myds->setDSS_STATE_QUERY_SENT_NET();
			std::string msg = "Unable to parse: " + nq;
			if (errmsg != "") {
				msg = errmsg + ": " + nq;
			}
			client_myds->myprot.generate_pkt_ERR(true,NULL,NULL,client_myds->pkt_sid+1,1148,(char *)"42000", msg.c_str());
			RequestEnd(NULL, 1118, msg.c_str());
		}
		client_myds->DSS=STATE_SLEEP;
	} else {
		l_free(pkt->size,pkt->ptr);
		client_myds->setDSS_STATE_QUERY_SENT_NET();
		unsigned int nTrx=NumActiveTransactions();
		uint16_t setStatus = (nTrx ? SERVER_STATUS_IN_TRANS : 0 );
		if (autocommit) setStatus |= SERVER_STATUS_AUTOCOMMIT;
		client_myds->myprot.generate_pkt_OK(true,NULL,NULL,1,0,0,setStatus,0,NULL);
		client_myds->DSS=STATE_SLEEP;
	}
}


// this function as inline in handler___status_WAITING_CLIENT_DATA___STATE_SLEEP___MYSQL_COM_QUERY_qpo
/**
 * @brief Rewrite the query packet and update the session state accordingly.
 *
 * This function is responsible for rewriting the query packet and updating the session state
 * based on the rewritten query. It frees the old packet, allocates memory for the new packet,
 * copies the header and query information, and updates the session state to reflect the new query.
 *
 * @param[in,out] pkt Pointer to the packet data structure containing the original query packet.
 */
void MySQL_Session::handler_WCD_SS_MCQ_qpo_QueryRewrite(PtrSize_t *pkt) {
	// the query was rewritten
	l_free(pkt->size,pkt->ptr);	// free old pkt
	// allocate new pkt
	timespec begint;
	if (thread->variables.stats_time_query_processor) {
		clock_gettime(CLOCK_THREAD_CPUTIME_ID,&begint);
	}
	pkt->size=sizeof(mysql_hdr)+1+qpo->new_query->length();
	pkt->ptr=l_alloc(pkt->size);
	mysql_hdr hdr;
	hdr.pkt_id=0;
	hdr.pkt_length=pkt->size-sizeof(mysql_hdr);
	memcpy((unsigned char *)pkt->ptr, &hdr, sizeof(mysql_hdr)); // copy header
	unsigned char *c=(unsigned char *)pkt->ptr+sizeof(mysql_hdr);
	*c=(unsigned char)_MYSQL_COM_QUERY; // set command type
	memcpy((unsigned char *)pkt->ptr+sizeof(mysql_hdr)+1,qpo->new_query->data(),qpo->new_query->length()); // copy query
	CurrentQuery.query_parser_free();
	CurrentQuery.begin((unsigned char *)pkt->ptr,pkt->size,true);
	delete qpo->new_query;
	timespec endt;
	if (thread->variables.stats_time_query_processor) {
		clock_gettime(CLOCK_THREAD_CPUTIME_ID,&endt);
		thread->status_variables.stvar[st_var_query_processor_time] = thread->status_variables.stvar[st_var_query_processor_time] +
			(endt.tv_sec*1000000000+endt.tv_nsec) -
			(begint.tv_sec*1000000000+begint.tv_nsec);
	}
}

/**
 * @brief Complete the current request and release the client packet exactly once.
 *
 * For COM_STMT_EXECUTE, MySQL_Protocol::get_binds_from_pkt() stores the client
 * packet in stmt_meta->pkt, and RequestEnd() -> Query_Info::end() frees it
 * (fix for bug #796). Calling l_free() on the same packet afterwards is a
 * double-free that silently corrupts the heap (#5639, #6233). Capture the
 * ownership before RequestEnd(), which resets CurrentQuery.stmt_meta, and only
 * free the packet here when stmt_meta does not own it.
 *
 * @param[in,out] pkt The client packet being answered without a backend.
 * @param myerrno Error code forwarded to RequestEnd().
 * @param errmsg Error message forwarded to RequestEnd().
 */
void MySQL_Session::RequestEnd_and_free_pkt(PtrSize_t *pkt, const unsigned int myerrno, const char *errmsg) {
	const bool stmt_meta_owns_pkt =
		(CurrentQuery.stmt_meta != NULL && CurrentQuery.stmt_meta->pkt == pkt->ptr);
	RequestEnd(NULL, myerrno, errmsg);
	if (!stmt_meta_owns_pkt) {
		l_free(pkt->size,pkt->ptr);
	}
}

#ifdef PROXYSQL31
bool MySQL_Session::reject_query_attributes_for_local_query(PtrSize_t* pkt) {
	if (query_attrs.empty()) return false;
	if (mirror) {
		query_attrs.clear();
		client_myds->DSS = STATE_SLEEP;
		status = WAITING_CLIENT_DATA;
		l_free(pkt->size, pkt->ptr);
		return true;
	}
	const char* message = "Query attributes are not supported for commands ProxySQL handles locally";
	client_myds->setDSS_STATE_QUERY_SENT_NET();
	client_myds->myprot.generate_pkt_ERR(true, nullptr, nullptr, command_last_packet_id + 1,
		ER_PROXYSQL_QUERY_ATTRIBUTES_LOCAL, "HY000", message, true);
	RequestEnd_and_free_pkt(pkt, ER_PROXYSQL_QUERY_ATTRIBUTES_LOCAL, message);
	return true;
}
#endif // PROXYSQL31

/**
 * @brief Handle the generation and sending of an OK message packet in response to a successful query execution.
 *
 * This (formely inline) function is responsible for setting up and sending an OK message packet to the client in response
 * to a successful query execution. It updates the session state, generates the OK message packet using the
 * appropriate protocol functions, and frees the memory occupied by the original packet.
 *
 * @param[in,out] pkt Pointer to the packet data structure containing the original packet.
 */
void MySQL_Session::handler_WCD_SS_MCQ_qpo_OK_msg(PtrSize_t *pkt) {
	gtid_hid = -1;
	client_myds->DSS=STATE_QUERY_SENT_NET;
	unsigned int nTrx=NumActiveTransactions();
	uint16_t setStatus = (nTrx ? SERVER_STATUS_IN_TRANS : 0 );
	if (autocommit) setStatus |= SERVER_STATUS_AUTOCOMMIT;
	client_myds->myprot.generate_pkt_OK(true,NULL,NULL,client_myds->pkt_sid+1,0,0,setStatus,0,qpo->OK_msg);
	RequestEnd_and_free_pkt(pkt, 0);
}

/**
 * @brief Handle the generation and sending of an error message packet in response to a query execution error.
 *
 * This (formely inline) function is responsible for setting up and sending an error message packet to the client in response
 * to a query execution error. It updates the session state, generates the error message packet using the appropriate
 * protocol functions, and frees the memory occupied by the original packet.
 *
 * @param[in,out] pkt Pointer to the packet data structure containing the original packet.
 */
void MySQL_Session::handler_WCD_SS_MCQ_qpo_error_msg(PtrSize_t *pkt) {
	client_myds->DSS=STATE_QUERY_SENT_NET;
	client_myds->myprot.generate_pkt_ERR(true,NULL,NULL,client_myds->pkt_sid+1,1148,(char *)"42000",qpo->error_msg);
	MyHGM->add_mysql_errors(current_hostgroup, (char *)"", 0, client_myds->myconn->userinfo->username, (client_myds->addr.addr ? client_myds->addr.addr : (char *)"unknown" ), client_myds->myconn->userinfo->schemaname, 1148, (char *)qpo->error_msg);
	RequestEnd_and_free_pkt(pkt, 1148, qpo->error_msg);
}

/**
 * @brief Handle the generation and sending of an error message packet for a large packet size.
 *
 * This (formely inline) function is responsible for setting up and sending an error message packet to the client
 * in response to receiving a packet larger than the 'max_allowed_packet' size. It updates the session state,
 * generates the error message packet using the appropriate protocol functions, and frees the memory
 * occupied by the original packet.
 *
 * @param[in,out] pkt Pointer to the packet data structure containing the original packet.
 */
void MySQL_Session::handler_WCD_SS_MCQ_qpo_LargePacket(PtrSize_t *pkt) {
	// ER_NET_PACKET_TOO_LARGE
	client_myds->DSS=STATE_QUERY_SENT_NET;
	string errmsg = "Got a packet bigger than 'max_allowed_packet' bytes";
	client_myds->myprot.generate_pkt_ERR(true,NULL,NULL,client_myds->pkt_sid+1,1153,(char *)"08S01", errmsg.c_str(), true);
	MyHGM->add_mysql_errors(current_hostgroup, (char *)"", 0, client_myds->myconn->userinfo->username, (client_myds->addr.addr ? client_myds->addr.addr : (char *)"unknown" ), client_myds->myconn->userinfo->schemaname, 1153, (char *)errmsg.c_str());
	RequestEnd_and_free_pkt(pkt, 1153, errmsg.c_str());
}

bool MySQL_Session::handler___status_WAITING_CLIENT_DATA___STATE_SLEEP___MYSQL_COM_QUERY_qpo(PtrSize_t *pkt, bool *lock_hostgroup, ps_type prepare_stmt_type) {
/*
	lock_hostgroup:
		If this variable is set to true, this session will get lock to a
		specific hostgroup, and also have multiplexing disabled.
		It means that parsing the query wasn't completely possible (mostly
		a SET statement) and proxysql won't be able to set the same variable
		in another connection.
		This algorithm will be become obsolete once we implement session
		tracking for MySQL 5.7+
*/
	bool exit_after_SetParse = true;
#ifdef PROXYSQL31
	std::optional<UserVariableSetAnalysis> local_variable_set;
	MySQL_User_Variable_State staged_user_variables;
	MySQL_Session_Set_Plan staged_session_variables;
#endif
#ifndef PROXYSQL31
	pending_user_variable_set.reset();
#endif
	unsigned char command_type=*((unsigned char *)pkt->ptr+sizeof(mysql_hdr));
	current_query_user_variable_safe = false;
	current_query_user_variable_unsafe_fallback = false;
	current_query_user_variable_context_change = false;

	// The "GENAI:" / "LLM:" query-prefix escape hatches were removed in
	// Step 4 of the GenAI plugin carve-out (decision Q2 in the design
	// doc).  Users now reach GenAI features through MCP, admin SQL, or
	// the REST endpoint -- the in-line MySQL-protocol prefix was a
	// debug/POC convenience that bypassed routing, ACLs, and the
	// query processor.

	if (qpo->new_query) {
		handler_WCD_SS_MCQ_qpo_QueryRewrite(pkt);
	}

	size_t command_size = pkt->size;
#ifdef PROXYSQL31
	// The attributes were split from a COM_QUERY and go to the backend with it (#6762):
	// mysql-max_allowed_packet applies to the two together, as the client sent them.
	// This function also sizes COM_STMT_PREPARE and COM_STMT_EXECUTE. Those commands
	// do not carry the two-byte parameter header, so counting it here rejected a
	// prepared statement within two bytes of the limit.
	if (command_type == _MYSQL_COM_QUERY) {
		command_size += query_attrs.size();
		if (query_attrs.empty() && (client_myds->myconn->options.client_flag & CLIENT_QUERY_ATTRIBUTES)) {
			command_size += 2; // parameter header of a query without attributes: count 0, set count 1
		}
	}
#endif // PROXYSQL31
	if (command_size > (unsigned int) mysql_thread___max_allowed_packet) {
		handler_WCD_SS_MCQ_qpo_LargePacket(pkt);
		reset_warning_hostgroup_flag_and_release_connection();
		return true;
	}

	if (qpo->OK_msg) {
#ifdef PROXYSQL31
		if (reject_query_attributes_for_local_query(pkt)) {
			reset_warning_hostgroup_flag_and_release_connection();
			return true;
		}
#endif
		handler_WCD_SS_MCQ_qpo_OK_msg(pkt);
		reset_warning_hostgroup_flag_and_release_connection();
		return true;
	}

	if (qpo->error_msg) {
		handler_WCD_SS_MCQ_qpo_error_msg(pkt);
		reset_warning_hostgroup_flag_and_release_connection();
		return true;
	}

	if (prepare_stmt_type & ps_type_execute_stmt) {	// for prepared statement execute we exit here
		reset_warning_hostgroup_flag_and_release_connection();
		goto __exit_set_destination_hostgroup;
	}

	// handle warnings
	if (CurrentQuery.QueryParserArgs.digest_text) {
		const char* dig_text = CurrentQuery.QueryParserArgs.digest_text;
		const size_t dig_len = strlen(dig_text);

		if (dig_len > 0) {
			if (is_show_warnings(dig_text, dig_len)) {
				proxy_debug(PROXY_DEBUG_MYSQL_COM, 5, "Intercepted '%s'\n", dig_text);
				if (warning_in_hg > -1) {
					proxy_debug(PROXY_DEBUG_MYSQL_COM, 5, "Changing current_hostgroup to '%d'\n", warning_in_hg);
					current_hostgroup = warning_in_hg;
					return false;
				} else {
#ifdef PROXYSQL31
					if (reject_query_attributes_for_local_query(pkt)) return true;
#endif
#ifdef PROXYSQL31
					if (send_captured_warnings(pkt)) return true;
#endif
					proxy_debug(PROXY_DEBUG_MYSQL_COM, 5, "No warnings were detected in the previous query. Sending an empty response.\n");
					std::unique_ptr<SQLite3_result> resultset(new SQLite3_result(3));
					resultset->add_column_definition(SQLITE_TEXT, "Level");
					resultset->add_column_definition(SQLITE_TEXT, "Code");
					resultset->add_column_definition(SQLITE_TEXT, "Message");
					SQLite3_to_MySQL(resultset.get(), NULL, 0, &client_myds->myprot, false, (client_myds->myconn->options.client_flag & CLIENT_DEPRECATE_EOF));
					client_myds->DSS = STATE_SLEEP;
					status = WAITING_CLIENT_DATA;
					if (mirror == false) {
						RequestEnd(NULL);
					}
					l_free(pkt->size, pkt->ptr);
					return true;
				}
			}

			if (is_show_warning_count(dig_text, dig_len)) {
#ifdef PROXYSQL31
				if (reject_query_attributes_for_local_query(pkt)) return true;
#endif
				proxy_debug(PROXY_DEBUG_MYSQL_COM, 5, "Intercepted '%s'\n", dig_text);
				std::string warning_count = "0";
#ifdef PROXYSQL31
				if (!captured_warning_count.has_value()) return send_captured_warnings(pkt);
				warning_count = std::to_string(*captured_warning_count);
#endif
				if (warning_in_hg > -1) {
					proxy_debug(PROXY_DEBUG_MYSQL_COM, 5, "Changing current_hostgroup to '%d'\n", warning_in_hg);
					current_hostgroup = warning_in_hg;
					assert(mybe && mybe->server_myds && mybe->server_myds->myconn && mybe->server_myds->myconn->mysql);
					warning_count = std::to_string(mybe->server_myds->myconn->warning_count);
				}
				else if (warning_count == "0") {
					proxy_debug(PROXY_DEBUG_MYSQL_COM, 5, "No warnings were detected in the previous query. Sending an empty response.\n");
				}
				std::unique_ptr<SQLite3_result> resultset(new SQLite3_result(1));
				resultset->add_column_definition(SQLITE_TEXT, "@@session.warning_count");
				char* pta[1];
				pta[0] = (char*)warning_count.c_str();
				resultset->add_row(pta);
				SQLite3_to_MySQL(resultset.get(), NULL, 0, &client_myds->myprot, false, (client_myds->myconn->options.client_flag & CLIENT_DEPRECATE_EOF));
				client_myds->DSS = STATE_SLEEP;
				status = WAITING_CLIENT_DATA;
				if (mirror == false) {
					RequestEnd(NULL);
				}
				l_free(pkt->size, pkt->ptr);
				return true;
			}
		}
	}

	reset_warning_hostgroup_flag_and_release_connection();
	{
	const bool plain_text_com_query = command_type == _MYSQL_COM_QUERY &&
		prepare_stmt_type == ps_type_not_set;
	const char* raw_query = (const char*)CurrentQuery.QueryPointer;
	const bool digest_available = CurrentQuery.QueryParserArgs.digest_text != NULL;
	const bool raw_query_has_at = raw_query &&
		memchr(raw_query, '@', CurrentQuery.QueryLength) != NULL;

	// User-variable semantics are derived from the raw query and ParserSQL,
	// independently of whether digest/statistics generation is enabled.
	const bool accepts_new_udv_assignments = plain_text_com_query &&
		accepts_new_user_variable_assignments();
	if (accepts_new_udv_assignments && raw_query_has_at) {
		UserVariableSetAnalysis analysis = parsersql_analyze_user_variable_set_mysql(
			raw_query, CurrentQuery.QueryLength);
#ifdef PROXYSQL31
		UserVariableLiteralContext context;
		if (analysis.status == UserVariableSetStatus::SUPPORTED) {
			auto charset_number = [&](int idx, uint32_t fallback) {
				const char* value = mysql_variables.client_get_value(this, idx);
				return value && *value ? static_cast<uint32_t>(strtoul(value, nullptr, 10)) : fallback;
			};
			const uint32_t charset = charset_number(SQL_CHARACTER_SET, 33);
			const char* sql_mode = mysql_variables.client_get_value(this, SQL_SQL_MODE);
			bool ansi_quotes = false;
			if (sql_mode) {
				for (auto mode : split_string(sql_mode, ',')) {
					const auto begin = mode.find_first_not_of(" \t\r\n");
					if (begin == std::string::npos) continue;
					mode = mode.substr(begin, mode.find_last_not_of(" \t\r\n") - begin + 1);
					for (const char* alias : {"ANSI_QUOTES", "ANSI", "DB2", "MAXDB", "MSSQL", "ORACLE", "POSTGRESQL"}) {
						if (!strcasecmp(mode.c_str(), alias)) ansi_quotes = true;
					}
				}
			}
			context = {
				charset_number(SQL_CHARACTER_SET_CLIENT, charset),
				charset_number(SQL_COLLATION_CONNECTION,
					charset_number(SQL_CHARACTER_SET_CONNECTION, charset)),
				client_myds->myconn->options.no_backslash_escapes, ansi_quotes
			};
			const char* character_action = mysql_variables.client_get_value(this, SQL_CHARACTER_ACTION);
			if (character_action && !strcmp(character_action, "2") &&
				mysql_variables.client_get_hash(this, SQL_COLLATION_CONNECTION) == 0) {
				context.connection_collation = 0;
				context.resolve_database_collation = true;
				context.database_charset = client_myds->myconn->user_variable_charset_database_charset;
				context.database_schema_charset = client_myds->myconn->user_variable_charset_schema_charset;
				context.database_schema = client_myds->myconn->user_variable_charset_schema;
			}
			for (auto& assignment : analysis.assignments) {
				if (assignment.kind == UserVariableLiteralKind::STRING) assignment.context = context;
				if (!mysql_user_variable_literal_is_replayable(assignment)) {
					analysis.status = UserVariableSetStatus::UNSUPPORTED;
					break;
				}
			}
		}
		if (analysis.status == UserVariableSetStatus::SUPPORTED) {
			for (const auto& assignment : analysis.session_assignments) {
				std::string value = assignment.value;
				if (assignment.quoted_string) {
					value.clear();
					if (!mysql_decode_set_string(assignment.value, context, value)) {
						analysis.status = UserVariableSetStatus::UNSUPPORTED;
						break;
					}
				}
				if (!mysql_variables.stage_set_variable(assignment.name, value,
					staged_session_variables)) {
					analysis.status = UserVariableSetStatus::UNSUPPORTED;
					break;
				}
			}
		}
#endif
		if (analysis.is_set_statement) {
			switch (analysis.status) {
			case UserVariableSetStatus::SUPPORTED: {
#ifndef PROXYSQL31
				MySQL_User_Variable_State staged_user_variables;
#endif
				const MySQL_User_Variable_Apply_Result apply_result =
					client_myds->myconn->user_variables.stage(analysis.assignments, staged_user_variables);
				if (mysql_user_variable_set_uses_qpo_epilogue(
					analysis.status, apply_result)) {
#ifdef PROXYSQL31
					if (reject_query_attributes_for_local_query(pkt)) return true;
					local_variable_set = std::move(analysis);
#else
					pending_user_variable_set = std::move(analysis);
#endif
					current_query_user_variable_safe = true;
					goto __exit_set_destination_hostgroup;
				}
				thread->status_variables.stvar[st_var_user_variable_fallback_limits]++;
				proxy_debug(PROXY_DEBUG_MYSQL_QUERY_PROCESSOR, 5,
					"User-variable SET tracking fallback reason=RESOURCE_LIMIT\n");
				current_query_user_variable_unsafe_fallback = true;
				unable_to_parse_set_statement(lock_hostgroup);
				if (mysql_user_variable_fallback_uses_qpo_epilogue(true, false)) {
					goto __exit_set_destination_hostgroup;
				}
				return false;
			}
			case UserVariableSetStatus::UNSUPPORTED:
			case UserVariableSetStatus::PARSE_ERROR:
				thread->status_variables.stvar[st_var_user_variable_fallback_unsupported]++;
				proxy_debug(PROXY_DEBUG_MYSQL_QUERY_PROCESSOR, 5,
					"User-variable SET tracking fallback reason=UNSUPPORTED_AST\n");
				current_query_user_variable_unsafe_fallback = true;
				unable_to_parse_set_statement(lock_hostgroup);
				if (mysql_user_variable_fallback_uses_qpo_epilogue(true, false)) {
					goto __exit_set_destination_hostgroup;
				}
				return false;
			case UserVariableSetStatus::NOT_USER_VARIABLE_SET:
				break;
			}
		}
	}


#ifndef PROXYSQL31
	if (plain_text_com_query && client_myds && client_myds->myconn &&
		client_myds->myconn->user_variables.size() != 0 &&
		parsersql_set_changes_user_variable_replay_context_mysql(
			raw_query, CurrentQuery.QueryLength)) {
		current_query_user_variable_context_change = true;
		unable_to_parse_set_statement(lock_hostgroup);
		if (mysql_user_variable_fallback_uses_qpo_epilogue(false, true)) {
			goto __exit_set_destination_hostgroup;
		}
		return false;
	}

#endif
	const UserVariableQueryDecision user_variable_decision =
		mysql_user_variable_raw_query_disposition(
			raw_query, CurrentQuery.QueryLength,
			must_classify_and_sync_user_variables(),
			plain_text_com_query,
#ifdef PROXYSQL31
			local_variable_set.has_value(),
#else
			pending_user_variable_set.has_value(),
#endif
			digest_available);
	if (user_variable_decision.disposition == UserVariableQueryDisposition::SAFE) {
		current_query_user_variable_safe =
			user_variable_decision.legacy_udv_status_safe;
	} else if (user_variable_decision.disposition ==
		UserVariableQueryDisposition::UNSAFE_FALLBACK) {
		current_query_user_variable_unsafe_fallback = true;
		if (mysql_user_variable_unsafe_query_locks_hostgroup(
			qpo->multiplex, locked_on_hostgroup >= 0)) {
			*lock_hostgroup = true;
		}
		if (mysql_user_variable_fallback_uses_qpo_epilogue(true, false)) {
			goto __exit_set_destination_hostgroup;
		}
		return false;
	}
	}

	// handle here #509, #815 and #816
	if (CurrentQuery.QueryParserArgs.digest_text) {
		char *dig=CurrentQuery.QueryParserArgs.digest_text;
		unsigned int nTrx=NumActiveTransactions();
		const bool plain_text_com_query = command_type == _MYSQL_COM_QUERY &&
			prepare_stmt_type == ps_type_not_set;
		if (strncasecmp(dig,(char *)"SET ",4)==0) {
			const bool parser_prerequisite_available =
				mysql_thread___set_parser_algorithm == 3 ||
				mysql_thread___query_processor_parser == 1;
			if (mysql_thread___user_variable_tracking == 1 &&
				plain_text_com_query && locked_on_hostgroup < 0 &&
				!user_variable_backend_authoritative &&
				!parser_prerequisite_available) {
				proxy_debug(PROXY_DEBUG_MYSQL_QUERY_PROCESSOR, 5,
					"User-variable SET tracking unavailable reason=PARSER_PREREQUISITE_MISSING\n");
			}
		}
		if ((locked_on_hostgroup == -1) && (strncasecmp(dig,(char *)"SET ",4)==0)) {
			// this code is executed only if locked_on_hostgroup is not set yet
			// if locked_on_hostgroup is set, we do not try to parse the SET statement
#ifdef DEBUG
			{
				string nqn = string((char *)CurrentQuery.QueryPointer,CurrentQuery.QueryLength);
				proxy_debug(PROXY_DEBUG_MYSQL_QUERY_PROCESSOR, 5, "Parsing SET command = %s\n", nqn.c_str());
			}
#endif
			if (index(dig,';') && (index(dig,';') != dig + strlen(dig)-1)) {
				string nqn;
				if (mysql_thread___parse_failure_logs_digest)
					nqn = string(CurrentQuery.get_digest_text());
				else
					nqn = string((char *)CurrentQuery.QueryPointer,CurrentQuery.QueryLength);
				proxy_warning(
					"Unable to parse multi-statements command with SET statement from client"
					" %s:%d: setting lock hostgroup. Command: %s\n", client_myds->addr.addr,
					client_myds->addr.port, nqn.c_str()
				);
				*lock_hostgroup = true;
				return false;
			}
			int rc;
			string nq=string((char *)CurrentQuery.QueryPointer,CurrentQuery.QueryLength);
			RE2::GlobalReplace(&nq,re_versioned_set_comment,"SET\\1");
			RE2::GlobalReplace(&nq,re_inline_comment,"");
			// remove trailing space and semicolon if present. See issue#4380
			size_t pos = nq.find_last_not_of(" ;");
			if (pos != nq.npos) {
				nq.erase(pos + 1); // remove trailing spaces and semicolumns
			}
			// detect MariaDB SET STATEMENT ... FOR syntax
			// pass through to backend without hostgroup locking.
			//
			// Use 'dig' (the digest text) for the keyword check rather than
			// 'nq' (the raw query). 'nq' preserves the client's original
			// whitespace, so a multi-line "SET STATEMENT max_statement_time
			// = 300 FOR\n   SELECT ..." has '\n' immediately after 'FOR' and
			// strcasestr(nq, " FOR ") never matches — falling through to
			// unable_to_parse_set_statement() and locking the hostgroup.
			// 'dig' is already whitespace-normalised by the digest builder,
			// so " FOR " always has a space on both sides regardless of how
			// the client formatted the query. See issue #5686 follow-up and
			// the customer report on PR #5708.
			if (strncasecmp(dig, (char *)"SET STATEMENT ", 14) == 0 && strcasestr(dig, (char *)" FOR ")) {
				// Forward without tracking a session SET, but still apply query-rule routing.
				goto __exit_set_destination_hostgroup;
			}
			if (
				(
					match_regexes && (match_regexes[1]->match(dig))
				)
				||
				( strncasecmp(dig,(char *)"SET NAMES", strlen((char *)"SET NAMES")) == 0)
				||
				( strcasestr(dig,(char *)"autocommit"))
			) {
				proxy_debug(PROXY_DEBUG_MYSQL_COM, 5, "Parsing SET command %s\n", nq.c_str());
				proxy_debug(PROXY_DEBUG_MYSQL_QUERY_PROCESSOR, 5, "Parsing SET command = %s\n", nq.c_str());
				MySQL_Set_Stmt_Parser parser(nq);
				std::map<std::string, std::vector<std::string>> set = {};
				if (mysql_thread___set_parser_algorithm == 1) { // legacy behavior
					set = parser.parse1();
				} else if (mysql_thread___set_parser_algorithm == 2) { // we use a single SetParser per thread
					thread->thr_SetParser->set_query(nq); // replace the query
					set = thread->thr_SetParser->parse1v2(); // use algorithm v2
				} else if (mysql_thread___set_parser_algorithm == 3
				|| mysql_thread___query_processor_parser == 1) {
					set = parsersql_parse_set_mysql(nq, true);
					if (set.empty()) {
						// Forward the whole statement before touching tracked state:
						// GLOBAL/PERSIST targets must not become session assignments.
						unable_to_parse_set_statement(lock_hostgroup);
						return false;
					}
				} else {
					assert(0);
				}
#ifdef PROXYSQL31
				// Tracked assignments are applied to the frontend, then replayed as needed.
				// Reject before any of the setters below can change session state.
				if (!set.empty() && reject_query_attributes_for_local_query(pkt)) return true;
#endif
				const auto charset_results = set.find("character_set_results");
				if (charset_results != set.end() && !charset_results->second.empty()) {
					const auto& value = charset_results->second.front();
					// Forward before changing other variables in the same statement.
					if (strcasecmp(value.c_str(), "NULL") != 0 &&
						strcasecmp(value.c_str(), "binary") != 0 &&
						!proxysql_find_charset_name(value.c_str())) {
						unable_to_parse_set_statement(lock_hostgroup);
						return false;
					}
				}
				// Flag to be set if any variable within the 'SET' statement fails to be tracked,
				// due to being unknown or because it's an user defined variable.
				bool failed_to_parse_var = false;
				for(auto it = std::begin(set); it != std::end(set); ++it) {
					std::string var = it->first;
					proxy_debug(PROXY_DEBUG_MYSQL_COM, 5, "Processing SET variable %s\n", var.c_str());
					if (it->second.size() < 1 || it->second.size() > 2) {
						// error not enough arguments
						string query_str = string((char *)CurrentQuery.QueryPointer,CurrentQuery.QueryLength);
						string digest_str = string(CurrentQuery.get_digest_text());
						string nqn;
						if (mysql_thread___parse_failure_logs_digest)
							nqn = digest_str;
						else
							nqn = query_str;
						// PMC-10002: A query has failed to be parsed. This can be due a incorrect query or
						// due to ProxySQL not being able to properly parse it. In case the query is correct a
						// bug report should be filed including the offending query.
						proxy_error2(10002, "Unable to parse query. If correct, report it as a bug: %s\n", nqn.c_str());
						proxy_debug(PROXY_DEBUG_MYSQL_QUERY_PROCESSOR, 5, "Locking hostgroup for query %s\n",
									query_str.c_str());
						unable_to_parse_set_statement(lock_hostgroup);
						return false;
					}
					auto values = std::begin(it->second);
					if (var == "sql_mode") {
						std::string value1 = *values;
						client_myds->myconn->set_no_backslash_escapes(
							strcasestr(value1.c_str(), "NO_BACKSLASH_ESCAPES") != nullptr);
						if (
							( strcasecmp(value1.c_str(),(char *)"CONCAT") == 0 )
							||
							( strcasecmp(value1.c_str(),(char *)"REPLACE") == 0 )
							||
							( strcasecmp(value1.c_str(),(char *)"IFNULL") == 0 )
						) {
							string query_str = string((char *)CurrentQuery.QueryPointer, CurrentQuery.QueryLength);
							string digest_str = string(CurrentQuery.get_digest_text());
							string nqn;
							if (mysql_thread___parse_failure_logs_digest)
								nqn = digest_str;
							else
								nqn = query_str;
							proxy_error2(10002, "Unable to parse query. If correct, report it as a bug: %s\n", nqn.c_str());
							proxy_debug(PROXY_DEBUG_MYSQL_QUERY_PROCESSOR, 5,
										"Locking hostgroup for query %s\n", query_str.c_str());
							unable_to_parse_set_statement(lock_hostgroup);
							return false;
						}
						std::size_t found_at = value1.find("@");
						if (found_at != std::string::npos) {
							char *v1 = strdup(value1.c_str());
							char *v1t = v1;
							proxy_debug(PROXY_DEBUG_MYSQL_QUERY_PROCESSOR, 5, "Found @ in SQL_MODE . v1 = %s\n", v1);
							char *v2 = v1 ? strstr(v1,(const char *)"@") : NULL;
							while (v2) {
								// we found a @ . Maybe we need to lock hostgroup
								proxy_debug(PROXY_DEBUG_MYSQL_QUERY_PROCESSOR, 5, "Found @ in SQL_MODE . v2 = %s\n", v2);
								if (strncasecmp(v2,(const char *)"@@sql_mode",strlen((const char *)"@@sql_mode"))) {
									unable_to_parse_set_statement(lock_hostgroup);
									free(v1t);
									return false;
								} else {
									v2++;
								}
								if (strlen(v2) > 1) {
									v2 = strstr(v2 + 1,(const char *)"@");
								} else {
									v2 = nullptr;
								}
							}
							free(v1t);
						}
						proxy_debug(PROXY_DEBUG_MYSQL_COM, 5, "Processing SET SQL Mode value %s\n", value1.c_str());
						uint32_t sql_mode_int=SpookyHash::Hash32(value1.c_str(),value1.length(),10);
						if (mysql_variables.client_get_hash(this, SQL_SQL_MODE) != sql_mode_int) {
							if (!mysql_variables.client_set_value(this, SQL_SQL_MODE, value1.c_str())) {
								return false;
							}
							proxy_debug(PROXY_DEBUG_MYSQL_COM, 8, "Changing connection SQL Mode to %s\n", value1.c_str());
						}
					} else if (mysql_variables_strings.find(var) != mysql_variables_strings.end()) {
						std::string value1 = *values;
						std::size_t found_at = value1.find("@");
						if (found_at != std::string::npos) {
							unable_to_parse_set_statement(lock_hostgroup);
							return false;
						}
						int idx = SQL_NAME_LAST_HIGH_WM;
						for (int i = 0 ; i < SQL_NAME_LAST_HIGH_WM ; i++) {
							if (mysql_tracked_variables[i].is_number == false && mysql_tracked_variables[i].is_bool == false) {
								if (!strcasecmp(var.c_str(), mysql_tracked_variables[i].set_variable_name)) {
									idx = mysql_tracked_variables[i].idx;
									break;
								}
							}
						}
						if (idx != SQL_NAME_LAST_HIGH_WM) {
							proxy_debug(PROXY_DEBUG_MYSQL_COM, 8, "Changing connection %s to %s\n", var.c_str(), value1.c_str());
							uint32_t var_hash_int=SpookyHash::Hash32(value1.c_str(),value1.length(),10);
							if (mysql_variables.client_get_hash(this, mysql_tracked_variables[idx].idx) != var_hash_int) {
								if (!mysql_variables.client_set_value(this, mysql_tracked_variables[idx].idx, value1.c_str())) {
									return false;
								}
							}
						}
					} else if (mysql_variables_boolean.find(var) != mysql_variables_boolean.end()) {
						int idx = SQL_NAME_LAST_HIGH_WM;
						for (int i = 0 ; i < SQL_NAME_LAST_HIGH_WM ; i++) {
							if (mysql_tracked_variables[i].is_bool) {
								if (!strcasecmp(var.c_str(), mysql_tracked_variables[i].set_variable_name)) {
									idx = mysql_tracked_variables[i].idx;
									break;
								}
							}
						}
						if (idx != SQL_NAME_LAST_HIGH_WM) {
							if (mysql_variables.parse_variable_boolean(this,idx, *values, lock_hostgroup)==false) {
								return false;
							}
						}
					} else if (mysql_variables_numeric.find(var) != mysql_variables_numeric.end()) {
						int idx = SQL_NAME_LAST_HIGH_WM;
						for (int i = 0 ; i < SQL_NAME_LAST_HIGH_WM ; i++) {
							if (mysql_tracked_variables[i].is_number) {
								if (!strcasecmp(var.c_str(), mysql_tracked_variables[i].set_variable_name)) {
									idx = mysql_tracked_variables[i].idx;
									break;
								}
							}
						}
						if (idx != SQL_NAME_LAST_HIGH_WM) {
							if (var == "query_cache_type") {
								// note that query_cache_type variable can act both as boolean AND a number , but also accept "DEMAND"
								// See https://dev.mysql.com/doc/refman/5.7/en/server-system-variables.html#sysvar_query_cache_type
								std::string value1 = *values;
								if (strcasecmp(value1.c_str(),"off")==0 || strcasecmp(value1.c_str(),"false")==0) {
									value1 = "0";
								} else if (strcasecmp(value1.c_str(),"on")==0 || strcasecmp(value1.c_str(),"true")==0) {
									value1 = "1";
								} else if (strcasecmp(value1.c_str(),"demand")==0 || strcasecmp(value1.c_str(),"true")==0) {
									value1 = "2";
								}
								if (mysql_variables.parse_variable_number(this,idx, value1, lock_hostgroup)==false) {
									return false;
								}
							} else {
								if (mysql_variables.parse_variable_number(this,idx, *values, lock_hostgroup)==false) {
									return false;
								}
							}
						}
					} else if (var == "autocommit") {
						std::string value1 = *values;
						std::size_t found_at = value1.find("@");
						if (found_at != std::string::npos) {
							unable_to_parse_set_statement(lock_hostgroup);
							return false;
						}
						proxy_debug(PROXY_DEBUG_MYSQL_COM, 5, "Processing SET autocommit value %s\n", value1.c_str());
						int __tmp_autocommit = -1;
						if (
							(strcasecmp(value1.c_str(),(char *)"0")==0) ||
							(strcasecmp(value1.c_str(),(char *)"false")==0) ||
							(strcasecmp(value1.c_str(),(char *)"off")==0)
						) {
							__tmp_autocommit = 0;
						} else {
							if (
								(strcasecmp(value1.c_str(),(char *)"1")==0) ||
								(strcasecmp(value1.c_str(),(char *)"true")==0) ||
								(strcasecmp(value1.c_str(),(char *)"on")==0)
							) {
								__tmp_autocommit = 1;
							}
						}
						if (__tmp_autocommit >= 0 && autocommit_handled==false) {
							int fd = __tmp_autocommit;
							__sync_fetch_and_add(&MyHGM->status.autocommit_cnt, 1);
							// we immediately process the number of transactions
							unsigned int nTrx=NumActiveTransactions();
							if (fd==1 && autocommit==true) {
								// nothing to do, return OK
							}
							if (fd==1 && autocommit==false) {
								if (nTrx) {
									// there is an active transaction, we need to forward it
									// because this can potentially close the transaction
									autocommit=true;
									client_myds->myconn->set_autocommit(autocommit);
									autocommit_on_hostgroup=FindOneActiveTransaction();
									exit_after_SetParse = false;
									sending_set_autocommit=true;
								} else {
									// as there is no active transaction, we do no need to forward it
									// just change internal state
									autocommit=true;
									client_myds->myconn->set_autocommit(autocommit);
								}
							}

							if (fd==0) {
								autocommit=false;	// we set it, no matter if already set or not
								client_myds->myconn->set_autocommit(autocommit);
							}
						} else {
							if (autocommit_handled==true) {
								exit_after_SetParse = false;
							}
						}
					} else if (var == "time_zone") {
						std::string value1 = *values;
						std::size_t found_at = value1.find("@");
						if (found_at != std::string::npos) {
							unable_to_parse_set_statement(lock_hostgroup);
							return false;
						}
						proxy_debug(PROXY_DEBUG_MYSQL_COM, 5, "Processing SET Time Zone value %s\n", value1.c_str());
						{
							// reformat +1:23 to +01:23
							if (value1.length() == 5) {
								if (value1[0]=='+' || value1[0]=='-') {
									if (value1[2]==':') {
										std::string s = std::string(value1,0,1);
										s += "0";
										s += std::string(value1,1,4);
										value1 = s;
									}
								}
							}
						}
						uint32_t time_zone_int=SpookyHash::Hash32(value1.c_str(),value1.length(),10);
						if (mysql_variables.client_get_hash(this, SQL_TIME_ZONE) != time_zone_int) {
							if (!mysql_variables.client_set_value(this, SQL_TIME_ZONE, value1.c_str()))
								return false;
							proxy_debug(PROXY_DEBUG_MYSQL_COM, 8, "Changing connection Time zone to %s\n", value1.c_str());
						}
					} else if (var == "session_track_gtids") {
						std::string value1 = *values;
						if ((strcasecmp(value1.c_str(),"OWN_GTID")==0) || (strcasecmp(value1.c_str(),"OFF")==0) || (strcasecmp(value1.c_str(),"ALL_GTIDS")==0)) {
							if (strcasecmp(value1.c_str(),"ALL_GTIDS")==0) {
								// we convert session_track_gtids=ALL_GTIDS to session_track_gtids=OWN_GTID
								std::string a = "";
								if (client_myds && client_myds->addr.addr) {
									a = " . Client ";
									a+= client_myds->addr.addr;
									a+= ":" + std::to_string(client_myds->addr.port);
								}
								proxy_warning("SET session_track_gtids=ALL_GTIDS is not allowed. Switching to session_track_gtids=OWN_GTID%s\n", a.c_str());
								value1 = "OWN_GTID";
							}
							proxy_debug(PROXY_DEBUG_MYSQL_COM, 7, "Processing SET session_track_gtids value %s\n", value1.c_str());
							uint32_t session_track_gtids_int=SpookyHash::Hash32(value1.c_str(),value1.length(),10);
							if (client_myds->myconn->options.session_track_gtids_int != session_track_gtids_int) {
								client_myds->myconn->options.session_track_gtids_int = session_track_gtids_int;
								if (client_myds->myconn->options.session_track_gtids) {
									free(client_myds->myconn->options.session_track_gtids);
								}
								proxy_debug(PROXY_DEBUG_MYSQL_COM, 5, "Changing connection session_track_gtids to %s\n", value1.c_str());
								client_myds->myconn->options.session_track_gtids=strdup(value1.c_str());
							}
						} else {
							unable_to_parse_set_statement(lock_hostgroup);
							return false;
						}
					} else if ( (var == "character_set_results") || ( var == "collation_connection" )  ||
							(var == "character_set_connection") || (var == "character_set_client") ||
							(var == "character_set_database")) {
						std::string value1 = *values;
						int vl = strlen(value1.c_str());
						const char *v = value1.c_str();
						bool only_normal_chars = true;
						for (int i=0; i<vl && only_normal_chars==true; i++) {
							if (is_normal_char(v[i])==0) {
								only_normal_chars=false;
							}
						}
						if (only_normal_chars) {
							proxy_debug(PROXY_DEBUG_MYSQL_COM, 7, "Processing SET %s value %s\n", var.c_str(), value1.c_str());
							uint32_t var_value_int=SpookyHash::Hash32(value1.c_str(),value1.length(),10);
							int idx = SQL_NAME_LAST_HIGH_WM;
							for (int i = 0 ; i < SQL_NAME_LAST_HIGH_WM ; i++) {
								if (!strcasecmp(var.c_str(), mysql_tracked_variables[i].set_variable_name)) {
									idx = mysql_tracked_variables[i].idx;
									break;
								}
							}
							if (idx == SQL_NAME_LAST_HIGH_WM) {
								proxy_error("Variable %s not found in mysql_tracked_variables[]\n", var.c_str());
								unable_to_parse_set_statement(lock_hostgroup);
								return false;
							}
							if (mysql_variables.client_get_hash(this, idx) != var_value_int) {
								const MARIADB_CHARSET_INFO *ci = NULL;
								if (var == "character_set_results" || var == "character_set_connection" ||
										var == "character_set_client" || var == "character_set_database") {
									ci = proxysql_find_charset_name(value1.c_str());
								}
								else if (var == "collation_connection")
									ci = proxysql_find_charset_collate(value1.c_str());

								if (!ci) {
									if (var == "character_set_results") {
										if (!strcasecmp("NULL", value1.c_str())) {
											if (!mysql_variables.client_set_value(this, idx, "NULL")) {
												return false;
											}
										} else if (!strcasecmp("binary", value1.c_str())) {
											if (!mysql_variables.client_set_value(this, idx, "binary")) {
												return false;
											}
										} else {
											// Not a known character set: let the backend validate the
											// statement and answer.
											unable_to_parse_set_statement(lock_hostgroup);
											return false;
										}
									}
								} else {
									std::stringstream ss;
									ss << ci->nr;
									/* changing collation_connection the character_set_connection will be changed as well
									 * and vice versa
									 */
									if (var == "collation_connection") {
										if (!mysql_variables.client_set_value(this, SQL_CHARACTER_SET_CONNECTION, ss.str().c_str()))
											return false;
									}
									if (var == "character_set_connection") {
											if (!mysql_variables.client_set_value(this, SQL_COLLATION_CONNECTION, ss.str().c_str()))
												return false;
									}

									/* this is explicit statement from client. we do not multiplex, therefor we must
									 * remember client's choice in the client's variable for future use in verifications, multiplexing etc.
									 */
									if (!mysql_variables.client_set_value(this, idx, ss.str().c_str()))
										return false;
									proxy_debug(PROXY_DEBUG_MYSQL_COM, 5, "Changing connection %s to %s\n", var.c_str(), value1.c_str());
								}
							}
						} else {
							unable_to_parse_set_statement(lock_hostgroup);
							return false;
						}
					} else if (var == "names") {
						std::string value1 = *values++;
						std::size_t found_at = value1.find("@");
						if (found_at != std::string::npos) {
							unable_to_parse_set_statement(lock_hostgroup);
							return false;
						}
						proxy_debug(PROXY_DEBUG_MYSQL_COM, 5, "Processing SET NAMES %s\n",  value1.c_str());
						const MARIADB_CHARSET_INFO * c;
						std::string value2;
						if (values != std::end(it->second)) {
							value2 = *values;
							proxy_debug(PROXY_DEBUG_MYSQL_COM, 5, "Processing SET NAMES With COLLATE %s\n", value2.c_str());
							c = proxysql_find_charset_collate_names(value1.c_str(), value2.c_str());
						} else {
							c = proxysql_find_charset_name(value1.c_str());
						}
						if (!c) {
							char *m = NULL;
							char *errmsg = NULL;
							if (value2.length()) {
								m=(char *)"Unknown character set '%s' or collation '%s'";
								errmsg=(char *)malloc(value1.length() + value2.length() + strlen(m));
								snprintf(errmsg,value1.length() + value2.length() + strlen(m),m,value1.c_str(), value2.c_str());
							} else {
								m=(char *)"Unknown character set: '%s'";
								errmsg=(char *)malloc(value1.length()+strlen(m));
								snprintf(errmsg,value1.length()+strlen(m),m,value1.c_str());
							}
							client_myds->DSS=STATE_QUERY_SENT_NET;
							client_myds->myprot.generate_pkt_ERR(true,NULL,NULL,1,1115,(char *)"42000",errmsg, true);
							client_myds->DSS=STATE_SLEEP;
							status=WAITING_CLIENT_DATA;
							free(errmsg);
							return true;
						} else {
							proxy_debug(PROXY_DEBUG_MYSQL_COM, 8, "Changing connection charset to %d\n", c->nr);
							client_myds->myconn->set_charset(c->nr, NAMES);
						}
					} else if (var == "wait_timeout") {
						std::string value = *values++;
						proxy_debug(PROXY_DEBUG_MYSQL_COM, 5, "Client requested SET wait_timeout = %s\n", value.c_str());

					// Increment counter for SET wait_timeout commands
					thread->status_variables.stvar[st_var_set_wait_timeout_commands]++;

						unsigned long long client_timeout = 0;
						try {
							client_timeout = std::stoull(value) * 1000;
						} catch (const std::exception& e) {
							char errmsg[128];
							snprintf(errmsg, sizeof(errmsg),
									 "Incorrect argument type wait_timeout value: %s", value.c_str());
							client_myds->DSS = STATE_QUERY_SENT_NET;
							client_myds->myprot.generate_pkt_ERR(true, nullptr, nullptr, 1, 1231, (char *)"42000", errmsg, true);
							client_myds->DSS = STATE_SLEEP;
							status = WAITING_CLIENT_DATA;
							return true;
						}

						// Apply ProxySQL's safe limits: clamp between 1 second (1000ms) and 20 days (20*24*3600*1000ms)
						const unsigned long long MIN_WAIT_TIMEOUT = 1000; // 1 second minimum
						const unsigned long long MAX_WAIT_TIMEOUT = 20 * 24 * 3600 * 1000; // 20 days maximum

						unsigned long long original_timeout = client_timeout;
						if (client_timeout < MIN_WAIT_TIMEOUT) {
							client_timeout = MIN_WAIT_TIMEOUT;
						} else if (client_timeout > MAX_WAIT_TIMEOUT) {
							client_timeout = MAX_WAIT_TIMEOUT;
						}

						// Warn if value was clamped due to ProxySQL limits
						if (original_timeout != client_timeout) {
							proxy_warning("Client [%s:%d] (user: %s) requested wait_timeout = %llu ms, clamped to %llu ms (ProxySQL limits: 1s to 20 days)\n",
											client_myds->addr.addr, client_myds->addr.port,
											client_myds->myconn->userinfo->username,
											original_timeout,
											client_timeout);
						}

						// Warn if client's value exceeds current global timeout (after clamping)
						if (client_timeout > static_cast<unsigned long long>(mysql_thread___wait_timeout)) {
							proxy_warning("Client [%s:%d] (user: %s) requested wait_timeout = %llu ms, exceeds the global mysql-wait_timeout = %d ms. Global timeout will still be enforced.\n",
											client_myds->addr.addr, client_myds->addr.port,
											client_myds->myconn->userinfo->username,
											client_timeout,
											mysql_thread___wait_timeout);
						}

						if (static_cast<unsigned long long>(this->wait_timeout) != client_timeout) {
							this->wait_timeout = client_timeout;
							proxy_debug(PROXY_DEBUG_MYSQL_COM, 8, "Changing connection wait_timeout to %llu ms\n", client_timeout);
						}
					} else if (var == "tx_isolation") {
						std::string value1 = *values;
						proxy_debug(PROXY_DEBUG_MYSQL_COM, 5, "Processing SET tx_isolation value %s\n", value1.c_str());
						auto pos = value1.find('-');
						if (pos != std::string::npos)
							value1[pos] = ' ';
						uint32_t isolation_level_int=SpookyHash::Hash32(value1.c_str(),value1.length(),10);
						if (mysql_variables.client_get_hash(this, SQL_ISOLATION_LEVEL) != isolation_level_int) {
							if (!mysql_variables.client_set_value(this, SQL_ISOLATION_LEVEL, value1.c_str()))
								return false;
							proxy_debug(PROXY_DEBUG_MYSQL_COM, 8, "Changing connection TX ISOLATION to %s\n", value1.c_str());
						}
					} else if (var == "tx_read_only") {
						std::string value1 = *values;
						proxy_debug(PROXY_DEBUG_MYSQL_COM, 5, "Processing SET tx_read_only value %s\n", value1.c_str());

						if (
							(value1 == "0") ||
							(strcasecmp(value1.c_str(), "false")==0) ||
							(strcasecmp(value1.c_str(), "off")==0)
						) {
							value1 = "WRITE";
						} else if (
							(value1 == "1") ||
							(strcasecmp(value1.c_str(), "true")==0) ||
							(strcasecmp(value1.c_str(), "on")==0)
						) {
							value1 = "ONLY";
						} else {
							//proxy_warning("Unknown tx_read_only value \"%s\"\n", value1.c_str());
							unable_to_parse_set_statement(lock_hostgroup);
							return false;
						}
						uint32_t read_only_int=SpookyHash::Hash32(value1.c_str(),value1.length(),10);
						if (mysql_variables.client_get_hash(this, SQL_TRANSACTION_READ) != read_only_int) {
							if (!mysql_variables.client_set_value(this, SQL_TRANSACTION_READ, value1.c_str()))
								return false;
							proxy_debug(PROXY_DEBUG_MYSQL_COM, 8, "Changing connection TX ACCESS MODE to READ %s\n", value1.c_str());
						}
					} else if (std::find(mysql_variables.ignore_vars.begin(), mysql_variables.ignore_vars.end(), var) != mysql_variables.ignore_vars.end()) {
						// this is a variable we parse but ignore
						// see MySQL_Variables::MySQL_Variables() for a list of ignored variables
#ifdef DEBUG
						std::string value1 = *values;
						proxy_debug(PROXY_DEBUG_MYSQL_COM, 5, "Processing SET %s value %s\n", var.c_str(), value1.c_str());
#endif // DEBUG
					} else {
						// At this point the variable is unknown to us, or it's a user variable
						// prefixed by '@', in both cases, we should fail to parse. We don't
						// fail inmediately so we can anyway keep track of the other variables
						// supplied within the 'SET' statement being parsed.
						failed_to_parse_var = true;
					}
				}

				if (failed_to_parse_var) {
					unable_to_parse_set_statement(lock_hostgroup);
					return false;
				}
/*
				if (exit_after_SetParse) {
					goto __exit_set_destination_hostgroup;
				}
*/
				// parseSetCommand wasn't able to parse anything...
				if (set.size() == 0) {
					// try case listed in #1373
					// SET  @@SESSION.sql_mode = CONCAT(CONCAT(@@sql_mode, ',STRICT_ALL_TABLES'), ',NO_AUTO_VALUE_ON_ZERO'),  @@SESSION.sql_auto_is_null = 0, @@SESSION.wait_timeout = 2147483
					// this is not a complete solution. A right solution involves true parsing
					size_t query_no_space_length = nq.length();
					char *query_no_space=(char *)malloc(query_no_space_length+1);
					memcpy(query_no_space,nq.c_str(),query_no_space_length);
					query_no_space[query_no_space_length]='\0';
					query_no_space_length=remove_spaces(query_no_space);

					string nq1 = string(query_no_space);
					free(query_no_space);
					RE2::GlobalReplace(&nq1,re_session_dot_upper,"");
					RE2::GlobalReplace(&nq1,re_session_space_upper,"");
					RE2::GlobalReplace(&nq1,re_session_dot_lower,"");
					RE2::GlobalReplace(&nq1,re_session_space_lower,"");
					//fprintf(stderr,"%s\n",nq1.c_str());
					string s1;
					rc=RE2::FullMatch(nq1, re_issue_1373_sql_mode, &s1);
					if (rc) {
#ifdef PROXYSQL31
						if (reject_query_attributes_for_local_query(pkt)) return true;
#endif
						uint32_t sql_mode_int=SpookyHash::Hash32(s1.c_str(),s1.length(),10);
						if (mysql_variables.client_get_hash(this, SQL_SQL_MODE) != sql_mode_int) {
							if (!mysql_variables.client_set_value(this, SQL_SQL_MODE, s1.c_str()))
								return false;
							std::size_t found_at = s1.find("@");
							if (found_at != std::string::npos) {
								char *v1 = strdup(s1.c_str());
								char *v1t = v1;
								char *v2 = v1 ? strstr(v1,(const char *)"@") : NULL;
								while (v2) {
									// we found a @ . Maybe we need to lock hostgroup
									if (strncasecmp(v2,(const char *)"@@sql_mode",strlen((const char *)"@@sql_mode"))) {
#ifdef DEBUG
										string nqn = string((char *)CurrentQuery.QueryPointer,CurrentQuery.QueryLength);
										proxy_debug(PROXY_DEBUG_MYSQL_QUERY_PROCESSOR, 5, "Locking hostgroup for query %s\n", nqn.c_str());
#endif
										*lock_hostgroup = true;
									}
									if (strlen(v2) > 1) {
										v2 = strstr(v2 + 1,(const char *)"@");
									} else {
										v2 = nullptr;
									}
								}
								free(v1t);
								if (*lock_hostgroup) {
									unable_to_parse_set_statement(lock_hostgroup);
									return false;
								}
							}
						}
					} else {
						if (memchr((const char *)CurrentQuery.QueryPointer, '@', CurrentQuery.QueryLength)) {
							unable_to_parse_set_statement(lock_hostgroup);
							return false;
						}
						int kq = 0;
						kq = strncmp((const char *)CurrentQuery.QueryPointer, (const char *)"/*!40101 SET SQL_MODE=@OLD_SQL_MODE */" , CurrentQuery.QueryLength);
						if (kq != 0) {
							kq = strncmp((const char *)CurrentQuery.QueryPointer, (const char *)"/*!40103 SET TIME_ZONE=@OLD_TIME_ZONE */" , CurrentQuery.QueryLength);
							if (kq != 0) {
								string nqn;
								if (mysql_thread___parse_failure_logs_digest)
									nqn = string(CurrentQuery.get_digest_text());
								else
									nqn = string((char *)CurrentQuery.QueryPointer,CurrentQuery.QueryLength);
								proxy_error2(10002, "Unable to parse query. If correct, report it as a bug: %s\n", nqn.c_str());
								return false;
							}
						}
					}
				}

				if (exit_after_SetParse) {
					if (command_type == _MYSQL_COM_QUERY) {
#ifdef PROXYSQL31
						if (reject_query_attributes_for_local_query(pkt)) return true;
#endif
						client_myds->DSS=STATE_QUERY_SENT_NET;
						uint16_t setStatus = (nTrx ? SERVER_STATUS_IN_TRANS : 0 );
						if (autocommit) setStatus |= SERVER_STATUS_AUTOCOMMIT;
						client_myds->myprot.generate_pkt_OK(true,NULL,NULL,1,0,0,setStatus,0,NULL);
						RequestEnd(NULL);
						l_free(pkt->size,pkt->ptr);
						return true;
					}
				}
			} else if (match_regexes && match_regexes[2]->match(dig)) {
				MySQL_Set_Stmt_Parser parser(nq);
				std::map<std::string, std::vector<std::string>> set = parser.parse2();
				if (set.empty()) {
					// The digest matched but the query was not fully parsed: forward it
					// rather than acknowledge a statement that nothing applied (#6420).
					unable_to_parse_set_statement(lock_hostgroup);
					return false;
				}

#ifdef PROXYSQL31
				if (reject_query_attributes_for_local_query(pkt)) return true;
#endif
				// Reject locally before changing either next-transaction characteristic (#6612).
				if (set.begin()->first[0] == ':' && nTrx != 0 && command_type == _MYSQL_COM_QUERY &&
					prepare_stmt_type == ps_type_not_set) {
					client_myds->DSS = STATE_QUERY_SENT_NET;
					client_myds->myprot.generate_pkt_ERR(true, nullptr, nullptr, 1,
						ER_CANT_CHANGE_TX_CHARACTERISTICS, "25001",
						"Transaction characteristics can't be changed while a transaction is in progress");
					RequestEnd(nullptr, ER_CANT_CHANGE_TX_CHARACTERISTICS);
					l_free(pkt->size, pkt->ptr);
					return true;
				}

				for(auto it = std::begin(set); it != std::end(set); ++it) {

					const std::vector<std::string>& val = split_string(it->first, ':');

					if (val.size() == 2) {

						const auto values = std::begin(it->second);
						const std::string& var = val[1];

						enum mysql_variable_name isolation_level_val;
						enum mysql_variable_name transaction_read_val;

						if (val[0] == "session") {
							isolation_level_val = SQL_ISOLATION_LEVEL;
							transaction_read_val = SQL_TRANSACTION_READ;
						} else {
							isolation_level_val = SQL_NEXT_ISOLATION_LEVEL;
							transaction_read_val = SQL_NEXT_TRANSACTION_READ;
						}

						proxy_debug(PROXY_DEBUG_MYSQL_COM, 5, "Processing SET variable %s\n", var.c_str());
						if (var == "isolation level") {
							const std::string& value1 = *values;
							proxy_debug(PROXY_DEBUG_MYSQL_COM, 5, "Processing SET %s TRANSACTION ISOLATION LEVEL value %s\n", val[0].c_str(), value1.c_str());
							const uint32_t isolation_level_int = SpookyHash::Hash32(value1.c_str(), value1.length(), 10);
							if (mysql_variables.client_get_hash(this, isolation_level_val) != isolation_level_int) {
								if (!mysql_variables.client_set_value(this, isolation_level_val, value1.c_str()))
									return false;

								proxy_debug(PROXY_DEBUG_MYSQL_COM, 8, "Changing connection TRANSACTION ISOLATION LEVEL to %s\n", value1.c_str());
							}
						} else if (var == "read") {
							const std::string& value1 = *values;
							proxy_debug(PROXY_DEBUG_MYSQL_COM, 5, "Processing SET %s TRANSACTION READ value %s\n", val[0].c_str(), value1.c_str());
							const uint32_t transaction_read_int = SpookyHash::Hash32(value1.c_str(), value1.length(), 10);
							if (mysql_variables.client_get_hash(this, transaction_read_val) != transaction_read_int) {
								if (!mysql_variables.client_set_value(this, transaction_read_val, value1.c_str()))
									return false;

								proxy_debug(PROXY_DEBUG_MYSQL_COM, 8, "Changing connection TRANSACTION READ to %s\n", value1.c_str());
							}
						} else {
							unable_to_parse_set_statement(lock_hostgroup);
							return false;
						}
					} else {
						unable_to_parse_set_statement(lock_hostgroup);
						return false;
					}
				}
				if (exit_after_SetParse) {
					if (command_type == _MYSQL_COM_QUERY) {
						client_myds->DSS=STATE_QUERY_SENT_NET;
						uint16_t setStatus = (nTrx ? SERVER_STATUS_IN_TRANS : 0 );
						if (autocommit) setStatus |= SERVER_STATUS_AUTOCOMMIT;
						client_myds->myprot.generate_pkt_OK(true,NULL,NULL,1,0,0,setStatus,0,NULL);
						RequestEnd(NULL);
						l_free(pkt->size,pkt->ptr);
						return true;
					}
				}
			} else if (match_regexes && match_regexes[3]->match(dig)) {
				MySQL_Set_Stmt_Parser parser(nq);
				std::string charset = parser.parse_character_set();
				const MARIADB_CHARSET_INFO * c;
				if (!charset.empty()) {
					proxy_debug(PROXY_DEBUG_MYSQL_COM, 5, "Processing SET CHARACTER SET %s\n", charset.c_str());
					c = proxysql_find_charset_name(charset.c_str());
				} else {
					unable_to_parse_set_statement(lock_hostgroup);
					return false;
				}
				if (!c) {
					char *m = NULL;
					char *errmsg = NULL;
					m=(char *)"Unknown character set: '%s'";
					errmsg=(char *)malloc(charset.length()+strlen(m));
					snprintf(errmsg,charset.length()+strlen(m),m,charset.c_str());
					client_myds->DSS=STATE_QUERY_SENT_NET;
					client_myds->myprot.generate_pkt_ERR(true,NULL,NULL,1,1115,(char *)"42000",errmsg, true);
					client_myds->DSS=STATE_SLEEP;
					status=WAITING_CLIENT_DATA;
					free(errmsg);
					return true;
				} else {
#ifdef PROXYSQL31
					if (reject_query_attributes_for_local_query(pkt)) return true;
#endif
					proxy_debug(PROXY_DEBUG_MYSQL_COM, 8, "Changing connection charset to %d\n", c->nr);
					client_myds->myconn->set_charset(c->nr, CHARSET);
				}
				if (exit_after_SetParse) {
					if (command_type == _MYSQL_COM_QUERY) {
						client_myds->DSS=STATE_QUERY_SENT_NET;
						uint16_t setStatus = (nTrx ? SERVER_STATUS_IN_TRANS : 0 );
						if (autocommit) setStatus |= SERVER_STATUS_AUTOCOMMIT;
						client_myds->myprot.generate_pkt_OK(true,NULL,NULL,1,0,0,setStatus,0,NULL);
						RequestEnd(NULL);
						l_free(pkt->size,pkt->ptr);
						return true;
					}
				}
			} else {
				unable_to_parse_set_statement(lock_hostgroup);
				return false;
			}
		}
	}

	if (mirror==true) { // for mirror session we exit here
		current_hostgroup=qpo->destination_hostgroup;
		return false;
	}

	// handle case #1797
	// handle case #2564
       if (pkt->size==SELECT_CONNECTION_ID_LEN+5 && *((char *)(pkt->ptr)+4)==(char)0x03 && strncasecmp((char *)SELECT_CONNECTION_ID,(char *)pkt->ptr+5,pkt->size-5)==0) {
#ifdef PROXYSQL31
		if (reject_query_attributes_for_local_query(pkt)) return true;
#endif
		char buf[32];
		char buf2[32];
		snprintf(buf, sizeof(buf), "%u", thread_session_id);
		int l0=strlen("CONNECTION_ID()");
		memcpy(buf2,(char *)pkt->ptr+5+SELECT_CONNECTION_ID_LEN-l0,l0);
		buf2[l0]=0;
		unsigned int nTrx=NumActiveTransactions();
		uint16_t setStatus = (nTrx ? SERVER_STATUS_IN_TRANS : 0 );
		if (autocommit) setStatus |= SERVER_STATUS_AUTOCOMMIT;
		MySQL_Data_Stream *myds=client_myds;
		MySQL_Protocol *myprot=&client_myds->myprot;
		myds->DSS=STATE_QUERY_SENT_DS;
		int sid=1;
		myprot->generate_pkt_column_count(true,NULL,NULL,sid,1); sid++;
		myprot->generate_pkt_field(true,NULL,NULL,sid,(char *)"",(char *)"",(char *)"",buf2,(char *)"",63,31,MYSQL_TYPE_LONGLONG,161,0,false,0,NULL); sid++;
		myds->DSS=STATE_COLUMN_DEFINITION;

		bool deprecate_eof_active = myds->myconn->options.client_flag & CLIENT_DEPRECATE_EOF;
		if (!deprecate_eof_active) {
			myprot->generate_pkt_EOF(true,NULL,NULL,sid,0, setStatus); sid++;
		}

		char **p=(char **)malloc(sizeof(char*)*1);
		unsigned long *l=(unsigned long *)malloc(sizeof(unsigned long *)*1);
		l[0]=strlen(buf);
		p[0]=buf;
		myprot->generate_pkt_row(true,NULL,NULL,sid,1,l,p); sid++;
		myds->DSS=STATE_ROW;

		if (deprecate_eof_active) {
			myprot->generate_pkt_OK(true,NULL,NULL,sid,0,0,setStatus,0,NULL,true); sid++;
		} else {
			myprot->generate_pkt_EOF(true,NULL,NULL,sid,0, setStatus); sid++;
		}
		myds->DSS=STATE_SLEEP;
		RequestEnd(NULL);
		l_free(pkt->size,pkt->ptr);
		free(p);
		free(l);
		return true;
	}

	// An exact prepared read must use normal routing when fetching metadata.
	// The text shortcut below can change the hostgroup of an active transaction.
	if (CurrentQuery.QueryParserArgs.digest_text &&
		(!(prepare_stmt_type & ps_type_prepare_stmt) ||
		 !is_exact_last_insert_id_read(reinterpret_cast<const char*>(CurrentQuery.QueryPointer), CurrentQuery.QueryLength))) {
		char *dig=CurrentQuery.QueryParserArgs.digest_text;
		if (strcasestr(dig,"LAST_INSERT_ID") || strcasestr(dig,"@@IDENTITY")) {
			// we need to try to execute it where the last write was successful
			if (last_HG_affected_rows >= 0) {
				MySQL_Backend * _mybe = NULL;
				_mybe = find_backend(last_HG_affected_rows);
				if (_mybe) {
					if (_mybe->server_myds) {
						if (_mybe->server_myds->myconn) {
							if (_mybe->server_myds->myconn->mysql) { // we have an established connection
								// this seems to be the right backend
								qpo->destination_hostgroup = last_HG_affected_rows;
								current_hostgroup = qpo->destination_hostgroup;
								return false; // execute it on backend!
							}
						}
					}
				}
			}
			// if we reached here, we don't know the right backend
			// we try to determine if it is a simple "SELECT LAST_INSERT_ID()" or "SELECT @@IDENTITY" and we return mysql->last_insert_id

			//handle 2564
			if (
				(pkt->size==SELECT_LAST_INSERT_ID_LEN+5 && *((char *)(pkt->ptr)+4)==(char)0x03 && strncasecmp((char *)SELECT_LAST_INSERT_ID,(char *)pkt->ptr+5,pkt->size-5)==0)
				||
				(pkt->size==SELECT_LAST_INSERT_ID_FROM_DUAL_LEN+5 && *((char *)(pkt->ptr)+4)==(char)0x03 && strncasecmp((char *)SELECT_LAST_INSERT_ID_FROM_DUAL,(char *)pkt->ptr+5,pkt->size-5)==0)
				||
				(pkt->size==SELECT_LAST_INSERT_ID_LIMIT1_LEN+5 && *((char *)(pkt->ptr)+4)==(char)0x03 && strncasecmp((char *)SELECT_LAST_INSERT_ID_LIMIT1,(char *)pkt->ptr+5,pkt->size-5)==0)
                ||
                (pkt->size==SELECT_VARIABLE_IDENTITY_LEN+5 && *((char *)(pkt->ptr)+4)==(char)0x03 && strncasecmp((char *)SELECT_VARIABLE_IDENTITY,(char *)pkt->ptr+5,pkt->size-5)==0)
                ||
                (pkt->size==SELECT_VARIABLE_IDENTITY_LIMIT1_LEN+5 && *((char *)(pkt->ptr)+4)==(char)0x03 && strncasecmp((char *)SELECT_VARIABLE_IDENTITY_LIMIT1,(char *)pkt->ptr+5,pkt->size-5)==0)
			) {
#ifdef PROXYSQL31
				if (reject_query_attributes_for_local_query(pkt)) return true;
#endif
				char buf[32];
				snprintf(buf, sizeof(buf), "%llu", last_insert_id);
				char buf2[32];
                int l0=0;
                if (strcasestr(dig,"LAST_INSERT_ID")){
    				l0=strlen("LAST_INSERT_ID()");
                    memcpy(buf2,(char *)pkt->ptr+5+SELECT_LAST_INSERT_ID_LEN-l0,l0);
                }else if(strcasestr(dig,"@@IDENTITY")){
                    l0=strlen("@@IDENTITY");
                    memcpy(buf2,(char *)pkt->ptr+5+SELECT_VARIABLE_IDENTITY_LEN-l0,l0);
                }
				buf2[l0]=0;
				unsigned int nTrx=NumActiveTransactions();
				uint16_t setStatus = (nTrx ? SERVER_STATUS_IN_TRANS : 0 );
				if (autocommit) setStatus |= SERVER_STATUS_AUTOCOMMIT;
				MySQL_Data_Stream *myds=client_myds;
				MySQL_Protocol *myprot=&client_myds->myprot;
				myds->DSS=STATE_QUERY_SENT_DS;
				int sid=1;
				myprot->generate_pkt_column_count(true,NULL,NULL,sid,1); sid++;
				myprot->generate_pkt_field(true,NULL,NULL,sid,(char *)"",(char *)"",(char *)"",buf2,(char *)"",63,31,MYSQL_TYPE_LONGLONG,161,0,false,0,NULL); sid++;
				myds->DSS=STATE_COLUMN_DEFINITION;

				bool deprecate_eof_active = myds->myconn->options.client_flag & CLIENT_DEPRECATE_EOF;
				if (!deprecate_eof_active) {
					myprot->generate_pkt_EOF(true,NULL,NULL,sid,0, setStatus); sid++;
				}
				char **p=(char **)malloc(sizeof(char*)*1);
				unsigned long *l=(unsigned long *)malloc(sizeof(unsigned long *)*1);
				l[0]=strlen(buf);
				p[0]=buf;
				myprot->generate_pkt_row(true,NULL,NULL,sid,1,l,p); sid++;
				myds->DSS=STATE_ROW;
				if (deprecate_eof_active) {
					myprot->generate_pkt_OK(true,NULL,NULL,sid,0,0,setStatus,0,NULL,true); sid++;
				} else {
					myprot->generate_pkt_EOF(true,NULL,NULL,sid,0, setStatus); sid++;
				}
				myds->DSS=STATE_SLEEP;
				RequestEnd(NULL);
				l_free(pkt->size,pkt->ptr);
				free(p);
				free(l);
				return true;
			}

			// if we reached here, we don't know the right backend and we cannot answer the query directly
			// We continue the normal way

			// as a precaution, we reset cache_ttl
			qpo->cache_ttl = 0;
		}
	}

	// handle case, about SELECT_MYSQL_VERSION or SELECT VERSION()
	if ((pkt->size==SELECT_MYSQL_VERSION_LEN+5 && *((char *)(pkt->ptr)+4)==(char)0x03 && strncasecmp((char *)SELECT_MYSQL_VERSION,(char *)pkt->ptr+5,pkt->size-5)==0) ||
		(pkt->size==SELECT_MYSQL_VERSION_FUNC_LEN+5 && *((char *)(pkt->ptr)+4)==(char)0x03 && strncasecmp((char *)SELECT_MYSQL_VERSION_FUNC,(char *)pkt->ptr+5,pkt->size-5)==0)) {
		const char *version_to_return = NULL;
		const char* internal_server_version = mysql_thread___server_version;
#ifdef PROXYSQL31
		if (!client_myds->frontend_server_version().empty()) {
			internal_server_version = client_myds->frontend_server_version().c_str();
		}
#endif
		int mode = mysql_thread___select_version_forwarding;  // SelectVersionForwardingMode enum values

		if (mode == SELECT_VERSION_ALWAYS) {
			// always: proxy to backend, don't handle here
			return false;
		}
		else if (mode == SELECT_VERSION_SMART_FALLBACK_INTERNAL || mode == SELECT_VERSION_SMART_FALLBACK_PROXY) {
			// smart modes: try to get version from backend connection, then fallback based on mode
			int target_hg = (current_hostgroup >= 0) ? current_hostgroup : default_hostgroup;

			if (target_hg >= 0) {
				version_to_return = get_backend_version_for_hostgroup(target_hg);

				// Check if backend is ProxySQL (to avoid recursion)
				if (version_to_return && strstr(version_to_return, "ProxySQL")) {
					version_to_return = NULL;
				}
			}

			// Fallback behavior depends on mode
			if (!version_to_return) {
				if (mode == SELECT_VERSION_SMART_FALLBACK_INTERNAL) {
					// fallback to internal (ProxySQL) version
					version_to_return = internal_server_version;
				} else {
					// SELECT_VERSION_SMART_FALLBACK_PROXY: fallback to proxying the query
					return false;
				}
			}
		}
		else {
			// SELECT_VERSION_NEVER (mode 0): use ProxySQL's version
			version_to_return = internal_server_version;
		}

#ifdef PROXYSQL31
		if (reject_query_attributes_for_local_query(pkt)) return true;
#endif
		// Generate response packet with version_to_return
		char buf2[32];
		int l0=0;
		if (pkt->size == SELECT_MYSQL_VERSION_LEN+5)
			l0 = strlen(SELECT_MYSQL_VERSION);
		else
			l0 = strlen(SELECT_MYSQL_VERSION_FUNC);
		memcpy(buf2, (char *)pkt->ptr + 5, l0);
		buf2[l0]=0;
		unsigned int nTrx=NumActiveTransactions();
		uint16_t setStatus = (nTrx ? SERVER_STATUS_IN_TRANS : 0 );
		if (autocommit) setStatus |= SERVER_STATUS_AUTOCOMMIT;
		MySQL_Data_Stream *myds=client_myds;
		MySQL_Protocol *myprot=&client_myds->myprot;
		myds->DSS=STATE_QUERY_SENT_DS;
		int sid=1;
		myprot->generate_pkt_column_count(true,NULL,NULL,sid,1); sid++;
		myprot->generate_pkt_field(true,NULL,NULL,sid,(char *)"",(char *)"",(char *)"",buf2,(char *)"",33,31,MYSQL_TYPE_VAR_STRING,0,0,false,0,NULL); sid++;
		myds->DSS=STATE_COLUMN_DEFINITION;

		bool deprecate_eof_active = myds->myconn->options.client_flag & CLIENT_DEPRECATE_EOF;
		if (!deprecate_eof_active) {
			myprot->generate_pkt_EOF(true,NULL,NULL,sid,0, setStatus); sid++;
		}
		char **p=(char **)malloc(sizeof(char*)*1);
		unsigned long *l=(unsigned long *)malloc(sizeof(unsigned long *)*1);
		l[0]= strlen(version_to_return);
		p[0]=const_cast<char*>(version_to_return);
		myprot->generate_pkt_row(true,NULL,NULL,sid,1,l,p); sid++;
		myds->DSS=STATE_ROW;
		if (deprecate_eof_active) {
			myprot->generate_pkt_OK(true,NULL,NULL,sid,0,0,setStatus,0,NULL,true); sid++;
		} else {
			myprot->generate_pkt_EOF(true,NULL,NULL,sid,0, setStatus); sid++;
		}
		myds->DSS=STATE_SLEEP;
		RequestEnd(NULL);
		l_free(pkt->size,pkt->ptr);
		free(p);
		free(l);
		return true;
	}

	// handle command KILL #860
	//if (prepared == false) {
		if (handle_command_query_kill(pkt)) {
			return true;
		}
	//}
	// A query-cache hit is served even when the rule also sets
	// gtid_from_hostgroup, min_gtid or max_lag_ms: by design, a rule with
	// cache_ttl opts into cached (possibly stale) results, and the causal-read
	// constraint only applies to queries that reach a backend. Not a bug.
	if (qpo->cache_ttl>0 && ((prepare_stmt_type & ps_type_prepare_stmt) == 0)) {
		bool deprecate_eof_active = client_myds->myconn->options.client_flag & CLIENT_DEPRECATE_EOF;
		uint32_t resbuf=0;
		unsigned char *aa= GloMyQC->get(
			client_myds->myconn->userinfo->hash,
			(const unsigned char *)CurrentQuery.QueryPointer ,
			CurrentQuery.QueryLength ,
			&resbuf ,
			thread->curtime/1000 ,
			qpo->cache_ttl,
			deprecate_eof_active
		);
		if (aa) {
			client_myds->buffer2resultset(aa,resbuf);
			free(aa);
			client_myds->PSarrayOUT->copy_add(client_myds->resultset,0,client_myds->resultset->len);
			while (client_myds->resultset->len) client_myds->resultset->remove_index(client_myds->resultset->len-1,NULL);
			if (transaction_persistent_hostgroup == -1) {
				// not active, we can change it
				current_hostgroup=-1;
			}
			RequestEnd(NULL);
			l_free(pkt->size,pkt->ptr);
			return true;
		}
	}

__exit_set_destination_hostgroup:

	if ( qpo->next_query_flagIN >= 0 ) {
		next_query_flagIN=qpo->next_query_flagIN;
	}
	if ( qpo->destination_hostgroup >= 0 ) {
		if (transaction_persistent_hostgroup == -1) {
			current_hostgroup=qpo->destination_hostgroup;
		}
	}
	route_unusable_tracked_gtid_to_writer();

	if (mysql_thread___set_query_lock_on_hostgroup == 1) { // algorithm introduced in 2.0.6
		if (locked_on_hostgroup >= 0) {
			if (current_hostgroup != locked_on_hostgroup) {
				client_myds->DSS=STATE_QUERY_SENT_NET;
				char buf[140];
				snprintf(buf, sizeof(buf), "ProxySQL Error: connection is locked to hostgroup %d but trying to reach hostgroup %d", locked_on_hostgroup, current_hostgroup);
				client_myds->myprot.generate_pkt_ERR(true,NULL,NULL,client_myds->pkt_sid+1,9006,(char *)"Y0000",buf);
				thread->status_variables.stvar[st_var_hostgroup_locked_queries]++;
				RequestEnd_and_free_pkt(pkt, 9006, buf);
				return true;
			}
		}
	}
#ifdef PROXYSQL31
	if (local_variable_set) {
		bool prior_autocommit = autocommit;
		bool implicit_commit = false;
		for (bool value : staged_session_variables.autocommit) {
			implicit_commit |= !prior_autocommit && value;
			prior_autocommit = value;
		}
		const int commit_hostgroup = implicit_commit && NumActiveTransactions(true)
			? FindOneActiveTransaction(true) : -1;
		if (!staged_session_variables.autocommit.empty()) {
			__sync_fetch_and_add(&MyHGM->status.autocommit_cnt, 1);
			if (commit_hostgroup < 0) __sync_fetch_and_add(&MyHGM->status.autocommit_cnt_filtered, 1);
		}
		if (commit_hostgroup >= 0) {
			pending_tracked_set.emplace(PendingTrackedSet{
				std::move(staged_session_variables), std::move(staged_user_variables),
				local_variable_set->assignments.size()});
			// Preserve SET autocommit's immediate transaction effect without
			// forwarding the mixed statement or synchronizing its variables.
			current_hostgroup = commit_hostgroup;
			mybe = find_or_create_backend(commit_hostgroup);
			assert(mybe->server_myds->myconn);
			mybe->server_myds->mysql_real_query.init(pkt); // owns packet until RequestEnd
			client_myds->DSS = STATE_QUERY_SENT_NET;
			committing_tracked_set = true;
			previous_status.push(WAITING_CLIENT_DATA);
			status = CHANGING_AUTOCOMMIT;
			return true;
		}
		mysql_variables.apply_set_plan(this, staged_session_variables);
		client_myds->myconn->user_variables = std::move(staged_user_variables);
		user_variable_tracking_latched = true;
		thread->status_variables.stvar[st_var_user_variable_assignments_tracked] +=
			local_variable_set->assignments.size();
		// Only frontend desired state changes; normal pre-query synchronization
		// materializes it later.
		client_myds->DSS = STATE_QUERY_SENT_NET;
		uint16_t set_status = NumActiveTransactions() ? SERVER_STATUS_IN_TRANS : 0;
		if (autocommit) set_status |= SERVER_STATUS_AUTOCOMMIT;
		client_myds->myprot.generate_pkt_OK(true, NULL, NULL, 1, 0, 0, set_status, 0, NULL);
		RequestEnd(NULL);
		l_free(pkt->size, pkt->ptr);
		return true;
	}
#endif
	return false;
}

char * MySQL_Session::get_backend_version_for_hostgroup(int hostgroup_id) {
	// Step 1: Validate input
	if (hostgroup_id < 0) {
		return NULL;
	}

	// Step 2: Access the global MySQL_HostGroups_Manager
	// MyHGM is the global instance
	MySQL_HostGroups_Manager *myhgm = MyHGM;
	if (!myhgm) {
		return NULL;
	}

	// Step 3: Lock for reading
	// We only have wrlock(), no rdlock() - use wrlock() for safety
	myhgm->wrlock();

	// Step 4: Find the hostgroup
	MyHGC *myhgc = myhgm->MyHGC_lookup(hostgroup_id);
	if (!myhgc) {
		// Hostgroup doesn't exist
		myhgm->wrunlock();
		return NULL;
	}

	// Step 5: Check if the hostgroup has any servers
	if (!myhgc->mysrvs || !myhgc->mysrvs->servers || myhgc->mysrvs->servers->len == 0) {
		myhgm->wrunlock();
		return NULL;
	}

	// Step 6: Iterate through servers in the hostgroup
	for (unsigned int i = 0; i < myhgc->mysrvs->servers->len; i++) {
		MySrvC *mysrvc = myhgc->mysrvs->idx(i);
		if (!mysrvc) {
			continue;
		}

		// Step 7: Check if this server has any free connections
		if (mysrvc->ConnectionsFree && mysrvc->ConnectionsFree->conns_length() > 0) {
			// Step 8: Peek at the first free connection WITHOUT removing it
			// ConnectionsFree::index() only returns a pointer, doesn't remove from array
			MySQL_Connection *myconn = mysrvc->ConnectionsFree->index(0);
			if (myconn && myconn->options.server_version) {
				// Found a connection with a version string
				myhgm->wrunlock();
				return myconn->options.server_version;
			}
		}
	}

	// Step 9: No free connections found in any server of this hostgroup
	myhgm->wrunlock();
	return NULL;
}

void MySQL_Session::handler___status_WAITING_CLIENT_DATA___STATE_SLEEP___MYSQL_COM_STATISTICS(PtrSize_t *pkt) {
	proxy_debug(PROXY_DEBUG_MYSQL_COM, 5, "Got COM_STATISTICS packet\n");
	l_free(pkt->size,pkt->ptr);
	client_myds->setDSS_STATE_QUERY_SENT_NET();
	client_myds->myprot.generate_statistics_response(true,NULL,NULL);
	client_myds->DSS=STATE_SLEEP;
}

void MySQL_Session::handler___status_WAITING_CLIENT_DATA___STATE_SLEEP___MYSQL_COM_CHANGE_USER(PtrSize_t *pkt, bool *wrong_pass) {
	gtid_hid=-1;
	proxy_debug(PROXY_DEBUG_MYSQL_COM, 5, "Got COM_CHANGE_USER packet\n");
	//if (session_type == PROXYSQL_SESSION_MYSQL) {
	if (session_type == PROXYSQL_SESSION_MYSQL || session_type == PROXYSQL_SESSION_SQLITE ||
	    session_type == PROXYSQL_SESSION_DUCKDB) {
		reset();
		if (!healthy) { l_free(pkt->size, pkt->ptr); return; }
		init();
		if (client_authenticated) {
			if (use_ldap_auth == false) {
				GloMyAuth->decrease_frontend_user_connections(
					client_myds->myconn->userinfo->username,
					client_myds->myconn->userinfo->passtype
				);
			} else {
				GloMyLdapAuth->decrease_frontend_user_connections(client_myds->myconn->userinfo->fe_username);
			}
		}
		client_authenticated=false;
		if (client_myds->myprot.process_pkt_COM_CHANGE_USER((unsigned char *)pkt->ptr, pkt->size)==true) {
			l_free(pkt->size,pkt->ptr);
			client_myds->myprot.generate_pkt_OK(true, NULL, NULL, 1, 0, 0, 2, 0, NULL);
			client_myds->DSS=STATE_SLEEP;
			status=WAITING_CLIENT_DATA;
			*wrong_pass=false;
			client_authenticated=true;
			//int free_users=0;
			int used_users=0;
			GloMyAuth->increase_frontend_user_connections(
				client_myds->myconn->userinfo->username,
				client_myds->myconn->userinfo->passtype,
				&used_users
			);
			// FIXME: max_connections is not handled for CHANGE_USER
		} else {
			l_free(pkt->size,pkt->ptr);
			// 'COM_CHANGE_USER' didn't supply a password, and an 'Auth Switch Response' is
			// required, going back to 'STATE_SERVER_HANDSHAKE' to perform the regular
			// 'Auth Switch Response' for a connection is required. See #3504 for more context.
			if (change_user_auth_switch) {
				client_myds->DSS = STATE_SERVER_HANDSHAKE;
				status = CONNECTING_CLIENT;
				return;
			}

			proxy_debug(PROXY_DEBUG_MYSQL_CONNECTION, 5, "Wrong credentials for frontend: disconnecting\n");
			*wrong_pass=true;
		// FIXME: this should become close connection
			client_myds->setDSS_STATE_QUERY_SENT_NET();
			char *client_addr=NULL;
			if (client_myds->client_addr) {
				char buf[512];
				switch (client_myds->client_addr->sa_family) {
					case AF_INET: {
						struct sockaddr_in *ipv4 = (struct sockaddr_in *)client_myds->client_addr;
						inet_ntop(client_myds->client_addr->sa_family, &ipv4->sin_addr, buf, INET_ADDRSTRLEN);
						client_addr = strdup(buf);
						break;
					}
					case AF_INET6: {
						struct sockaddr_in6 *ipv6 = (struct sockaddr_in6 *)client_myds->client_addr;
						inet_ntop(client_myds->client_addr->sa_family, &ipv6->sin6_addr, buf, INET6_ADDRSTRLEN);
						client_addr = strdup(buf);
						break;
					}
					default:
						client_addr = strdup((char *)"localhost");
						break;
				}
			} else {
				client_addr = strdup((char *)"");
			}
			std::string access_denied_message =
				"ProxySQL Error: Access denied for user '" +
				std::string(client_myds->myconn->userinfo->username) + "'@'" + client_addr +
				"' (using password: " +
				(client_myds->myconn->userinfo->password ? "YES" : "NO") + ")";
			proxy_error("ProxySQL Error: Access denied for user '%s'@'%s' (using password: %s)\n", client_myds->myconn->userinfo->username, client_addr, (client_myds->myconn->userinfo->password ? "YES" : "NO"));
			char access_denied_sqlstate[] = "28000";
			client_myds->myprot.generate_pkt_ERR(true,NULL,NULL,2,1045,access_denied_sqlstate, access_denied_message.data(), true);
			if (client_addr) { free(client_addr); }
			__sync_fetch_and_add(&MyHGM->status.access_denied_wrong_password, 1);
		}
	} else {
		//FIXME: send an error message saying "not supported" or disconnect
		l_free(pkt->size,pkt->ptr);
	}
}

void MySQL_Session::handler___status_WAITING_CLIENT_DATA___STATE_SLEEP___MYSQL_COM_RESET_CONNECTION(PtrSize_t *pkt) {
	proxy_debug(PROXY_DEBUG_MYSQL_COM, 5, "Got MYSQL_COM_RESET_CONNECTION packet\n");

	if (session_type == PROXYSQL_SESSION_MYSQL || session_type == PROXYSQL_SESSION_SQLITE ||
	    session_type == PROXYSQL_SESSION_DUCKDB) {
		// Backup the current relevant session values
		int default_hostgroup = this->default_hostgroup;
		bool transaction_persistent = this->transaction_persistent;

		// Re-initialize the session
		reset();
		if (!healthy) { l_free(pkt->size, pkt->ptr); return; }
		init();

		// Recover the relevant session values
		this->default_hostgroup = default_hostgroup;
		this->transaction_persistent = transaction_persistent;
		client_myds->myconn->set_charset(default_charset, NAMES);

		if (user_attributes != NULL && strlen(user_attributes)) {
			nlohmann::json j_user_attributes = nlohmann::json::parse(user_attributes);
			auto default_transaction_isolation = j_user_attributes.find("default-transaction_isolation");

			if (default_transaction_isolation != j_user_attributes.end()) {
				std::string def_trx_isolation_val =
					j_user_attributes["default-transaction_isolation"].get<std::string>();
				mysql_variables.client_set_value(this, SQL_ISOLATION_LEVEL, def_trx_isolation_val.c_str());
			}
		}

		l_free(pkt->size,pkt->ptr);
		client_myds->setDSS_STATE_QUERY_SENT_NET();
		client_myds->myprot.generate_pkt_OK(true, NULL, NULL, 1, 0, 0, 2, 0, NULL);
		client_myds->DSS=STATE_SLEEP;
		status=WAITING_CLIENT_DATA;
	} else {
		l_free(pkt->size,pkt->ptr);

		std::string t_sql_error_msg { "Received unsupported 'COM_RESET_CONNECTION' for session type '%s'" };
		std::string sql_error_msg {};
		string_format(t_sql_error_msg, sql_error_msg, proxysql_session_type_str(session_type).c_str());

		client_myds->setDSS_STATE_QUERY_SENT_NET();
		client_myds->myprot.generate_pkt_ERR(true,NULL,NULL,2,1047,(char *)"28000", sql_error_msg.c_str(), true);
		client_myds->DSS=STATE_SLEEP;
		status=WAITING_CLIENT_DATA;
	}
}

bool MySQL_Session::route_unusable_tracked_gtid_to_writer() {
	// Same gating as the GTID constraint in get_connection(): only a
	// 'gtid_from_hostgroup' rule whose tracked value would be enforced there.
	if (qpo == nullptr || qpo->min_gtid != nullptr || qpo->gtid_from_hostgroup < 0) return false;
	if (session_fast_forward != SESSION_FORWARD_TYPE_NONE || qpo->create_new_conn) return false;
	// A transaction-persistent or locked hostgroup cannot change; the
	// constraint is then handled fail-closed in get_connection().
	if (transaction_persistent_hostgroup != -1 || locked_on_hostgroup >= 0) return false;
	if (current_hostgroup == qpo->gtid_from_hostgroup) return false;
	MySQL_Backend* gtid_from_backend = find_backend(qpo->gtid_from_hostgroup);
	if (gtid_from_backend == nullptr || gtid_from_backend->gtid_uuid[0] == '\0') return false;
	char uuid[64];
	uint64_t trxid = 0;
	if (parse_gtid_set_for_routing(gtid_from_backend->gtid_uuid, uuid, sizeof(uuid), &trxid)) return false;
	// The server the value came from has every committed transaction by
	// definition. Routing here, rather than switching the backend in
	// get_connection(), keeps the query attached to the backend that serves
	// it and honours a connection already attached to the writer.
	// The caller selects 'mybe' from current_hostgroup after this returns
	// (find_or_create_backend), so get_connection() recognizes this case
	// from mybe->hostgroup_id. Repeating find_backend() and the set parse
	// there is intentional: it only happens for gtid_from_hostgroup rules,
	// and get_connection() must also handle the cases not rerouted here.
	current_hostgroup = qpo->gtid_from_hostgroup;
	return true;
}

void MySQL_Session::handler___client_DSS_QUERY_SENT___server_DSS_NOT_INITIALIZED__get_connection() {
		// Get a MySQL Connection
#ifdef PROXYSQL40
		const char *backend_username =
			client_myds != nullptr && client_myds->myconn != nullptr &&
			client_myds->myconn->userinfo != nullptr
				? client_myds->myconn->userinfo->username : nullptr;
		const MySQLBackendAuthPolicy& backend_auth_policy = backend_auth_policy_for(backend_username);
		const MySQLBackendAuthType backend_auth_type = backend_auth_policy.type;
		const bool force_fresh_iam_connection =
			backend_auth_type == MySQLBackendAuthType::AWS_IAM &&
			aws_iam_fresh_token_retry_attempted;
		// Only a backend row whose 'backend_auth' is malformed is INVALID: a
		// missing row is PASSWORD (issue #6413). It is not an AWS IAM failure.
		if (backend_auth_type == MySQLBackendAuthType::INVALID) {
			fail_invalid_backend_auth_policy(mybe != nullptr ? mybe->server_myds : nullptr,
				backend_auth_policy.database_user.c_str(), backend_auth_policy.failure_code.c_str());
			return;
		}
#else
		// AWS IAM backend authentication is a v4.0 feature: v3.0/v3.1 always
		// connect with a password, and the IAM terms below fold away.
		constexpr MySQLBackendAuthType backend_auth_type = MySQLBackendAuthType::PASSWORD;
		constexpr bool force_fresh_iam_connection = false;
#endif // PROXYSQL40

#ifdef PROXYSQL31
		HostgroupPoolStats *queued_stats = nullptr;
        const auto acquire_mode = pool_acquire_mode;
        // Complex acquisition policies retain the ordinary recovery path.
        // In particular, never reinterpret an IAM/fresh/causal-read request
        // as an unconstrained established-connection checkout.
        if (acquire_mode == Pool_Acquire_Mode::EstablishedOnly &&
            (backend_auth_type != MySQLBackendAuthType::PASSWORD || force_fresh_iam_connection ||
             session_fast_forward || qpo->create_new_conn || query_attrs_fresh_conn_tried || qpo->min_gtid ||
             qpo->gtid_from_hostgroup >= 0 || qpo->max_lag_ms >= 0)) {
            established_checkout_unavailable = true;
            return;
        }
#endif

#ifdef PROXYSQL31
		// Query attributes (#6762): the pooled connection given to this query had not negotiated
		// CLIENT_QUERY_ATTRIBUTES, so a new one is wanted. Unlike a 'create_new_conn' rule, the
		// routing constraints of the query (min_gtid, gtid_from_hostgroup, max_lag_ms) still
		// select the server it is opened on.
		const bool fresh_conn_for_query_attrs = query_attrs_fresh_conn_tried;
#else
		constexpr bool fresh_conn_for_query_attrs = false;
#endif // PROXYSQL31

		MySQL_Connection *mc=NULL;
		MySQL_Backend * _gtid_from_backend = NULL;
		char uuid[64];
		char * gtid_uuid=NULL;
		uint64_t trxid = 0;
		// Set when an unusable tracked GTID is read from its source hostgroup.
		bool gtid_writer_fallback = false;
		unsigned long long now_us = 0;
		if (qpo->max_lag_ms >= 0) {
			if (qpo->max_lag_ms > 360000) { // this is an absolute time, we convert it to relative
				if (now_us == 0) {
					now_us = realtime_time();
				}
				long long now_ms = now_us/1000;
				qpo->max_lag_ms = now_ms - qpo->max_lag_ms;
				if (qpo->max_lag_ms < 0) {
					qpo->max_lag_ms = -1; // time expired
				}
			}
		}
		if (!force_fresh_iam_connection &&
			session_fast_forward == SESSION_FORWARD_TYPE_NONE &&
			qpo->create_new_conn == false) {
			if (qpo->min_gtid) {
				gtid_uuid = qpo->min_gtid;
				with_gtid = true;
			} else if (qpo->gtid_from_hostgroup >= 0) {
				_gtid_from_backend = find_backend(qpo->gtid_from_hostgroup);
				if (_gtid_from_backend) {
					if (_gtid_from_backend->gtid_uuid[0]) {
						gtid_uuid = _gtid_from_backend->gtid_uuid;
						with_gtid = true;
					}
				}
			}

			if (gtid_uuid != NULL && !parse_gtid_set_for_routing(gtid_uuid, uuid, sizeof(uuid), &trxid)) {
				// A tracked OWN_GTID value is a GTID SET ('uuid:582-584',
				// 'uuid:636:638'), not a single GTID; tagged GTIDs and
				// multi-UUID values cannot be honoured at all. Failure must
				// drop the QUERY from the readers, not the constraint:
				// silently unconstrained selection serves stale reads while
				// the query is still counted as GTID-consistent (issue
				// #6415). Two fail-closed outcomes:
				//   - with gtid_from_hostgroup, the server the tracked value
				//     came from has every committed transaction by
				//     definition: route_unusable_tracked_gtid_to_writer()
				//     already routed the query to that hostgroup while the
				//     destination was chosen, exactly as a rule with
				//     destination_hostgroup=writer would. Read it there
				//     without a constraint;
				//   - otherwise (min_gtid-only rules, or a hostgroup locked
				//     by a transaction or SET), no reachable hostgroup is
				//     known to have the value: keep a predicate no server
				//     can satisfy, so the query waits in the same
				//     "Waiting for replication" state a genuinely lagging
				//     constraint produces instead of serving stale data.
				// Both clear with_gtid so the causal-read stats are not
				// inflated, and log rate-limited so admins can see why a
				// deployment stopped using its readers.
				const bool routed_to_gtid_source = qpo->gtid_from_hostgroup >= 0 &&
					mybe->hostgroup_id == qpo->gtid_from_hostgroup;
				static std::atomic<time_t> gtid_invalid_warn_ts{0};
				const time_t gtid_warn_now = thread->curtime / 1000000;
				// One CAS (not load-then-store) so concurrent sessions that
				// all reach this warning in the same 10 s window burst only
				// once: whoever claims the timestamp logs, the others skip.
				time_t gtid_warn_prev = gtid_invalid_warn_ts.load(std::memory_order_relaxed);
				if (gtid_warn_now - gtid_warn_prev >= 10 &&
					gtid_invalid_warn_ts.compare_exchange_strong(gtid_warn_prev,
						gtid_warn_now, std::memory_order_relaxed)) {
					proxy_warning(
						"GTID causal read: tracked value '%s' is not usable for routing (multi-UUID set, tagged GTID, or a value too long to track). %s\n",
						gtid_uuid,
						routed_to_gtid_source ?
							"Routing the query to the writer hostgroup" :
							"No writer hostgroup available: the read waits on an unsatisfiable constraint"
					);
				}
				with_gtid = false;
				trxid = 0;
				if (routed_to_gtid_source) {
					gtid_uuid = NULL;
					gtid_writer_fallback = true;
				} else {
					// A value that cannot be a normalized UUID (the tracked
					// ids are 32 hex digits) and a trxid no replica can hold:
					// gtid_exists() excludes every server, which yields the
					// standard causal-read wait instead of stale data.
					uuid[0] = 'z';
					uuid[1] = '\0';
					trxid = UINT64_MAX;
					gtid_uuid = uuid;
				}
			}

			if (fresh_conn_for_query_attrs) {
				// no connection from the thread's cache: the constraints computed above are
				// applied by the hostgroup manager, which opens the new connection
			} else if (gtid_uuid != NULL) {
#ifndef STRESSTEST_POOL
				mc=thread->get_MyConn_local(mybe->hostgroup_id, this, uuid, trxid, -1, backend_auth_type);
#endif // STRESSTEST_POOL
			} else {
				// The causal-read constraint could not be honoured: when
				// reading from the writer its lag filter must not also
				// suppress the only server that still provides
				// read-your-writes.
				const int fallback_max_lag = gtid_writer_fallback ? -1 : (int)qpo->max_lag_ms;
#ifndef STRESSTEST_POOL
				mc=thread->get_MyConn_local(mybe->hostgroup_id, this, NULL, 0, fallback_max_lag, backend_auth_type);
#endif // STRESSTEST_POOL
			}
		}
#ifdef STRESSTEST_POOL
		// Check STRESSTEST_POOL in MySQL_HostGroups_Manager.h
		// Note: this works only if session_fast_forward==false and create_new_conn is false too
#define NUM_SLOW_LOOPS 1000
		// if STRESSTESTPOOL_MEASURE is define, time is measured in Query_Processor_time_nsec
		// even if not the right variable
//#define STRESSTESTPOOL_MEASURE
#ifdef STRESSTESTPOOL_MEASURE
		timespec begint;
		timespec endt;
		clock_gettime(PROXYSQL_CLOCK_MONOTONIC, &begint);
#endif // STRESSTESTPOOL_MEASURE
		for (unsigned int loops=0; loops < NUM_SLOW_LOOPS; loops++) {
#endif // STRESSTEST_POOL

		if (mc==NULL) {
#ifdef PROXYSQL31
            // Local-cache misses can still hide capacity from normal recovery:
            // cached connections count as used until published. A fresh or
            // incompatible request must see its hostgroup's capacity without
            // flushing compatible cached connections for unrelated hostgroups.
            // Speculation remains read-only with respect to cache publication.
            if (acquire_mode == Pool_Acquire_Mode::Normal)
                thread->return_local_connections(mybe->hostgroup_id);
#endif
			if (trxid) {
#ifdef PROXYSQL31
				// IAM checkouts may require asynchronous token acquisition or a fresh
				// connection, so retain their separate waiter FIFO classification.
				last_pool_ff = (session_fast_forward || qpo->create_new_conn || force_fresh_iam_connection ||
					fresh_conn_for_query_attrs ||
					backend_auth_type == MySQLBackendAuthType::AWS_IAM);
				last_pool_gtid = true;
				last_pool_max_lag_ms = -1;
#endif // PROXYSQL31
				mc=MyHGM->get_MyConn_from_pool(mybe->hostgroup_id, this,
					(session_fast_forward || qpo->create_new_conn || force_fresh_iam_connection ||
						fresh_conn_for_query_attrs),
					uuid, trxid, -1, backend_auth_type
#ifdef PROXYSQL31
                    , acquire_mode
#endif
                );
			} else {
#ifdef PROXYSQL31
				last_pool_ff = (session_fast_forward || qpo->create_new_conn || force_fresh_iam_connection ||
					fresh_conn_for_query_attrs ||
					backend_auth_type == MySQLBackendAuthType::AWS_IAM);
				last_pool_gtid = false;
				last_pool_max_lag_ms = gtid_writer_fallback ? -1 : (int)qpo->max_lag_ms;
				if (acquire_mode == Pool_Acquire_Mode::Normal && !gtid_writer_fallback &&
					!qpo->min_gtid && qpo->gtid_from_hostgroup < 0 &&
					backend_auth_type == MySQLBackendAuthType::PASSWORD)
					queued_stats = thread->waiter_lists.ready_queue(mybe->hostgroup_id, this);
				if (!queued_stats)
#endif // PROXYSQL31
					mc=MyHGM->get_MyConn_from_pool(mybe->hostgroup_id, this,
						(session_fast_forward || qpo->create_new_conn || force_fresh_iam_connection ||
							fresh_conn_for_query_attrs),
						NULL, 0, gtid_writer_fallback ? -1 : (int)qpo->max_lag_ms, backend_auth_type
#ifdef PROXYSQL31
                    , acquire_mode
#endif
                );
			}
#ifdef PROXYSQL31
            if (!mc && acquire_mode == Pool_Acquire_Mode::EstablishedOnly) {
                established_checkout_unavailable = true;
                return;
            }
#endif
			thread->note_pool_attempt(mc == NULL);
#ifdef STRESSTEST_POOL
			if (mc && (loops < NUM_SLOW_LOOPS - 1)) {
				if (mc->mysql) {
					mybe->server_myds->attach_connection(mc);
					mybe->server_myds->DSS=STATE_NOT_INITIALIZED;
					mybe->server_myds->return_MySQL_Connection_To_Pool();
					mc=NULL;
				}
			}
#endif // STRESSTEST_POOL
		} else {
			thread->status_variables.stvar[st_var_ConnPool_get_conn_immediate]++;
		}
#ifdef STRESSTEST_POOL
#ifdef STRESSTESTPOOL_MEASURE
		clock_gettime(PROXYSQL_CLOCK_MONOTONIC, &endt);
		thread->status_variables.query_processor_time=thread->status_variables.query_processor_time +
			(endt.tv_sec*1000000000+endt.tv_nsec) -
			(begint.tv_sec*1000000000+begint.tv_nsec);
#endif // STRESSTESTPOOL_MEASURE
		}
#endif // STRESSTEST_POOL
#ifdef PROXYSQL31
		const unsigned int pool_stats_hid = mc ? mc->parent->myhgc->hid : mybe->hostgroup_id;
		HostgroupPoolStats *pool_stats = mc
			? &mc->parent->myhgc->pool_stats
			: queued_stats ? queued_stats : hostgroup_pool_wait.active_stats(pool_stats_hid);
		if (!pool_stats) {
			pool_stats = MyHGM->get_hostgroup_pool_stats(pool_stats_hid);
		}
		const bool waits_globally = mc || !vanilla_pool_checkout(last_pool_ff, last_pool_gtid ? "" : nullptr,
			last_pool_max_lag_ms) || !pool_stats || !thread->waiter_lists.local_only(pool_stats_hid);
		// observe() finishes a successful checkout and clears its start time.
		// Include ordinary pool users even if their query cannot be batched.
		if (unlikely(mysql_thread___backend_pipeline_shadow) && mc && waiter_node.eligible &&
		    thread->pipeline_mode_for(pool_stats_hid) &&
		    hostgroup_pool_wait.active_stats(pool_stats_hid) &&
		    mc->parent->myhgc->effective_pipeline_policy(thread->pipeline_policy_for(pool_stats_hid)).warnings != backend_pipeline::Warnings::Disabled)
			thread->pipeline_history.checkout(pool_stats_hid, thread->curtime, hostgroup_pool_wait.started_us());
		hostgroup_pool_wait.observe(pool_stats, thread->curtime, mc != nullptr, pool_stats_hid, waits_globally);
#endif
		if (mc) {
			mybe->server_myds->attach_connection(mc);
			thread->status_variables.stvar[st_var_ConnPool_get_conn_success]++;
#ifdef PROXYSQL31
			pause_until = 0;
			thread->leave_waiter(this);
#endif // PROXYSQL31
		} else {
			thread->status_variables.stvar[st_var_ConnPool_get_conn_failure]++;
#ifdef PROXYSQL31
			// The first failed checkout creates the pressure signal. It
			// bypassed admission on arrival, so classify it exactly once.
			const bool first = mysql_thread___backend_pipeline_shadow && thread->pipeline_mode_for(mybe->hostgroup_id) == 1 &&
				thread->waiter_lists.empty(mybe->hostgroup_id);
			thread->enter_waiter(this, mybe->hostgroup_id);
			if (first && !previous_status.empty() &&
			    (previous_status.top() == PROCESSING_QUERY || previous_status.top() == PROCESSING_STMT_EXECUTE))
				pipeline_shadow_begin();
#endif // PROXYSQL31
		}
		if (qpo->max_lag_ms >= 0) {
			if (qpo->max_lag_ms <= 360000) { // this is a relative time , we convert it to absolute
				if (mc == NULL) {
					if (CurrentQuery.waiting_since == 0) {
						CurrentQuery.waiting_since = thread->curtime;
						thread->status_variables.stvar[st_var_queries_with_max_lag_ms__delayed]++;
					}
				}
				if (now_us == 0) {
					now_us = realtime_time();
				}
				long long now_ms = now_us/1000;
				qpo->max_lag_ms = now_ms - qpo->max_lag_ms;
			}
		}
		if (mc) {
			if (CurrentQuery.waiting_since) {
				unsigned long long waited = thread->curtime - CurrentQuery.waiting_since;
				thread->status_variables.stvar[st_var_queries_with_max_lag_ms__total_wait_time_us] += waited;
				CurrentQuery.waiting_since = 0;
			}
		}
	proxy_debug(PROXY_DEBUG_MYSQL_CONNECTION, 5, "Sess=%p -- server_myds=%p -- MySQL_Connection %p\n", this, mybe->server_myds,  mybe->server_myds->myconn);
	if (mybe->server_myds->myconn==NULL) {
		// we couldn't get a connection for whatever reason, ex: no backends, or too busy
		if (thread->mypolls.poll_timeout==0) { // tune poll timeout
				thread->mypolls.poll_timeout = mysql_thread___poll_timeout_on_failure * 1000;
				proxy_debug(PROXY_DEBUG_MYSQL_CONNECTION, 7, "Session=%p , DS=%p , poll_timeout=%u\n", mybe->server_myds->sess, mybe->server_myds, thread->mypolls.poll_timeout);
		} else {
			if (thread->mypolls.poll_timeout > (unsigned int)mysql_thread___poll_timeout_on_failure * 1000) {
				thread->mypolls.poll_timeout = mysql_thread___poll_timeout_on_failure * 1000;
				proxy_debug(PROXY_DEBUG_MYSQL_CONNECTION, 7, "Session=%p , DS=%p , poll_timeout=%u\n", mybe->server_myds->sess, mybe->server_myds, thread->mypolls.poll_timeout);
			}
		}
		return;
	}
	if (mybe->server_myds->myconn->fd==-1) {
		// we didn't get a valid connection, we need to create one
		proxy_debug(PROXY_DEBUG_MYSQL_CONNECTION, 5, "Sess=%p -- MySQL Connection has no FD\n", this);
		MySQL_Connection *myconn=mybe->server_myds->myconn;
		myconn->userinfo->set(client_myds->myconn->userinfo);
#ifdef PROXYSQL40
		myconn->set_backend_auth_type(backend_auth_policy.type);

		if (backend_auth_policy.type == MySQLBackendAuthType::AWS_IAM) {
			MySrvC *server = myconn->parent;
			aws_iam_state_used = true;
			aws_iam_connection = myconn;
			std::unique_ptr<MySQLServers_SslParams> ssl_params(
				MyHGM->get_Server_SSL_Params(
					server->address, server->port, myconn->userinfo->username));
			AwsIamConnectionConfigInput input;
			input.database_user = backend_auth_policy.database_user;
			input.configured_endpoint = server->address != nullptr ? server->address : "";
			input.port = server->port;
			// This thread's copy: a concurrent reload replaces the hostgroup's own.
			const HostgroupStrings* hg_strings = server->myhgc != nullptr
				? thread->hostgroup_strings_for(server->myhgc->hid) : nullptr;
			input.region = hg_strings != nullptr ? hg_strings->aws_iam_region : "";
			input.use_ssl = server->use_ssl != 0;
			input.ssl_ca = ssl_params != nullptr
				? ssl_params->ssl_ca
				: (mysql_thread___ssl_p2s_ca != nullptr ? mysql_thread___ssl_p2s_ca : "");
			input.ssl_capath = ssl_params != nullptr
				? ssl_params->ssl_capath
				: (mysql_thread___ssl_p2s_capath != nullptr ? mysql_thread___ssl_p2s_capath : "");
			AwsIamTokenSourceLease lease = acquire_global_aws_iam_token_source();
			input.support_compiled = lease && lease->support_compiled();

			AwsIamConnectionConfigResult config =
				validate_mysql_aws_iam_connection(input);
			aws_iam_token_key = config.key;
			if (config.status != AwsIamConnectionConfigStatus::OK || !lease) {
				if (aws_iam_token_key.database_user.empty()) {
					aws_iam_token_key = {
						input.configured_endpoint, input.port, input.region,
						input.database_user };
				}
				fail_aws_iam_backend(
					!lease
						? "token_source_unavailable" : config.failure_code.c_str());
				return;
			}

			aws_iam_deadline_us = thread->curtime + 5000000ULL;
			aws_iam_waiter_id = thread->register_aws_iam_waiter(this);
			if (aws_iam_waiter_id == 0) {
				fail_aws_iam_backend("worker_inbox_unavailable");
				return;
			}

			aws_iam_token_source_lease = std::move(lease);
			// The core invariant is that a connection attached to the backend
			// stream has a socket. This one has none until the token arrives, so
			// keep the reservation (it still counts against max_connections) in
			// the session and leave the backend stream empty while waiting.
			mybe->server_myds->detach_connection();
			previous_status.push(CONNECTING_SERVER);
			set_status(WAITING_AWS_IAM_TOKEN);
			aws_iam_token_source_lease->record_waiting_session(true);
			aws_iam_waiting_session_counted = true;
			unsigned long long wake_deadline = aws_iam_deadline_us;
			if (mybe->server_myds->max_connect_time != 0 &&
				mybe->server_myds->max_connect_time < wake_deadline) {
				wake_deadline = mybe->server_myds->max_connect_time;
			}
			pause_until = wake_deadline;
			aws_iam_request_handle = aws_iam_token_source_lease->request(
				aws_iam_token_key, aws_iam_waiter_id,
				thread->aws_iam_completion_sink());
			return;
		}
#endif // PROXYSQL40

		myconn->handler(0);
		mybe->server_myds->fd=myconn->fd;
		mybe->server_myds->DSS=STATE_MARIADB_CONNECTING;
		status=CONNECTING_SERVER;
		mybe->server_myds->myconn->reusable=true;
	} else {
		proxy_debug(PROXY_DEBUG_MYSQL_CONNECTION, 5, "Sess=%p -- MySQL Connection found = %p\n", this, mybe->server_myds->myconn);
		mybe->server_myds->assign_fd_from_mysql_conn();
		mybe->server_myds->myds_type=MYDS_BACKEND;
		mybe->server_myds->DSS=STATE_READY;

		if (session_fast_forward) {
			status=FAST_FORWARD;
			mybe->server_myds->myconn->reusable=false; // the connection cannot be usable anymore
		}
	}
}

void MySQL_Session::MySQL_Stmt_Result_to_MySQL_wire(MYSQL_STMT *stmt, MySQL_Connection *myconn) {
	MySQL_ResultSet *MyRS = NULL;
	if (myconn) {
		if (myconn->MyRS) {
			MyRS = myconn->MyRS;
		}
	}
/*
	MYSQL_RES *stmt_result=myconn->query.stmt_result;
	if (stmt_result) {
		MySQL_ResultSet *MyRS=new MySQL_ResultSet();
		MyRS->init(&client_myds->myprot, stmt_result, stmt->mysql, stmt);
		MyRS->get_resultset(client_myds->PSarrayOUT);
		CurrentQuery.rows_sent = MyRS->num_rows;
		//removed  bool resultset_completed=MyRS->get_resultset(client_myds->PSarrayOUT);
		delete MyRS;
*/
	if (MyRS) {
		assert(MyRS->result);
		MyRS->init_with_stmt(myconn);
#ifdef PROXYSQL31
		if (unlikely(pipeline_shadow.stage == decltype(pipeline_shadow)::Running)
		    && !pipeline_recipient // The capture companion completes this observation.
		) pipeline_shadow_result(myconn, 0);
#endif
#ifdef PROXYSQL31
		bool transfer_started = MyRS->transfer_started;
		unsigned int result_start = client_myds->PSarrayOUT->len;
#endif
		bool resultset_completed=MyRS->get_resultset(client_myds->PSarrayOUT);
		CurrentQuery.rows_sent = MyRS->num_rows;
		assert(resultset_completed); // the resultset should always be completed if MySQL_Result_to_MySQL_wire is called
#ifdef PROXYSQL31
		// Error handling can clear CurrentQuery.mysql_stmt while retaining MyRS.
		if (CurrentQuery.stmt_cache_valid && stmt && !transfer_started && resultset_completed
			&& MyRS->resultset_size <= UINT32_MAX && qpo && qpo->cache_ttl > 0
			&& mysql_stmt_errno(stmt) == 0 && mysql_errno(stmt->mysql) == 0
			&& !(stmt->mysql->server_status & (SERVER_MORE_RESULTS_EXIST | SERVER_STATUS_IN_TRANS))
			&& (mysql_warning_count(stmt->mysql) == 0 || mysql_thread___query_cache_handle_warnings == 1)
			&& (MyRS->num_rows || qpo->cache_empty_result == 1
				|| (qpo->cache_empty_result == -1 && thread->variables.query_cache_stores_empty_result))) {
			// Cache the existing binary wire result; never convert rows to text.
			// Earlier queued responses must not become part of this entry.
			client_myds->resultset->copy_add(client_myds->PSarrayOUT, result_start, client_myds->PSarrayOUT->len - result_start);
			client_myds->resultset_length = MyRS->resultset_size;
			unsigned char *result = client_myds->resultset2buffer(false);
			while (client_myds->resultset->len) client_myds->resultset->remove_index(client_myds->resultset->len-1, NULL);
			if (result) GloMyQC->set(client_myds->myconn->userinfo->hash,
				(const unsigned char *)CurrentQuery.stmt_cache_key, sizeof(CurrentQuery.stmt_cache_key),
				result, client_myds->resultset_length, thread->curtime/1000, thread->curtime/1000,
				thread->curtime/1000 + qpo->cache_ttl,
				client_myds->myconn->options.client_flag & CLIENT_DEPRECATE_EOF, MyRS->num_rows);
			client_myds->resultset_length = 0;
		}
#endif // PROXYSQL31
	} else {
		MYSQL *mysql=stmt->mysql;
		// no result set
		int myerrno=mysql_stmt_errno(stmt);
		if (myerrno==0) {
			unsigned int num_rows = mysql_affected_rows(stmt->mysql);
			unsigned int nTrx=NumActiveTransactions();
			uint16_t setStatus = (nTrx ? SERVER_STATUS_IN_TRANS : 0 );
			if (autocommit) setStatus |= SERVER_STATUS_AUTOCOMMIT;
			if (mysql->server_status & SERVER_MORE_RESULTS_EXIST)
				setStatus |= SERVER_MORE_RESULTS_EXIST;
			setStatus |= ( mysql->server_status & ~SERVER_STATUS_AUTOCOMMIT ); // get flags from server_status but ignore autocommit
			setStatus = setStatus & ~SERVER_STATUS_CURSOR_EXISTS; // Do not send cursor #1128
			client_myds->myprot.generate_pkt_OK(true,NULL,NULL,client_myds->pkt_sid+1,num_rows,mysql->insert_id, setStatus , myconn ? myconn->warning_count : 0,mysql->info);
			client_myds->pkt_sid++;
		} else {
			// error
			char sqlstate[10];
			snprintf(sqlstate, sizeof(sqlstate), "%s", mysql_sqlstate(mysql));
			client_myds->myprot.generate_pkt_ERR(true,NULL,NULL,client_myds->pkt_sid+1,mysql_errno(mysql),sqlstate,mysql_error(mysql));
			client_myds->pkt_sid++;
		}
	}
}

void MySQL_Session::MySQL_Result_to_MySQL_wire(MYSQL *mysql, MySQL_ResultSet *MyRS, unsigned int warning_count, MySQL_Data_Stream *_myds) {
        if (mysql == NULL) {
                // error
                client_myds->myprot.generate_pkt_ERR(true,NULL,NULL,client_myds->pkt_sid+1, 2013, (char *)"HY000" ,(char *)"Lost connection to MySQL server during query");
                return;
        }
	if (MyRS) {
		assert(MyRS->myprot || mirror);
		bool transfer_started=MyRS->transfer_started;
		unsigned int result_start = client_myds->PSarrayOUT->len;
		bool resultset_completed=MyRS->get_resultset(client_myds->PSarrayOUT);
		CurrentQuery.rows_sent = MyRS->num_rows;
		bool com_field_list=client_myds->com_field_list;
		assert(resultset_completed); // the resultset should always be completed if MySQL_Result_to_MySQL_wire is called
		if (transfer_started==false) { // we have all the resultset when MySQL_Result_to_MySQL_wire was called
			// A cache entry holds exactly one result. Responses with several results
			// (multi-statement or CALL) are never cached, see #6229.
			if (qpo && qpo->cache_ttl>0 && com_field_list==false
				&& CurrentQuery.multi_result==false && !(mysql->server_status & SERVER_MORE_RESULTS_EXIST)) { // the resultset should be cached
				if (mysql_errno(mysql)==0 &&
					(mysql_warning_count(mysql)==0 ||
					 mysql_thread___query_cache_handle_warnings==1)) { // no errors
					/**
					 * @brief Check if the query result should be cached based on cache_empty_result setting
					 *
					 * The cache_empty_result field in query rule has three possible values:
					 * - 1: Always cache the result, regardless of whether it's empty or not
					 * - 0: Cache only non-empty results (num_rows > 0). Empty resultsets are not cached.
					 * - -1: Use global setting (thread->variables.query_cache_stores_empty_result)
					 *       OR cache if result is non-empty (num_rows > 0)
					 *
					 * Previously, when cache_empty_result was set to 0, nothing was cached at all.
					 * This fix adds support for caching non-empty results when cache_empty_result=0.
					 *
					 * @see Issue #5248: Setting cache_empty_result to "0" on individual mysql_query_rules doesn't work
					 */
					if (
						(qpo->cache_empty_result==1)
						|| (qpo->cache_empty_result == 0 && MyRS->num_rows)
						|| (
							(qpo->cache_empty_result == -1)
							&&
							(thread->variables.query_cache_stores_empty_result || MyRS->num_rows)
						)
					) {
						// Earlier queued responses must not become part of this entry:
						// the buffer is sized for this result only.
						client_myds->resultset->copy_add(client_myds->PSarrayOUT, result_start, client_myds->PSarrayOUT->len - result_start);
						client_myds->resultset_length=MyRS->resultset_size;
						unsigned char *aa=client_myds->resultset2buffer(false);
						while (client_myds->resultset->len) client_myds->resultset->remove_index(client_myds->resultset->len-1,NULL);
						bool deprecate_eof_active = client_myds->myconn->options.client_flag & CLIENT_DEPRECATE_EOF;
						if (aa) GloMyQC->set(
							client_myds->myconn->userinfo->hash ,
							CurrentQuery.QueryPointer,
							CurrentQuery.QueryLength,
							aa , // Query Cache now have the ownership, no need to free it
							client_myds->resultset_length ,
							thread->curtime/1000 ,
							thread->curtime/1000 ,
							thread->curtime/1000 + qpo->cache_ttl,
							deprecate_eof_active
						);
						//l_free(client_myds->resultset_length,aa);
						client_myds->resultset_length=0;
					}
				}
			}
		}
	} else { // no result set
		int myerrno=mysql_errno(mysql);
		if (myerrno==0) {
			unsigned int num_rows = mysql_affected_rows(mysql);
			uint16_t setStatus = (active_transactions ? SERVER_STATUS_IN_TRANS : 0);
			if (autocommit) setStatus |= SERVER_STATUS_AUTOCOMMIT;
			if (mysql->server_status & SERVER_MORE_RESULTS_EXIST)
				setStatus |= SERVER_MORE_RESULTS_EXIST;
			setStatus |= ( mysql->server_status & ~SERVER_STATUS_AUTOCOMMIT ); // get flags from server_status but ignore autocommit
			setStatus = setStatus & ~SERVER_STATUS_CURSOR_EXISTS; // Do not send cursor #1128
			client_myds->myprot.generate_pkt_OK(true,NULL,NULL,client_myds->pkt_sid+1,num_rows,mysql->insert_id, setStatus, warning_count, mysql->info);
			//client_myds->pkt_sid++;
		} else {
			// error
			char sqlstate[10];
			snprintf(sqlstate, sizeof(sqlstate), "%s", mysql_sqlstate(mysql));
			if (_myds && _myds->killed_at) { // see case #750
				if (_myds->kill_type == 0) {
					client_myds->myprot.generate_pkt_ERR(true,NULL,NULL,client_myds->pkt_sid+1,1907,sqlstate,(char *)"Query execution was interrupted, query_timeout exceeded");
				} else {
					client_myds->myprot.generate_pkt_ERR(true,NULL,NULL,client_myds->pkt_sid+1,1317,sqlstate,(char *)"Query execution was interrupted");
				}
			} else {
				client_myds->myprot.generate_pkt_ERR(true,NULL,NULL,client_myds->pkt_sid+1,mysql_errno(mysql),sqlstate,mysql_error(mysql));
			}
			//client_myds->pkt_sid++;
		}
	}
}

void MySQL_Session::SQLite3_to_MySQL(SQLite3_result *result, char *error, int affected_rows, MySQL_Protocol *myprot, bool in_transaction, bool deprecate_eof_active) {
	assert(myprot);
	MySQL_Data_Stream *myds=myprot->get_myds();
	myds->DSS=STATE_QUERY_SENT_DS;
	int sid=1;
	if (result) {
		myprot->generate_pkt_column_count(true,NULL,NULL,sid,result->columns); sid++;
		for (int i=0; i<result->columns; i++) {
			myprot->generate_pkt_field(true,NULL,NULL,sid,(char *)"",(char *)"",(char *)"",result->column_definition[i]->name,(char *)"",33,15,MYSQL_TYPE_VAR_STRING,1,0x1f,false,0,NULL);
			sid++;
		}
		myds->DSS=STATE_COLUMN_DEFINITION;
		unsigned int nTrx = 0;
		uint16_t setStatus = 0;
		if (autocommit) setStatus |= SERVER_STATUS_AUTOCOMMIT;
		if (in_transaction == false) {
			nTrx=NumActiveTransactions();
			setStatus |= (nTrx ? SERVER_STATUS_IN_TRANS : 0 );
		} else {
			// this is for SQLite3 Server
			if (session_type == PROXYSQL_SESSION_SQLITE || session_type == PROXYSQL_SESSION_DUCKDB) {
				//if (autocommit) setStatus |= SERVER_STATUS_AUTOCOMMIT;
			} else {
				// for sessions that are not SQLITE . Admin and Clickhouse .
				// default
				setStatus |= SERVER_STATUS_AUTOCOMMIT;
			}
			setStatus |= SERVER_STATUS_IN_TRANS;
		}
		if (!deprecate_eof_active) {
			myprot->generate_pkt_EOF(true,NULL,NULL,sid,0, setStatus ); sid++;
		}

		char **p=(char **)malloc(sizeof(char*)*result->columns);
		unsigned long *l=(unsigned long *)malloc(sizeof(unsigned long *)*result->columns);

		MySQL_ResultSet MyRS {};
		MyRS.buffer_init(myprot);

		for (int r=0; r<result->rows_count; r++) {
		for (int i=0; i<result->columns; i++) {
			l[i]=result->rows[r]->sizes[i];
			p[i]=result->rows[r]->fields[i];
		}
			sid = myprot->generate_pkt_row3(&MyRS, NULL, sid, result->columns, l, p, 0); sid++;
		}

		MyRS.buffer_to_PSarrayOut();
		MyRS.get_resultset(myds->PSarrayOUT);

		myds->DSS=STATE_ROW;

		if (deprecate_eof_active) {
			myprot->generate_pkt_OK(true, NULL, NULL, sid, 0, 0, setStatus, 0, NULL, true); sid++;
		} else {
			myprot->generate_pkt_EOF(true,NULL,NULL, sid, 0, setStatus ); sid++;
		}

		myds->DSS=STATE_SLEEP;
		free(l);
		free(p);

	} else { // no result set
		if (error) {
			// there was an error
			if (strcmp(error,(char *)"database is locked")==0) {
				myprot->generate_pkt_ERR(true,NULL,NULL,sid,1205,(char *)"HY000",error);
			} else {
				myprot->generate_pkt_ERR(true,NULL,NULL,sid,1045,(char *)"28000",error);
			}
		} else {
			// no error, DML succeeded
			unsigned int nTrx = 0;
			uint16_t setStatus = 0;
			if (in_transaction == false) {
				nTrx=NumActiveTransactions();
				setStatus = (nTrx ? SERVER_STATUS_IN_TRANS : 0 );
				if (autocommit) setStatus |= SERVER_STATUS_AUTOCOMMIT;
			} else {
				// this is for SQLite3 Server
				if (session_type == PROXYSQL_SESSION_SQLITE || session_type == PROXYSQL_SESSION_DUCKDB) {
					//if (autocommit) setStatus |= SERVER_STATUS_AUTOCOMMIT;
				} else {
					// for sessions that are not SQLITE . Admin and Clickhouse .
					// default
					setStatus |= SERVER_STATUS_AUTOCOMMIT;
				}
				setStatus |= SERVER_STATUS_IN_TRANS;
			}
			myprot->generate_pkt_OK(true,NULL,NULL,sid,affected_rows,0,setStatus,0,NULL);
		}
		myds->DSS=STATE_SLEEP;
	}
}

unsigned long long MySQL_Session::IdleTime() {
	unsigned long long ret = 0;
	if (client_myds==0) return 0;
	if (status!=WAITING_CLIENT_DATA && status!=CONNECTING_CLIENT) return 0;
	int idx=client_myds->poll_fds_idx;

#if PROXYSQL_WORKER_EPOLL
	if (frontend_watch.idle_index >= 0) return thread->curtime > idle_since ? thread->curtime - idle_since : 0;
#endif
	// An off-poll frontend has no poll-based idle timestamp.
	if (idx < 0 || static_cast<unsigned int>(idx) >= thread->mypolls.len ||
		thread->mypolls.myds[idx] != client_myds) return 0;
	unsigned long long last_sent=thread->mypolls.last_sent[idx];
	unsigned long long last_recv=thread->mypolls.last_recv[idx];
	unsigned long long last_time=(last_sent > last_recv ? last_sent : last_recv);
	if (thread->curtime > last_time) {
		ret = thread->curtime - last_time;
	}
	return ret;
}


// this is called either from RequestEnd(), or at the end of executing
// prepared statements
void MySQL_Session::LogQuery(MySQL_Data_Stream *myds, const unsigned int myerrno, const char * errmsg) {
	// we need to access statistics before calling CurrentQuery.end()
	// so we track the time here
	CurrentQuery.set_end_time(thread->curtime);
	CurrentQuery.logged = true;

	if (qpo) {
		if (qpo->log==1) {
			GloMyLogger->log_request(this, myds, myerrno, errmsg);	// we send for logging only if logging is enabled for this query
		} else {
			if (qpo->log==-1) {
				if (mysql_thread___eventslog_default_log==1) {
					GloMyLogger->log_request(this, myds, myerrno, errmsg);	// we send for logging only if enabled by default
				}
			}
		}
	}
}

void MySQL_Session::RequestEnd(MySQL_Data_Stream *myds,const unsigned int myerrno, const char * errmsg) {
#ifndef PROXYSQL31
	pending_user_variable_set.reset();
#endif

#ifdef PROXYSQL31
	// A timeout or cancellation can dispatch a buffered command before
	// control returns to the scheduler. Retire this request's turn first.
	if (waiter_node.session) thread->leave_waiter(this);
	hostgroup_pool_wait.finish(thread ? thread->curtime : monotonic_time());
	query_attrs.clear(); // query attributes belong to the command that just ended (#6762)
	query_attrs_fresh_conn_tried = false;
#endif
	// check if multiplexing needs to be disabled
	char *qdt = NULL;

	if (status != PROCESSING_STMT_EXECUTE) {
		qdt = CurrentQuery.get_digest_text();
	} else {
		qdt = CurrentQuery.stmt_info->digest_text;
	}

	// A tracked mixed SET only sent the implicit autocommit operation. Its
	// original digest must not update backend flags or overwrite frontend SQL
	// mode with the backend's still-deferred value.
	if (qdt && myds && myds->myconn && !committing_tracked_set) {
		// Preparing this read does not evaluate @@IDENTITY. Treating the digest
		// as an executed variable read would pin a backend just for preparing it.
		const bool preparing_insert_id = status == PROCESSING_STMT_PREPARE &&
			is_exact_last_insert_id_read(reinterpret_cast<const char*>(CurrentQuery.QueryPointer), CurrentQuery.QueryLength);
#ifdef PROXYSQL31
		if (status == PROCESSING_STMT_EXECUTE) {
			myds->myconn->ProcessQueryAndSetStatusFlags(qdt, current_query_user_variable_safe || preparing_insert_id,
				CurrentQuery.stmt_info->digest_facts);
		} else
#endif
		{
			myds->myconn->ProcessQueryAndSetStatusFlags(qdt, current_query_user_variable_safe || preparing_insert_id);
		}
	}
#ifdef PROXYSQL31
	if (unlikely(pipeline_shadow.stage != decltype(pipeline_shadow)::Inactive)) {
		if (pipeline_shadow.stage == decltype(pipeline_shadow)::Finished) {
			auto* conn = myds ? myds->myconn : nullptr;
			const bool pinned = conn && (conn->MultiplexDisabled() || conn->IsActiveTransaction());
			const bool reusable = conn && conn->healthy && conn->reusable && conn->IsAutoCommit();
			auto* counts = thread->status_variables.stvar;
			pipeline_shadow.finish(thread->pipeline_history, pinned, reusable, monotonic_time(),
				counts + st_var_pipeline_evaluated);
		}
		pipeline_shadow = {};
	}
#endif
	current_query_user_variable_safe = false;
	current_query_user_variable_unsafe_fallback = false;
	current_query_user_variable_context_change = false;
	committing_tracked_set = false;
	pending_tracked_set.reset();

	// The successful COM_STMT_PREPARE and COM_STMT_EXECUTE paths already called
	// LogQuery(). Every other path, errors included, needs it here: it also sets
	// the end time that CurrentQuery.end() uses for the digest and slow query stats.
	if (session_fast_forward == SESSION_FORWARD_TYPE_NONE && CurrentQuery.logged == false) {
		LogQuery(myds, myerrno, errmsg);
	}

	GloMyQPro->delete_QP_out(qpo);
	// if there is an associated myds, clean its status
	if (myds) {
		// if there is a mysql connection, clean its status
		if (myds->myconn) {
			// 'async_free_result()' also computes the transaction status, before freeing
			// anything that could clear the connection error
			myds->myconn->async_free_result();
		}
		myds->free_mysql_real_query();
	}

	// NOTE: Unexpected-Ping-Handling: Section 2-2
	///////////////////////////////////////////////////////////////////////////////////////////////
	// Implements part-2 of the temporary workaround for the handling of unexpected 'COM_PING' packets
	// received during query processing, while a resultset is yet being streamed to the client. We send a
	// number of OK packets matching the 'queued' pings. This should ALWAYS be done before the session status
	// goes back to 'WAITING_CLIENT_DATA', otherwise the flow between client-server could be compromised. By
	// always sending the OK packets before this transisiton we ensure that the client doesn't hang waiting
	// for response.
	//
	// @note This is a "temporary" solution that should be removed if packet queueing is implemented, since
	// it will make the 'unexp_com_pings' field obsolete.
	///////////////////////////////////////////////////////////////////////////////////////////////
	// Fix #5355: Add null pointer check for client_myds to prevent use-after-free crash
	// when session is deleted while RequestEnd() is still executing (e.g., during COM_CHANGE_USER timeout)
	if (client_myds && client_myds->unexp_com_pings) {
		client_myds->setDSS_STATE_QUERY_SENT_NET();

		if (client_myds->unexp_com_pings) {
			const string cli_addr { get_client_addr(this->client_myds->client_addr) };

			while (client_myds->unexp_com_pings) {
				proxy_warning(
					"Sending OK packet for unexpected COM_PING packet   client_addr=\"%s\"\n",
					cli_addr.c_str()
				);

				client_myds->pkt_sid += 1;
				uint16_t st = NumActiveTransactions() ? SERVER_STATUS_IN_TRANS : 0;
				if (autocommit) { st |= SERVER_STATUS_AUTOCOMMIT; }

				client_myds->myprot.generate_pkt_OK(
					true, NULL, NULL, client_myds->pkt_sid, 0, 0, st, 0, NULL
				);
				client_myds->unexp_com_pings--;
			}
		}

		client_myds->DSS = STATE_SLEEP;
	}
	///////////////////////////////////////////////////////////////////////////

	if (session_fast_forward == SESSION_FORWARD_TYPE_NONE) {
		// reset status of the session
		status=WAITING_CLIENT_DATA;
		if (client_myds) {
			// reset status of client data stream
			client_myds->DSS=STATE_SLEEP;
			// finalize the query
			CurrentQuery.end();
		}
	}
	//started_sending_data_to_client=false;
	previous_hostgroup = current_hostgroup;
}


// this function tries to report all the memory statistics related to the sessions
void MySQL_Session::Memory_Stats() {
	if (thread==NULL)
		return;
	unsigned int i;
	unsigned long long backend=0;
	unsigned long long frontend=0;
	unsigned long long internal=0;
	internal+=sizeof(MySQL_Session);
	if (qpo)
		internal+=sizeof(MySQL_Query_Processor_Output);
	if (client_myds) {
		internal+=sizeof(MySQL_Data_Stream);
#ifdef PROXYSQL31
		// Rings are fixed at creation: 32 KiB input, 1 KiB output unless the
		// connection is compressed and grew it to 32 KiB. A packet removed from
		// PSarrayOUT is owned by queueOUT.pkt, whether it is being borrowed as
		// the send span or copied into the ring; PSarrayOUT->total_size() below
		// no longer counts it, so account for any packet still owned here.
		if (client_myds->queueIN.storage)
			frontend+=client_myds->queueIN.capacity;
		if (client_myds->queueOUT.storage)
			frontend+=client_myds->queueOUT.capacity;
		if (client_myds->queueOUT.pkt.ptr)
			frontend+=client_myds->queueOUT.pkt.size;
#else
		if (client_myds->queueIN.buffer)
			frontend+=QUEUE_T_DEFAULT_SIZE;
		if (client_myds->queueOUT.buffer)
			frontend+=QUEUE_T_DEFAULT_SIZE;
#endif
		if (client_myds->myconn) {
			internal+=sizeof(MySQL_Connection);
		}
		if (client_myds->PSarrayIN) {
			internal += client_myds->PSarrayIN->total_size();
		}
		if (client_myds->PSarrayIN) {
			if (session_fast_forward) {
				internal += client_myds->PSarrayOUT->total_size();
			} else {
				internal += client_myds->PSarrayOUT->total_size(RESULTSET_BUFLEN);
				internal += client_myds->resultset->total_size(RESULTSET_BUFLEN);
			}
		}
	}
	for (i=0; i < mybes->len; i++) {
		MySQL_Backend *_mybe=(MySQL_Backend *)mybes->index(i);
			internal+=sizeof(MySQL_Backend);
		if (_mybe->server_myds) {
			internal+=sizeof(MySQL_Data_Stream);
#ifdef PROXYSQL31
			// Same accounting as the client stream above: fixed rings plus any
			// output packet that PSarrayOUT no longer references.
			if (_mybe->server_myds->queueIN.storage)
				backend+=_mybe->server_myds->queueIN.capacity;
			if (_mybe->server_myds->queueOUT.storage)
				backend+=_mybe->server_myds->queueOUT.capacity;
			if (_mybe->server_myds->queueOUT.pkt.ptr)
				backend+=_mybe->server_myds->queueOUT.pkt.size;
#else
			if (_mybe->server_myds->queueIN.buffer)
				backend+=QUEUE_T_DEFAULT_SIZE;
			if (_mybe->server_myds->queueOUT.buffer)
				backend+=QUEUE_T_DEFAULT_SIZE;
#endif
			if (_mybe->server_myds->myconn) {
				MySQL_Connection *myconn=_mybe->server_myds->myconn;
				internal+=sizeof(MySQL_Connection);
				if (myconn->mysql) {
					backend+=sizeof(MYSQL);
					backend+=myconn->mysql->net.max_packet;
					backend+=(4096*15); // ASYNC_CONTEXT_DEFAULT_STACK_SIZE
				}
				if (myconn->MyRS) {
					backend+=myconn->MyRS->current_size();
				}
			}
		}
  }
	thread->status_variables.stvar[st_var_mysql_backend_buffers_bytes] += backend;
	thread->status_variables.stvar[st_var_mysql_frontend_buffers_bytes]+= frontend;
	thread->status_variables.stvar[st_var_mysql_session_internal_bytes] += internal;
}


void MySQL_Session::create_new_session_and_reset_connection(MySQL_Data_Stream *_myds) {
	MySQL_Data_Stream *new_myds = NULL;
	MySQL_Connection * mc = _myds->myconn;
#ifdef PROXYSQL40
	if (mc->backend_auth_type() == MySQLBackendAuthType::AWS_IAM) {
		_myds->destroy_MySQL_Connection_From_Pool(false);
		return;
	}
#endif // PROXYSQL40
	// we remove the connection from the original data stream
	_myds->detach_connection();
	_myds->unplug_backend();

	// we create a brand new session, a new data stream, and attach the connection to it
	MySQL_Session * new_sess = new MySQL_Session();
	new_sess->mybe = new_sess->find_or_create_backend(mc->parent->myhgc->hid);

	new_myds = new_sess->mybe->server_myds;
	new_myds->attach_connection(mc);
	new_myds->assign_fd_from_mysql_conn();
	new_myds->myds_type = MYDS_BACKEND;
	new_sess->to_process = 1;
	new_myds->wait_until = thread->curtime + mysql_thread___connect_timeout_server*1000;   // max_timeout
	mc->last_time_used = thread->curtime;
	new_myds->myprot.init(&new_myds, new_myds->myconn->userinfo, NULL);
	new_sess->status = RESETTING_CONNECTION;
	mc->async_state_machine = ASYNC_IDLE; // may not be true, but is used to correctly perform error handling
	mc->auto_increment_delay_token = 0;
	new_myds->DSS = STATE_MARIADB_QUERY;
	thread->register_session_connection_handler(new_sess,true);
	if (new_myds->mypolls==NULL) {
		thread->mypolls.add(POLLIN|POLLOUT, new_myds->fd, new_myds, thread->curtime);
	}
	int rc = new_sess->handler();
	if (rc==-1) {
		unsigned int sess_idx = thread->mysql_sessions->len-1;
		thread->unregister_session(sess_idx);
		delete new_sess;
	}
}

bool MySQL_Session::handle_command_query_kill(PtrSize_t *pkt) {
	unsigned char command_type=*((unsigned char *)pkt->ptr+sizeof(mysql_hdr));
	if (CurrentQuery.QueryParserArgs.digest_text) {
		if (command_type == _MYSQL_COM_QUERY) {
			if (client_myds && client_myds->myconn) {
				MySQL_Connection *mc = client_myds->myconn;
				if (mc->userinfo && mc->userinfo->username) {
					if (CurrentQuery.MyComQueryCmd == MYSQL_COM_QUERY_KILL) {
						char* qu = mysql_query_strip_comments((char *)pkt->ptr+1+sizeof(mysql_hdr), pkt->size-1-sizeof(mysql_hdr),
							mysql_thread___query_digests_lowercase);
						if (!qu) {
							proxy_error("Failed to normalize KILL query for digest matching (out of memory)\n");
							return false;
						}
						string nq=string(qu,strlen(qu));
						int id=0;
						string tk;
						RE2::FullMatch(nq, re_kill_command, &tk, &id);
						proxy_debug(PROXY_DEBUG_MYSQL_QUERY_PROCESSOR, 2, "filtered query= \"%s\"\n", qu);
						free(qu);
						if (id) {
							int tki = -1;
							if (tk.c_str()) {
								if ((strlen(tk.c_str())==0) || (strcasecmp(tk.c_str(),"CONNECTION ")==0)) {
									tki = 0;
								} else {
									if (strcasecmp(tk.c_str(),"QUERY ")==0) {
										tki = 1;
									}
								}
							}
							if (tki >= 0) {
#ifdef PROXYSQL31
								if (reject_query_attributes_for_local_query(pkt)) return true;
#endif
								proxy_debug(PROXY_DEBUG_MYSQL_QUERY_PROCESSOR, 2, "Killing %s %d\n", (tki == 0 ? "CONNECTION" : "QUERY") , id);
								GloMTH->kill_connection_or_query( id, (tki == 0 ? false : true ),  mc->userinfo->username);
								client_myds->DSS=STATE_QUERY_SENT_NET;
								unsigned int nTrx=NumActiveTransactions();
								uint16_t setStatus = (nTrx ? SERVER_STATUS_IN_TRANS : 0 );
								if (autocommit) setStatus = SERVER_STATUS_AUTOCOMMIT;
								client_myds->myprot.generate_pkt_OK(true,NULL,NULL,1,0,0,setStatus,0,NULL);
								RequestEnd(NULL);
								l_free(pkt->size,pkt->ptr);
								return true;
							}
						}
					}
				}
			}
		}
	}
	return false;
}

void MySQL_Session::add_ldap_comment_to_pkt(PtrSize_t *_pkt) {
	if (GloMyLdapAuth==NULL)
		return;
	if (use_ldap_auth == false)
		return;
	if (client_myds==NULL || client_myds->myconn==NULL || client_myds->myconn->userinfo==NULL)
		return;
	if (client_myds->myconn->userinfo->fe_username==NULL)
		return;
	char *fe=client_myds->myconn->userinfo->fe_username;
	char *a = (char *)" /* %s=%s */";
	char *b = (char *)malloc(strlen(a)+strlen(fe)+strlen(mysql_thread___add_ldap_user_comment));
	snprintf(b,strlen(a)+strlen(fe)+strlen(mysql_thread___add_ldap_user_comment),a,mysql_thread___add_ldap_user_comment,fe);
	PtrSize_t _new_pkt;
	_new_pkt.ptr = malloc(strlen(b) + _pkt->size);
	memcpy(_new_pkt.ptr , _pkt->ptr, 5);
	unsigned char *_c=(unsigned char *)_new_pkt.ptr;
	_c+=5;
	void *idx = memchr((char *)_pkt->ptr+5, ' ', _pkt->size-5);
	if (idx) {
		size_t first_word_len = (char *)idx - (char *)_pkt->ptr - 5;
		if (((char *)_pkt->ptr+5)[0]=='/' && ((char *)_pkt->ptr+5)[1]=='*') {
			void* comment_endpos = memmem(static_cast<char*>(_pkt->ptr)+7, _pkt->size-7, "*/", strlen("*/"));

			if (comment_endpos == NULL || idx < comment_endpos) {
				b[1]=' ';
				b[2]=' ';
				b[strlen(b)-1] = ' ';
				b[strlen(b)-2] = ' ';
			}
		}
		memcpy(_c, (char *)_pkt->ptr+5, first_word_len);
		_c+= first_word_len;
		memcpy(_c,b,strlen(b));
		_c+= strlen(b);
		memcpy(_c, (char *)idx, _pkt->size - 5 - first_word_len);
	} else {
		memcpy(_c, (char *)_pkt->ptr+5, _pkt->size-5);
		_c+=_pkt->size-5;
		memcpy(_c,b,strlen(b));
	}
	l_free(_pkt->size,_pkt->ptr);
	_pkt->size = _pkt->size + strlen(b);
	_pkt->ptr = _new_pkt.ptr;
	free(b);
	CurrentQuery.QueryLength = _pkt->size - 5;
	CurrentQuery.QueryPointer = (unsigned char *)_pkt->ptr + 5;
}

void MySQL_Session::finishQuery(MySQL_Data_Stream *myds, MySQL_Connection *myconn, bool prepared_stmt_with_no_params) {
					myds->myconn->reduce_auto_increment_delay_token();
					if (locked_on_hostgroup >= 0) {
						if (qpo->multiplex == -1) {
							myds->myconn->set_status(true, STATUS_MYSQL_CONNECTION_NO_MULTIPLEX);
						}
					}

					const bool is_active_transaction = myds->myconn->IsActiveTransaction();
					const bool multiplex_disabled_by_status = myds->myconn->MultiplexDisabled(false);

					const bool multiplex_delayed = myds->myconn->auto_increment_delay_token > 0;
					const bool multiplex_delayed_with_timeout =
						!multiplex_disabled_by_status && multiplex_delayed && mysql_thread___auto_increment_delay_multiplex_timeout_ms > 0;

					const bool multiplex_disabled = !multiplex_disabled_by_status && (!multiplex_delayed || multiplex_delayed_with_timeout);
					const bool conn_is_reusable = myds->myconn->reusable == true && !is_active_transaction && multiplex_disabled;

					if (mysql_thread___multiplexing && conn_is_reusable) {
						if ((mysql_thread___connection_delay_multiplex_ms || multiplex_delayed_with_timeout) && mirror==false) {
							if (multiplex_delayed_with_timeout) {
								uint64_t delay_multiplex_us = mysql_thread___connection_delay_multiplex_ms * 1000;
								uint64_t auto_increment_delay_us = mysql_thread___auto_increment_delay_multiplex_timeout_ms * 1000;
								uint64_t delay_us = delay_multiplex_us > auto_increment_delay_us ? delay_multiplex_us : auto_increment_delay_us;

								myds->wait_until=thread->curtime + delay_us;
							} else {
								myds->wait_until=thread->curtime+mysql_thread___connection_delay_multiplex_ms*1000;
							}

							myconn->async_state_machine=ASYNC_IDLE;
							myconn->multiplex_delayed=true;
							myds->DSS=STATE_MARIADB_GENERIC;
						} else if (prepared_stmt_with_no_params==true) { // see issue #1432
							myconn->async_state_machine=ASYNC_IDLE;
							myds->DSS=STATE_MARIADB_GENERIC;
							myds->wait_until=0;
							myconn->multiplex_delayed=false;
						} else {
							myconn->multiplex_delayed=false;
							myds->wait_until=0;
							myds->DSS=STATE_NOT_INITIALIZED;
							if (mysql_thread___autocommit_false_not_reusable && myds->myconn->IsAutoCommit()==false) {
								if (mysql_thread___reset_connection_algorithm == 2 && myds->myconn->healthy) {
									create_new_session_and_reset_connection(myds);
								} else {
									myds->destroy_MySQL_Connection_From_Pool(true);
								}
							} else {
								myds->return_MySQL_Connection_To_Pool();
							}
						}
						if (transaction_persistent==true) {
							transaction_persistent_hostgroup=-1;
						}
					} else {
						myconn->multiplex_delayed=false;
						// RequestEnd() has already processed the backend response before
						// clearing its error and resetting the asynchronous state.
						myconn->async_state_machine=ASYNC_IDLE;
						myds->DSS=STATE_MARIADB_GENERIC;
						if (transaction_persistent==true) {
							if (transaction_persistent_hostgroup==-1) { // change only if not set already, do not allow to change it again
								if (myds->myconn->IsActiveTransaction()==true) { // only active transaction is important here. Ignore other criterias
									transaction_persistent_hostgroup=current_hostgroup;
								}
							} else {
								if (myds->myconn->IsActiveTransaction()==false) { // a transaction just completed
									transaction_persistent_hostgroup=-1;
								}
							}
						}
					}
}


bool MySQL_Session::known_query_for_locked_on_hostgroup(uint64_t digest) {
	bool ret = false;
	switch (digest) {
		case 1732998280766099668ULL: // "SET @OLD_CHARACTER_SET_CLIENT=@@CHARACTER_SET_CLIENT"
		case 3748394912237323598ULL: // "SET @OLD_CHARACTER_SET_RESULTS=@@CHARACTER_SET_RESULTS"
		case 14407184196285870219ULL: // "SET @OLD_COLLATION_CONNECTION=@@COLLATION_CONNECTION"
		case 16906282918371515167ULL: // "SET @OLD_TIME_ZONE=@@TIME_ZONE"
		case 15781568104089880179ULL: // "SET @OLD_UNIQUE_CHECKS=@@UNIQUE_CHECKS, UNIQUE_CHECKS=0"
		case 5915334213354374281ULL: // "SET @OLD_FOREIGN_KEY_CHECKS=@@FOREIGN_KEY_CHECKS, FOREIGN_KEY_CHECKS=0"
		case 7837089204483965579ULL: //  "SET @OLD_SQL_MODE=@@SQL_MODE, SQL_MODE='NO_AUTO_VALUE_ON_ZERO'"
		case 4312882378746554890ULL: // "SET @OLD_SQL_NOTES=@@SQL_NOTES, SQL_NOTES=0"
		case 4379922288366515816ULL: // "SET @rocksdb_get_is_supported = IF (@rocksdb_has_p_s_session_variables, 'SELECT COUNT(*) INTO @rocksdb_is_supported FROM performance_schema.session_variables WHERE VARIABLE_NAME...
		case 12687634401278615449ULL: // "SET @rocksdb_enable_bulk_load = IF (@rocksdb_is_supported, 'SET SESSION rocksdb_bulk_load = 1', 'SET @rocksdb_dummy_bulk_load = 0')"
		case 15991633859978935883ULL: // "SET @MYSQLDUMP_TEMP_LOG_BIN = @@SESSION.SQL_LOG_BIN"
		case 10636751085721966716ULL: // "SET @@GLOBAL.GTID_PURGED=?"
		case 15976043181199829579ULL: // "SET SQL_QUOTE_SHOW_CREATE=?"
		case 12094956190640701942ULL: // "SET SESSION information_schema_stats_expiry=0"
/*
		case ULL: //
		case ULL: //
		case ULL: //
		case ULL: //
		case ULL: //
*/
			ret = true;
			break;
		default:
			break;
	}
	return ret;
}



void MySQL_Session::unable_to_parse_set_statement(bool *lock_hostgroup) {
	// we couldn't parse the query
	string query_str = string((char *)CurrentQuery.QueryPointer,CurrentQuery.QueryLength);
	const char* digest_text = CurrentQuery.get_digest_text();
	string digest_str = digest_text ? string(digest_text) : string();
	string& nqn = (mysql_thread___parse_failure_logs_digest && digest_text ?
		digest_str : query_str);
	proxy_debug(PROXY_DEBUG_MYSQL_QUERY_PROCESSOR, 5, "Locking hostgroup for query %s\n", query_str.c_str());
	if (qpo->multiplex == -1) {
		// we have no rule about this SET statement. We set hostgroup locking
		if (locked_on_hostgroup < 0) {
			proxy_debug(PROXY_DEBUG_MYSQL_QUERY_PROCESSOR, 5, "SET query to cause setting lock_hostgroup: %s\n", nqn.c_str());
			if (known_query_for_locked_on_hostgroup(CurrentQuery.QueryParserArgs.digest)) {
				proxy_info("Setting lock_hostgroup for SET query: %s\n", nqn.c_str());
			} else {
				if (client_myds && client_myds->addr.addr) {
					proxy_warning("Unable to parse unknown SET query from client %s:%d. Setting lock_hostgroup. Please report a bug for future enhancements:%s\n", client_myds->addr.addr, client_myds->addr.port, nqn.c_str());
				} else {
					proxy_warning("Unable to parse unknown SET query. Setting lock_hostgroup. Please report a bug for future enhancements:%s\n", nqn.c_str());
				}
			}
			*lock_hostgroup = true;
		} else {
			proxy_debug(PROXY_DEBUG_MYSQL_QUERY_PROCESSOR, 5, "SET query to cause setting lock_hostgroup, but already set: %s\n", nqn.c_str());
			if (known_query_for_locked_on_hostgroup(CurrentQuery.QueryParserArgs.digest)) {
				//proxy_info("Setting lock_hostgroup for SET query: %s\n", nqn.c_str());
			} else {
				if (client_myds && client_myds->addr.addr) {
					proxy_warning("Unable to parse unknown SET query from client %s:%d. Setting lock_hostgroup. Please report a bug for future enhancements:%s\n", client_myds->addr.addr, client_myds->addr.port, nqn.c_str());
				} else {
					proxy_warning("Unable to parse unknown SET query. Setting lock_hostgroup. Please report a bug for future enhancements:%s\n", nqn.c_str());
				}
			}
		}
	} else {
		proxy_debug(PROXY_DEBUG_MYSQL_QUERY_PROCESSOR, 5,
					"Unable to parse SET query but NOT setting lock_hostgroup %s\n", query_str.c_str());
	}
}

/**
 * @brief Handler for MYSQL_COM_STMT_RESET command in WAITING_CLIENT_DATA state with STATE_SLEEP.
 *
 * This function handles the MYSQL_COM_STMT_RESET command when the session is in the WAITING_CLIENT_DATA state
 * and the data stream state is STATE_SLEEP. It resets the statement with the given statement global ID,
 * frees the memory allocated for the packet, generates an OK packet, and sets the session state back to WAITING_CLIENT_DATA.
 *
 * @param pkt Reference to the packet containing the command and associated data.
 */
void MySQL_Session::handler___status_WAITING_CLIENT_DATA___STATE_SLEEP___MYSQL_COM_STMT_RESET(PtrSize_t& pkt) {
	// Header (4) + command (1) + statement id (4). See GHSA-85h9-mr8r-6j4j.
	if (pkt.size < 9) {
		proxy_warning(
			"Received malformed COM_STMT_RESET packet of %lu bytes\n",
			static_cast<unsigned long>(pkt.size)
		);
		l_free(pkt.size, pkt.ptr);
		client_myds->setDSS_STATE_QUERY_SENT_NET();
		client_myds->myprot.generate_pkt_ERR(true, NULL, NULL, 1, 1210, (char *)"HY000", (char *)"Malformed COM_STMT_RESET");
		client_myds->DSS = STATE_SLEEP;
		status = WAITING_CLIENT_DATA;
		return;
	}
	uint32_t stmt_global_id=0;
	memcpy(&stmt_global_id,(char *)pkt.ptr+5,sizeof(uint32_t));
	SLDH->reset(stmt_global_id);
	l_free(pkt.size,pkt.ptr);
	client_myds->setDSS_STATE_QUERY_SENT_NET();
	unsigned int nTrx=NumActiveTransactions();
	uint16_t setStatus = (nTrx ? SERVER_STATUS_IN_TRANS : 0 );
	if (autocommit) setStatus |= SERVER_STATUS_AUTOCOMMIT;
	client_myds->myprot.generate_pkt_OK(true,NULL,NULL,1,0,0,setStatus,0,NULL);
	client_myds->DSS=STATE_SLEEP;
	status=WAITING_CLIENT_DATA;
}

/**
 * @brief Handler for MYSQL_COM_STMT_CLOSE command in WAITING_CLIENT_DATA state with STATE_SLEEP.
 *
 * This function handles the MYSQL_COM_STMT_CLOSE command when the session is in the WAITING_CLIENT_DATA state
 * and the data stream state is STATE_SLEEP. It closes the statement with the given client global ID, frees
 * associated resources, updates counters, and sets the session state back to WAITING_CLIENT_DATA.
 *
 * @param pkt Reference to the packet containing the command and associated data.
 */
void MySQL_Session::handler___status_WAITING_CLIENT_DATA___STATE_SLEEP___MYSQL_COM_STMT_CLOSE(PtrSize_t& pkt) {
	if (pkt.size < 9) {
		proxy_warning(
			"Received malformed COM_STMT_CLOSE packet of %lu bytes\n",
			static_cast<unsigned long>(pkt.size)
		);
		l_free(pkt.size,pkt.ptr);
		client_myds->DSS=STATE_SLEEP;
		status=WAITING_CLIENT_DATA;
		return;
	}
	uint32_t client_global_id=0;
	memcpy(&client_global_id,(char *)pkt.ptr+5,sizeof(uint32_t));
	// FIXME: no input validation
	uint64_t stmt_global_id=0;
	stmt_global_id=client_myds->myconn->local_stmts->find_global_stmt_id_from_client(client_global_id);
	SLDH->reset(client_global_id);
	if (stmt_global_id) {
		sess_STMTs_meta->erase(stmt_global_id);
	}
	client_myds->myconn->local_stmts->client_close(client_global_id);
	l_free(pkt.size,pkt.ptr);
	// FIXME: this is not complete. Counters should be decreased
	thread->status_variables.stvar[st_var_frontend_stmt_close]++;
	thread->status_variables.stvar[st_var_queries]++;
	client_myds->DSS=STATE_SLEEP;
	status=WAITING_CLIENT_DATA;
}


void MySQL_Session::handler___status_WAITING_CLIENT_DATA___STATE_SLEEP___MYSQL_COM_STMT_SEND_LONG_DATA(PtrSize_t& pkt) {
	if (pkt.size < 11) {
		proxy_warning(
			"Received malformed COM_STMT_SEND_LONG_DATA packet of %lu bytes\n",
			static_cast<unsigned long>(pkt.size)
		);
		client_myds->DSS=STATE_SLEEP;
		status=WAITING_CLIENT_DATA;
		l_free(pkt.size,pkt.ptr);
		return;
	}
	uint32_t stmt_global_id=0;
	memcpy(&stmt_global_id,(char *)pkt.ptr+5,sizeof(uint32_t));
	uint16_t stmt_param_id=0;
	memcpy(&stmt_param_id,(char *)pkt.ptr+9,sizeof(uint16_t));
	bool long_data_appended = false;
	if (!SLDH->add_checked(stmt_global_id,stmt_param_id,(char *)pkt.ptr+11,pkt.size-11,&long_data_appended)) {
		// COM_STMT_SEND_LONG_DATA has no response packet, so an allocation failure cannot be
		// reported to the client. Keeping the earlier chunks would execute the statement with a
		// truncated parameter; close the session instead of continuing with partial data.
		proxy_error("Cannot buffer COM_STMT_SEND_LONG_DATA for statement %u parameter %u; closing session\n",
			stmt_global_id, static_cast<unsigned>(stmt_param_id));
		healthy = 0;
	}
	client_myds->DSS=STATE_SLEEP;
	status=WAITING_CLIENT_DATA;
	l_free(pkt.size,pkt.ptr);
}

void MySQL_Session::detected_broken_connection(const char *file, unsigned int line, const char *func, const char *action, MySQL_Connection *myconn, int myerr, const char *message, bool verbose) {
	char *msg = (char *)message;
	if (msg == NULL) {
		msg = (char *)"Detected offline server prior to statement execution";
	}
	if (myerr == 0) {
		myerr = ER_PROXYSQL_OFFLINE_SRV;
		msg = (char *)"Detected offline server prior to statement execution";
	}
	unsigned long long last_used = thread->curtime - myconn->last_time_used;
	last_used /= 1000;
	if (verbose) {
		proxy_error_inline(file, line, func, "Detected a broken connection while %s on (%d,%s,%d,%lu) , FD (Conn:%d , MyDS:%d) , user %s , last_used %llums ago : %d, %s\n" , action , myconn->parent->myhgc->hid, myconn->parent->address, myconn->parent->port, myconn->get_mysql_thread_id() , myconn->myds->fd , myconn->fd , myconn->userinfo->username, last_used, myerr, msg);
	} else {
		proxy_error_inline(file, line, func, "Detected a broken connection while %s on (%d,%s,%d,%lu) , user %s , last_used %llums ago : %d, %s\n", action, myconn->parent->myhgc->hid, myconn->parent->address, myconn->parent->port, myconn->get_mysql_thread_id(), myconn->userinfo->username, last_used, myerr, msg);
	}
}

void MySQL_Session::generate_status_one_hostgroup(int hid, std::string& s) {
	SQLite3_result *resultset = MyHGM->SQL3_Connection_Pool(false, &hid);
	json j_res;
	if (resultset->rows_count) {
		for (std::vector<SQLite3_row *>::iterator it = resultset->rows.begin() ; it != resultset->rows.end(); ++it) {
			SQLite3_row *r=*it;
			json j; // one json for each row
			for (int i=0; i<resultset->columns; i++) {
				// using the format j["name"] == "value"
				j[resultset->column_definition[i]->name] = ( r->fields[i] ? std::string(r->fields[i]) : std::string("(null)") );
			}
			j_res.push_back(j); // the row json is added to the final json
		}
	} else {
		j_res=json::array();
	}
	s = j_res.dump();
	delete resultset;
}

#ifdef PROXYSQL31
void MySQL_Session::clear_captured_warnings() {
	captured_warnings.reset();
	captured_warning_count = 0;
}

bool MySQL_Session::send_captured_warnings(PtrSize_t* pkt) {
	if (captured_warning_count == 0 && !captured_warnings) return false;
	if (captured_warnings) {
		auto* rows = captured_warnings.get();
		mysql_field_seek(rows, 0);
		mysql_data_seek(rows, 0);
		MySQL_ResultSet result;
		result.init(&client_myds->myprot, rows, nullptr, nullptr);
		while (auto row = mysql_fetch_row(rows)) result.add_row(row);
		result.add_eof(true);
		result.get_resultset(client_myds->PSarrayOUT);
		CurrentQuery.rows_sent = result.num_rows;
		RequestEnd(nullptr);
	} else {
		const char* message = "Backend warning capture interrupted";
		client_myds->setDSS_STATE_QUERY_SENT_NET();
		client_myds->myprot.generate_pkt_ERR(true, nullptr, nullptr, client_myds->pkt_sid + 1,
			1158, (char*)"HY000", const_cast<char*>(message));
		RequestEnd(nullptr, 1158, message);
	}
	l_free(pkt->size, pkt->ptr);
	return true;
}
#endif

/**
 * @brief Reset the warning hostgroup flag and release the MySQL connection back to the connection pool.
 *
 * This function resets the warning hostgroup flag and releases the MySQL connection back to the connection pool
 * if necessary. If a warning was found in the previous query execution but the current executed query is not
 * 'SHOW WARNINGS' or 'SHOW COUNT(*) FROM WARNINGS', it means that the warning has been handled, and the connection
 * can be safely returned to the connection pool.
 */
void MySQL_Session::reset_warning_hostgroup_flag_and_release_connection() {
#ifdef PROXYSQL31
	clear_captured_warnings();
#endif
	if (warning_in_hg > -1) {
		// if we've reached this point, it means that warning was found in the previous query, but the
		// current executed query is not 'SHOW WARNINGS' or 'SHOW COUNT(*) FROM WARNINGS', so we can safely reset warning_in_hg and
		// return connection back to the connection pool.
		MySQL_Backend* _mybe = find_backend(warning_in_hg);
		if (_mybe) {
			MySQL_Data_Stream* myds = _mybe->server_myds;
			if (myds && myds->myconn) {
				myds->myconn->warning_count = 0;
				myds->myconn->set_status(false, STATUS_MYSQL_CONNECTION_HAS_WARNINGS);
				if ((myds->myconn->reusable == true) && myds->myconn->IsActiveTransaction() == false && myds->myconn->MultiplexDisabled() == false) {
					myds->return_MySQL_Connection_To_Pool();
				}
			}
		}
		warning_in_hg = -1;
	}
}

char* MySQL_Session::get_current_query(int max_length) {
	const char *query_ptr = NULL;
	int query_len = 0;

	if (!(mybe && mybe->server_myds && mybe->server_myds->myconn)) {
		return NULL;
	}

	if (CurrentQuery.stmt_info == NULL) { // text protocol
		query_ptr = reinterpret_cast<const char*>(CurrentQuery.QueryPointer);
		query_len = CurrentQuery.QueryLength;
	} else { // prepared statement
		query_ptr = CurrentQuery.stmt_info->query;
		query_len = CurrentQuery.stmt_info->query_length;
	}

	bool trunc_query = false;
	if (max_length > 0 && query_len > max_length) {
		query_len = max_length;
		trunc_query = true;
	}

	char *res = NULL;

	if (query_len > 0) {
		res = (char *) malloc(query_len + 1);
		if (trunc_query && query_len >= 4) {
			size_t cp_len = (size_t)query_len - 3;
			memcpy(res, query_ptr, cp_len);
			memcpy(res + cp_len, "...", 3);
		} else {
			memcpy(res, query_ptr, query_len);
		}
		res[query_len] = '\0';
	}

	return res;
}

/**
 * @brief Handle session track capabilities validation.
 *
 * This function validates whether the backend connection has capabilities such as 'CLIENT_DEPRECATE_EOF'
 * and 'CLIENT_SESSION_TRACKING' which are required to enable 'session_track_system_variables' in a MySQL session.
 *
 * If the connection lacks the capabilities and ProxySQL configuration is set in 'ENFORCED' mode, it returns the
 * connection to the pool and set a backoff time for the backend server. This backoff time prevents the server from
 * being selected again during connection pooling.
 *
 * @return 'true' if backend connection has required capabilities, otherwise returns 'false'.
 */
bool MySQL_Session::handle_session_track_capabilities() {
	if (mysql_thread___session_track_variables != session_track_variables::ENFORCED) {
		return true;
	}

	// this function should not be called in these states
	if (client_myds == NULL
		|| client_myds->myconn == NULL
		|| mybe == NULL
		|| mybe->server_myds == NULL
		|| mybe->server_myds->myconn == NULL
		|| mybe->server_myds->myconn->mysql == NULL) {
		return true;
	}

	MySQL_Connection *be_conn = mybe->server_myds->myconn;
	unsigned long srv_cap = be_conn->mysql->server_capabilities;
	uint32_t client_flag = client_myds->myconn->options.client_flag;

	bool client_support_session_track = ((client_flag & CLIENT_SESSION_TRACKING) != 0 && (client_flag & CLIENT_DEPRECATE_EOF) != 0);
	bool server_support_session_track = ((srv_cap & CLIENT_SESSION_TRACKING) != 0 && (srv_cap & CLIENT_DEPRECATE_EOF) != 0);

	// In fast forward, if client does not support session tracking,
	// then ProxySQL do not have to enforce session track on backend connections
	if ((session_fast_forward == SESSION_FORWARD_TYPE_PERMANENT) && !client_support_session_track) {
		return true;
	}

	if (!server_support_session_track) {
		// ENFORCED mode requires the backend to advertise both CLIENT_SESSION_TRACKING and
		// CLIENT_DEPRECATE_EOF. When one or both are missing we park the server in a short
		// selection-backoff window (see 'MySrvC::session_track_backoff_until') so other
		// sessions don't retry the same backend immediately. The server is NOT shunned,
		// and no connect_ERR counter is incremented: Monitor and the rest of the pool
		// continue to treat the backend as healthy for everything unrelated to session
		// tracking. In a mixed hostgroup, peer servers that do support the capabilities
		// keep serving traffic normally.
		//
		// The 30-second window is intentionally short: it paces retries without masking
		// a misconfiguration for long. Because this function runs only on connection
		// establishment (which is itself gated by the backoff on the selection path),
		// the warning below naturally rate-limits to at most once per 30s per backend —
		// just enough for an operator to notice and act on an incompatible server in a
		// mixed fleet without drowning the log.
		proxy_warning(
			"Backend %s:%d lacks CLIENT_SESSION_TRACKING or CLIENT_DEPRECATE_EOF; "
			"backing off from selection for 30 seconds "
			"(mysql-session_track_variables=ENFORCED)\n",
			be_conn->parent->address, be_conn->parent->port
		);
		be_conn->parent->session_track_backoff_until.store(thread->curtime + (30ULL * 1000000), std::memory_order_relaxed);

		if (session_fast_forward) {
			mybe->server_myds->destroy_MySQL_Connection_From_Pool(false);
		} else {
			mybe->server_myds->return_MySQL_Connection_To_Pool();
		}
		return false;
	}

	return true;
}
