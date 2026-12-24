#include "AdminResponseDrain.h"
#include "../deps/json/json.hpp"
using json = nlohmann::json;
#define PROXYJSON

#include <iostream>     // std::cout
#include <sstream>      // std::stringstream
#include <fstream>
#include <algorithm>    // std::sort
#include <memory>
#include <vector>       // std::vector
#include <unordered_set>
#include "prometheus/exposer.h"
#include "prometheus/counter.h"
#include "openssl/ssl.h"
#include "openssl/err.h"

#include "Base_Thread.h"

#include "MySQL_Passthrough_Auth_Cache.h"
#include "MySQL_HostGroups_Manager.h"
#include "PgSQL_HostGroups_Manager.h"
#include "mysql.h"
#include "proxysql_admin.h"
#include "proxysql_admin_global_sql_lock.h"
#include "re2/re2.h"
#include "re2/regexp.h"
#include "proxysql.h"
#include "proxysql_config.h"
#include "proxysql_restapi.h"
#include "proxysql_utils.h"
#include "prometheus_helpers.h"
#include "cpp.h"

#include "MySQL_Data_Stream.h"
#include "PgSQL_Data_Stream.h"
#include "MySQL_Query_Processor.h"
#include "PgSQL_Query_Processor.h"
#include "ProxySQL_HTTP_Server.hpp" // HTTP server
#include "MySQL_Authentication.hpp"
#include "PgSQL_Authentication.h"
#include "MySQL_LDAP_Authentication.hpp"
#include "MySQL_PreparedStatement.h"
#include "ProxySQL_Cluster.hpp"
#include "ProxySQL_Statistics.hpp"
#ifdef PROXYSQL40
#include "ProxySQL_PluginManager.h"
#endif /* PROXYSQL40 */
#include "MySQL_Logger.hpp"
#include "PgSQL_Logger.hpp"
// MCP_Thread.h moved to plugins/genai/include/ in Step 4.C;
// GenAI_Thread.h moved in Step 5.
#include "SQLite3_Server.h"
#include "Web_Interface.hpp"

#include <dirent.h>
#include <search.h>
#include <stdlib.h>
#include <stdio.h>
#include <sys/time.h>
#include <time.h>
#include <string.h>
#include <assert.h>
#include <unistd.h>
#include <sys/socket.h>
#include <resolv.h>
#include <arpa/inet.h>
#include <pthread.h>
#ifndef SPOOKYV2
#include "SpookyV2.h"
#define SPOOKYV2
#endif

#include <fcntl.h>
#include <sys/utsname.h>

#include "platform.h"
#include "microhttpd.h"

#if (defined(__i386__) || defined(__x86_64__) || defined(__ARM_ARCH_3__) || defined(__mips__)) && defined(__linux)
// currently only support x86-32, x86-64, ARM, and MIPS on Linux
#include "coredumper/coredumper.h"
#endif

#include <uuid/uuid.h>

#include "PgSQL_Protocol.h"
#include "MySQL_Protocol.h"
#include "MySQL_Query_Cache.h"
#include "PgSQL_Query_Cache.h"
//#include "usual/time.h"

using std::string;
using std::unique_ptr;

#ifdef WITHGCOV
extern "C" void __gcov_dump();
extern "C" void __gcov_reset();
#endif


#ifdef DEBUG
//#define BENCHMARK_FASTROUTING_LOAD
#endif // DEBUG

//#define MYSQL_THREAD_IMPLEMENTATION

#define SELECT_VERSION_COMMENT "select @@version_comment limit 1"
#define SELECT_VERSION_COMMENT_LEN 32
#define SELECT_DB_USER "select DATABASE(), USER() limit 1"
#define SELECT_DB_USER_LEN 33
#define SELECT_CHARSET_VARIOUS "select @@character_set_client, @@character_set_connection, @@character_set_server, @@character_set_database limit 1"
#define SELECT_CHARSET_VARIOUS_LEN 115

#define READ_ONLY_OFF "\x01\x00\x00\x01\x02\x23\x00\x00\x02\x03\x64\x65\x66\x00\x00\x00\x0d\x56\x61\x72\x69\x61\x62\x6c\x65\x5f\x6e\x61\x6d\x65\x00\x0c\x21\x00\x0f\x00\x00\x00\xfd\x01\x00\x1f\x00\x00\x1b\x00\x00\x03\x03\x64\x65\x66\x00\x00\x00\x05\x56\x61\x6c\x75\x65\x00\x0c\x21\x00\x0f\x00\x00\x00\xfd\x01\x00\x1f\x00\x00\x05\x00\x00\x04\xfe\x00\x00\x02\x00\x0e\x00\x00\x05\x09\x72\x65\x61\x64\x5f\x6f\x6e\x6c\x79\x03\x4f\x46\x46\x05\x00\x00\x06\xfe\x00\x00\x02\x00"
#define READ_ONLY_ON "\x01\x00\x00\x01\x02\x23\x00\x00\x02\x03\x64\x65\x66\x00\x00\x00\x0d\x56\x61\x72\x69\x61\x62\x6c\x65\x5f\x6e\x61\x6d\x65\x00\x0c\x21\x00\x0f\x00\x00\x00\xfd\x01\x00\x1f\x00\x00\x1b\x00\x00\x03\x03\x64\x65\x66\x00\x00\x00\x05\x56\x61\x6c\x75\x65\x00\x0c\x21\x00\x0f\x00\x00\x00\xfd\x01\x00\x1f\x00\x00\x05\x00\x00\x04\xfe\x00\x00\x02\x00\x0d\x00\x00\x05\x09\x72\x65\x61\x64\x5f\x6f\x6e\x6c\x79\x02\x4f\x4e\x05\x00\x00\x06\xfe\x00\x00\x02\x00"

#define READ_ONLY_0 "\x01\x00\x00\x01\x01\x28\x00\x00\x02\x03\x64\x65\x66\x00\x00\x00\x12\x40\x40\x67\x6c\x6f\x62\x61\x6c\x2e\x72\x65\x61\x64\x5f\x6f\x6e\x6c\x79\x00\x0c\x3f\x00\x01\x00\x00\x00\x08\x80\x00\x00\x00\x00\x05\x00\x00\x03\xfe\x00\x00\x02\x00\x02\x00\x00\x04\x01\x30\x05\x00\x00\x05\xfe\x00\x00\x02\x00"

#define READ_ONLY_1 "\x01\x00\x00\x01\x01\x28\x00\x00\x02\x03\x64\x65\x66\x00\x00\x00\x12\x40\x40\x67\x6c\x6f\x62\x61\x6c\x2e\x72\x65\x61\x64\x5f\x6f\x6e\x6c\x79\x00\x0c\x3f\x00\x01\x00\x00\x00\x08\x80\x00\x00\x00\x00\x05\x00\x00\x03\xfe\x00\x00\x02\x00\x02\x00\x00\x04\x01\x31\x05\x00\x00\x05\xfe\x00\x00\x02\x00"

// READ_ONLY_0 and READ_ONLY_1 name their column '@@global.read_only'. A query
// that gives an alias, as the Monitor's 'SELECT @@global.read_only read_only'
// does, must get a column with that name: the Monitor reads the column named
// 'read_only' and treats a missing one as read_only=1.

// Parses 'rest', the text after 'SELECT @@global.read_only', as '[AS] alias'.
// The alias is an unquoted identifier (letters, digits, '_', '$') or a quoted
// one ('`', '\'' or '"'), whose content is taken as is; a quoted alias that
// contains its own quote character (an escape) is not decoded and is refused.
// An alias longer than 64 bytes, MySQL's identifier length, is refused too: it
// keeps the column definition length within one byte of the template.
// Returns false when there is no alias, or when 'rest' is anything else; the
// caller then sends the pre-built answer unchanged.
static bool read_only_query_alias(const char* rest, std::string& alias) {
	std::string s(rest);
	while (!s.empty() && (isspace((unsigned char)s.back()) || s.back() == ';')) {
		s.pop_back();
	}
	if (s.empty() || !isspace((unsigned char)s[0])) {
		return false;
	}
	size_t i = 0;
	while (i < s.size() && isspace((unsigned char)s[i])) i++;
	if (s.size() - i >= 2 && strncasecmp(s.c_str() + i, "AS", 2) == 0
		&& (s.size() - i == 2 || isspace((unsigned char)s[i + 2]))) {
		i += 2;
		while (i < s.size() && isspace((unsigned char)s[i])) i++;
	}
	std::string a = s.substr(i);
	if (a.empty()) {
		return false;
	}
	const char q = a[0];
	if (q == '`' || q == '\'' || q == '"') {
		if (a.size() < 3 || a.back() != q) {
			return false;
		}
		a = a.substr(1, a.size() - 2);
		if (a.find(q) != std::string::npos) {
			return false;
		}
		for (const char c : a) {
			if (iscntrl((unsigned char)c)) {
				return false;
			}
		}
	} else {
		for (const char c : a) {
			if (!isalnum((unsigned char)c) && c != '_' && c != '$') {
				return false;
			}
		}
	}
	if (a.size() > 64) {
		return false;
	}
	alias = a;
	return true;
}

// Copies READ_ONLY_0 or READ_ONLY_1 ('tmpl') into 'pkt' with the column named
// 'alias' (at most 64 bytes). Template layout, 73 bytes: column count packet
// (5), column definition header (4), catalog 'def' and empty schema, table and
// org_table (7), name length (1) and name (18), the rest of the column
// definition (14), then the EOF, row and EOF packets (24).
static void read_only_pkt_with_alias(const char* tmpl, const std::string& alias, PtrSize_t& pkt) {
	const size_t tmpl_size = 73;
	const size_t name_off = 16;
	const size_t old_name_len = 18;
	const size_t tail_off = name_off + 1 + old_name_len;
	const size_t coldef_len = 0x28 - old_name_len + alias.size();
	pkt.size = tmpl_size - old_name_len + alias.size();
	pkt.ptr = l_alloc(pkt.size);
	unsigned char* p = (unsigned char*)pkt.ptr;
	memcpy(p, tmpl, name_off);
	p[5] = coldef_len & 0xff;
	p[6] = 0;
	p[7] = 0;
	p[name_off] = alias.size();
	memcpy(p + name_off + 1, alias.data(), alias.size());
	memcpy(p + name_off + 1 + alias.size(), tmpl + tail_off, tmpl_size - tail_off);
}

extern struct MHD_Daemon *Admin_HTTP_Server;

extern ProxySQL_Statistics *GloProxyStats;

extern char *ssl_key_fp;
extern char *ssl_cert_fp;
extern char *ssl_ca_fp;

// ProxySQL_Admin shared variables
extern int admin___web_verbosity;
extern char * proxysql_version;

#include "proxysql_find_charset.h"
#include "ProxySQL_StartupGate.h"
#include "ProxySQL_ClusterPluginHash.h"

extern int admin_load_main_;
extern bool admin_nostart_;

extern int __admin_refresh_interval;

extern bool admin_proxysql_mysql_paused;
extern bool admin_proxysql_pgsql_paused;
extern int admin_old_wait_timeout;


extern MySQL_Query_Cache *GloMyQC;
extern PgSQL_Query_Cache* GloPgQC;
extern MySQL_Authentication *GloMyAuth;
extern PgSQL_Authentication *GloPgAuth;
extern MySQL_Passthrough_Auth_Cache *GloMyPTAuthCache;
extern MySQL_LDAP_Authentication *GloMyLdapAuth;
extern ProxySQL_Admin *GloAdmin;
extern MySQL_Query_Processor* GloMyQPro;
extern PgSQL_Query_Processor* GloPgQPro;
extern MySQL_Threads_Handler *GloMTH;
extern MySQL_Logger *GloMyLogger;
extern PgSQL_Logger* GloPgSQL_Logger;
extern MySQL_STMT_Manager_v14 *GloMyStmt;
extern MySQL_Monitor *GloMyMon;
extern PgSQL_Threads_Handler* GloPTH;

extern void (*flush_logs_function)();

extern Web_Interface *GloWebInterface;

extern ProxySQL_Cluster *GloProxyCluster;
#ifdef PROXYSQLCLICKHOUSE
extern ClickHouse_Authentication *GloClickHouseAuth;
extern ClickHouse_Server *GloClickHouseServer;
#endif /* PROXYSQLCLICKHOUSE */

extern SQLite3_Server *GloSQLite3Server;

extern char * binary_sha1;

extern int ProxySQL_create_or_load_TLS(bool bootstrap, std::string& msg);


#define PANIC(msg)  { perror(msg); exit(EXIT_FAILURE); }

extern pthread_mutex_t users_mutex;

extern ProxySQL_Admin *SPA;

const std::vector<std::string> LOAD_ADMIN_VARIABLES_TO_MEMORY = {
	"LOAD ADMIN VARIABLES TO MEMORY" ,
	"LOAD ADMIN VARIABLES TO MEM" ,
	"LOAD ADMIN VARIABLES FROM DISK" };

const std::vector<std::string> SAVE_ADMIN_VARIABLES_FROM_MEMORY = {
	"SAVE ADMIN VARIABLES FROM MEMORY" ,
	"SAVE ADMIN VARIABLES FROM MEM" ,
	"SAVE ADMIN VARIABLES TO DISK" };

const std::vector<std::string> LOAD_ADMIN_VARIABLES_FROM_MEMORY = {
	"LOAD ADMIN VARIABLES FROM MEMORY" ,
	"LOAD ADMIN VARIABLES FROM MEM" ,
	"LOAD ADMIN VARIABLES TO RUNTIME" ,
	"LOAD ADMIN VARIABLES TO RUN" };

const std::vector<std::string> SAVE_ADMIN_VARIABLES_TO_MEMORY = {
	"SAVE ADMIN VARIABLES TO MEMORY" ,
	"SAVE ADMIN VARIABLES TO MEM" ,
	"SAVE ADMIN VARIABLES FROM RUNTIME" ,
	"SAVE ADMIN VARIABLES FROM RUN" };

const std::vector<std::string> LOAD_MYSQL_SERVERS_FROM_MEMORY = {
	"LOAD MYSQL SERVERS FROM MEMORY" ,
	"LOAD MYSQL SERVERS FROM MEM" ,
	"LOAD MYSQL SERVERS TO RUNTIME" ,
	"LOAD MYSQL SERVERS TO RUN" };

const std::vector<std::string> SAVE_MYSQL_SERVERS_TO_MEMORY = {
	"SAVE MYSQL SERVERS TO MEMORY" ,
	"SAVE MYSQL SERVERS TO MEM" ,
	"SAVE MYSQL SERVERS FROM RUNTIME" ,
	"SAVE MYSQL SERVERS FROM RUN" };

const std::vector<std::string> LOAD_MYSQL_USERS_FROM_MEMORY = {
	"LOAD MYSQL USERS FROM MEMORY" ,
	"LOAD MYSQL USERS FROM MEM" ,
	"LOAD MYSQL USERS TO RUNTIME" ,
	"LOAD MYSQL USERS TO RUN" };

const std::vector<std::string> SAVE_MYSQL_USERS_TO_MEMORY = {
	"SAVE MYSQL USERS TO MEMORY" ,
	"SAVE MYSQL USERS TO MEM" ,
	"SAVE MYSQL USERS FROM RUNTIME" ,
	"SAVE MYSQL USERS FROM RUN" };

const std::vector<std::string> LOAD_MYSQL_VARIABLES_FROM_MEMORY = {
	"LOAD MYSQL VARIABLES FROM MEMORY" ,
	"LOAD MYSQL VARIABLES FROM MEM" ,
	"LOAD MYSQL VARIABLES TO RUNTIME" ,
	"LOAD MYSQL VARIABLES TO RUN" };

const std::vector<std::string> SAVE_MYSQL_VARIABLES_TO_MEMORY = {
	"SAVE MYSQL VARIABLES TO MEMORY" ,
	"SAVE MYSQL VARIABLES TO MEM" ,
	"SAVE MYSQL VARIABLES FROM RUNTIME" ,
	"SAVE MYSQL VARIABLES FROM RUN" };

// PgSQL
const std::vector<std::string> LOAD_PGSQL_SERVERS_FROM_MEMORY = {
	"LOAD PGSQL SERVERS FROM MEMORY" ,
	"LOAD PGSQL SERVERS FROM MEM" ,
	"LOAD PGSQL SERVERS TO RUNTIME" ,
	"LOAD PGSQL SERVERS TO RUN" };

const std::vector<std::string> SAVE_PGSQL_SERVERS_TO_MEMORY = {
	"SAVE PGSQL SERVERS TO MEMORY" ,
	"SAVE PGSQL SERVERS TO MEM" ,
	"SAVE PGSQL SERVERS FROM RUNTIME" ,
	"SAVE PGSQL SERVERS FROM RUN" };

const std::vector<std::string> LOAD_PGSQL_USERS_FROM_MEMORY = {
	"LOAD PGSQL USERS FROM MEMORY" ,
	"LOAD PGSQL USERS FROM MEM" ,
	"LOAD PGSQL USERS TO RUNTIME" ,
	"LOAD PGSQL USERS TO RUN" };

const std::vector<std::string> SAVE_PGSQL_USERS_TO_MEMORY = {
	"SAVE PGSQL USERS TO MEMORY" ,
	"SAVE PGSQL USERS TO MEM" ,
	"SAVE PGSQL USERS FROM RUNTIME" ,
	"SAVE PGSQL USERS FROM RUN" };

const std::vector<std::string> LOAD_PGSQL_VARIABLES_FROM_MEMORY = {
	"LOAD PGSQL VARIABLES FROM MEMORY" ,
	"LOAD PGSQL VARIABLES FROM MEM" ,
	"LOAD PGSQL VARIABLES TO RUNTIME" ,
	"LOAD PGSQL VARIABLES TO RUN" };

const std::vector<std::string> SAVE_PGSQL_VARIABLES_TO_MEMORY = {
	"SAVE PGSQL VARIABLES TO MEMORY" ,
	"SAVE PGSQL VARIABLES TO MEM" ,
	"SAVE PGSQL VARIABLES FROM RUNTIME" ,
	"SAVE PGSQL VARIABLES FROM RUN" };

const std::vector<std::string> LOAD_MCP_VARIABLES_FROM_MEMORY = {
	"LOAD MCP VARIABLES FROM MEMORY" ,
	"LOAD MCP VARIABLES FROM MEM" ,
	"LOAD MCP VARIABLES TO RUNTIME" ,
	"LOAD MCP VARIABLES TO RUN" };

const std::vector<std::string> SAVE_MCP_VARIABLES_TO_MEMORY = {
	"SAVE MCP VARIABLES TO MEMORY" ,
	"SAVE MCP VARIABLES TO MEM" ,
	"SAVE MCP VARIABLES FROM RUNTIME" ,
	"SAVE MCP VARIABLES FROM RUN" };
// GenAI
const std::vector<std::string> LOAD_GENAI_VARIABLES_FROM_MEMORY = {
	"LOAD GENAI VARIABLES FROM MEMORY" ,
	"LOAD GENAI VARIABLES FROM MEM" ,
	"LOAD GENAI VARIABLES TO RUNTIME" ,
	"LOAD GENAI VARIABLES TO RUN" };

const std::vector<std::string> SAVE_GENAI_VARIABLES_TO_MEMORY = {
	"SAVE GENAI VARIABLES TO MEMORY" ,
	"SAVE GENAI VARIABLES TO MEM" ,
	"SAVE GENAI VARIABLES FROM RUNTIME" ,
	"SAVE GENAI VARIABLES FROM RUN" };

const std::vector<std::string> LOAD_TSDB_VARIABLES_FROM_MEMORY = {
	"LOAD TSDB VARIABLES FROM MEMORY" ,
	"LOAD TSDB VARIABLES FROM MEM" ,
	"LOAD TSDB VARIABLES TO RUNTIME" ,
	"LOAD TSDB VARIABLES TO RUN" };

const std::vector<std::string> SAVE_TSDB_VARIABLES_TO_MEMORY = {
	"SAVE TSDB VARIABLES TO MEMORY" ,
	"SAVE TSDB VARIABLES TO MEM" ,
	"SAVE TSDB VARIABLES FROM RUNTIME" ,
	"SAVE TSDB VARIABLES FROM RUN" };

// MYSQLX admin-command alias groups previously lived here as hardcoded
// vectors paired with a 16-deep if-ladder in admin_session_handler().
// They now live entirely inside the mysqlx plugin (registered via
// services->register_command + services->register_command_alias) and the
// dispatcher consults the plugin manager generically.  v3.0/v3.1 builds
// have no plugin loader at all -- the mysqlx plugin only loads under
// PROXYSQL40.
//
const std::vector<std::string> LOAD_COREDUMP_FROM_MEMORY = {
	"LOAD COREDUMP FROM MEMORY" ,
	"LOAD COREDUMP FROM MEM" ,
	"LOAD COREDUMP TO RUNTIME" ,
	"LOAD COREDUMP TO RUN" };

const std::vector<std::string> CMD_PREFIX_PURGE_QUERY_DIGESTS = {
	"PURGE TABLE stats.stats_mysql_query_digest TO ",
	"PURGE TABLE stats_mysql_query_digest TO ",
	"PURGE stats.stats_mysql_query_digest TO ",
	"PURGE stats_mysql_query_digest TO ",
	"PURGE TABLE stats.stats_pgsql_query_digest TO ",
	"PURGE TABLE stats_pgsql_query_digest TO ",
	"PURGE stats.stats_pgsql_query_digest TO ",
	"PURGE stats_pgsql_query_digest TO ",
};

extern unordered_map<string,std::tuple<string, vector<string>, vector<string>>> load_save_disk_commands;

// Helper function: Extract pattern from c.relname OPERATOR or LIKE clause
// Returns true if pattern was found, false otherwise
// pattern_buf must be at least 128 bytes
// Note: Returns raw unescaped pattern - escaping happens in convert_regex_to_like
static bool extract_psql_pattern(const char* query, char* pattern_buf, size_t buf_size) {
	if (!query || !pattern_buf || buf_size < 128) return false;

	pattern_buf[0] = '\0';

	// Look for pattern in c.relname
	const char* relname_pos = strcasestr(query, "c.relname");
	if (!relname_pos) return false;

	// Skip to the operator or LIKE keyword
	const char* value_pos = relname_pos + sizeof("c.relname") - 1;
	while (*value_pos && *value_pos == ' ') value_pos++;

	// Safety check: ensure we haven't gone past end of string
	if (!*value_pos) return false;

	const char* pattern = nullptr;

	// Check for LIKE operator first
	const char* like_pos = strcasestr(value_pos, "LIKE");
	if (like_pos) {
		like_pos += 4; // Skip "LIKE"
		while (*like_pos && *like_pos == ' ') like_pos++;
		// Skip opening quote if present
		if (*like_pos == '\'') like_pos++;
		pattern = like_pos;
	}
	// Check for OPERATOR operator
	else if (strcasestr(value_pos, "OPERATOR")) {
		const char* op_pos = strcasestr(value_pos, "OPERATOR");
		if (op_pos) {
			const char* value_start = strchr(op_pos, '\'');
			if (value_start) {
				value_start++;
				pattern = value_start;
			}
		}
	}

	if (!pattern) return false;

	// Skip leading spaces
	while (*pattern && *pattern == ' ') pattern++;

	// Find end of pattern (first quote or newline)
	const char* end = pattern;
	size_t max_len = buf_size - 1; // Reserve one byte for null terminator
	while (*end && *end != '\'' && *end != '\n' && (size_t)(end - pattern) < max_len) end++;

	// Copy raw pattern to buffer (no escaping here - happens in convert_regex_to_like)
	size_t len = end - pattern;
	if (len > 0 && len < buf_size) {
		memcpy(pattern_buf, pattern, len);
		pattern_buf[len] = '\0';
		return true;
	}

	return false;
}
// Helper function: Convert PostgreSQL regex pattern to SQLite LIKE pattern
// Handles: ^, $, (), and .* to % conversion
// Also escapes single quotes for SQL safety
// dst_size should be at least 128 (twice src size for potential escaping)
static void convert_regex_to_like(char* dst, const char* src, size_t dst_size) {
	if (!dst || !src || dst_size < 128) return;

	char* dst_end = dst + dst_size - 1;

	// Skip ^ at start
	if (*src == '^') src++;

	// Copy pattern, converting regex to LIKE
	while (*src && dst < dst_end - 1) { // Reserve space for potential escape
		if (*src == '.' && *(src + 1) == '*') {
			*dst++ = '%';
			src += 2;
		}
		else if (*src == '$' && (*(src + 1) == '\0' || *(src + 1) == '\'')) {
			// Skip $ at end
			break;
		}
		else if (*src == '(' || *src == ')') {
			// Skip regex grouping parentheses
			src++;
		}
		else if (*src == '\'') {
			// Escape single quotes for SQL safety (double them)
			*dst++ = '\'';
			*dst++ = '\'';
			src++;
		}
		else {
			*dst++ = *src++;
		}
	}
	*dst = '\0';
}

// Return a pointer into `q` past leading whitespace and /* ... */ block
// comments. `len` bounds the scan; the returned pointer is within
// [q, q+len]. The buffer is not mutated; an unterminated /* consumes
// the rest.
//
// Used so the connect-setup matchers below recognise queries prefixed
// by SQL tracing comments emitted by SQLCommenter, Datadog Agent's
// mysql integration CommenterCursor, Sequelize, Hibernate, etc. — all
// of which use the /* ... */ form. See sysown/proxysql#5786.
//
// Only block comments are handled here on purpose: by the time this
// helper runs, remove_spaces() above has already collapsed runs of
// whitespace (including '\n' and '\r') to a single space, so MySQL
// `-- ` / `#` line-comment terminators no longer exist in the buffer
// and cannot be parsed unambiguously. Block-comment recognition is
// unaffected by remove_spaces because `*/` survives intact.
static const char* skip_leading_sql_comments(const char* q, size_t len) {
	// SQL whitespace is a fixed ASCII set; using an inline check rather
	// than <cctype> isspace() avoids any C-locale dependency.
	auto is_sql_ws = [](char c) -> bool {
		return c == ' ' || c == '\t' || c == '\n'
			|| c == '\r' || c == '\v' || c == '\f';
	};
	const char* p = q;
	size_t      n = len;
	while (n > 0) {
		while (n > 0 && is_sql_ws(*p)) {
			p++; n--;
		}
		if (n == 0) break;

		// /* ... */ block comment (SQL: no nesting)
		if (n >= 2 && p[0] == '/' && p[1] == '*') {
			p += 2; n -= 2;
			while (n >= 2 && !(p[0] == '*' && p[1] == '/')) {
				p++; n--;
			}
			if (n >= 2) {
				p += 2; n -= 2;   // consume closing */
			} else {
				p += n; n = 0;    // unterminated /* — consume rest
			}
			continue;
		}

		break;
	}
	return p;
}

// Unified handler for \dt, \di, \dv commands
// sqlite_type: "table", "index", or "view"
// columns: columns to SELECT (e.g., "name" or "name, tbl_name")
static void handle_psql_list_command(const char* query_no_space, char** query, unsigned int* query_length,
	const char* sqlite_type, const char* columns) {
	// Check for pattern in WHERE clause
	const char* where_clause = strcasestr(query_no_space, "WHERE");
	char pattern_buf[128] = { 0 };
	char converted_pattern[256] = { 0 };
	char buf[512] = { 0 };

	if (where_clause && extract_psql_pattern(where_clause, pattern_buf, sizeof(pattern_buf))) {
		convert_regex_to_like(converted_pattern, pattern_buf, sizeof(converted_pattern));
		// Build query with pattern - note: converted_pattern is already escaped
		snprintf(buf, sizeof(buf), "SELECT %s FROM sqlite_master WHERE type='%s' AND name NOT LIKE 'sqlite_%%' AND name LIKE '%s' ORDER BY name",
			columns, sqlite_type, converted_pattern);
	}
	else {
		// Build query without pattern
		snprintf(buf, sizeof(buf), "SELECT %s FROM sqlite_master WHERE type='%s' AND name NOT LIKE 'sqlite_%%' ORDER BY name",
			columns, sqlite_type);
	}

	*query = l_strdup(buf);
	*query_length = strlen(*query) + 1;
}

bool is_admin_command_or_alias(const std::vector<std::string>& cmds, char *query_no_space, int query_no_space_length) {
	for (std::vector<std::string>::const_iterator it=cmds.begin(); it!=cmds.end(); ++it) {
		if ((unsigned int)query_no_space_length==it->length() && !strncasecmp(it->c_str(), query_no_space, query_no_space_length)) {
			proxy_info("Received %s command\n", query_no_space);
			return true;
		}
	}
	return false;
}

const char * match_command_prefix(const std::vector<std::string>& cmd_prefix, char *query, int query_len, size_t &prefix_len) {
	for (auto &prefix : cmd_prefix) {
		if ((unsigned int) query_len >= prefix.length()
			&& !strncasecmp(prefix.c_str(), query, prefix.length()))
		{
			prefix_len = prefix.length();
			return prefix.c_str();
		}
	}
	prefix_len = 0;

	return nullptr;
}


template <typename S>
bool FlushCommandWrapper(S* sess, const std::vector<std::string>& cmds, char *query_no_space, int query_no_space_length, const string& name, const string& direction) {
	if ( is_admin_command_or_alias(cmds, query_no_space, query_no_space_length) ) {
		ProxySQL_Admin *SPA = GloAdmin;
		SPA->flush_GENERIC__from_to(name, direction);
#ifdef DEBUG
		string msg = "Loaded " + name + " ";
		if (direction == "memory_to_disk")
			msg += "from MEMORY to DISK";
		else if (direction == "disk_to_memory")
			msg += "from DISK to MEMORY";
		else
			assert(0);
		msg += "\n";
		proxy_debug(PROXY_DEBUG_ADMIN, 4, "%s", msg.c_str());
#endif // DEBUG
		SPA->send_ok_msg_to_client(sess, NULL, 0, query_no_space);
		return true;
	}
	return false;
}

template <typename S>
bool FlushCommandWrapper(S* sess, const string& modname, char *query_no_space, int query_no_space_length) {
	assert(load_save_disk_commands.find(modname) != load_save_disk_commands.end());
	tuple<string, vector<string>, vector<string>>& t = load_save_disk_commands[modname];
	if (FlushCommandWrapper(sess, get<1>(t), query_no_space, query_no_space_length, modname, "disk_to_memory") == true)
		return true;
	if (FlushCommandWrapper(sess, get<2>(t), query_no_space, query_no_space_length, modname, "memory_to_disk") == true)
		return true;
	return false;
}

std::tuple<bool, enum SERVER_TYPE, time_t> parse_command_purge_query_digests(char *query, int query_len) {
	bool match = false;
	enum SERVER_TYPE server_type = SERVER_TYPE_MYSQL;
	time_t last_seen = 0;
	size_t prefix_len = 0;

	const char *prefix = match_command_prefix(CMD_PREFIX_PURGE_QUERY_DIGESTS, query, query_len, prefix_len);
	if (prefix) {
		match = true;

		const std::string_view prefix_sv(prefix, prefix_len);
		const std::string_view pgsql_tag("_pgsql_");
		if (prefix_sv.find(pgsql_tag) != std::string_view::npos) {
			server_type = SERVER_TYPE_PGSQL;
		}

		// parse timestamp
		mf_unique_ptr<char> ts_str(strdup(query + prefix_len));
		char *ts_end = nullptr;
		long long ts = strtoll(trim_spaces_in_place(ts_str.get()), &ts_end, 10);

		// ts_str should only contain digits and respresent a valid timestamp
		if ((*ts_end == 0) && (ts > 0)) {
			last_seen = realtime_to_monotonic_time(ts);
			if (last_seen <= 0) {
				// valid timestamp, but older than the monotonic clock epoch (system
				// boot): no entry can match, make the command a successful no-op
				last_seen = 1;
			}
		}
	}

	return std::make_tuple(match, server_type, last_seen);
}

template <typename S>
bool admin_handler_command_kill_pgsql_connection(uint32_t session_thd_id, S* sess, ProxySQL_Admin* pa) {
	proxy_debug(PROXY_DEBUG_ADMIN, 4, "Trying to kill pgsql session %u\n", session_thd_id);
	bool rc = GloPTH->kill_session(session_thd_id);
	ProxySQL_Admin* SPA = (ProxySQL_Admin*)pa;
	if (rc) {
		SPA->send_ok_msg_to_client(sess, NULL, 0, "KILL PGSQL CONNECTION");
	} else {
		char buf[1024];
		snprintf(buf, sizeof(buf), "Unknown thread id: %u", session_thd_id);
		SPA->send_error_msg_to_client(sess, buf);
	}
	return false;
}

template <typename S>
bool admin_handler_command_kill_mysql_connection(uint32_t session_thd_id, S* sess, ProxySQL_Admin *pa) {
	proxy_debug(PROXY_DEBUG_ADMIN, 4, "Trying to kill mysql session %u\n", session_thd_id);
	bool rc=GloMTH->kill_session(session_thd_id);
	ProxySQL_Admin *SPA=(ProxySQL_Admin *)pa;
	if (rc) {
		SPA->send_ok_msg_to_client(sess, NULL, 0, NULL);
	} else {
		char buf[1024];
		snprintf(buf, sizeof(buf), "Unknown thread id: %u", session_thd_id);
		SPA->send_error_msg_to_client(sess, buf);
	}
	return false;
}

namespace {
constexpr std::string_view clear_lockout_command = "PROXYSQL CLEAR PASSTHROUGH_AUTH_LOCKOUT";
constexpr std::string_view lockout_whitespace = " \t\r\n\v\f";
using LockoutScope = MySQL_Passthrough_Auth_Cache::lockout_scope;

void trim_lockout_query(std::string_view& query) {
	const size_t start = query.find_first_not_of(lockout_whitespace);
	query.remove_prefix(start == std::string_view::npos ? query.size() : start);
}

bool consume_lockout_keyword(std::string_view& query, std::string_view token) {
	trim_lockout_query(query);
	if (query.size() < token.size() || strncasecmp(query.data(), token.data(), token.size()) != 0) return false;
	if (query.size() > token.size() && query[token.size()] != ';' &&
		lockout_whitespace.find(query[token.size()]) == std::string_view::npos) return false;
	query.remove_prefix(token.size());
	return true;
}

bool read_lockout_subject(std::string_view& query, std::string& subject) {
	trim_lockout_query(query);
	if (query.empty() || query.front() != '\'') return false;
	query.remove_prefix(1);
	for (;;) {
		const size_t quote = query.find('\'');
		if (quote == std::string_view::npos) return false;
		subject.append(query.substr(0, quote));
		query.remove_prefix(quote + 1);
		if (query.empty() || query.front() != '\'') return !subject.empty();
		subject.push_back('\'');
		query.remove_prefix(1);
	}
}

bool parse_clear_lockout(std::string_view query, LockoutScope& scope, bool& all, std::string& subject) {
	// Use the original SQL so whitespace inside a quoted username is preserved.
	if (query.find('\0') != std::string_view::npos || !consume_lockout_keyword(query, "PROXYSQL") ||
		!consume_lockout_keyword(query, "CLEAR") || !consume_lockout_keyword(query, "PASSTHROUGH_AUTH_LOCKOUT")) return false;

	all = consume_lockout_keyword(query, "ALL");
	if (!all) {
		if (!consume_lockout_keyword(query, "FOR")) return false;
		if (consume_lockout_keyword(query, "IP")) {
			scope = LockoutScope::IP;
		} else if (!consume_lockout_keyword(query, "USER")) {
			return false;
		}
		if (!read_lockout_subject(query, subject)) return false;
	}

	trim_lockout_query(query);
	if (!query.empty() && query.front() == ';') {
		query.remove_prefix(1);
		trim_lockout_query(query);
	}
	return query.empty();
}

bool is_clear_lockout_command(std::string_view normalized_query) {
	return consume_lockout_keyword(normalized_query, clear_lockout_command);
}
} // namespace

template <typename S>
void clear_passthrough_auth_lockout(std::string_view query, S* sess, ProxySQL_Admin *pa) {
	if (pa->get_read_only()) {
		pa->send_error_msg_to_client(sess, "ProxySQL admin is in read-only mode");
		return;
	}

	LockoutScope scope = LockoutScope::USER;
	bool all = false;
	std::string subject;
	if (!parse_clear_lockout(query, scope, all, subject)) {
		pa->send_error_msg_to_client(sess,
			"Expected PROXYSQL CLEAR PASSTHROUGH_AUTH_LOCKOUT ALL or FOR USER/IP '<value>'");
		return;
	}

	size_t count = 0;
	if (GloMyPTAuthCache) {
		count = all ? GloMyPTAuthCache->clear_failures()
			: GloMyPTAuthCache->clear_failures(scope, subject);
	}
	const char* scope_name = scope == LockoutScope::USER ? "USER" : "IP";
	proxy_info("Cleared %zu passthrough authentication failure entries (scope %s)\n",
		count, all ? "ALL" : scope_name);
	pa->send_ok_msg_to_client(sess, nullptr, static_cast<int>(count), clear_lockout_command.data());
}

template <typename S>
bool admin_handler_command_proxysql(char *query_no_space, unsigned int query_no_space_length, S* sess, ProxySQL_Admin *pa) {

	static const char cmd_coredump[] = "PROXYSQL COREDUMP";
	static const size_t cmd_coredump_len = sizeof(cmd_coredump) - 1;
	static const char cmd_coredump_compressed[] = "PROXYSQL COMPRESSEDCOREDUMP";
	static const size_t cmd_coredump_compressed_len = sizeof(cmd_coredump_compressed) - 1;
	static const char cmd_cluster_node_uuid[] = "PROXYSQL CLUSTER_NODE_UUID ";
	static const size_t cmd_cluster_node_uuid_len = sizeof(cmd_cluster_node_uuid) - 1;

#if (defined(__i386__) || defined(__x86_64__) || defined(__ARM_ARCH_3__) || defined(__mips__)) && defined(__linux)
		// currently only support x86-32, x86-64, ARM, and MIPS on Linux
		if (!(strncasecmp(cmd_coredump, query_no_space, cmd_coredump_len))) {
			string filename = "core";
			if (query_no_space_length > (unsigned int)cmd_coredump_len) {
				if (query_no_space[cmd_coredump_len] == ' ') {
					filename = string(query_no_space + cmd_coredump_len + 1);
				} else {
					filename = "";
				}
			}
		if (filename == "") {
			proxy_error("Received incorrect PROXYSQL COREDUMP command: %s\n", query_no_space);
		} else {
			proxy_info("Received PROXYSQL COREDUMP command: %s\n", query_no_space);
			// generates a core dump
			WriteCoreDump(filename.c_str());
			ProxySQL_Admin *SPA=(ProxySQL_Admin *)pa;
			string msg = "Coredump: " + filename;
			SPA->send_ok_msg_to_client(sess, (char *)msg.c_str(), 0, query_no_space);
			return false;
			}
		}
		if (!(strncasecmp(cmd_coredump_compressed, query_no_space, cmd_coredump_compressed_len))) {
			string filename = "core";
			if (query_no_space_length > (unsigned int)cmd_coredump_compressed_len) {
				if (query_no_space[cmd_coredump_compressed_len] == ' ') {
					filename = string(query_no_space + cmd_coredump_compressed_len + 1);
				} else {
					filename = "";
				}
			}
		if (filename == "") {
			proxy_error("Received incorrect PROXYSQL COMPRESSEDCOREDUMP command: %s\n", query_no_space);
		} else {
			proxy_info("Received PROXYSQL COMPRESSEDCOREDUMP command: %s\n", query_no_space);
			// generates a compressed core dump
			WriteCompressedCoreDump(filename.c_str(), SIZE_MAX, COREDUMPER_COMPRESSED, NULL);
			ProxySQL_Admin *SPA=(ProxySQL_Admin *)pa;
			string msg = "Coredump: " + filename;
			SPA->send_ok_msg_to_client(sess, (char *)msg.c_str(), 0, query_no_space);
			return false;
		}
	}
#endif

		if (!(strncasecmp(cmd_cluster_node_uuid, query_no_space, cmd_cluster_node_uuid_len))) {
			int l = cmd_cluster_node_uuid_len;
		if (sess->client_myds->addr.port == 0) {
			proxy_warning("Received PROXYSQL CLUSTER_NODE_UUID not from TCP socket. Exiting client\n");
			SPA->send_error_msg_to_client(sess, (char *)"Received PROXYSQL CLUSTER_NODE_UUID not from TCP socket");
			sess->client_myds->shut_soft();
			return false;
		}
		if (query_no_space_length >= (unsigned int)l+36+2) {
			uuid_t uu;
			char *A_uuid = NULL;
			char *B_interface = NULL;
			c_split_2(query_no_space+l, " ", &A_uuid, &B_interface); // we split the value
			if (uuid_parse(A_uuid, uu)==0 && B_interface && strlen(B_interface)) {
				proxy_info("Received PROXYSQL CLUSTER_NODE_UUID from %s:%d : %s\n", sess->client_myds->addr.addr, sess->client_myds->addr.port, query_no_space+l);
				if (sess->proxysql_node_address==NULL) {
					sess->proxysql_node_address = new ProxySQL_Node_Address(sess->client_myds->addr.addr, sess->client_myds->addr.port);
					sess->proxysql_node_address->uuid = strdup(A_uuid);
					if (sess->proxysql_node_address->admin_mysql_ifaces) {
						free(sess->proxysql_node_address->admin_mysql_ifaces);
					}
					sess->proxysql_node_address->admin_mysql_ifaces = strdup(B_interface);
					proxy_info("Created new link with Cluster node %s:%d : %s at interface %s\n", sess->client_myds->addr.addr, sess->client_myds->addr.port, A_uuid, B_interface);
					SPA->send_ok_msg_to_client(sess, NULL, 0, query_no_space);
					free(A_uuid);
					free(B_interface);
					return false;
				} else {
					if (strcmp(A_uuid, sess->proxysql_node_address->uuid)) {
						proxy_error("Cluster node %s:%d is sending a new UUID : %s . Former UUID : %s . Exiting client\n", sess->client_myds->addr.addr, sess->client_myds->addr.port, A_uuid, sess->proxysql_node_address->uuid);
						SPA->send_error_msg_to_client(sess, (char *)"Received PROXYSQL CLUSTER_NODE_UUID with a new UUID not matching the previous one");
						sess->client_myds->shut_soft();
						free(A_uuid);
						free(B_interface);
						return false;
					} else {
						proxy_info("Cluster node %s:%d is sending again its UUID : %s\n", sess->client_myds->addr.addr, sess->client_myds->addr.port, A_uuid);
						SPA->send_ok_msg_to_client(sess, NULL, 0, query_no_space);
						free(A_uuid);
						free(B_interface);
						return false;
					}
				}
				free(A_uuid);
				free(B_interface);
				return false;
			} else {
				proxy_warning("Received PROXYSQL CLUSTER_NODE_UUID from %s:%d with invalid format: %s . Exiting client\n", sess->client_myds->addr.addr, sess->client_myds->addr.port, query_no_space+l);
				SPA->send_error_msg_to_client(sess, (char *)"Received PROXYSQL CLUSTER_NODE_UUID with invalid format");
				sess->client_myds->shut_soft();
				return false;
			}
		} else {
			proxy_warning("Received PROXYSQL CLUSTER_NODE_UUID from %s:%d with invalid format: %s . Exiting client\n", sess->client_myds->addr.addr, sess->client_myds->addr.port, query_no_space+l);
			SPA->send_error_msg_to_client(sess, (char *)"Received PROXYSQL CLUSTER_NODE_UUID with invalid format");
			sess->client_myds->shut_soft();
			return false;
		}
	}
	if (query_no_space_length==sizeof("PROXYSQL READONLY") - 1 && !strncasecmp("PROXYSQL READONLY",query_no_space, query_no_space_length)) {
		// this command enables admin_read_only , so the admin module is in read_only mode
#ifdef PROXYSQL40
		proxy_info("Received PROXYSQL READONLY command: forcing read-only mode (FORCED_RO)\n");
#else
		proxy_info("Received PROXYSQL READONLY command\n");
#endif /* PROXYSQL40 */
		ProxySQL_Admin *SPA=(ProxySQL_Admin *)pa;
#ifdef PROXYSQL40
		SPA->set_ro_mode(ADMIN_RO_MODE_FORCED_RO);
#else
		SPA->set_read_only(true);
#endif /* PROXYSQL40 */
		SPA->send_ok_msg_to_client(sess, NULL, 0, query_no_space);
		return false;
	}
	if (query_no_space_length==sizeof("PROXYSQL READWRITE") - 1 && !strncasecmp("PROXYSQL READWRITE",query_no_space, query_no_space_length)) {
		// this command disables admin_read_only , so the admin module won't be in read_only mode
#ifdef PROXYSQL40
		proxy_info("Received PROXYSQL WRITE command: forcing read-write mode (FORCED_RW)\n");
#else
		proxy_info("Received PROXYSQL WRITE command\n");
#endif /* PROXYSQL40 */
		ProxySQL_Admin *SPA=(ProxySQL_Admin *)pa;
#ifdef PROXYSQL40
		SPA->set_ro_mode(ADMIN_RO_MODE_FORCED_RW);
		SPA->send_ok_msg_to_client(sess, NULL, 0, query_no_space);
		return false;
	}
	if (query_no_space_length==strlen("PROXYSQL READONLY AUTO") && !strncasecmp("PROXYSQL READONLY AUTO",query_no_space, query_no_space_length)) {
		// returns read-only control to the cluster leader election (AUTO mode)
		proxy_info("Received PROXYSQL READONLY AUTO command\n");
		ProxySQL_Admin *SPA=(ProxySQL_Admin *)pa;
		SPA->set_ro_mode(ADMIN_RO_MODE_AUTO);
#else
		SPA->set_read_only(false);
#endif /* PROXYSQL40 */
		SPA->send_ok_msg_to_client(sess, NULL, 0, query_no_space);
		return false;
	}
	if (query_no_space_length == sizeof("PROXYSQL START") - 1 && !strncasecmp("PROXYSQL START", query_no_space, query_no_space_length)) {

		proxy_info("Received PROXYSQL START command\n");
		ProxySQL_Admin* SPA = (ProxySQL_Admin*)pa;
		bool rc = false;

		if (admin_nostart_) {
#ifdef PROXYSQL40
			// Close the startup gate before releasing the main thread into
			// phase 3, so no other Admin command runs during the plugin lifecycle.
			proxysql_startup_gate_close_for_start();
#endif /* PROXYSQL40 */
			rc = __sync_bool_compare_and_swap(&GloVars.global.nostart, 1, 0);
		}

		if (rc) {
			// --- MySQL module ---
			proxy_debug(PROXY_DEBUG_ADMIN, 4, "Starting ProxySQL MySQL module\n");
			__sync_bool_compare_and_swap(&GloMTH->status_variables.threads_initialized, 1, 0);
			while (__sync_fetch_and_add(&GloMTH->status_variables.threads_initialized, 0) == 1) {
				usleep(1000);
			}

			// --- PgSQL module ---
			proxy_debug(PROXY_DEBUG_ADMIN, 4, "Starting ProxySQL PgSQL module\n");
			__sync_bool_compare_and_swap(&GloPTH->status_variables.threads_initialized, 1, 0);
			while (__sync_fetch_and_add(&GloPTH->status_variables.threads_initialized, 0) == 1) {
				usleep(1000);
			}

			// --- Common startup logging ---
			proxy_info("ProxySQL MySQL and PgSQL modules started successfully\n");
			SPA->send_ok_msg_to_client(sess, NULL, 0, query_no_space);
		}
		else {
			proxy_warning("ProxySQL was already started when received PROXYSQL START command\n");
			SPA->send_error_msg_to_client(sess, (char*)"ProxySQL already started");
		}

		return false;
	}

	if (query_no_space_length==sizeof("PROXYSQL RESTART") - 1 && !strncasecmp("PROXYSQL RESTART",query_no_space, query_no_space_length)) {
		proxy_info("Received PROXYSQL RESTART command\n");
#ifndef PROXYSQL40
		// This function was introduced into 'prometheus::Registry' for being
		// able to do a complete reset of all the 'prometheus counters'. It
		// shall only be used during ProxySQL shutdown phases.
		GloVars.prometheus_registry->ResetCounters();
#endif /* !PROXYSQL40 */
		__sync_bool_compare_and_swap(&glovars.shutdown,0,1);
		glovars.reload=1;
		return false;
	}

	if (query_no_space_length == sizeof("PROXYSQL STOP") - 1 && !strncasecmp("PROXYSQL STOP", query_no_space, query_no_space_length)) {

		proxy_info("Received PROXYSQL STOP command\n");
		ProxySQL_Admin* SPA = (ProxySQL_Admin*)pa;

		if (admin_nostart_) {
			if (__sync_fetch_and_add((uint8_t*)(&GloVars.global.nostart), 0)) {
				SPA->send_error_msg_to_client(sess, (char*)"ProxySQL MySQL and PgSQL modules are not running; cannot stop");
				return false;
			}
		}

		char buf[32];

		// ----- MySQL module stop -----
		int admin_old_wait_timeout =
			GloMTH->set_int_variable_and_commit("wait_timeout", "0");
		GloMTH->signal_all_threads(0);
		GloMTH->stop_listeners();
		snprintf(buf, sizeof(buf), "%d", admin_old_wait_timeout);
		(void)GloMTH->set_int_variable_and_commit("wait_timeout", buf);

		// ----- PgSQL module stop -----
		admin_old_wait_timeout = GloPTH->get_variable_int((char*)"wait_timeout");
		GloPTH->set_variable((char*)"wait_timeout", (char*)"0");
		GloPTH->commit();
		GloPTH->signal_all_threads(0);
		GloPTH->stop_listeners();
		snprintf(buf, sizeof(buf), "%d", admin_old_wait_timeout);
		GloPTH->set_variable((char*)"wait_timeout", buf);
		GloPTH->commit();

		// ----- Common shutdown actions -----
		glovars.reload = 2;

#ifndef PROXYSQL40
		// v4 resets after plugin and worker shutdown in phase 4.
		if (GloVars.prometheus_registry)
			GloVars.prometheus_registry->ResetCounters();
#endif /* !PROXYSQL40 */

		// Teardown drains this Admin client before deleting SPA. Acknowledge
		// the request and return so the session can flush its reply and exit;
		// waiting here for reload would deadlock against shutdown_threads().
		// STOP rebuilds Admin in --no-start mode; clients reconnect afterward.
		SPA->send_ok_msg_to_client(sess, "ProxySQL stop requested", 0, query_no_space);
		// Admin exits its I/O loop once shutdown is set. Drain both protocol
		// buffers, including TLS ciphertext, while this client is still live.
		if (!proxysql_drain_admin_response(*sess->client_myds, 1000)) {
			proxy_warning("STOP response did not fully drain before shutdown\n");
		}
		__sync_bool_compare_and_swap(&glovars.shutdown, 0, 1);
		GloMTH->signal_all_threads(0);
		GloPTH->signal_all_threads(0);

		return false;
	}

	if (query_no_space_length==sizeof("PROXYSQL PAUSE") - 1 && !strncasecmp("PROXYSQL PAUSE",query_no_space, query_no_space_length)) {
		proxy_info("Received PROXYSQL PAUSE command\n");
		ProxySQL_Admin *SPA=(ProxySQL_Admin *)pa;
		if (admin_nostart_) {
			if (__sync_fetch_and_add((uint8_t *)(&GloVars.global.nostart),0)) {
				SPA->send_error_msg_to_client(sess, (char *)"ProxySQL MySQL and PgSQL modules are not running; cannot pause");
				return false;
			}
		}

		if (admin_proxysql_mysql_paused && admin_proxysql_pgsql_paused) {
			SPA->send_error_msg_to_client(sess, (char*)"ProxySQL MySQL and PgSQL modules are already paused; cannot be paused again.");
			return false;
		}

		if (admin_proxysql_mysql_paused==false) {
			// to speed up this process we first change poll_timeout to 10
			// MySQL_thread will call poll() with a maximum timeout of 10ms
			admin_old_wait_timeout =
				GloMTH->set_int_variable_and_commit("poll_timeout", "10");
			GloMTH->signal_all_threads(0);
			GloMTH->stop_listeners();
			admin_proxysql_mysql_paused=true;
			// we now rollback poll_timeout
			char buf[32];
			snprintf(buf, sizeof(buf), "%d", admin_old_wait_timeout);
			(void)GloMTH->set_int_variable_and_commit("poll_timeout", buf);
		}

		if (admin_proxysql_pgsql_paused == false) {
			// to speed up this process we first change poll_timeout to 10
			// PgSQL_thread will call poll() with a maximum timeout of 10ms
			admin_old_wait_timeout = GloPTH->get_variable_int((char*)"poll_timeout");
			GloPTH->set_variable((char*)"poll_timeout", (char*)"10");
			GloPTH->commit();
			GloPTH->signal_all_threads(0);
			GloPTH->stop_listeners();
			admin_proxysql_pgsql_paused = true;
			// we now rollback poll_timeout
			char buf[32];
			snprintf(buf, sizeof(buf), "%d", admin_old_wait_timeout);
			GloPTH->set_variable((char*)"poll_timeout", buf);
			GloPTH->commit();
		}

		if (admin_proxysql_mysql_paused || admin_proxysql_pgsql_paused) {
			SPA->send_ok_msg_to_client(sess, NULL, 0, query_no_space);
		}

		return false;
	}

	if (query_no_space_length==sizeof("PROXYSQL RESUME") - 1 && !strncasecmp("PROXYSQL RESUME",query_no_space, query_no_space_length)) {
		proxy_info("Received PROXYSQL RESUME command\n");
		ProxySQL_Admin *SPA=(ProxySQL_Admin *)pa;
		if (admin_nostart_) {
			if (__sync_fetch_and_add((uint8_t *)(&GloVars.global.nostart),0)) {
				SPA->send_error_msg_to_client(sess, (char *)"ProxySQL MySQL and PgSQL modules are not running; cannot resume.");
				return false;
			}
		}

		if (admin_proxysql_mysql_paused == false && admin_proxysql_pgsql_paused == false) {
			SPA->send_error_msg_to_client(sess, (char*)"ProxySQL MySQL and PgSQL modules are not paused; cannot resume");
			return false;
		}

		if (admin_proxysql_mysql_paused==true) {
			// to speed up this process we first change poll_timeout to 10
			// MySQL_thread will call poll() with a maximum timeout of 10ms
			admin_old_wait_timeout =
				GloMTH->set_int_variable_and_commit("poll_timeout", "10");
			GloMTH->signal_all_threads(0);
			GloMTH->start_listeners();
			//char buf[32];
			//sprintf(buf,"%d",old_wait_timeout);
			//GloMTH->set_variable((char *)"poll_timeout",buf);
			//GloMTH->commit();
			admin_proxysql_mysql_paused=false;
			// we now rollback poll_timeout
			char buf[32];
			snprintf(buf, sizeof(buf), "%d", admin_old_wait_timeout);
			(void)GloMTH->set_int_variable_and_commit("poll_timeout", buf);
		}

		if (admin_proxysql_pgsql_paused == true) {
			// to speed up this process we first change poll_timeout to 10
			// MySQL_thread will call poll() with a maximum timeout of 10ms
			admin_old_wait_timeout = GloPTH->get_variable_int((char*)"poll_timeout");
			GloPTH->set_variable((char*)"poll_timeout", (char*)"10");
			GloPTH->commit();
			GloPTH->signal_all_threads(0);
			GloPTH->start_listeners();
			//char buf[32];
			//sprintf(buf,"%d",old_wait_timeout);
			//GloPTH->set_variable((char *)"poll_timeout",buf);
			//GloPTH->commit();
			admin_proxysql_pgsql_paused = false;
			// we now rollback poll_timeout
			char buf[32];
			snprintf(buf, sizeof(buf), "%d", admin_old_wait_timeout);
			GloPTH->set_variable((char*)"poll_timeout", buf);
			GloPTH->commit();
		}

		if (admin_proxysql_mysql_paused == false || admin_proxysql_pgsql_paused == false) {
			SPA->send_ok_msg_to_client(sess, NULL, 0, query_no_space);
		}

		return false;
	}

	if (query_no_space_length==sizeof("PROXYSQL SHUTDOWN SLOW") - 1 && !strncasecmp("PROXYSQL SHUTDOWN SLOW",query_no_space, query_no_space_length)) {
		glovars.proxy_restart_on_error=false;
		glovars.reload=0;
		proxy_info("Received PROXYSQL SHUTDOWN SLOW command\n");
		__sync_bool_compare_and_swap(&glovars.shutdown,0,1);
		return false;
	}

	if (query_no_space_length==sizeof("PROXYSQL FLUSH LOGS") - 1 && !strncasecmp("PROXYSQL FLUSH LOGS",query_no_space, query_no_space_length)) {
		proxy_info("Received PROXYSQL FLUSH LOGS command\n");
		ProxySQL_Admin *SPA=(ProxySQL_Admin *)pa;
		SPA->flush_logs();
		SPA->send_ok_msg_to_client(sess, NULL, 0, query_no_space);
		return false;
	}

	if (query_no_space_length==sizeof("PROXYSQL FLUSH QUERY CACHE") - 1 && !strncasecmp("PROXYSQL FLUSH QUERY CACHE",query_no_space, query_no_space_length)) {
		proxy_info("Received PROXYSQL FLUSH QUERY CACHE command\n");
		ProxySQL_Admin *SPA=(ProxySQL_Admin *)pa;
		if (GloMyQC) {
			GloMyQC->flush();
		}
		//if (GloPgQC) {
		//	GloPgQC->flush();
		//}
		SPA->send_ok_msg_to_client(sess, NULL, 0, query_no_space);
		return false;
	}

	if (query_no_space_length == sizeof("PROXYSQL FLUSH MYSQL QUERY CACHE") - 1 && !strncasecmp("PROXYSQL FLUSH MYSQL QUERY CACHE", query_no_space, query_no_space_length)) {
		proxy_info("Received PROXYSQL FLUSH MYSQL QUERY CACHE command\n");
		ProxySQL_Admin* SPA = (ProxySQL_Admin*)pa;
		if (GloMyQC) {
			GloMyQC->flush();
		}
		SPA->send_ok_msg_to_client(sess, NULL, 0, query_no_space);
		return false;
	}

	if (query_no_space_length == sizeof("PROXYSQL FLUSH PGSQL QUERY CACHE") - 1 && !strncasecmp("PROXYSQL FLUSH PGSQL QUERY CACHE", query_no_space, query_no_space_length)) {
		proxy_info("Received PROXYSQL FLUSH PGSQL QUERY CACHE command\n");
		ProxySQL_Admin* SPA = (ProxySQL_Admin*)pa;
		uint64_t count = 0;
		if (GloPgQC) {
			count = GloPgQC->flush();
		}
		SPA->send_ok_msg_to_client(sess, NULL, (int)count, "DELETE ");
		return false;
	}

	if (!strcasecmp("PROXYSQL FLUSH MYSQL CLIENT HOSTS", query_no_space)) {
		proxy_info("Received PROXYSQL FLUSH MYSQL CLIENT HOSTS command\n");
		ProxySQL_Admin *SPA=(ProxySQL_Admin *)pa;
		if (GloMTH) {
			GloMTH->flush_client_host_cache();
		}
		SPA->send_ok_msg_to_client(sess, NULL, 0, query_no_space);
		return false;
	}

	if (!strcasecmp("PROXYSQL FLUSH PGSQL CLIENT HOSTS", query_no_space)) {
		proxy_info("Received PROXYSQL FLUSH PGSQL CLIENT HOSTS command\n");
		ProxySQL_Admin* SPA = (ProxySQL_Admin*)pa;
		if (GloPTH) {
			GloPTH->flush_client_host_cache();
		}
		SPA->send_ok_msg_to_client(sess, NULL, 0, query_no_space);
		return false;
	}

	static const char *flush_pass_query = "PROXYSQL FLUSH PASSTHROUGH_AUTH_CACHE";
	static const size_t flush_pass_query_len = sizeof("PROXYSQL FLUSH PASSTHROUGH_AUTH_CACHE") - 1;
	if (
		query_no_space_length == static_cast<int>(flush_pass_query_len)
		&& !strncasecmp(flush_pass_query, query_no_space, flush_pass_query_len)
	) {
		proxy_info("Received PROXYSQL FLUSH PASSTHROUGH_AUTH_CACHE command\n");
		ProxySQL_Admin *SPA = (ProxySQL_Admin *)pa;
		if (GloMyPTAuthCache) {
			GloMyPTAuthCache->clear();
		}
		SPA->send_ok_msg_to_client(sess, NULL, 0, query_no_space);
		return false;
	}

	{
		static const char *pt_prefix = "PROXYSQL FLUSH PASSTHROUGH_AUTH_CACHE FOR USER ";
		static const size_t pt_prefix_len = sizeof("PROXYSQL FLUSH PASSTHROUGH_AUTH_CACHE FOR USER ") - 1;
		if (query_no_space_length > pt_prefix_len
			&& !strncasecmp(pt_prefix, query_no_space, pt_prefix_len)) {
			const char *user_start = query_no_space + pt_prefix_len;
			while (*user_start == ' ' || *user_start == '\t') user_start++;
			std::string user_arg(user_start);
			while (!user_arg.empty()
				&& (user_arg.back() == ' '
					|| user_arg.back() == '\t'
					|| user_arg.back() == ';')) {
				user_arg.pop_back();
			}
			if (user_arg.size() >= 2 && (
				(user_arg.front() == '\'' && user_arg.back() == '\'')
				|| (user_arg.front() == '"'  && user_arg.back() == '"')
				|| (user_arg.front() == '`'  && user_arg.back() == '`'))) {
				user_arg = user_arg.substr(1, user_arg.size() - 2);
			}
			proxy_info("Received PROXYSQL FLUSH PASSTHROUGH_AUTH_CACHE FOR USER '%s' command\n", user_arg.c_str());
			ProxySQL_Admin *SPA = (ProxySQL_Admin *)pa;
			if (GloMyPTAuthCache) {
				GloMyPTAuthCache->evict(user_arg);
			}
			SPA->send_ok_msg_to_client(sess, NULL, 0, query_no_space);
			return false;
		}
	}

	if (query_no_space_length==sizeof("PROXYSQL FLUSH CONFIGDB") - 1 && !strncasecmp("PROXYSQL FLUSH CONFIGDB",query_no_space, query_no_space_length)) { // see #923
		proxy_info("Received %s command\n", query_no_space);
		proxy_warning("A misconfigured configdb will cause undefined behaviors\n");
		ProxySQL_Admin *SPA=(ProxySQL_Admin *)pa;
		SPA->flush_configdb_locked();
		SPA->send_ok_msg_to_client(sess, NULL, 0, query_no_space);
		return false;
	}

#ifdef DEBUG
	if (query_no_space_length == sizeof("PROXYSQL FLUSH STATS") - 1 && !strncasecmp("PROXYSQL FLUSH STATS", query_no_space, query_no_space_length)) {
		proxy_info("Received PROXYSQL FLUSH STATS command\n");
		ProxySQL_Admin *SPA = (ProxySQL_Admin *)pa;
		SPA->flush_stats();
		SPA->send_ok_msg_to_client(sess, NULL, 0, query_no_space);
		return false;
	}

	if (query_no_space_length == sizeof("PROXYSQL FLUSH MYSQL STATS") - 1 && !strncasecmp("PROXYSQL FLUSH MYSQL STATS", query_no_space, query_no_space_length)) {
		proxy_info("Received PROXYSQL FLUSH MYSQL STATS command\n");
		ProxySQL_Admin *SPA = (ProxySQL_Admin *)pa;
		SPA->flush_mysql_stats();
		SPA->send_ok_msg_to_client(sess, NULL, 0, query_no_space);
		return false;
	}

	if (query_no_space_length == sizeof("PROXYSQL FLUSH PGSQL STATS") - 1 && !strncasecmp("PROXYSQL FLUSH PGSQL STATS", query_no_space, query_no_space_length)) {
		proxy_info("Received PROXYSQL FLUSH PGSQL STATS command\n");
		ProxySQL_Admin *SPA = (ProxySQL_Admin *)pa;
		SPA->flush_pgsql_stats();
		SPA->send_ok_msg_to_client(sess, NULL, 0, query_no_space);
		return false;
	}
#endif // DEBUG

#ifdef PROXYSQLTSDB
	if (query_no_space_length == sizeof("PROXYSQL TSDB DOWNSAMPLE") - 1 && !strncasecmp("PROXYSQL TSDB DOWNSAMPLE", query_no_space, query_no_space_length)) {
		proxy_info("Received PROXYSQL TSDB DOWNSAMPLE command\n");
		if (GloProxyStats) {
			GloProxyStats->tsdb_downsample_metrics();
		}
		ProxySQL_Admin *SPA = (ProxySQL_Admin *)pa;
		SPA->send_ok_msg_to_client(sess, NULL, 0, query_no_space);
		return false;
	}
#endif

	if (strcasecmp("PROXYSQL RELOAD TLS",query_no_space) == 0) {
		proxy_info("Received %s command\n", query_no_space);
		ProxySQL_Admin *SPA=(ProxySQL_Admin *)pa;
		std::string s;
		int rc = ProxySQL_create_or_load_TLS(false, s);
		if (rc == 0) {
			SPA->send_ok_msg_to_client(sess, s.length() ? (char*)s.c_str() : NULL, 0, query_no_space);
		} else {
			SPA->send_error_msg_to_client(sess, s.length() ? (char *)s.c_str() : (char *)"RELOAD TLS failed");
		}
		return false;
	}

	if (strncasecmp("PROXYSQL SET CONFIG FILE ", query_no_space, 25) == 0) {
		proxy_info("Received %s command\n", query_no_space);
		ProxySQL_Admin *SPA=(ProxySQL_Admin *)pa;

		char *file_path = trim_spaces_and_quotes_in_place(query_no_space + 25);

		if (GloVars.configfile_open) {
			GloVars.confFile->CloseFile();
		}
		free(GloVars.config_file);

		GloVars.config_file = strdup(file_path);
		if (GloVars.confFile->OpenFile(GloVars.config_file)) {
			GloVars.configfile_open = true;
			SPA->send_ok_msg_to_client(sess, NULL, 0, query_no_space);
		} else {
			SPA->send_error_msg_to_client(sess, "Invalid config file");
		}

		return false;
	}

#ifndef NOJEM
	if (query_no_space_length==sizeof("PROXYSQL MEMPROFILE START") - 1 && !strncasecmp("PROXYSQL MEMPROFILE START",query_no_space, query_no_space_length)) {
		bool en=true;
		mallctl("prof.active", NULL, NULL, &en, sizeof(bool));
		SPA->send_ok_msg_to_client(sess, NULL, 0, query_no_space);
		return false;
	}
	if (query_no_space_length==sizeof("PROXYSQL MEMPROFILE STOP") - 1 && !strncasecmp("PROXYSQL MEMPROFILE STOP",query_no_space, query_no_space_length)) {
		bool en=false;
		mallctl("prof.active", NULL, NULL, &en, sizeof(bool));
		SPA->send_ok_msg_to_client(sess, NULL, 0, query_no_space);
		return false;
	}
#endif

#ifdef WITHGCOV
	if (query_no_space_length==sizeof("PROXYSQL GCOV DUMP") - 1 && !strncasecmp("PROXYSQL GCOV DUMP",query_no_space, query_no_space_length)) {
		proxy_info("Received %s command\n", query_no_space);
		__gcov_dump();
		SPA->send_ok_msg_to_client(sess, NULL, 0, query_no_space);
		return false;
	}
	if (query_no_space_length==sizeof("PROXYSQL GCOV RESET") - 1 && !strncasecmp("PROXYSQL GCOV RESET",query_no_space, query_no_space_length)) {
		proxy_info("Received %s command\n", query_no_space);
		__gcov_reset();
		SPA->send_ok_msg_to_client(sess, NULL, 0, query_no_space);
		return false;
	}
#endif

	if (query_no_space_length==sizeof("PROXYSQL KILL") - 1 && !strncasecmp("PROXYSQL KILL",query_no_space, query_no_space_length)) {
		proxy_info("Received PROXYSQL KILL command\n");
	#ifdef DEBUG
		// In debug builds prefer coordinated shutdown to avoid teardown races.
		__sync_bool_compare_and_swap(&glovars.shutdown,0,1);
		return false;
	#else
		exit(EXIT_SUCCESS);
	#endif
	}

	if (query_no_space_length==sizeof("PROXYSQL SHUTDOWN") - 1 && !strncasecmp("PROXYSQL SHUTDOWN",query_no_space, query_no_space_length)) {
		// in 2.1 , PROXYSQL SHUTDOWN behaves like PROXYSQL KILL : quick exit
		// the former PROXYQL SHUTDOWN is now replaced with PROXYSQL SHUTDOWN SLOW
		proxy_info("Received PROXYSQL SHUTDOWN command\n");
	#ifdef DEBUG
		// In debug builds prefer coordinated shutdown to avoid teardown races.
		__sync_bool_compare_and_swap(&glovars.shutdown,0,1);
		return false;
	#else
		exit(EXIT_SUCCESS);
	#endif
	}

	return true;
}

// Creates a masked copy of the query string for logging, masking sensitive values like API keys
// Returns a newly allocated string that must be freed by the caller
static char* mask_sensitive_values_in_query(const char* query) {
	if (!query || !strstr(query, "_key="))
		return strdup(query);

	char* masked = strdup(query);
	char* key_pos = strstr(masked, "_key=");
	if (key_pos) {
		key_pos += 5; // Move past "_key="
		char* value_start = key_pos;
		// Find the end of the value (either single quote, space, or end of string)
		char* value_end = value_start;
		if (*value_start == '\'') {
			value_start++; // Skip opening quote
			value_end = value_start;
			while (*value_end && *value_end != '\'')
				value_end++;
		} else {
			while (*value_end && *value_end != ' ' && *value_end != '\0')
				value_end++;
		}

		size_t value_len = value_end - value_start;
		if (value_len > 2) {
			// Keep first 2 chars, mask the rest
			for (size_t i = 2; i < value_len; i++) {
				value_start[i] = 'x';
			}
		}
	}
	return masked;
}

/**
 * @brief Checks if a given variable name is considered sensitive (e.g., passwords, credentials).
 *
 * This function identifies variable names that, if logged in plaintext, could
 * expose sensitive information.
 *
 * @param var_name The name of the variable to check.
 * @return True if the variable name is sensitive, false otherwise.
 */
static bool is_sensitive_set_variable_name(const char* var_name) {
	if (var_name == NULL) {
		return false;
	}
	return strstr(var_name, "password") ||
		strcmp(var_name, "mysql-default_authentication_plugin") == 0 ||
		strcmp(var_name, "admin-admin_credentials") == 0;
}

// Returns true if the given name is either a known mysql or admin global variable.
bool is_valid_global_variable(const char *var_name) {
	if (var_name == NULL) {
		return false;
	}
	const std::string_view name = var_name;

	if (name.size() > 6 && name.compare(0, 6, "mysql-") == 0 && GloMTH->has_variable(var_name + 6)) {
		return true;
	} else if (name.size() > 6 && name.compare(0, 6, "pgsql-") == 0 && GloPTH->has_variable(var_name + 6)) {
		return true;
	} else if (name.size() > 6 && name.compare(0, 6, "admin-") == 0 && SPA->has_variable(var_name + 6)) {
		return true;
	#ifdef PROXYSQLTSDB
	} else if (name.size() > 5 && name.compare(0, 5, "tsdb-") == 0 && GloProxyStats && GloProxyStats->has_variable(var_name + 5)) {
		return true;
	#endif
	} else if (name.size() > 5 && name.compare(0, 5, "ldap-") == 0 && GloMyLdapAuth && GloMyLdapAuth->has_variable(var_name + 5)) {
		return true;
	} else if (name.size() > 13 && name.compare(0, 13, "sqliteserver-") == 0 && GloSQLite3Server && GloSQLite3Server->has_variable(var_name + 13)) {
		return true;
	#ifdef PROXYSQLCLICKHOUSE
	} else if (name.size() > 11 && name.compare(0, 11, "clickhouse-") == 0 && GloClickHouseServer && GloClickHouseServer->has_variable(var_name + 11)) {
		return true;
	#endif /* PROXYSQLCLICKHOUSE */
	// `mcp-*`, `genai-*`, and `mysqlx-*` variables live in plugins
	// (carve-out Steps 4.C and 5).  Core no longer holds an
	// authoritative list, so we accept their namespaced tokens as valid
	// global_variables keys here so
	// the SET / UPDATE admin path can reach `main.global_variables`.
	// The owning plugin's `LOAD {MCP,GENAI,MYSQLX} VARIABLES TO RUNTIME` is what
	// actually validates each name at push-into-runtime time.
	//
	// Trade-off: a typo (e.g. `SET mcp-prot=9090`) reaches the owning
	// namespace. The plugin then rejects or ignores it according to its
	// LOAD contract. Acceptable until a chassis-side
	// `register_variable_namespace` ABI exists.
	//
	// Step 7 removed the surrounding `#ifdef PROXYSQLGENAI` — these
	// loose prefix checks are unconditional now: SET only succeeds
	// at write-into-runtime time when the genai plugin is loaded.
	} else if (name.size() > 4 && name.compare(0, 4, "mcp-") == 0) {
		return true;
	} else if (name.size() > 6 && name.compare(0, 6, "genai-") == 0) {
		return true;
	} else if (name.size() > 7 && name.compare(0, 7, "mysqlx-") == 0) {
		return true;
	} else {
		return false;
	}
}

enum class admin_set_scope { implicit, session, local, global };

static bool is_admin_set_whitespace(char character) {
	return character == ' ' || (character >= '\t' && character <= '\r');
}

static admin_set_scope strip_admin_set_scope(char*& variable_name) {
	while (is_admin_set_whitespace(*variable_name)) {
		++variable_name;
	}

	struct scope_token_t {
		const char* token;
		admin_set_scope scope;
	};
	const scope_token_t scope_tokens[] = {
		{"SESSION", admin_set_scope::session},
		{"LOCAL", admin_set_scope::local},
		{"GLOBAL", admin_set_scope::global},
	};

	for (const auto& scope_token : scope_tokens) {
		const size_t token_length = strlen(scope_token.token);
		if (strncasecmp(variable_name, scope_token.token, token_length) == 0 && is_admin_set_whitespace(variable_name[token_length])) {
			variable_name += token_length;
			while (is_admin_set_whitespace(*variable_name)) {
				++variable_name;
			}
			return scope_token.scope;
		}
	}

	return admin_set_scope::implicit;
}

static bool is_ignored_mysql_variable(const char* variable_name) {
	return std::any_of(mysql_variables.ignore_vars.cbegin(), mysql_variables.ignore_vars.cend(),
		[variable_name](const std::string& ignored) {
			return strcasecmp(ignored.c_str(), variable_name) == 0;
		});
}

static bool is_ignored_scoped_set(char* assignments) {
	std::string mutable_assignments(assignments);
	char* assignment = mutable_assignments.data();
	bool has_assignment = false;
	char quote = '\0';
	int parenthesis_depth = 0;

	for (char* current = assignment;; ++current) {
		if (quote != '\0') {
			if (*current == '\\' && quote != '`' && current[1] != '\0') {
				++current;
			} else if (*current == quote) {
				quote = '\0';
			}
		} else if (*current == '\'' || *current == '"' || *current == '`') {
			quote = *current;
		} else if (*current == '(') {
			++parenthesis_depth;
		} else if (*current == ')') {
			if (parenthesis_depth == 0) {
				return false;
			}
			--parenthesis_depth;
		}

		if ((*current != ',' || quote != '\0' || parenthesis_depth != 0) && *current != '\0') {
			continue;
		}
		if (*current == '\0' && (quote != '\0' || parenthesis_depth != 0)) {
			return false;
		}

		const bool at_end = *current == '\0';
		*current = '\0';
		char* equals = strchr(assignment, '=');
		if (equals == NULL) {
			return false;
		}
		*equals = '\0';
		char* variable_name = trim_spaces_in_place(assignment);
		const admin_set_scope scope = strip_admin_set_scope(variable_name);
		if ((scope != admin_set_scope::session && scope != admin_set_scope::local) || !is_ignored_mysql_variable(variable_name)) {
			return false;
		}
		has_assignment = true;

		if (at_end) {
			break;
		}
		assignment = current + 1;
	}

	return has_assignment;
}


// This method translates a 'SET variable=value' command into an equivalent UPDATE. It doesn't yes support setting
// multiple variables at once.
//
// It modifies the original query.
template <typename S>
bool admin_handler_command_set(char *query_no_space, unsigned int query_no_space_length, S* sess, ProxySQL_Admin *pa, char **q, unsigned int *ql) {
	bool skip_raw_query_log = strstr(query_no_space, (char *)"password") ||
		strstr(query_no_space, (char *)"admin-admin_credentials") ||
		strstr(query_no_space, (char *)"mysql-default_authentication_plugin");
	if (!skip_raw_query_log) { // issue #599
		proxy_debug(PROXY_DEBUG_ADMIN, 4, "Received command %s\n", query_no_space);
		if (strncasecmp(query_no_space,"set autocommit",sizeof("set autocommit") - 1)) {
			if (strncasecmp(query_no_space,"SET @@session.autocommit",sizeof("SET @@session.autocommit") - 1)) {
				char* masked_query = mask_sensitive_values_in_query(query_no_space);
				proxy_info("Received command %s\n", masked_query);
				free(masked_query);
			}
		}
	}

	if (is_ignored_scoped_set(query_no_space + sizeof("SET ") - 1)) {
		pa->send_ok_msg_to_client(sess, NULL, 0, query_no_space);
		return false;
	}

	// Get a pointer to the beginning of var=value entry and split to get var name and value
	char *set_entry = query_no_space + sizeof("SET ") - 1;
	char *untrimmed_var_name=NULL;
	char *var_value=NULL;
	c_split_2(set_entry, "=", &untrimmed_var_name, &var_value);

	// Trim spaces from var name to allow writing like 'var = value'
	char *var_name = trim_spaces_in_place(untrimmed_var_name);
	strip_admin_set_scope(var_name);

	if (is_sensitive_set_variable_name(var_name)) {
		proxy_info("Received SET command for %s\n", var_name);
	}

	bool run_query = false;
	// Check if the command tries to set a non-existing variable.
	if (strcmp(var_name,"mysql-init_connect")==0) {
		char *err_msg_fmt = (char *) "ERROR: Global variable '%s' is not configurable using SET command. You must run UPDATE global_variables";
		size_t buff_len = strlen(err_msg_fmt) + strlen(var_name) + 1;
		char *buff = (char *) malloc(buff_len);
		snprintf(buff, buff_len, err_msg_fmt, var_name);
		SPA->send_error_msg_to_client(sess, buff);
		free(buff);
		run_query = false;
	} else {
		if (!is_valid_global_variable(var_name)) {
			char *err_msg_fmt = (char *) "ERROR: Unknown global variable: '%s'.";
			size_t buff_len = strlen(err_msg_fmt) + strlen(var_name) + 1;
			char *buff = (char *) malloc(buff_len);
			snprintf(buff, buff_len, err_msg_fmt, var_name);
			SPA->send_error_msg_to_client(sess, buff);
			free(buff);
			run_query = false;
		} else {
			// Check if the value is a boolean literal that needs to be quoted as a string
			// to prevent SQLite from interpreting it as a boolean keyword (storing 1 or 0)
			bool is_boolean = (strcasecmp(var_value, "true") == 0 || strcasecmp(var_value, "false") == 0);
			const char *update_format;
			if (is_boolean) {
				update_format = (char *)"UPDATE global_variables SET variable_value='%s' WHERE variable_name='%s'";
			} else {
				update_format = (char *)"UPDATE global_variables SET variable_value=%s WHERE variable_name='%s'";
			}
			// Computed length is more than needed since it also counts the format modifiers (%s).
			size_t query_len = strlen(update_format) + strlen(var_name) + strlen(var_value) + 1;
			char *query = (char *)l_alloc(query_len);
			snprintf(query, query_len, update_format, var_value, var_name);

			run_query = true;
			l_free(*ql,*q);
			*q = query;
			*ql = strlen(*q) + 1;
		}
	}
	free(untrimmed_var_name);
	free(var_value);
	return run_query;
}

/* Note:
 * This function can modify the original query
 */
template <typename S>
bool admin_handler_command_load_or_save(char *query_no_space, unsigned int query_no_space_length, S* sess, ProxySQL_Admin *pa, char **q, unsigned int *ql) {
	proxy_debug(PROXY_DEBUG_ADMIN, 5, "Received command %s\n", query_no_space);
#ifdef PROXYSQL40
	if (pa->effective_read_only()) {
		pa->send_error_msg_to_client(sess, pa->read_only_command_error().c_str());
		return false;
	}
#endif /* PROXYSQL40 */

#ifdef DEBUG
	if ((query_no_space_length>11) && ( (!strncasecmp("SAVE DEBUG ", query_no_space, 11)) || (!strncasecmp("LOAD DEBUG ", query_no_space, 11))) ) {
		if (
			(query_no_space_length==sizeof("LOAD DEBUG TO MEMORY") - 1 && !strncasecmp("LOAD DEBUG TO MEMORY",query_no_space, query_no_space_length))
			||
			(query_no_space_length==sizeof("LOAD DEBUG TO MEM") - 1 && !strncasecmp("LOAD DEBUG TO MEM",query_no_space, query_no_space_length))
			||
			(query_no_space_length==sizeof("LOAD DEBUG FROM DISK") - 1 && !strncasecmp("LOAD DEBUG FROM DISK",query_no_space, query_no_space_length))
		) {
			proxy_info("Received %s command\n", query_no_space);
			// we are now copying the data from memory to disk
			// tables involved are:
			// * debug_levels
			// * debug_filters
			// We only delete from filters and not from levels because the
			// levels are hardcoded and fixed in number, while filters can
			// be arbitrary
			ProxySQL_Admin *SPA=(ProxySQL_Admin *)pa;
			SPA->admindb->execute("DELETE FROM main.debug_filters");
			SPA->admindb->execute("INSERT OR REPLACE INTO main.debug_levels SELECT * FROM disk.debug_levels");
			SPA->admindb->execute("INSERT INTO main.debug_filters SELECT * FROM disk.debug_filters");
			proxy_debug(PROXY_DEBUG_ADMIN, 4, "Loaded debug levels/filters to MEMORY\n");
			SPA->send_ok_msg_to_client(sess, NULL, 0, query_no_space);
			return false;
		}

		if (
			(query_no_space_length==sizeof("SAVE DEBUG FROM MEMORY") - 1 && !strncasecmp("SAVE DEBUG FROM MEMORY",query_no_space, query_no_space_length))
			||
			(query_no_space_length==sizeof("SAVE DEBUG FROM MEM") - 1 && !strncasecmp("SAVE DEBUG FROM MEM",query_no_space, query_no_space_length))
			||
			(query_no_space_length==sizeof("SAVE DEBUG TO DISK") - 1 && !strncasecmp("SAVE DEBUG TO DISK",query_no_space, query_no_space_length))
		) {
			proxy_info("Received %s command\n", query_no_space);
			// we are now copying the data from disk to memory
			// tables involved are:
			// * debug_levels
			// * debug_filters
			// We only delete from filters and not from levels because the
			// levels are hardcoded and fixed in number, while filters can
			// be arbitrary
			ProxySQL_Admin *SPA=(ProxySQL_Admin *)pa;
			SPA->admindb->execute("DELETE FROM disk.debug_filters");
			SPA->admindb->execute("INSERT OR REPLACE INTO disk.debug_levels SELECT * FROM main.debug_levels");
			SPA->admindb->execute("INSERT INTO disk.debug_filters SELECT * FROM main.debug_filters");
			proxy_debug(PROXY_DEBUG_ADMIN, 4, "Saved debug levels/filters to DISK\n");
			SPA->send_ok_msg_to_client(sess, NULL, 0, query_no_space);
			return false;
		}

		if (
			(query_no_space_length==sizeof("LOAD DEBUG FROM MEMORY") - 1 && !strncasecmp("LOAD DEBUG FROM MEMORY",query_no_space, query_no_space_length))
			||
			(query_no_space_length==sizeof("LOAD DEBUG FROM MEM") - 1 && !strncasecmp("LOAD DEBUG FROM MEM",query_no_space, query_no_space_length))
			||
			(query_no_space_length==sizeof("LOAD DEBUG TO RUNTIME") - 1 && !strncasecmp("LOAD DEBUG TO RUNTIME",query_no_space, query_no_space_length))
			||
			(query_no_space_length==sizeof("LOAD DEBUG TO RUN") - 1 && !strncasecmp("LOAD DEBUG TO RUN",query_no_space, query_no_space_length))
		) {
			proxy_info("Received %s command\n", query_no_space);
			ProxySQL_Admin *SPA=(ProxySQL_Admin *)pa;
			int rc=SPA->load_debug_to_runtime();
			if (rc) {
				proxy_debug(PROXY_DEBUG_ADMIN, 4, "Loaded debug levels/filters to RUNTIME\n");
				SPA->send_ok_msg_to_client(sess, NULL, 0, query_no_space);
			} else {
				proxy_debug(PROXY_DEBUG_ADMIN, 1, "Error while loading debug levels/filters to RUNTIME\n");
				SPA->send_error_msg_to_client(sess, (char *)"Error while loading debug levels/filters to RUNTIME");
			}
			return false;
		}

		if (
			(query_no_space_length==sizeof("SAVE DEBUG TO MEMORY") - 1 && !strncasecmp("SAVE DEBUG TO MEMORY",query_no_space, query_no_space_length))
			||
			(query_no_space_length==sizeof("SAVE DEBUG TO MEM") - 1 && !strncasecmp("SAVE DEBUG TO MEM",query_no_space, query_no_space_length))
			||
			(query_no_space_length==sizeof("SAVE DEBUG FROM RUNTIME") - 1 && !strncasecmp("SAVE DEBUG FROM RUNTIME",query_no_space, query_no_space_length))
			||
			(query_no_space_length==sizeof("SAVE DEBUG FROM RUN") - 1 && !strncasecmp("SAVE DEBUG FROM RUN",query_no_space, query_no_space_length))
		) {
			proxy_info("Received %s command\n", query_no_space);
			ProxySQL_Admin *SPA=(ProxySQL_Admin *)pa;
			SPA->save_debug_from_runtime();
			proxy_debug(PROXY_DEBUG_ADMIN, 4, "Saved debug levels/filters from RUNTIME\n");
			SPA->send_ok_msg_to_client(sess, NULL, 0, query_no_space);
			return false;
		}

	}
#endif /* DEBUG */

	if ((query_no_space_length>13) && ( (!strncasecmp("SAVE RESTAPI ", query_no_space, 13)) || (!strncasecmp("LOAD RESTAPI ", query_no_space, 13))) ) {

		if (FlushCommandWrapper(sess, "restapi", query_no_space, query_no_space_length) == true)
			return false;

		if (
			(query_no_space_length==sizeof("LOAD RESTAPI FROM MEMORY") - 1 && !strncasecmp("LOAD RESTAPI FROM MEMORY",query_no_space, query_no_space_length))
			||
			(query_no_space_length==sizeof("LOAD RESTAPI FROM MEM") - 1 && !strncasecmp("LOAD RESTAPI FROM MEM",query_no_space, query_no_space_length))
			||
			(query_no_space_length==sizeof("LOAD RESTAPI TO RUNTIME") - 1 && !strncasecmp("LOAD RESTAPI TO RUNTIME",query_no_space, query_no_space_length))
			||
			(query_no_space_length==sizeof("LOAD RESTAPI TO RUN") - 1 && !strncasecmp("LOAD RESTAPI TO RUN",query_no_space, query_no_space_length))
		) {
			proxy_info("Received %s command\n", query_no_space);
			ProxySQL_Admin *SPA=(ProxySQL_Admin *)pa;
			SPA->proxysql_restapi().load_restapi_to_runtime();
			proxy_debug(PROXY_DEBUG_ADMIN, 4, "Loaded restapito RUNTIME\n");
			SPA->send_ok_msg_to_client(sess, NULL, 0, query_no_space);
			return false;
		}

		if (
			(query_no_space_length==sizeof("LOAD RESTAPI FROM CONFIG") - 1 && !strncasecmp("LOAD RESTAPI FROM CONFIG",query_no_space, query_no_space_length))
		) {
			proxy_info("Received %s command\n", query_no_space);
			if (GloVars.configfile_open) {
				proxy_debug(PROXY_DEBUG_ADMIN, 4, "Loading from file %s\n", GloVars.config_file);
				if (GloVars.confFile->OpenFile(NULL)==true) {
					ProxySQL_Admin *SPA=(ProxySQL_Admin *)pa;
					int rows=0;
					rows=SPA->proxysql_config().Read_Restapi_from_configfile();
					proxy_debug(PROXY_DEBUG_ADMIN, 4, "Loaded restapi from CONFIG\n");
					SPA->send_ok_msg_to_client(sess, NULL, rows, query_no_space);
					GloVars.confFile->CloseFile();
				} else {
					proxy_debug(PROXY_DEBUG_ADMIN, 4, "Unable to open or parse config file %s\n", GloVars.config_file);
					char *s=(char *)"Unable to open or parse config file %s";
					char *m=(char *)malloc(strlen(s)+strlen(GloVars.config_file)+1);
					snprintf(m,strlen(s)+strlen(GloVars.config_file)+1,s,GloVars.config_file);
					SPA->send_error_msg_to_client(sess, m);
					free(m);
				}
			} else {
				proxy_debug(PROXY_DEBUG_ADMIN, 4, "Unknown config file\n");
				SPA->send_error_msg_to_client(sess, (char *)"Config file unknown");
			}
			return false;
		}

		if (
			(query_no_space_length==sizeof("SAVE RESTAPI TO MEMORY") - 1 && !strncasecmp("SAVE RESTAPI TO MEMORY",query_no_space, query_no_space_length))
			||
			(query_no_space_length==sizeof("SAVE RESTAPI TO MEM") - 1 && !strncasecmp("SAVE RESTAPI TO MEM",query_no_space, query_no_space_length))
			||
			(query_no_space_length==sizeof("SAVE RESTAPI FROM RUNTIME") - 1 && !strncasecmp("SAVE RESTAPI FROM RUNTIME",query_no_space, query_no_space_length))
			||
			(query_no_space_length==sizeof("SAVE RESTAPI FROM RUN") - 1 && !strncasecmp("SAVE RESTAPI FROM RUN",query_no_space, query_no_space_length))
		) {
			proxy_info("Received %s command\n", query_no_space);
			ProxySQL_Admin *SPA=(ProxySQL_Admin *)pa;
			SPA->save_scheduler_runtime_to_database(false);
			proxy_debug(PROXY_DEBUG_ADMIN, 4, "Saved scheduler from RUNTIME\n");
			SPA->send_ok_msg_to_client(sess, NULL, 0, query_no_space);
			return false;
		}
	}

	if ((query_no_space_length>15) && ( (!strncasecmp("SAVE SCHEDULER ", query_no_space, 15)) || (!strncasecmp("LOAD SCHEDULER ", query_no_space, 15))) ) {

		if (FlushCommandWrapper(sess, "scheduler", query_no_space, query_no_space_length) == true)
			return false;

		if (
			(query_no_space_length==sizeof("LOAD SCHEDULER FROM MEMORY") - 1 && !strncasecmp("LOAD SCHEDULER FROM MEMORY",query_no_space, query_no_space_length))
			||
			(query_no_space_length==sizeof("LOAD SCHEDULER FROM MEM") - 1 && !strncasecmp("LOAD SCHEDULER FROM MEM",query_no_space, query_no_space_length))
			||
			(query_no_space_length==sizeof("LOAD SCHEDULER TO RUNTIME") - 1 && !strncasecmp("LOAD SCHEDULER TO RUNTIME",query_no_space, query_no_space_length))
			||
			(query_no_space_length==sizeof("LOAD SCHEDULER TO RUN") - 1 && !strncasecmp("LOAD SCHEDULER TO RUN",query_no_space, query_no_space_length))
		) {
			proxy_info("Received %s command\n", query_no_space);
			ProxySQL_Admin *SPA=(ProxySQL_Admin *)pa;
			SPA->load_scheduler_to_runtime();
			proxy_debug(PROXY_DEBUG_ADMIN, 4, "Loaded scheduler to RUNTIME\n");
			SPA->send_ok_msg_to_client(sess, NULL, 0, query_no_space);
			return false;
		}

		if (
			(query_no_space_length==sizeof("LOAD SCHEDULER FROM CONFIG") - 1 && !strncasecmp("LOAD SCHEDULER FROM CONFIG",query_no_space, query_no_space_length))
		) {
			proxy_info("Received %s command\n", query_no_space);
			if (GloVars.configfile_open) {
				proxy_debug(PROXY_DEBUG_ADMIN, 4, "Loading from file %s\n", GloVars.config_file);
				if (GloVars.confFile->OpenFile(NULL)==true) {
					ProxySQL_Admin *SPA=(ProxySQL_Admin *)pa;
					int rows=0;
					rows=SPA->proxysql_config().Read_Scheduler_from_configfile();
					proxy_debug(PROXY_DEBUG_ADMIN, 4, "Loaded scheduler from CONFIG\n");
					SPA->send_ok_msg_to_client(sess, NULL, rows, query_no_space);
					GloVars.confFile->CloseFile();
				} else {
					proxy_debug(PROXY_DEBUG_ADMIN, 4, "Unable to open or parse config file %s\n", GloVars.config_file);
					char *s=(char *)"Unable to open or parse config file %s";
					char *m=(char *)malloc(strlen(s)+strlen(GloVars.config_file)+1);
					snprintf(m,strlen(s)+strlen(GloVars.config_file)+1,s,GloVars.config_file);
					SPA->send_error_msg_to_client(sess, m);
					free(m);
				}
			} else {
				proxy_debug(PROXY_DEBUG_ADMIN, 4, "Unknown config file\n");
				SPA->send_error_msg_to_client(sess, (char *)"Config file unknown");
			}
			return false;
		}

		if (
			(query_no_space_length==sizeof("SAVE SCHEDULER TO MEMORY") - 1 && !strncasecmp("SAVE SCHEDULER TO MEMORY",query_no_space, query_no_space_length))
			||
			(query_no_space_length==sizeof("SAVE SCHEDULER TO MEM") - 1 && !strncasecmp("SAVE SCHEDULER TO MEM",query_no_space, query_no_space_length))
			||
			(query_no_space_length==sizeof("SAVE SCHEDULER FROM RUNTIME") - 1 && !strncasecmp("SAVE SCHEDULER FROM RUNTIME",query_no_space, query_no_space_length))
			||
			(query_no_space_length==sizeof("SAVE SCHEDULER FROM RUN") - 1 && !strncasecmp("SAVE SCHEDULER FROM RUN",query_no_space, query_no_space_length))
		) {
			proxy_info("Received %s command\n", query_no_space);
			ProxySQL_Admin *SPA=(ProxySQL_Admin *)pa;
			SPA->save_scheduler_runtime_to_database(false);
			proxy_debug(PROXY_DEBUG_ADMIN, 4, "Saved scheduler from RUNTIME\n");
			SPA->send_ok_msg_to_client(sess, NULL, 0, query_no_space);
			return false;
		}

	}
	if ((query_no_space_length>16) && (!strncasecmp("LOAD MYSQL USER ", query_no_space, 16)) ) {
		if (query_no_space_length>27) {
			if (!strncasecmp(" TO RUNTIME", query_no_space+query_no_space_length-11, 11)) {
				char *name=(char *)malloc(query_no_space_length-27+1);
				size_t name_len = (size_t)(query_no_space_length - 27);
				memcpy(name,query_no_space+16, name_len);
				name[name_len]=0;
				int i=0;
				int s=strlen(name);
				bool legitname=true;
				for (i=0; i<s; i++) {
					char c=name[i];
					bool v=false;
					if (
						(c >= 'a' && c <= 'z') ||
						(c >= 'A' && c <= 'Z') ||
						(c >= '0' && c <= '9') ||
						( (c == '-') || (c == '+') || (c == '_'))
					) {
						v=true;
					}
					if (v==false) {
						legitname=false;
					}
				}
				if (legitname) {
					proxy_info("Loading user %s\n", name);
					pthread_mutex_lock(&users_mutex);

					if (query_no_space[5] == 'P' || query_no_space[5] == 'p') {
						SPA->public_add_active_users<SERVER_TYPE_PGSQL>(USERNAME_BACKEND, name);
						SPA->public_add_active_users<SERVER_TYPE_PGSQL>(USERNAME_FRONTEND, name);
					} else {
						SPA->public_add_active_users<SERVER_TYPE_MYSQL>(USERNAME_BACKEND, name);
						SPA->public_add_active_users<SERVER_TYPE_MYSQL>(USERNAME_FRONTEND, name);
					}

					pthread_mutex_unlock(&users_mutex);
					SPA->send_ok_msg_to_client(sess, NULL, 0, query_no_space);
				} else {
					proxy_info("Tried to load invalid user %s\n", name);
					char *s=(char *)"Invalid name %s";
					char *m=(char *)malloc(strlen(s)+strlen(name)+1);
					snprintf(m,strlen(s)+strlen(name)+1,s,name);
					SPA->send_error_msg_to_client(sess, m);
					free(m);
				}
				free(name);
				return false;
			}
		}
	}
#ifdef PROXYSQLCLICKHOUSE
	if ( ( GloVars.global.clickhouse_server == true ) && (query_no_space_length>22) && ( (!strncasecmp("SAVE CLICKHOUSE USERS ", query_no_space, 22)) || (!strncasecmp("LOAD CLICKHOUSE USERS ", query_no_space, 22))) ) {
		if (
			(query_no_space_length==sizeof("LOAD CLICKHOUSE USERS TO MEMORY") - 1 && !strncasecmp("LOAD CLICKHOUSE USERS TO MEMORY",query_no_space, query_no_space_length))
			||
			(query_no_space_length==sizeof("LOAD CLICKHOUSE USERS TO MEM") - 1 && !strncasecmp("LOAD CLICKHOUSE USERS TO MEM",query_no_space, query_no_space_length))
			||
			(query_no_space_length==sizeof("LOAD CLICKHOUSE USERS FROM DISK") - 1 && !strncasecmp("LOAD CLICKHOUSE USERS FROM DISK",query_no_space, query_no_space_length))
		) {
			proxy_info("Received %s command\n", query_no_space);
			ProxySQL_Admin *SPA=(ProxySQL_Admin *)pa;
			SPA->flush_clickhouse_users__from_disk_to_memory();
			proxy_debug(PROXY_DEBUG_ADMIN, 4, "Loading clickhouse users to MEMORY\n");
			SPA->send_ok_msg_to_client(sess, NULL, 0, query_no_space);
			return false;
		}

		if (
			(query_no_space_length==sizeof("SAVE CLICKHOUSE USERS FROM MEMORY") - 1 && !strncasecmp("SAVE CLICKHOUSE USERS FROM MEMORY",query_no_space, query_no_space_length))
			||
			(query_no_space_length==sizeof("SAVE CLICKHOUSE USERS FROM MEM") - 1 && !strncasecmp("SAVE CLICKHOUSE USERS FROM MEM",query_no_space, query_no_space_length))
			||
			(query_no_space_length==sizeof("SAVE CLICKHOUSE USERS TO DISK") - 1 && !strncasecmp("SAVE CLICKHOUSE USERS TO DISK",query_no_space, query_no_space_length))
		) {
			proxy_info("Received %s command\n", query_no_space);
			ProxySQL_Admin *SPA=(ProxySQL_Admin *)pa;
			SPA->flush_clickhouse_users__from_memory_to_disk();
			proxy_debug(PROXY_DEBUG_ADMIN, 4, "Saving clickhouse users to DISK\n");
			SPA->send_ok_msg_to_client(sess, NULL, 0, query_no_space);
			return false;
		}

		if (
			(query_no_space_length==sizeof("LOAD CLICKHOUSE USERS FROM MEMORY") - 1 && !strncasecmp("LOAD CLICKHOUSE USERS FROM MEMORY",query_no_space, query_no_space_length))
			||
			(query_no_space_length==sizeof("LOAD CLICKHOUSE USERS FROM MEM") - 1 && !strncasecmp("LOAD CLICKHOUSE USERS FROM MEM",query_no_space, query_no_space_length))
			||
			(query_no_space_length==sizeof("LOAD CLICKHOUSE USERS TO RUNTIME") - 1 && !strncasecmp("LOAD CLICKHOUSE USERS TO RUNTIME",query_no_space, query_no_space_length))
			||
			(query_no_space_length==sizeof("LOAD CLICKHOUSE USERS TO RUN") - 1 && !strncasecmp("LOAD CLICKHOUSE USERS TO RUN",query_no_space, query_no_space_length))
		) {
			proxy_info("Received %s command\n", query_no_space);
			ProxySQL_Admin *SPA=(ProxySQL_Admin *)pa;
			SPA->init_clickhouse_users();
			proxy_debug(PROXY_DEBUG_ADMIN, 4, "Loaded clickhouse users to RUNTIME\n");
			SPA->send_ok_msg_to_client(sess, NULL, 0, query_no_space);
			return false;
		}

		if (
			(query_no_space_length==sizeof("SAVE CLICKHOUSE USERS TO MEMORY") - 1 && !strncasecmp("SAVE CLICKHOUSE USERS TO MEMORY",query_no_space, query_no_space_length))
			||
			(query_no_space_length==sizeof("SAVE CLICKHOUSE USERS TO MEM") - 1 && !strncasecmp("SAVE CLICKHOUSE USERS TO MEM",query_no_space, query_no_space_length))
			||
			(query_no_space_length==sizeof("SAVE CLICKHOUSE USERS FROM RUNTIME") - 1 && !strncasecmp("SAVE CLICKHOUSE USERS FROM RUNTIME",query_no_space, query_no_space_length))
			||
			(query_no_space_length==sizeof("SAVE CLICKHOUSE USERS FROM RUN") - 1 && !strncasecmp("SAVE CLICKHOUSE USERS FROM RUN",query_no_space, query_no_space_length))
		) {
			proxy_info("Received %s command\n", query_no_space);
			ProxySQL_Admin *SPA=(ProxySQL_Admin *)pa;
			SPA->save_clickhouse_users_runtime_to_database(false);
			proxy_debug(PROXY_DEBUG_ADMIN, 4, "Saved clickhouse users from RUNTIME\n");
			SPA->send_ok_msg_to_client(sess, NULL, 0, query_no_space);
			return false;
		}

	}
#endif /* PROXYSQLCLICKHOUSE */

	if ((query_no_space_length>17) && ( !strcasecmp("SAVE MYSQL DIGEST TO DISK", query_no_space)  )) {
		proxy_info("Received %s command\n", query_no_space);
        unsigned long long curtime1=monotonic_time();
		int r1 = SPA->FlushDigestTableToDisk<SERVER_TYPE_MYSQL>(SPA->statsdb_disk);
        unsigned long long curtime2=monotonic_time();
        curtime1 = curtime1/1000;
        curtime2 = curtime2/1000;
		proxy_info("Saved stats_mysql_query_digest to disk: %llums to write %u entries\n", curtime2-curtime1, r1);
		SPA->send_ok_msg_to_client(sess,  NULL, r1, query_no_space);
		return false;
	}

	if ((query_no_space_length > 17) && (!strcasecmp("SAVE PGSQL DIGEST TO DISK", query_no_space))) {
		proxy_info("Received %s command\n", query_no_space);
		unsigned long long curtime1 = monotonic_time();
		int r1 = SPA->FlushDigestTableToDisk<SERVER_TYPE_PGSQL>(SPA->statsdb_disk);
		unsigned long long curtime2 = monotonic_time();
		curtime1 = curtime1 / 1000;
		curtime2 = curtime2 / 1000;
		proxy_info("Saved stats_pgsql_query_digest to disk: %llums to write %u entries\n", curtime2 - curtime1, r1);
		SPA->send_ok_msg_to_client(sess, NULL, r1, query_no_space);
		return false;
	}

	if ((query_no_space_length>17) &&
		((!strncasecmp("SAVE MYSQL USERS ", query_no_space, 17)) || (!strncasecmp("LOAD MYSQL USERS ", query_no_space, 17)) ||
		((!strncasecmp("SAVE PGSQL USERS ", query_no_space, 17)) || (!strncasecmp("LOAD PGSQL USERS ", query_no_space, 17))))) {

		const bool is_pgsql = (query_no_space[5] == 'P' || query_no_space[5] == 'p') ? true : false;
		const std::string modname = is_pgsql ? "pgsql_users" : "mysql_users";

		tuple<string, vector<string>, vector<string>>& t = load_save_disk_commands[modname];
		if ( is_admin_command_or_alias(get<1>(t), query_no_space, query_no_space_length) ) {
			ProxySQL_Admin *SPA=(ProxySQL_Admin *)pa;

			if (is_pgsql)
				SPA->flush_pgsql_users__from_disk_to_memory();
			else
				SPA->flush_mysql_users__from_disk_to_memory();

			proxy_debug(PROXY_DEBUG_ADMIN, 4, "Loading %s to MEMORY\n", modname.c_str());
			SPA->send_ok_msg_to_client(sess, NULL, 0, query_no_space);
			return false;
		}
		if ( is_admin_command_or_alias(get<2>(t), query_no_space, query_no_space_length) ) {
			ProxySQL_Admin *SPA=(ProxySQL_Admin *)pa;

			if (is_pgsql)
				SPA->flush_pgsql_users__from_memory_to_disk();
			else
				SPA->flush_mysql_users__from_memory_to_disk();

			proxy_debug(PROXY_DEBUG_ADMIN, 4, "Saving %s to DISK\n", modname.c_str());
			SPA->send_ok_msg_to_client(sess, NULL, 0, query_no_space);
			return false;
		}

		if (is_pgsql) {
			if (is_admin_command_or_alias(LOAD_PGSQL_USERS_FROM_MEMORY, query_no_space, query_no_space_length)) {
				ProxySQL_Admin* SPA = (ProxySQL_Admin*)pa;
				SPA->init_pgsql_users();
				proxy_debug(PROXY_DEBUG_ADMIN, 4, "Loaded pgsql users to RUNTIME\n");
				SPA->send_ok_msg_to_client(sess, NULL, 0, query_no_space);
				return false;
			}
		} else {
			if (is_admin_command_or_alias(LOAD_MYSQL_USERS_FROM_MEMORY, query_no_space, query_no_space_length)) {
				ProxySQL_Admin* SPA = (ProxySQL_Admin*)pa;
				SPA->init_users();
				proxy_debug(PROXY_DEBUG_ADMIN, 4, "Loaded mysql users to RUNTIME\n");
				SPA->send_ok_msg_to_client(sess, NULL, 0, query_no_space);
				return false;
			}
		}

		if (
			(query_no_space_length==sizeof("LOAD MYSQL USERS FROM CONFIG") - 1 && (!strncasecmp("LOAD MYSQL USERS FROM CONFIG",query_no_space, query_no_space_length) ||
				!strncasecmp("LOAD PGSQL USERS FROM CONFIG", query_no_space, query_no_space_length)))
		) {
			proxy_info("Received %s command\n", query_no_space);
			if (GloVars.configfile_open) {
				proxy_debug(PROXY_DEBUG_ADMIN, 4, "Loading from file %s\n", GloVars.config_file);
				if (GloVars.confFile->OpenFile(NULL)==true) {
					ProxySQL_Admin *SPA=(ProxySQL_Admin *)pa;
					int rows=0;
					std::string msg, validation_err;
					if (query_no_space[5] == 'P' || query_no_space[5] == 'p') {
						rows = SPA->proxysql_config().Read_PgSQL_Users_from_configfile(validation_err);
						if (rows < 0) {
							proxy_debug(PROXY_DEBUG_ADMIN, 4, "Failed to load pgsql users from CONFIG due to validation error\n");
							msg = "Configuration validation failed - " + validation_err;
							SPA->send_error_msg_to_client(sess, msg.c_str());
						} else {
							proxy_debug(PROXY_DEBUG_ADMIN, 4, "Loaded pgsql users from CONFIG\n");
							SPA->send_ok_msg_to_client(sess, NULL, rows, query_no_space);
						}
					} else {
						rows = SPA->proxysql_config().Read_MySQL_Users_from_configfile(validation_err);
						if (rows < 0) {
							proxy_debug(PROXY_DEBUG_ADMIN, 4, "Failed to load mysql users from CONFIG due to validation error\n");
							msg = "Configuration validation failed - " + validation_err;
							SPA->send_error_msg_to_client(sess, msg.c_str());
						} else {
							proxy_debug(PROXY_DEBUG_ADMIN, 4, "Loaded mysql users from CONFIG\n");
							SPA->send_ok_msg_to_client(sess, NULL, rows, query_no_space);
						}
					}
					GloVars.confFile->CloseFile();
				} else {
					proxy_debug(PROXY_DEBUG_ADMIN, 4, "Unable to open or parse config file %s\n", GloVars.config_file);
					char *s=(char *)"Unable to open or parse config file %s";
					char *m=(char *)malloc(strlen(s)+strlen(GloVars.config_file)+1);
					snprintf(m,strlen(s)+strlen(GloVars.config_file)+1,s,GloVars.config_file);
					SPA->send_error_msg_to_client(sess, m);
					free(m);
				}
			} else {
				proxy_debug(PROXY_DEBUG_ADMIN, 4, "Unknown config file\n");
				SPA->send_error_msg_to_client(sess, (char *)"Config file unknown");
			}
			return false;
		}

		if (is_pgsql) {
			if (is_admin_command_or_alias(SAVE_PGSQL_USERS_TO_MEMORY, query_no_space, query_no_space_length)) {
				ProxySQL_Admin* SPA = (ProxySQL_Admin*)pa;
				SPA->save_pgsql_users_runtime_to_database(false);
				proxy_debug(PROXY_DEBUG_ADMIN, 4, "Saved pgsql users from RUNTIME\n");
				SPA->send_ok_msg_to_client(sess, NULL, 0, query_no_space);
				return false;
			}
		} else {
			if (is_admin_command_or_alias(SAVE_MYSQL_USERS_TO_MEMORY, query_no_space, query_no_space_length)) {
				ProxySQL_Admin* SPA = (ProxySQL_Admin*)pa;
				SPA->save_mysql_users_runtime_to_database(false);
				proxy_debug(PROXY_DEBUG_ADMIN, 4, "Saved mysql users from RUNTIME\n");
				SPA->send_ok_msg_to_client(sess, NULL, 0, query_no_space);
				return false;
			}
		}
	}
	if ((query_no_space_length>28) && ( (!strncasecmp("SAVE SQLITESERVER VARIABLES ", query_no_space, 28)) || (!strncasecmp("LOAD SQLITESERVER VARIABLES ", query_no_space, 28))) ) {

		if (
			(query_no_space_length==sizeof("LOAD SQLITESERVER VARIABLES TO MEMORY") - 1 && !strncasecmp("LOAD SQLITESERVER VARIABLES TO MEMORY",query_no_space, query_no_space_length))
			||
			(query_no_space_length==sizeof("LOAD SQLITESERVER VARIABLES TO MEM") - 1 && !strncasecmp("LOAD SQLITESERVER VARIABLES TO MEM",query_no_space, query_no_space_length))
			||
			(query_no_space_length==sizeof("LOAD SQLITESERVER VARIABLES FROM DISK") - 1 && !strncasecmp("LOAD SQLITESERVER VARIABLES FROM DISK",query_no_space, query_no_space_length))
		) {
			proxy_info("Received %s command\n", query_no_space);
			l_free(*ql,*q);
			*q=l_strdup("INSERT OR REPLACE INTO main.global_variables SELECT * FROM disk.global_variables WHERE variable_name LIKE 'sqliteserver-%'");
			*ql=strlen(*q)+1;
			return true;
		}

		if (
			(query_no_space_length==sizeof("SAVE SQLITESERVER VARIABLES FROM MEMORY") - 1 && !strncasecmp("SAVE SQLITESERVER VARIABLES FROM MEMORY",query_no_space, query_no_space_length))
			||
			(query_no_space_length==sizeof("SAVE SQLITESERVER VARIABLES FROM MEM") - 1 && !strncasecmp("SAVE SQLITESERVER VARIABLES FROM MEM",query_no_space, query_no_space_length))
			||
			(query_no_space_length==sizeof("SAVE SQLITESERVER VARIABLES TO DISK") - 1 && !strncasecmp("SAVE SQLITESERVER VARIABLES TO DISK",query_no_space, query_no_space_length))
		) {
			proxy_info("Received %s command\n", query_no_space);
			l_free(*ql,*q);
			*q=l_strdup("INSERT OR REPLACE INTO disk.global_variables SELECT * FROM main.global_variables WHERE variable_name LIKE 'sqliteserver-%'");
			*ql=strlen(*q)+1;
			return true;
		}

		if (
			(query_no_space_length==sizeof("LOAD SQLITESERVER VARIABLES FROM MEMORY") - 1 && !strncasecmp("LOAD SQLITESERVER VARIABLES FROM MEMORY",query_no_space, query_no_space_length))
			||
			(query_no_space_length==sizeof("LOAD SQLITESERVER VARIABLES FROM MEM") - 1 && !strncasecmp("LOAD SQLITESERVER VARIABLES FROM MEM",query_no_space, query_no_space_length))
			||
			(query_no_space_length==sizeof("LOAD SQLITESERVER VARIABLES TO RUNTIME") - 1 && !strncasecmp("LOAD SQLITESERVER VARIABLES TO RUNTIME",query_no_space, query_no_space_length))
			||
			(query_no_space_length==sizeof("LOAD SQLITESERVER VARIABLES TO RUN") - 1 && !strncasecmp("LOAD SQLITESERVER VARIABLES TO RUN",query_no_space, query_no_space_length))
		) {
			proxy_info("Received %s command\n", query_no_space);
			ProxySQL_Admin *SPA=(ProxySQL_Admin *)pa;
			SPA->load_sqliteserver_variables_to_runtime();
			proxy_debug(PROXY_DEBUG_ADMIN, 4, "Loaded SQLiteServer variables to RUNTIME\n");
			SPA->send_ok_msg_to_client(sess, NULL, 0, query_no_space);
			return false;
		}

		if (
			(query_no_space_length==sizeof("SAVE SQLITESERVER VARIABLES TO MEMORY") - 1 && !strncasecmp("SAVE SQLITESERVER VARIABLES TO MEMORY",query_no_space, query_no_space_length))
			||
			(query_no_space_length==sizeof("SAVE SQLITESERVER VARIABLES TO MEM") - 1 && !strncasecmp("SAVE SQLITESERVER VARIABLES TO MEM",query_no_space, query_no_space_length))
			||
			(query_no_space_length==sizeof("SAVE SQLITESERVER VARIABLES FROM RUNTIME") - 1 && !strncasecmp("SAVE SQLITESERVER VARIABLES FROM RUNTIME",query_no_space, query_no_space_length))
			||
			(query_no_space_length==sizeof("SAVE SQLITESERVER VARIABLES FROM RUN") - 1 && !strncasecmp("SAVE SQLITESERVER VARIABLES FROM RUN",query_no_space, query_no_space_length))
		) {
			proxy_info("Received %s command\n", query_no_space);
			ProxySQL_Admin *SPA=(ProxySQL_Admin *)pa;
			SPA->save_sqliteserver_variables_from_runtime();
			proxy_debug(PROXY_DEBUG_ADMIN, 4, "Saved SQLiteServer variables from RUNTIME\n");
			SPA->send_ok_msg_to_client(sess, NULL, 0, query_no_space);
			return false;
		}
	}
#ifdef PROXYSQLCLICKHOUSE
	if ((query_no_space_length>26) && ( (!strncasecmp("SAVE CLICKHOUSE VARIABLES ", query_no_space, 26)) || (!strncasecmp("LOAD CLICKHOUSE VARIABLES ", query_no_space, 26))) ) {

		if (
			(query_no_space_length==sizeof("LOAD CLICKHOUSE VARIABLES TO MEMORY") - 1 && !strncasecmp("LOAD CLICKHOUSE VARIABLES TO MEMORY",query_no_space, query_no_space_length))
			||
			(query_no_space_length==sizeof("LOAD CLICKHOUSE VARIABLES TO MEM") - 1 && !strncasecmp("LOAD CLICKHOUSE VARIABLES TO MEM",query_no_space, query_no_space_length))
			||
			(query_no_space_length==sizeof("LOAD CLICKHOUSE VARIABLES FROM DISK") - 1 && !strncasecmp("LOAD CLICKHOUSE VARIABLES FROM DISK",query_no_space, query_no_space_length))
		) {
			proxy_info("Received %s command\n", query_no_space);
			l_free(*ql,*q);
			*q=l_strdup("INSERT OR REPLACE INTO main.global_variables SELECT * FROM disk.global_variables WHERE variable_name LIKE 'clickhouse-%'");
			*ql=strlen(*q)+1;
			return true;
		}

		if (
			(query_no_space_length==sizeof("SAVE CLICKHOUSE VARIABLES FROM MEMORY") - 1 && !strncasecmp("SAVE CLICKHOUSE VARIABLES FROM MEMORY",query_no_space, query_no_space_length))
			||
			(query_no_space_length==sizeof("SAVE CLICKHOUSE VARIABLES FROM MEM") - 1 && !strncasecmp("SAVE CLICKHOUSE VARIABLES FROM MEM",query_no_space, query_no_space_length))
			||
			(query_no_space_length==sizeof("SAVE CLICKHOUSE VARIABLES TO DISK") - 1 && !strncasecmp("SAVE CLICKHOUSE VARIABLES TO DISK",query_no_space, query_no_space_length))
		) {
			proxy_info("Received %s command\n", query_no_space);
			l_free(*ql,*q);
			*q=l_strdup("INSERT OR REPLACE INTO disk.global_variables SELECT * FROM main.global_variables WHERE variable_name LIKE 'clickhouse-%'");
			*ql=strlen(*q)+1;
			return true;
		}

		if (
			(query_no_space_length==sizeof("LOAD CLICKHOUSE VARIABLES FROM MEMORY") - 1 && !strncasecmp("LOAD CLICKHOUSE VARIABLES FROM MEMORY",query_no_space, query_no_space_length))
			||
			(query_no_space_length==sizeof("LOAD CLICKHOUSE VARIABLES FROM MEM") - 1 && !strncasecmp("LOAD CLICKHOUSE VARIABLES FROM MEM",query_no_space, query_no_space_length))
			||
			(query_no_space_length==sizeof("LOAD CLICKHOUSE VARIABLES TO RUNTIME") - 1 && !strncasecmp("LOAD CLICKHOUSE VARIABLES TO RUNTIME",query_no_space, query_no_space_length))
			||
			(query_no_space_length==sizeof("LOAD CLICKHOUSE VARIABLES TO RUN") - 1 && !strncasecmp("LOAD CLICKHOUSE VARIABLES TO RUN",query_no_space, query_no_space_length))
		) {
			proxy_info("Received %s command\n", query_no_space);
			ProxySQL_Admin *SPA=(ProxySQL_Admin *)pa;
			SPA->load_clickhouse_variables_to_runtime();
			proxy_debug(PROXY_DEBUG_ADMIN, 4, "Loaded clickhouse variables to RUNTIME\n");
			SPA->send_ok_msg_to_client(sess, NULL, 0, query_no_space);
			return false;
		}

		if (
			(query_no_space_length==sizeof("SAVE CLICKHOUSE VARIABLES TO MEMORY") - 1 && !strncasecmp("SAVE CLICKHOUSE VARIABLES TO MEMORY",query_no_space, query_no_space_length))
			||
			(query_no_space_length==sizeof("SAVE CLICKHOUSE VARIABLES TO MEM") - 1 && !strncasecmp("SAVE CLICKHOUSE VARIABLES TO MEM",query_no_space, query_no_space_length))
			||
			(query_no_space_length==sizeof("SAVE CLICKHOUSE VARIABLES FROM RUNTIME") - 1 && !strncasecmp("SAVE CLICKHOUSE VARIABLES FROM RUNTIME",query_no_space, query_no_space_length))
			||
			(query_no_space_length==sizeof("SAVE CLICKHOUSE VARIABLES FROM RUN") - 1 && !strncasecmp("SAVE CLICKHOUSE VARIABLES FROM RUN",query_no_space, query_no_space_length))
		) {
			proxy_info("Received %s command\n", query_no_space);
			ProxySQL_Admin *SPA=(ProxySQL_Admin *)pa;
			SPA->save_clickhouse_variables_from_runtime();
			proxy_debug(PROXY_DEBUG_ADMIN, 4, "Saved clickhouse variables from RUNTIME\n");
			SPA->send_ok_msg_to_client(sess, NULL, 0, query_no_space);
			return false;
		}
	}
#endif /* PROXYSQLCLICKHOUSE */

		if (GloMyLdapAuth) {
		if ((query_no_space_length>20) && ( (!strncasecmp("SAVE LDAP VARIABLES ", query_no_space, 20)) || (!strncasecmp("LOAD LDAP VARIABLES ", query_no_space, 20))) ) {

			if (
				(query_no_space_length==sizeof("LOAD LDAP VARIABLES TO MEMORY") - 1 && !strncasecmp("LOAD LDAP VARIABLES TO MEMORY",query_no_space, query_no_space_length))
				||
				(query_no_space_length==sizeof("LOAD LDAP VARIABLES TO MEM") - 1 && !strncasecmp("LOAD LDAP VARIABLES TO MEM",query_no_space, query_no_space_length))
				||
				(query_no_space_length==sizeof("LOAD LDAP VARIABLES FROM DISK") - 1 && !strncasecmp("LOAD LDAP VARIABLES FROM DISK",query_no_space, query_no_space_length))
			) {
				proxy_info("Received %s command\n", query_no_space);
				l_free(*ql,*q);
				*q=l_strdup("INSERT OR REPLACE INTO main.global_variables SELECT * FROM disk.global_variables WHERE variable_name LIKE 'ldap-%'");
				*ql=strlen(*q)+1;
				return true;
			}

			if (
				(query_no_space_length==sizeof("SAVE LDAP VARIABLES FROM MEMORY") - 1 && !strncasecmp("SAVE LDAP VARIABLES FROM MEMORY",query_no_space, query_no_space_length))
				||
				(query_no_space_length==sizeof("SAVE LDAP VARIABLES FROM MEM") - 1 && !strncasecmp("SAVE LDAP VARIABLES FROM MEM",query_no_space, query_no_space_length))
				||
				(query_no_space_length==sizeof("SAVE LDAP VARIABLES TO DISK") - 1 && !strncasecmp("SAVE LDAP VARIABLES TO DISK",query_no_space, query_no_space_length))
			) {
				proxy_info("Received %s command\n", query_no_space);
				l_free(*ql,*q);
				*q=l_strdup("INSERT OR REPLACE INTO disk.global_variables SELECT * FROM main.global_variables WHERE variable_name LIKE 'ldap-%'");
				*ql=strlen(*q)+1;
				return true;
			}

			if (
				(query_no_space_length==sizeof("LOAD LDAP VARIABLES FROM MEMORY") - 1 && !strncasecmp("LOAD LDAP VARIABLES FROM MEMORY",query_no_space, query_no_space_length))
				||
				(query_no_space_length==sizeof("LOAD LDAP VARIABLES FROM MEM") - 1 && !strncasecmp("LOAD LDAP VARIABLES FROM MEM",query_no_space, query_no_space_length))
				||
				(query_no_space_length==sizeof("LOAD LDAP VARIABLES TO RUNTIME") - 1 && !strncasecmp("LOAD LDAP VARIABLES TO RUNTIME",query_no_space, query_no_space_length))
				||
				(query_no_space_length==sizeof("LOAD LDAP VARIABLES TO RUN") - 1 && !strncasecmp("LOAD LDAP VARIABLES TO RUN",query_no_space, query_no_space_length))
			) {
				proxy_info("Received %s command\n", query_no_space);
				ProxySQL_Admin *SPA=(ProxySQL_Admin *)pa;
				FlushVariableStats stats = SPA->load_ldap_variables_to_runtime();
				proxy_debug(PROXY_DEBUG_ADMIN, 4, "Loaded ldap variables to RUNTIME\n");
				char info[160];
				snprintf(info, sizeof(info),
					"Records: %d Updated: %d Rejected: %d Unknown: %d",
					stats.records, stats.updated, stats.rejected, stats.unknown);
				SPA->send_ok_msg_to_client(sess, info, 0, query_no_space);
				return false;
			}

			if (
				(query_no_space_length==sizeof("SAVE LDAP VARIABLES TO MEMORY") - 1 && !strncasecmp("SAVE LDAP VARIABLES TO MEMORY",query_no_space, query_no_space_length))
				||
				(query_no_space_length==sizeof("SAVE LDAP VARIABLES TO MEM") - 1 && !strncasecmp("SAVE LDAP VARIABLES TO MEM",query_no_space, query_no_space_length))
				||
				(query_no_space_length==sizeof("SAVE LDAP VARIABLES FROM RUNTIME") - 1 && !strncasecmp("SAVE LDAP VARIABLES FROM RUNTIME",query_no_space, query_no_space_length))
				||
				(query_no_space_length==sizeof("SAVE LDAP VARIABLES FROM RUN") - 1 && !strncasecmp("SAVE LDAP VARIABLES FROM RUN",query_no_space, query_no_space_length))
			) {
				proxy_info("Received %s command\n", query_no_space);
				ProxySQL_Admin *SPA=(ProxySQL_Admin *)pa;
				SPA->save_ldap_variables_from_runtime();
				proxy_debug(PROXY_DEBUG_ADMIN, 4, "Saved ldap variables from RUNTIME\n");
				SPA->send_ok_msg_to_client(sess, NULL, 0, query_no_space);
				return false;
			}
		}
	}

		if ((query_no_space_length > 21) && ((!strncasecmp("SAVE MYSQL VARIABLES ", query_no_space, 21)) || (!strncasecmp("LOAD MYSQL VARIABLES ", query_no_space, 21)) ||
			(!strncasecmp("SAVE PGSQL VARIABLES ", query_no_space, 21)) || (!strncasecmp("LOAD PGSQL VARIABLES ", query_no_space, 21)) ||
			(!strncasecmp("SAVE GENAI VARIABLES ", query_no_space, 21)) || (!strncasecmp("LOAD GENAI VARIABLES ", query_no_space, 21)) ||
			(!strncasecmp("SAVE TSDB VARIABLES ", query_no_space, 20)) || (!strncasecmp("LOAD TSDB VARIABLES ", query_no_space, 20)))) {

			const bool is_pgsql = strcasestr(query_no_space, "PGSQL") ? true : false;
			const bool is_genai = strcasestr(query_no_space, "GENAI") ? true : false;
			const bool is_tsdb = strcasestr(query_no_space, "TSDB") ? true : false;
			const std::string modname = is_pgsql ? "pgsql_variables" : (is_genai ? "genai_variables" : (is_tsdb ? "tsdb_variables" : "mysql_variables"));

			if (is_tsdb) {
				ProxySQL_Admin* SPA = (ProxySQL_Admin*)pa;
				if (is_admin_command_or_alias(LOAD_TSDB_VARIABLES_FROM_MEMORY, query_no_space, query_no_space_length)) {
#ifdef PROXYSQLTSDB
					SPA->load_tsdb_variables_to_runtime();
					proxy_debug(PROXY_DEBUG_ADMIN, 4, "Loaded tsdb variables to RUNTIME\n");
					SPA->send_ok_msg_to_client(sess, NULL, 0, query_no_space);
#else
					SPA->send_error_msg_to_client(sess, "TSDB support not compiled/enabled");
#endif
					return false;
				}
				if (is_admin_command_or_alias(SAVE_TSDB_VARIABLES_TO_MEMORY, query_no_space, query_no_space_length)) {
#ifdef PROXYSQLTSDB
					SPA->save_tsdb_variables_from_runtime();
					proxy_debug(PROXY_DEBUG_ADMIN, 4, "Saved tsdb variables from RUNTIME\n");
					SPA->send_ok_msg_to_client(sess, NULL, 0, query_no_space);
#else
					SPA->send_error_msg_to_client(sess, "TSDB support not compiled/enabled");
#endif
					return false;
				}
			}

			tuple<string, vector<string>, vector<string>>& t = load_save_disk_commands[modname];
			if (is_admin_command_or_alias(get<1>(t), query_no_space, query_no_space_length)) {
				l_free(*ql, *q);
				if (is_pgsql) {
					*q = l_strdup("INSERT OR REPLACE INTO main.global_variables SELECT * FROM disk.global_variables WHERE variable_name LIKE 'pgsql-%'");
				}
				else if (is_genai) {
					*q = l_strdup("INSERT OR REPLACE INTO main.global_variables SELECT * FROM disk.global_variables WHERE variable_name LIKE 'genai-%'");
				}
				else if (is_tsdb) {
					*q = l_strdup("INSERT OR REPLACE INTO main.global_variables SELECT * FROM disk.global_variables WHERE variable_name LIKE 'tsdb-%'");
				}
				else {
					*q = l_strdup("INSERT OR REPLACE INTO main.global_variables SELECT * FROM disk.global_variables WHERE variable_name LIKE 'mysql-%'");
				}
				*ql = strlen(*q) + 1;
				return true;
			}

			if (is_admin_command_or_alias(get<2>(t), query_no_space, query_no_space_length)) {
				l_free(*ql, *q);
				if (is_pgsql) {
					*q = l_strdup("INSERT OR REPLACE INTO disk.global_variables SELECT * FROM main.global_variables WHERE variable_name LIKE 'pgsql-%'");
				}
				else if (is_genai) {
					*q = l_strdup("INSERT OR REPLACE INTO disk.global_variables SELECT * FROM main.global_variables WHERE variable_name LIKE 'genai-%'");
				}
				else if (is_tsdb) {
					*q = l_strdup("INSERT OR REPLACE INTO disk.global_variables SELECT * FROM main.global_variables WHERE variable_name LIKE 'tsdb-%'");
				}
				else {
					*q = l_strdup("INSERT OR REPLACE INTO disk.global_variables SELECT * FROM main.global_variables WHERE variable_name LIKE 'mysql-%'");
				}
				*ql = strlen(*q) + 1;
				return true;
			}

			if (is_pgsql) {
				if (is_admin_command_or_alias(LOAD_PGSQL_VARIABLES_FROM_MEMORY, query_no_space, query_no_space_length)) {
					ProxySQL_Admin* SPA = (ProxySQL_Admin*)pa;
					FlushVariableStats stats = SPA->load_pgsql_variables_to_runtime();
					proxy_debug(PROXY_DEBUG_ADMIN, 4, "Loaded pgsql variables to RUNTIME\n");
					proxy_debug(PROXY_DEBUG_ADMIN, 4, "Loaded mysql variables to RUNTIME\n");
					char info[160];
					snprintf(info, sizeof(info),
						"Records: %d Updated: %d Rejected: %d Unknown: %d",
						stats.records, stats.updated, stats.rejected, stats.unknown);
					SPA->send_ok_msg_to_client(sess, info, 0, query_no_space);
					return false;
				}
			}
			else {
				if (is_admin_command_or_alias(LOAD_MYSQL_VARIABLES_FROM_MEMORY, query_no_space, query_no_space_length)) {
					ProxySQL_Admin* SPA = (ProxySQL_Admin*)pa;
					FlushVariableStats stats = SPA->load_mysql_variables_to_runtime();
					proxy_debug(PROXY_DEBUG_ADMIN, 4, "Loaded mysql variables to RUNTIME\n");
					char info[160];
					snprintf(info, sizeof(info),
						"Records: %d Updated: %d Rejected: %d Unknown: %d",
						stats.records, stats.updated, stats.rejected, stats.unknown);
					SPA->send_ok_msg_to_client(sess, info, 0, query_no_space);
					return false;
			}
		}

		if (
			(query_no_space_length==sizeof("LOAD MYSQL VARIABLES FROM CONFIG") - 1 && !strncasecmp("LOAD MYSQL VARIABLES FROM CONFIG",query_no_space, query_no_space_length)) ||
			(query_no_space_length==sizeof("LOAD PGSQL VARIABLES FROM CONFIG") - 1 && !strncasecmp("LOAD PGSQL VARIABLES FROM CONFIG", query_no_space, query_no_space_length)) ||
			(query_no_space_length==sizeof("LOAD SQLITESERVER VARIABLES FROM CONFIG") - 1 && !strncasecmp("LOAD SQLITESERVER VARIABLES FROM CONFIG", query_no_space, query_no_space_length)) ||
			(query_no_space_length==sizeof("LOAD TSDB VARIABLES FROM CONFIG") - 1 && !strncasecmp("LOAD TSDB VARIABLES FROM CONFIG", query_no_space, query_no_space_length)) ||
			(query_no_space_length==sizeof("LOAD GENAI VARIABLES FROM CONFIG") - 1 && !strncasecmp("LOAD GENAI VARIABLES FROM CONFIG", query_no_space, query_no_space_length))
		) {
			proxy_info("Received %s command\n", query_no_space);
			if (GloVars.configfile_open) {
				proxy_debug(PROXY_DEBUG_ADMIN, 4, "Loading from file %s\n", GloVars.config_file);
				if (GloVars.confFile->OpenFile(NULL)==true) {
					int rows=0;
					ProxySQL_Admin *SPA=(ProxySQL_Admin *)pa;
					if (strcasestr(query_no_space, "PGSQL")) {
						rows=SPA->proxysql_config().Read_Global_Variables_from_configfile("pgsql");
						proxy_debug(PROXY_DEBUG_ADMIN, 4, "Loaded pgsql global variables from CONFIG\n");
					} else if (strcasestr(query_no_space, "SQLITESERVER")) {
						rows=SPA->proxysql_config().Read_Global_Variables_from_configfile("sqliteserver");
						proxy_debug(PROXY_DEBUG_ADMIN, 4, "Loaded sqliteserver global variables from CONFIG\n");
					} else if (strcasestr(query_no_space, "GENAI")) {
						rows=SPA->proxysql_config().Read_Global_Variables_from_configfile("genai");
						proxy_debug(PROXY_DEBUG_ADMIN, 4, "Loaded genai global variables from CONFIG\n");
					} else if (strcasestr(query_no_space, "TSDB")) {
						rows=SPA->proxysql_config().Read_Global_Variables_from_configfile("tsdb");
						proxy_debug(PROXY_DEBUG_ADMIN, 4, "Loaded tsdb global variables from CONFIG\n");
					} else {
						rows = SPA->proxysql_config().Read_Global_Variables_from_configfile("mysql");
						proxy_debug(PROXY_DEBUG_ADMIN, 4, "Loaded mysql global variables from CONFIG\n");
					}
					SPA->send_ok_msg_to_client(sess, NULL, rows, query_no_space);
					GloVars.confFile->CloseFile();
				} else {
					proxy_debug(PROXY_DEBUG_ADMIN, 4, "Unable to open or parse config file %s\n", GloVars.config_file);
					char *s=(char *)"Unable to open or parse config file %s";
					char *m=(char *)malloc(strlen(s)+strlen(GloVars.config_file)+1);
					snprintf(m,strlen(s)+strlen(GloVars.config_file)+1,s,GloVars.config_file);
					SPA->send_error_msg_to_client(sess, m);
					free(m);
				}
			} else {
				proxy_debug(PROXY_DEBUG_ADMIN, 4, "Unknown config file\n");
				SPA->send_error_msg_to_client(sess, (char *)"Config file unknown");
			}
			return false;
		}

		if (is_pgsql) {
			if (is_admin_command_or_alias(SAVE_PGSQL_VARIABLES_TO_MEMORY, query_no_space, query_no_space_length)) {
				ProxySQL_Admin* SPA = (ProxySQL_Admin*)pa;
				SPA->save_pgsql_variables_from_runtime();
				proxy_debug(PROXY_DEBUG_ADMIN, 4, "Saved pgsql variables from RUNTIME\n");
				SPA->send_ok_msg_to_client(sess, NULL, 0, query_no_space);
				return false;
			}
		}
		else {
			if (is_admin_command_or_alias(SAVE_MYSQL_VARIABLES_TO_MEMORY, query_no_space, query_no_space_length)) {
				ProxySQL_Admin* SPA = (ProxySQL_Admin*)pa;
				SPA->save_mysql_variables_from_runtime();
				proxy_debug(PROXY_DEBUG_ADMIN, 4, "Saved mysql variables from RUNTIME\n");
				SPA->send_ok_msg_to_client(sess, NULL, 0, query_no_space);
				return false;
			}
		}
	}

	// MCP (Model Context Protocol) VARIABLES - DISK commands.
	// Step 7 dropped the PROXYSQLGENAI gate: the disk <-> main copy is
	// pure SQL DML against global_variables (LIKE 'mcp-%') and has no
	// plugin runtime dependency, so it can stay in core unconditionally.
	// Plugin-side LOAD MCP VARIABLES TO RUNTIME (registered via
	// register_command in plugin_commands.cpp) handles the
	// main -> running plugin push.
	if ((query_no_space_length > 19) && ((!strncasecmp("SAVE MCP VARIABLES ", query_no_space, 19)) || (!strncasecmp("LOAD MCP VARIABLES ", query_no_space, 19)))) {
		const std::string modname = "mcp_variables";
		tuple<string, vector<string>, vector<string>>& t = load_save_disk_commands[modname];
		if (is_admin_command_or_alias(get<1>(t), query_no_space, query_no_space_length)) {
			l_free(*ql, *q);
			*q = l_strdup("INSERT OR REPLACE INTO main.global_variables SELECT * FROM disk.global_variables WHERE variable_name LIKE 'mcp-%'");
			*ql = strlen(*q) + 1;
			return true;
		}
		if (is_admin_command_or_alias(get<2>(t), query_no_space, query_no_space_length)) {
			l_free(*ql, *q);
			*q = l_strdup("INSERT OR REPLACE INTO disk.global_variables SELECT * FROM main.global_variables WHERE variable_name LIKE 'mcp-%'");
			*ql = strlen(*q) + 1;
			return true;
		}
	}


	if ((query_no_space_length > 14) && (!strncasecmp("LOAD COREDUMP ", query_no_space, 14))) {

		if ( is_admin_command_or_alias(LOAD_COREDUMP_FROM_MEMORY, query_no_space, query_no_space_length) ) {
			proxy_info("Received %s command\n", query_no_space);
			ProxySQL_Admin* SPA = (ProxySQL_Admin*)pa;
			bool rc = SPA->load_coredump_to_runtime();
			if (rc) {
				proxy_debug(PROXY_DEBUG_ADMIN, 4, "Loaded coredump filters to RUNTIME\n");
				SPA->send_ok_msg_to_client(sess, NULL, 0, query_no_space);
			} else {
				proxy_debug(PROXY_DEBUG_ADMIN, 1, "Error while loading coredump filters to RUNTIME\n");
				SPA->send_error_msg_to_client(sess, (char*)"Error while loading coredump filters to RUNTIME");
			}
			return false;
		}
	}

	if ((query_no_space_length>19) && ( (!strncasecmp("SAVE MYSQL SERVERS ", query_no_space, 19)) || (!strncasecmp("LOAD MYSQL SERVERS ", query_no_space, 19)) ||
		(!strncasecmp("SAVE PGSQL SERVERS ", query_no_space, 19)) || (!strncasecmp("LOAD PGSQL SERVERS ", query_no_space, 19)))) {

		const bool is_pgsql = (query_no_space[5] == 'P' || query_no_space[5] == 'p') ? true : false;
		const std::string modname = is_pgsql ? "pgsql_servers" : "mysql_servers";

		if (FlushCommandWrapper(sess, modname, query_no_space, query_no_space_length) == true)
			return false;

		if (is_pgsql) {
			if (is_admin_command_or_alias(LOAD_PGSQL_SERVERS_FROM_MEMORY, query_no_space, query_no_space_length)) {
				ProxySQL_Admin* SPA = (ProxySQL_Admin*)pa;
				SPA->pgsql_servers_wrlock();
				// Always a plain OK, as in v3.0.11: the LOAD never fails or is
				// partially rejected (maintainer decision, #6448).
				SPA->load_pgsql_servers_to_runtime();
				SPA->pgsql_servers_wrunlock();
				proxy_debug(PROXY_DEBUG_ADMIN, 4, "Loaded pgsql servers to RUNTIME\n");
				SPA->send_ok_msg_to_client(sess, NULL, 0, query_no_space);
				return false;
			}
		} else {
			if (is_admin_command_or_alias(LOAD_MYSQL_SERVERS_FROM_MEMORY, query_no_space, query_no_space_length)) {
				ProxySQL_Admin* SPA = (ProxySQL_Admin*)pa;
				SPA->mysql_servers_wrlock();
				// Always a plain OK, as in v3.0.11: the LOAD never fails or is
				// partially rejected (maintainer decision, #6448).
				SPA->load_mysql_servers_to_runtime();
				SPA->mysql_servers_wrunlock();
				proxy_debug(PROXY_DEBUG_ADMIN, 4, "Loaded mysql servers to RUNTIME\n");
				SPA->send_ok_msg_to_client(sess, NULL, 0, query_no_space);
				return false;
			}
		}

		if (
			(query_no_space_length==sizeof("LOAD MYSQL SERVERS FROM CONFIG") - 1 && (!strncasecmp("LOAD MYSQL SERVERS FROM CONFIG",query_no_space, query_no_space_length) ||
				!strncasecmp("LOAD PGSQL SERVERS FROM CONFIG", query_no_space, query_no_space_length) ))) {

			proxy_info("Received %s command\n", query_no_space);
			if (GloVars.configfile_open) {
				proxy_debug(PROXY_DEBUG_ADMIN, 4, "Loading from file %s\n", GloVars.config_file);
				if (GloVars.confFile->OpenFile(NULL)==true) {
					ProxySQL_Admin *SPA=(ProxySQL_Admin *)pa;
					int rows=0;
					std::string msg, validation_err;
					if (is_pgsql) {
						rows = SPA->proxysql_config().Read_PgSQL_Servers_from_configfile(validation_err);
						if (rows < 0) {
							proxy_debug(PROXY_DEBUG_ADMIN, 4, "Failed to load pgsql servers from CONFIG due to validation error\n");
							msg = "Configuration validation failed - " + validation_err;
							SPA->send_error_msg_to_client(sess, msg.c_str());
						} else {
							proxy_debug(PROXY_DEBUG_ADMIN, 4, "Loaded pgsql servers from CONFIG\n");
							SPA->send_ok_msg_to_client(sess, NULL, rows, query_no_space);
						}
					} else {
						rows = SPA->proxysql_config().Read_MySQL_Servers_from_configfile(validation_err);
						if (rows < 0) {
							proxy_debug(PROXY_DEBUG_ADMIN, 4, "Failed to load mysql servers from CONFIG due to validation error\n");
							msg = "Configuration validation failed - " + validation_err;
							SPA->send_error_msg_to_client(sess, msg.c_str());
						} else {
							proxy_debug(PROXY_DEBUG_ADMIN, 4, "Loaded mysql servers from CONFIG\n");
							SPA->send_ok_msg_to_client(sess, NULL, rows, query_no_space);
						}
					}
					GloVars.confFile->CloseFile();
				} else {
					proxy_debug(PROXY_DEBUG_ADMIN, 4, "Unable to open or parse config file %s\n", GloVars.config_file);
					char *s=(char *)"Unable to open or parse config file %s";
					char *m=(char *)malloc(strlen(s)+strlen(GloVars.config_file)+1);
					snprintf(m,strlen(s)+strlen(GloVars.config_file)+1,s,GloVars.config_file);
					SPA->send_error_msg_to_client(sess, m);
					free(m);
				}
			} else {
				proxy_debug(PROXY_DEBUG_ADMIN, 4, "Unknown config file\n");
				SPA->send_error_msg_to_client(sess, (char *)"Config file unknown");
			}
			return false;
		}

		if (is_pgsql) {
			if (is_admin_command_or_alias(SAVE_PGSQL_SERVERS_TO_MEMORY, query_no_space, query_no_space_length)) {
				ProxySQL_Admin* SPA = (ProxySQL_Admin*)pa;
				SPA->pgsql_servers_wrlock();
				SPA->save_pgsql_servers_runtime_to_database(false);
				SPA->pgsql_servers_wrunlock();
				proxy_debug(PROXY_DEBUG_ADMIN, 4, "Saved pgsql servers from RUNTIME\n");
				SPA->send_ok_msg_to_client(sess, NULL, 0, query_no_space);
				return false;
			}
		} else {
			if (is_admin_command_or_alias(SAVE_MYSQL_SERVERS_TO_MEMORY, query_no_space, query_no_space_length)) {
				ProxySQL_Admin* SPA = (ProxySQL_Admin*)pa;
				SPA->mysql_servers_wrlock();
				SPA->save_mysql_servers_runtime_to_database(false);
				SPA->mysql_servers_wrunlock();
				proxy_debug(PROXY_DEBUG_ADMIN, 4, "Saved mysql servers from RUNTIME\n");
				SPA->send_ok_msg_to_client(sess, NULL, 0, query_no_space);
				return false;
			}
		}
	}

	if ((query_no_space_length>22) && ( (!strncasecmp("SAVE PROXYSQL SERVERS ", query_no_space, 22)) || (!strncasecmp("LOAD PROXYSQL SERVERS ", query_no_space, 22))) ) {

		if (FlushCommandWrapper(sess, "proxysql_servers", query_no_space, query_no_space_length) == true)
			return false;
/*
		string modname = "proxysql_servers";
		tuple<string, vector<string>, vector<string>>& t = load_save_disk_commands[modname];
		if (FlushCommandWrapper(sess, get<1>(t), query_no_space, query_no_space_length, modname, "disk_to_memory") == true)
			return false;

		if (FlushCommandWrapper(sess, get<2>(t), query_no_space, query_no_space_length, modname, "memory_to_disk") == true)
			return false;
*/
		if (
			(query_no_space_length==sizeof("LOAD PROXYSQL SERVERS FROM MEMORY") - 1 && !strncasecmp("LOAD PROXYSQL SERVERS FROM MEMORY",query_no_space, query_no_space_length))
			||
			(query_no_space_length==sizeof("LOAD PROXYSQL SERVERS FROM MEM") - 1 && !strncasecmp("LOAD PROXYSQL SERVERS FROM MEM",query_no_space, query_no_space_length))
			||
			(query_no_space_length==sizeof("LOAD PROXYSQL SERVERS TO RUNTIME") - 1 && !strncasecmp("LOAD PROXYSQL SERVERS TO RUNTIME",query_no_space, query_no_space_length))
			||
			(query_no_space_length==sizeof("LOAD PROXYSQL SERVERS TO RUN") - 1 && !strncasecmp("LOAD PROXYSQL SERVERS TO RUN",query_no_space, query_no_space_length))
		) {
			proxy_info("Received %s command\n", query_no_space);
			ProxySQL_Admin *SPA=(ProxySQL_Admin *)pa;
			//SPA->mysql_servers_wrlock();
			// before calling load_proxysql_servers_to_runtime() we release
			// sql_query_global_mutex to prevent a possible deadlock due to
			// a race condition
			// load_proxysql_servers_to_runtime() calls ProxySQL_Cluster::load_servers_list()
			// that then calls ProxySQL_Cluster_Nodes::load_servers_list(), holding a mutex
			// The release window restores exactly the levels it released, because
			// the mutex will be released by the calling function; see
			// include/proxysql_admin_global_sql_lock.h.
			{
				proxysql_admin_global_sql_release_scope released(SPA->sql_query_global_mutex);
				SPA->load_proxysql_servers_to_runtime(true);
			}
			//SPA->mysql_servers_wrunlock();
			proxy_debug(PROXY_DEBUG_ADMIN, 4, "Loaded ProxySQL servers to RUNTIME\n");
			SPA->send_ok_msg_to_client(sess, NULL, 0, query_no_space);
			return false;
		}
		if (
			(query_no_space_length==sizeof("SAVE PROXYSQL SERVERS TO MEMORY") - 1 && !strncasecmp("SAVE PROXYSQL SERVERS TO MEMORY",query_no_space, query_no_space_length))
			||
			(query_no_space_length==sizeof("SAVE PROXYSQL SERVERS TO MEM") - 1 && !strncasecmp("SAVE PROXYSQL SERVERS TO MEM",query_no_space, query_no_space_length))
			||
			(query_no_space_length==sizeof("SAVE PROXYSQL SERVERS FROM RUNTIME") - 1 && !strncasecmp("SAVE PROXYSQL SERVERS FROM RUNTIME",query_no_space, query_no_space_length))
			||
			(query_no_space_length==sizeof("SAVE PROXYSQL SERVERS FROM RUN") - 1 && !strncasecmp("SAVE PROXYSQL SERVERS FROM RUN",query_no_space, query_no_space_length))
		) {
			proxy_info("Received %s command\n", query_no_space);
			ProxySQL_Admin *SPA=(ProxySQL_Admin *)pa;
			// save_proxysql_servers_runtime_to_database() releases
			// sql_query_global_mutex only around its Cluster snapshot
			SPA->save_proxysql_servers_runtime_to_database(false);
			proxy_debug(PROXY_DEBUG_ADMIN, 4, "Saved ProxySQL servers from RUNTIME\n");
			SPA->send_ok_msg_to_client(sess, NULL, 0, query_no_space);
			return false;
		}

		if (
			(query_no_space_length==sizeof("LOAD PROXYSQL SERVERS FROM CONFIG") - 1 && !strncasecmp("LOAD PROXYSQL SERVERS FROM CONFIG",query_no_space, query_no_space_length))
		) {
			proxy_info("Received %s command\n", query_no_space);
			if (GloVars.configfile_open) {
				proxy_debug(PROXY_DEBUG_ADMIN, 4, "Loading from file %s\n", GloVars.config_file);
				if (GloVars.confFile->OpenFile(NULL)==true) {
					ProxySQL_Admin *SPA=(ProxySQL_Admin *)pa;
					int rows=0;
					std::string msg, validation_err;
					rows = SPA->proxysql_config().Read_ProxySQL_Servers_from_configfile(validation_err);
					if (rows < 0) {
						proxy_debug(PROXY_DEBUG_ADMIN, 4, "Failed to load ProxySQL servers from CONFIG due to validation error\n");
						msg = "Configuration validation failed - " + validation_err;
						SPA->send_error_msg_to_client(sess, msg.c_str());
					} else {
						proxy_debug(PROXY_DEBUG_ADMIN, 4, "Loaded ProxySQL servers from CONFIG\n");
						SPA->send_ok_msg_to_client(sess, NULL, rows, query_no_space);
					}
					GloVars.confFile->CloseFile();
				} else {
					proxy_debug(PROXY_DEBUG_ADMIN, 4, "Unable to open or parse config file %s\n", GloVars.config_file);
					char *s=(char *)"Unable to open or parse config file %s";
					char *m=(char *)malloc(strlen(s)+strlen(GloVars.config_file)+1);
					snprintf(m,strlen(s)+strlen(GloVars.config_file)+1,s,GloVars.config_file);
					SPA->send_error_msg_to_client(sess, m);
					free(m);
				}
			} else {
				proxy_debug(PROXY_DEBUG_ADMIN, 4, "Unknown config file\n");
				SPA->send_error_msg_to_client(sess, (char *)"Config file unknown");
			}
			return false;
		}

	}

	if ((query_no_space_length>20) && (( (!strncasecmp("SAVE MYSQL FIREWALL ", query_no_space, 20)) || (!strncasecmp("LOAD MYSQL FIREWALL ", query_no_space, 20))) ||
		(!strncasecmp("SAVE PGSQL FIREWALL ", query_no_space, 20) || (!strncasecmp("LOAD PGSQL FIREWALL ", query_no_space, 20)))) ) {

		const std::string modname = (query_no_space[5] == 'P' || query_no_space[5] == 'p') ? "pgsql_firewall" : "mysql_firewall";

		if (FlushCommandWrapper(sess, modname, query_no_space, query_no_space_length) == true)
			return false;

		if (
			(query_no_space_length==sizeof("LOAD MYSQL FIREWALL FROM CONFIG") - 1 && (!strncasecmp("LOAD MYSQL FIREWALL FROM CONFIG",query_no_space, query_no_space_length) ||
				!strncasecmp("LOAD PGSQL FIREWALL FROM CONFIG", query_no_space, query_no_space_length)))
		) {
			proxy_info("Received %s command\n", query_no_space);
			if (GloVars.configfile_open) {
				proxy_debug(PROXY_DEBUG_ADMIN, 4, "Loading from file %s\n", GloVars.config_file);
				if (GloVars.confFile->OpenFile(NULL)==true) {
					ProxySQL_Admin *SPA=(ProxySQL_Admin *)pa;
					int rows=0;
					if (query_no_space[5] == 'P' || query_no_space[5] == 'p') {
						rows = SPA->proxysql_config().Read_PgSQL_Firewall_from_configfile();
						proxy_debug(PROXY_DEBUG_ADMIN, 4, "Loaded pgsql firewall from CONFIG\n");
					} else {
						rows = SPA->proxysql_config().Read_MySQL_Firewall_from_configfile();
						proxy_debug(PROXY_DEBUG_ADMIN, 4, "Loaded mysql firewall from CONFIG\n");
					}
					SPA->send_ok_msg_to_client(sess, NULL, rows, query_no_space);
					GloVars.confFile->CloseFile();
				} else {
					proxy_debug(PROXY_DEBUG_ADMIN, 4, "Unable to open or parse config file %s\n", GloVars.config_file);
					char *s=(char *)"Unable to open or parse config file %s";
					char *m=(char *)malloc(strlen(s)+strlen(GloVars.config_file)+1);
					snprintf(m,strlen(s)+strlen(GloVars.config_file)+1,s,GloVars.config_file);
					SPA->send_error_msg_to_client(sess, m);
					free(m);
				}
			} else {
				proxy_debug(PROXY_DEBUG_ADMIN, 4, "Unknown config file\n");
				SPA->send_error_msg_to_client(sess, (char *)"Config file unknown");
			}
			return false;
		}

		if (
			(query_no_space_length==sizeof("LOAD MYSQL FIREWALL FROM MEMORY") - 1 && !strncasecmp("LOAD MYSQL FIREWALL FROM MEMORY",query_no_space, query_no_space_length))
			||
			(query_no_space_length==sizeof("LOAD MYSQL FIREWALL FROM MEM") - 1 && !strncasecmp("LOAD MYSQL FIREWALL FROM MEM",query_no_space, query_no_space_length))
			||
			(query_no_space_length==sizeof("LOAD MYSQL FIREWALL TO RUNTIME") - 1 && !strncasecmp("LOAD MYSQL FIREWALL TO RUNTIME",query_no_space, query_no_space_length))
			||
			(query_no_space_length==sizeof("LOAD MYSQL FIREWALL TO RUN") - 1 && !strncasecmp("LOAD MYSQL FIREWALL TO RUN",query_no_space, query_no_space_length))
			||
			(query_no_space_length == sizeof("LOAD PGSQL FIREWALL FROM MEMORY") - 1 && !strncasecmp("LOAD PGSQL FIREWALL FROM MEMORY", query_no_space, query_no_space_length))
			||
			(query_no_space_length == sizeof("LOAD PGSQL FIREWALL FROM MEM") - 1 && !strncasecmp("LOAD PGSQL FIREWALL FROM MEM", query_no_space, query_no_space_length))
			||
			(query_no_space_length == sizeof("LOAD PGSQL FIREWALL TO RUNTIME") - 1 && !strncasecmp("LOAD PGSQL FIREWALL TO RUNTIME", query_no_space, query_no_space_length))
			||
			(query_no_space_length == sizeof("LOAD PGSQL FIREWALL TO RUN") - 1 && !strncasecmp("LOAD PGSQL FIREWALL TO RUN", query_no_space, query_no_space_length))
		) {
			proxy_info("Received %s command\n", query_no_space);
			ProxySQL_Admin *SPA=(ProxySQL_Admin *)pa;
			const char* err = (query_no_space[5] == 'P' || query_no_space[5] == 'p') ? SPA->load_pgsql_firewall_to_runtime() : SPA->load_mysql_firewall_to_runtime();
			if (err==NULL) {
				proxy_debug(PROXY_DEBUG_ADMIN, 4, "Loaded mysql firewall to RUNTIME\n");
				SPA->send_ok_msg_to_client(sess, NULL, 0, query_no_space);
			} else {
				SPA->send_error_msg_to_client(sess, err);
			}
			return false;
		}

		if (
			(query_no_space_length==sizeof("SAVE MYSQL FIREWALL TO MEMORY") - 1 && !strncasecmp("SAVE MYSQL FIREWALL TO MEMORY",query_no_space, query_no_space_length))
			||
			(query_no_space_length==sizeof("SAVE MYSQL FIREWALL TO MEM") - 1 && !strncasecmp("SAVE MYSQL FIREWALL TO MEM",query_no_space, query_no_space_length))
			||
			(query_no_space_length==sizeof("SAVE MYSQL FIREWALL FROM RUNTIME") - 1 && !strncasecmp("SAVE MYSQL FIREWALL FROM RUNTIME",query_no_space, query_no_space_length))
			||
			(query_no_space_length==sizeof("SAVE MYSQL FIREWALL FROM RUN") - 1 && !strncasecmp("SAVE MYSQL FIREWALL FROM RUN",query_no_space, query_no_space_length))
			||
			(query_no_space_length == sizeof("SAVE PGSQL FIREWALL TO MEMORY") - 1 && !strncasecmp("SAVE PGSQL FIREWALL TO MEMORY", query_no_space, query_no_space_length))
			||
			(query_no_space_length == sizeof("SAVE PGSQL FIREWALL TO MEM") - 1 && !strncasecmp("SAVE PGSQL FIREWALL TO MEM", query_no_space, query_no_space_length))
			||
			(query_no_space_length == sizeof("SAVE PGSQL FIREWALL FROM RUNTIME") - 1 && !strncasecmp("SAVE PGSQL FIREWALL FROM RUNTIME", query_no_space, query_no_space_length))
			||
			(query_no_space_length == sizeof("SAVE PGSQL FIREWALL FROM RUN") - 1 && !strncasecmp("SAVE PGSQL FIREWALL FROM RUN", query_no_space, query_no_space_length))

		) {
			proxy_info("Received %s command\n", query_no_space);
			ProxySQL_Admin *SPA=(ProxySQL_Admin *)pa;
			const bool pgsql = query_no_space[5] == 'P' || query_no_space[5] == 'p';
			if ((pgsql && !GloPgQPro) || (!pgsql && !GloMyQPro)) {
				SPA->send_error_msg_to_client(sess, "Global Query Processor not started: cannot save unavailable runtime state");
				return false;
			}
			if (query_no_space[5] == 'P' || query_no_space[5] == 'p') {
				SPA->save_pgsql_firewall_from_runtime(false);
				proxy_debug(PROXY_DEBUG_ADMIN, 4, "Saved pgsql firewall from RUNTIME\n");
			} else {
				SPA->save_mysql_firewall_from_runtime(false);
				proxy_debug(PROXY_DEBUG_ADMIN, 4, "Saved mysql firewall from RUNTIME\n");
			}
			SPA->send_ok_msg_to_client(sess, NULL, 0, query_no_space);
			return false;
		}
	}

	if ((query_no_space_length>23) && ( (!strncasecmp("SAVE MYSQL QUERY RULES ", query_no_space, 23)) || (!strncasecmp("LOAD MYSQL QUERY RULES ", query_no_space, 23)) ||
		(!strncasecmp("SAVE PGSQL QUERY RULES ", query_no_space, 23)) || (!strncasecmp("LOAD PGSQL QUERY RULES ", query_no_space, 23))
		) ) {

		const std::string modname = (query_no_space[5] == 'P' || query_no_space[5] == 'p') ? "pgsql_query_rules" : "mysql_query_rules";
		if (FlushCommandWrapper(sess, modname, query_no_space, query_no_space_length) == true)
			return false;

		if (
			(query_no_space_length==sizeof("LOAD MYSQL QUERY RULES FROM CONFIG") - 1 && (!strncasecmp("LOAD MYSQL QUERY RULES FROM CONFIG",query_no_space, query_no_space_length) ||
				!strncasecmp("LOAD PGSQL QUERY RULES FROM CONFIG", query_no_space, query_no_space_length)))
		) {
			proxy_info("Received %s command\n", query_no_space);
			if (GloVars.configfile_open) {
				proxy_debug(PROXY_DEBUG_ADMIN, 4, "Loading from file %s\n", GloVars.config_file);
				if (GloVars.confFile->OpenFile(NULL)==true) {
					ProxySQL_Admin *SPA=(ProxySQL_Admin *)pa;
					int rows=0;
					if (query_no_space[5] == 'P' || query_no_space[5] == 'p') {
						rows = SPA->proxysql_config().Read_PgSQL_Query_Rules_from_configfile();
						rows += SPA->proxysql_config().Read_PgSQL_Query_Rules_Fast_Routing_from_configfile();
						proxy_debug(PROXY_DEBUG_ADMIN, 4, "Loaded pgsql query rules from CONFIG\n");
					} else {
						rows = SPA->proxysql_config().Read_MySQL_Query_Rules_from_configfile();
						rows += SPA->proxysql_config().Read_MySQL_Query_Rules_Fast_Routing_from_configfile();
						proxy_debug(PROXY_DEBUG_ADMIN, 4, "Loaded mysql query rules from CONFIG\n");
					}
					SPA->send_ok_msg_to_client(sess, NULL, rows, query_no_space);
					GloVars.confFile->CloseFile();
				} else {
					proxy_debug(PROXY_DEBUG_ADMIN, 4, "Unable to open or parse config file %s\n", GloVars.config_file);
					char *s=(char *)"Unable to open or parse config file %s";
					char *m=(char *)malloc(strlen(s)+strlen(GloVars.config_file)+1);
					snprintf(m,strlen(s)+strlen(GloVars.config_file)+1,s,GloVars.config_file);
					SPA->send_error_msg_to_client(sess, m);
					free(m);
				}
			} else {
				proxy_debug(PROXY_DEBUG_ADMIN, 4, "Unknown config file\n");
				SPA->send_error_msg_to_client(sess, (char *)"Config file unknown");
			}
			return false;
		}

		if (
			(query_no_space_length==sizeof("LOAD MYSQL QUERY RULES FROM MEMORY") - 1 && !strncasecmp("LOAD MYSQL QUERY RULES FROM MEMORY",query_no_space, query_no_space_length))
			||
			(query_no_space_length==sizeof("LOAD MYSQL QUERY RULES FROM MEM") - 1 && !strncasecmp("LOAD MYSQL QUERY RULES FROM MEM",query_no_space, query_no_space_length))
			||
			(query_no_space_length==sizeof("LOAD MYSQL QUERY RULES TO RUNTIME") - 1 && !strncasecmp("LOAD MYSQL QUERY RULES TO RUNTIME",query_no_space, query_no_space_length))
			||
			(query_no_space_length==sizeof("LOAD MYSQL QUERY RULES TO RUN") - 1 && !strncasecmp("LOAD MYSQL QUERY RULES TO RUN",query_no_space, query_no_space_length))
			||
			(query_no_space_length == sizeof("LOAD PGSQL QUERY RULES FROM MEMORY") - 1 && !strncasecmp("LOAD PGSQL QUERY RULES FROM MEMORY", query_no_space, query_no_space_length))
			||
			(query_no_space_length == sizeof("LOAD PGSQL QUERY RULES FROM MEM") - 1 && !strncasecmp("LOAD PGSQL QUERY RULES FROM MEM", query_no_space, query_no_space_length))
			||
			(query_no_space_length == sizeof("LOAD PGSQL QUERY RULES TO RUNTIME") - 1 && !strncasecmp("LOAD PGSQL QUERY RULES TO RUNTIME", query_no_space, query_no_space_length))
			||
			(query_no_space_length == sizeof("LOAD PGSQL QUERY RULES TO RUN") - 1 && !strncasecmp("LOAD PGSQL QUERY RULES TO RUN", query_no_space, query_no_space_length))

		) {
			proxy_info("Received %s command\n", query_no_space);
			ProxySQL_Admin *SPA=(ProxySQL_Admin *)pa;
			char* err = NULL;
			std::string skipped_rules_warning {};

			if (query_no_space[5] == 'P' || query_no_space[5] == 'p')
				err = SPA->load_pgsql_query_rules_to_runtime(nullptr, nullptr, "", 0, &skipped_rules_warning);
			else
				err = SPA->load_mysql_query_rules_to_runtime(nullptr, nullptr, "", 0, true, &skipped_rules_warning);

			if (err==NULL) {
				if (query_no_space[5] == 'P' || query_no_space[5] == 'p')
					proxy_debug(PROXY_DEBUG_ADMIN, 4, "Loaded pgsql query rules to RUNTIME\n");
				else
					proxy_debug(PROXY_DEBUG_ADMIN, 4, "Loaded mysql query rules to RUNTIME\n");

				// A rule skipped for an invalid client_addr/proxy_addr is still a
				// successful load, but the client must not get a bare OK: the
				// warning message names the skipped rule_ids (issue #6426).
				SPA->send_ok_msg_to_client(sess,
					skipped_rules_warning.empty() ? NULL : skipped_rules_warning.c_str(),
					0, query_no_space);
			} else {
				SPA->send_error_msg_to_client(sess, err);
			}
			return false;
		}

		if (
			(query_no_space_length == sizeof("SAVE MYSQL QUERY RULES TO MEMORY") - 1 && !strncasecmp("SAVE MYSQL QUERY RULES TO MEMORY", query_no_space, query_no_space_length))
			||
			(query_no_space_length == sizeof("SAVE MYSQL QUERY RULES TO MEM") - 1 && !strncasecmp("SAVE MYSQL QUERY RULES TO MEM", query_no_space, query_no_space_length))
			||
			(query_no_space_length == sizeof("SAVE MYSQL QUERY RULES FROM RUNTIME") - 1 && !strncasecmp("SAVE MYSQL QUERY RULES FROM RUNTIME", query_no_space, query_no_space_length))
			||
			(query_no_space_length == sizeof("SAVE MYSQL QUERY RULES FROM RUN") - 1 && !strncasecmp("SAVE MYSQL QUERY RULES FROM RUN", query_no_space, query_no_space_length))
			||
			(query_no_space_length == sizeof("SAVE PGSQL QUERY RULES TO MEMORY") - 1 && !strncasecmp("SAVE PGSQL QUERY RULES TO MEMORY", query_no_space, query_no_space_length))
			||
			(query_no_space_length == sizeof("SAVE PGSQL QUERY RULES TO MEM") - 1 && !strncasecmp("SAVE PGSQL QUERY RULES TO MEM", query_no_space, query_no_space_length))
			||
			(query_no_space_length == sizeof("SAVE PGSQL QUERY RULES FROM RUNTIME") - 1 && !strncasecmp("SAVE PGSQL QUERY RULES FROM RUNTIME", query_no_space, query_no_space_length))
			||
			(query_no_space_length == sizeof("SAVE PGSQL QUERY RULES FROM RUN") - 1 && !strncasecmp("SAVE PGSQL QUERY RULES FROM RUN", query_no_space, query_no_space_length))

			) {
			proxy_info("Received %s command\n", query_no_space);
			ProxySQL_Admin* SPA = (ProxySQL_Admin*)pa;
			const bool pgsql = query_no_space[5] == 'P' || query_no_space[5] == 'p';
			if ((pgsql && !GloPgQPro) || (!pgsql && !GloMyQPro)) {
				SPA->send_error_msg_to_client(sess, "Global Query Processor not started: cannot save unavailable runtime state");
				return false;
			}
			if (query_no_space[5] == 'P' || query_no_space[5] == 'p') {
				SPA->save_pgsql_query_rules_from_runtime(false);
				SPA->save_pgsql_query_rules_fast_routing_from_runtime(false);
				proxy_debug(PROXY_DEBUG_ADMIN, 4, "Saved pgsql query rules from RUNTIME\n");
			} else {
				SPA->save_mysql_query_rules_from_runtime(false);
				SPA->save_mysql_query_rules_fast_routing_from_runtime(false);
				proxy_debug(PROXY_DEBUG_ADMIN, 4, "Saved mysql query rules from RUNTIME\n");
			}
			SPA->send_ok_msg_to_client(sess, NULL, 0, query_no_space);
			return false;
		}
	}


	if ((query_no_space_length>21) && ( (!strncasecmp("SAVE ADMIN VARIABLES ", query_no_space, 21)) || (!strncasecmp("LOAD ADMIN VARIABLES ", query_no_space, 21))) ) {

		if ( is_admin_command_or_alias(LOAD_ADMIN_VARIABLES_TO_MEMORY, query_no_space, query_no_space_length) ) {
			l_free(*ql,*q);
			*q=l_strdup("INSERT OR REPLACE INTO main.global_variables SELECT * FROM disk.global_variables WHERE variable_name LIKE 'admin-%'");
			*ql=strlen(*q)+1;
			return true;
		}

		if ( is_admin_command_or_alias(SAVE_ADMIN_VARIABLES_FROM_MEMORY, query_no_space, query_no_space_length) ) {
			l_free(*ql,*q);
			*q=l_strdup("INSERT OR REPLACE INTO disk.global_variables SELECT * FROM main.global_variables WHERE variable_name LIKE 'admin-%'");
			*ql=strlen(*q)+1;
			return true;
		}

		if ( is_admin_command_or_alias(LOAD_ADMIN_VARIABLES_FROM_MEMORY, query_no_space, query_no_space_length) ) {
			ProxySQL_Admin *SPA=(ProxySQL_Admin *)pa;
			SPA->load_admin_variables_to_runtime();
			proxy_debug(PROXY_DEBUG_ADMIN, 4, "Loaded admin variables to RUNTIME\n");
			SPA->send_ok_msg_to_client(sess, NULL, 0, query_no_space);
			return false;
		}

		if (
			(query_no_space_length==sizeof("LOAD ADMIN VARIABLES FROM CONFIG") - 1 && !strncasecmp("LOAD ADMIN VARIABLES FROM CONFIG",query_no_space, query_no_space_length))
		) {
			proxy_info("Received %s command\n", query_no_space);
			if (GloVars.configfile_open) {
				proxy_debug(PROXY_DEBUG_ADMIN, 4, "Loading from file %s\n", GloVars.config_file);
				if (GloVars.confFile->OpenFile(NULL)==true) {
					int rows=0;
					ProxySQL_Admin *SPA=(ProxySQL_Admin *)pa;
					rows=SPA->proxysql_config().Read_Global_Variables_from_configfile("admin");
					proxy_debug(PROXY_DEBUG_ADMIN, 4, "Loaded admin variables from CONFIG\n");
					SPA->send_ok_msg_to_client(sess, NULL, rows, query_no_space);
					GloVars.confFile->CloseFile();
				} else {
					proxy_debug(PROXY_DEBUG_ADMIN, 4, "Unable to open or parse config file %s\n", GloVars.config_file);
					char *s=(char *)"Unable to open or parse config file %s";
					char *m=(char *)malloc(strlen(s)+strlen(GloVars.config_file)+1);
					snprintf(m,strlen(s)+strlen(GloVars.config_file)+1,s,GloVars.config_file);
					SPA->send_error_msg_to_client(sess, m);
					free(m);
				}
			} else {
				proxy_debug(PROXY_DEBUG_ADMIN, 4, "Unknown config file\n");
				SPA->send_error_msg_to_client(sess, (char *)"Config file unknown");
			}
			return false;
		}

		if ( is_admin_command_or_alias(SAVE_ADMIN_VARIABLES_TO_MEMORY, query_no_space, query_no_space_length) ) {
			ProxySQL_Admin *SPA=(ProxySQL_Admin *)pa;
			SPA->save_admin_variables_from_runtime();
			proxy_debug(PROXY_DEBUG_ADMIN, 4, "Saved admin variables from RUNTIME\n");
			SPA->send_ok_msg_to_client(sess, NULL, 0, query_no_space);
			return false;
		}

	}

	if (!strncasecmp("SAVE CONFIG TO FILE", query_no_space, sizeof("SAVE CONFIG TO FILE") - 1)) {
		std::string fileName = query_no_space + sizeof("SAVE CONFIG TO FILE") - 1;

		fileName.erase(0, fileName.find_first_not_of("\t\n\v\f\r "));
		fileName.erase(fileName.find_last_not_of("\t\n\v\f\r ") + 1);
		if (fileName.size() == 0) {
			proxy_error("ProxySQL Admin Error: empty file name\n");
			SPA->send_error_msg_to_client(sess, (char *)"ProxySQL Admin Error: empty file name");
			return false;
		}
		std::string data;
		data.reserve(100000);
		data += config_header;
		int rc = pa->proxysql_config().Write_Global_Variables_to_configfile(data);
		rc = pa->proxysql_config().Write_MySQL_Users_to_configfile(data);
		rc = pa->proxysql_config().Write_MySQL_Query_Rules_to_configfile(data);
		rc = pa->proxysql_config().Write_MySQL_Servers_to_configfile(data);
		rc = pa->proxysql_config().Write_PgSQL_Users_to_configfile(data);
		rc = pa->proxysql_config().Write_PgSQL_Query_Rules_to_configfile(data);
		rc = pa->proxysql_config().Write_PgSQL_Servers_to_configfile(data);
		rc = pa->proxysql_config().Write_Scheduler_to_configfile(data);
		rc = pa->proxysql_config().Write_ProxySQL_Servers_to_configfile(data);
		if (rc == 0) rc = pa->proxysql_config().Write_MySQL_Query_Rules_Fast_Routing_to_configfile(data);
		if (rc == 0) rc = pa->proxysql_config().Write_PgSQL_Query_Rules_Fast_Routing_to_configfile(data);
		if (rc == 0) rc = pa->proxysql_config().Write_MySQL_Firewall_to_configfile(data);
		if (rc == 0) rc = pa->proxysql_config().Write_PgSQL_Firewall_to_configfile(data);
		if (rc) {
			std::stringstream ss;
			proxy_error("ProxySQL Admin Error: Cannot extract configuration\n");
			SPA->send_error_msg_to_client(sess, (char *)"ProxySQL Admin Error: Cannot extract configuration");
			return false;
		} else {
			std::ofstream out;
			out.open(fileName);
			if (out.is_open()) {
				out << data;
				out.close();
				if (!out) {
					std::stringstream ss;
					ss << "ProxySQL Admin Error: Error writing file " << fileName;
					proxy_error("%s\n", ss.str().c_str());
					SPA->send_error_msg_to_client(sess, (char*)ss.str().c_str());
					return false;
				} else {
					std::stringstream ss;
					ss << "File " << fileName << " is saved.";
					SPA->send_ok_msg_to_client(sess, (char*)ss.str().c_str(), 0, query_no_space);
					return false;
				}
			} else {
				std::stringstream ss;
				ss << "ProxySQL Admin Error: Cannot open file " << fileName;
				proxy_error("%s\n", ss.str().c_str());
				SPA->send_error_msg_to_client(sess, (char*)ss.str().c_str());
				return false;
			}
		}
	}

	return true;
}

/**
 * @brief Helper function that converts the current timezone
 *   expressed in seconds into a string of the format:
 *     - '[-]HH:MM:00'.
 *   Following the same pattern as the possible values returned by the SQL query
 *   'SELECT TIMEDIFF(NOW(), UTC_TIMESTAMP())' in a MySQL server.
 * @return A string holding the specified representation of the
 *   supplied timezone.
 */
std::string timediff_timezone_offset() {
    std::string time_zone_offset {};
    char result[8];
    time_t rawtime;
    struct tm info;
    int offset;

    time(&rawtime);
    localtime_r(&rawtime, &info);
    strftime(result, 8, "%z", &info);
    offset = (result[0] == '+') ? 1 : 0;
    time_zone_offset = ((std::string)(result)).substr(offset, 3-offset) + ":" + ((std::string)(result)).substr(3, 2) + ":00";

    return time_zone_offset;
}



// Helper function to transform PRAGMA table_info result to PostgreSQL pg_attribute format
static SQLite3_result* transform_pragma_table_info_to_pg_attribute(SQLite3_result* pragma_result) {
	if (!pragma_result) {
		return nullptr; // Return NULL if input is NULL
	}

	// Create new resultset with 7 columns as PostgreSQL expects
	SQLite3_result* new_result = new SQLite3_result(7);
	new_result->add_column_definition(SQLITE_TEXT, "attname");
	new_result->add_column_definition(SQLITE_TEXT, "format_type");
	new_result->add_column_definition(SQLITE_TEXT, "pg_get_expr");
	new_result->add_column_definition(SQLITE_TEXT, "attnotnull");
	new_result->add_column_definition(SQLITE_TEXT, "attcollation");
	new_result->add_column_definition(SQLITE_TEXT, "attidentity");
	new_result->add_column_definition(SQLITE_TEXT, "attgenerated");

	// If empty result, return the empty pg_attribute-shaped result
	if (pragma_result->rows_count == 0) {
		return new_result;
	}

	// Transform each row from PRAGMA format to PostgreSQL format
	// PRAGMA returns: cid, name, type, notnull, dflt_value, pk
	for (int r = 0; r < pragma_result->rows_count; r++) {
		char* row[7] = {NULL, NULL, NULL, NULL, NULL, NULL, NULL};

		// attname (column 1 from PRAGMA - index 1 is name)
		row[0] = pragma_result->rows[r]->fields[1];

		// format_type - just use the SQLite type as-is
		row[1] = pragma_result->rows[r]->fields[2];

		// pg_get_expr (default value) - column 4 from PRAGMA
		row[2] = pragma_result->rows[r]->fields[4];

		// attnotnull - 't' if notnull is 1, 'f' otherwise
		const char* notnull = pragma_result->rows[r]->fields[3];
		if (notnull && strcmp(notnull, "1") == 0) {
			row[3] = (char*)"t";
		} else {
			row[3] = (char*)"f";
		}

		// attcollation - always NULL for SQLite
		row[4] = NULL;

		// attidentity - always empty for SQLite (no identity columns)
		row[5] = (char*)"";

		// attgenerated - always empty for SQLite (no generated columns)
		row[6] = (char*)"";

		new_result->add_row(row);
	}

	return new_result;
}

/**
 * @brief Sends a SQLite3 resultset (or an error) to the admin client using the
 *   wire protocol matching the session type.
 *
 * 'SQLite3_to_MySQL' must never be used for 'PgSQL_Session': its protocol object
 * is a 'PgSQL_Protocol', and serializing MySQL packets through it crashes (#6136).
 *
 * @param query_type For PostgreSQL clients, the statement whose first word is used
 *   as the CommandComplete tag. Ignored for MySQL clients.
 */
template<typename S>
void admin_send_resultset(S* sess, SQLite3_result* resultset, char* error, int affected_rows, const char* query_type = "SELECT") {
	if constexpr (std::is_same_v<S, MySQL_Session>) {
		sess->SQLite3_to_MySQL(resultset, error, affected_rows, &sess->client_myds->myprot);
	} else if constexpr (std::is_same_v<S, PgSQL_Session>) {
		SQLite3_to_Postgres(sess->client_myds->PSarrayOUT, resultset, error, affected_rows, query_type);
	} else {
		assert(0);
	}
}

static int authorize_stats_action(int action) {
	switch (action) {
		case SQLITE_ATTACH:
		case SQLITE_DETACH:
		case SQLITE_TRANSACTION:
		case SQLITE_SAVEPOINT:
		case SQLITE_PRAGMA:
			return SQLITE_DENY;
		default:
			return SQLITE_OK;
	}
}

static int authorize_stats_sql(void*, int action, const char*, const char*, const char*, const char*) {
	return authorize_stats_action(action);
}

static int authorize_stats_metadata(void*, int action, const char* name, const char*, const char*, const char*) {
	if (action == SQLITE_PRAGMA && name &&
		(!strcasecmp(name, "database_list") || !strcasecmp(name, "table_info"))) {
		return SQLITE_OK;
	}
	return authorize_stats_action(action);
}

static void execute_stats_statement(SQLite3DB& stats, const char* query, bool metadata,
	char** error, int* cols, int* affected_rows, SQLite3_result** resultset) {
	sqlite3* db = stats.get_db();
	// The Admin SQL mutex serializes this scope with prepared Admin operations.
	if (!db || !proxy_sqlite3_set_authorizer || !stats.execute("PRAGMA query_only = ON")) {
		*error = strdup("Could not establish Stats SQL restrictions");
		return;
	}

	char* sql_error = nullptr;
	SQLite3_result* rows = nullptr;
	const auto authorize = metadata ? authorize_stats_metadata : authorize_stats_sql;
	if (proxy_sqlite3_set_authorizer(db, authorize, nullptr) == SQLITE_OK) {
		stats.execute_statement(query, &sql_error, cols, affected_rows, &rows);
	} else {
		sql_error = strdup("Could not install Stats SQL authorizer");
	}
	std::unique_ptr<SQLite3_result> result(rows);
	std::unique_ptr<char, decltype(&free)> statement_error(sql_error, &free);

	if (proxy_sqlite3_set_authorizer(db, nullptr, nullptr) != SQLITE_OK ||
		!stats.execute("PRAGMA query_only = OFF")) {
		stats.quarantine();
		*error = strdup("Could not restore Stats database connection");
		return;
	}
	*error = statement_error.release();
	*resultset = result.release();
}

// Skip whitespace, empty statements and comments (--, # and /* */) starting at p.
static const char *admin_skip_ws_comments_semicolons(const char *p, bool skip_semicolons) {
	for (;;) {
		while (*p && isspace((unsigned char)*p)) {
			p++;
		}
		if (p[0] == '-' && p[1] == '-') {
			p += 2;
			while (*p && *p != '\n') {
				p++;
			}
			continue;
		}
		if (p[0] == '#') {
			p++;
			while (*p && *p != '\n') {
				p++;
			}
			continue;
		}
		if (p[0] == '/' && p[1] == '*') {
			p += 2;
			while (*p && !(p[0] == '*' && p[1] == '/')) {
				p++;
			}
			if (*p) {
				p += 2;
			}
			continue;
		}
		if (skip_semicolons && *p == ';') {
			p++;
			continue;
		}
		break;
	}
	return p;
}

// Fallback scanner for admin commands that are not valid SQLite statements
// (LOAD/SAVE/SHOW/PROXYSQL/...). SQLite prepare with pzTail is authoritative
// for actual SQL statements; this scanner handles quoted strings/identifiers,
// SQLite parameter tokens and comments.
static bool admin_query_scan_has_multiple_statements(const char *query) {
	if (!query) {
		return false;
	}
	const char *p = admin_skip_ws_comments_semicolons(query, true);
	if (*p == '\0') {
		return false;
	}
	while (*p) {
		const char c = *p;
		if (c == '\'' || c == '"' || c == '`') {
			const char quote = c;
			p++;
			while (*p) {
				if (*p == quote) {
					if (p[1] == quote) {
						p += 2;
						continue;
					}
					p++;
					break;
				}
				p++;
			}
			continue;
		}
		if (c == '[') {
			p++;
			while (*p && *p != ']') {
				p++;
			}
			if (*p) {
				p++;
			}
			continue;
		}
		if (c == '-' && p[1] == '-') {
			p += 2;
			while (*p && *p != '\n') {
				p++;
			}
			continue;
		}
		if (c == '#') {
			p++;
			while (*p && *p != '\n') {
				p++;
			}
			continue;
		}
		if (c == '/' && p[1] == '*') {
			p += 2;
			while (*p && !(p[0] == '*' && p[1] == '/')) {
				p++;
			}
			if (*p) {
				p += 2;
			}
			continue;
		}
		if (c == '?') {
			p++;
			while (isdigit((unsigned char)*p)) {
				p++;
			}
			continue;
		}
		if (c == ':' || c == '@' || c == '$') {
			const char kind = c;
			p++;
			while (isalnum((unsigned char)*p) || *p == '_' || *p == ':') {
				p++;
			}
			if (kind == '$' && *p == '(') {
				p++;
				while (*p && *p != ')') {
					p++;
				}
				if (*p) {
					p++;
				}
			}
			continue;
		}
		if (c == ';') {
			p++;
			break;
		}
		p++;
	}
	p = admin_skip_ws_comments_semicolons(p, true);
	return *p != '\0';
}

// What SQLite skips before a keyword: whitespace, comments, and a UTF-8 byte order mark,
// which its tokenizer treats as whitespace wherever it stands. Empty statements too when
// 'skip_semicolons' is set.
static const char *admin_skip_to_keyword(const char *p, bool skip_semicolons) {
	for (;;) {
		p = admin_skip_ws_comments_semicolons(p, skip_semicolons);
		if ((unsigned char)p[0] == 0xEF && (unsigned char)p[1] == 0xBB && (unsigned char)p[2] == 0xBF) {
			p += 3;
			continue;
		}
		return p;
	}
}

// The text after the keyword 'kw' when 'p' starts with it, in any case, as a whole word;
// nullptr otherwise.
static const char *admin_after_keyword(const char *p, const char *kw) {
	const size_t len = strlen(kw);
	if (strncasecmp(p, kw, len) != 0) {
		return nullptr;
	}
	const unsigned char next = p[len];
	if (isalnum(next) || next == '_' || next == '$' || next >= 0x80) {
		return nullptr; // a longer identifier, such as pragma_table_info
	}
	return p + len;
}

/**
 * @brief Whether the statement a client sent is a PRAGMA.
 * @details PRAGMA is not allowed on the Admin interface, for admin and stats users alike:
 *  several PRAGMAs change the SQLite connection, or the whole process, and SQLite applies
 *  some of them when the statement is prepared, before it is run. The statement must
 *  therefore be refused before SQLite sees it.
 *
 *  Only the first statement of the text can reach SQLite, and a PRAGMA can only be that
 *  statement itself or the statement that EXPLAIN describes. The table-valued functions
 *  (SELECT ... FROM pragma_table_info('t')) are ordinary SELECTs: SQLite offers them only
 *  for PRAGMAs that return rows and change nothing.
 */
bool admin_statement_is_pragma(const char *query) {
	if (!query) {
		return false;
	}
	const char *p = admin_skip_to_keyword(query, true);
	if (const char *after = admin_after_keyword(p, "EXPLAIN")) {
		p = admin_skip_to_keyword(after, false);
		if (const char *plan = admin_after_keyword(p, "QUERY")) {
			plan = admin_skip_to_keyword(plan, false);
			if ((plan = admin_after_keyword(plan, "PLAN"))) {
				p = admin_skip_to_keyword(plan, false);
			}
		}
	}
	return admin_after_keyword(p, "PRAGMA") != nullptr;
}

static bool admin_query_has_multiple_statements(SQLite3DB *db, const char *query) {
	if (!query) {
		return false;
	}
	sqlite3 *sqlite = db ? db->get_db() : nullptr;
	if (sqlite) {
		sqlite3_stmt *stmt = nullptr;
		const char *tail = nullptr;
		const int rc = proxy_sqlite3_prepare_v2(sqlite, query, -1, &stmt, &tail);
		if (stmt) {
			proxy_sqlite3_finalize(stmt);
		}
		if (rc == SQLITE_OK) {
			return tail ? *admin_skip_ws_comments_semicolons(tail, true) != '\0' : false;
		}
	}
	return admin_query_scan_has_multiple_statements(query);
}

template<typename S>
void admin_session_handler(S* sess, void *_pa, PtrSize_t *pkt) {

	ProxySQL_Admin *pa=(ProxySQL_Admin *)_pa;
	bool needs_vacuum = false;
	char *error=NULL;
	int cols;
	int affected_rows = 0;
	bool run_query=true;
	SQLite3_result *resultset=NULL;
	char *strA=NULL;
	char *strB=NULL;
	int strAl, strBl;
	char *query=NULL;
	unsigned int query_length = 0;
	char* query_no_space = NULL;
	unsigned int query_no_space_length = 0;
	bool transform_pg_attribute_result = false;
	bool stats_metadata_pragma = false;

	if constexpr (std::is_same_v<S,MySQL_Session>) {
		// The packet must hold the command byte: 'query_length - 1' below underflowed
		// for a packet with an empty payload (GHSA-w9p8-gf9c-hffr).
		if (pkt->size < sizeof(mysql_hdr) + 1) {
			proxy_warning("Malformed query packet: %u bytes\n", pkt->size);
			SPA->send_error_msg_to_client(sess, "Malformed query packet");
			run_query = false;
			goto __run_query;
		}
		query_length = pkt->size - sizeof(mysql_hdr);
		query = (char*)l_alloc(query_length);
		memcpy(query, (char*)pkt->ptr + sizeof(mysql_hdr) + 1, query_length - 1);
	} else if constexpr (std::is_same_v<S,PgSQL_Session>) {
		assert(sess->client_myds);

		pgsql_hdr hdr{};
		if (sess->client_myds->myprot.get_header((unsigned char*)pkt->ptr, pkt->size, &hdr) == false) {
			//error
			proxy_warning("Malformed packet\n");
			SPA->send_error_msg_to_client(sess, "Malformed packet");
			run_query = false;
			goto __run_query;
		}

		switch (hdr.type) {
		case PG_PKT_STARTUP_UNSUPPORTED:
		case PG_PKT_STARTUP:
		case PG_PKT_CANCEL:
		case PG_PKT_SSLREQ:
		case PG_PKT_GSSENCREQ:
			//error
			proxy_warning("Unsupported query type %d\n", hdr.type);
			SPA->send_error_msg_to_client(sess, "Unsupported query type");
			run_query = false;
			goto __run_query;
		}

		query_length = hdr.data.size;

		// Validate minimum query size (need at least 1 byte + null terminator)
		if (query_length < 2 || hdr.data.ptr == NULL ||
			((const char*)hdr.data.ptr)[query_length - 1] != '\0') {
			proxy_warning("Malformed query packet: %u bytes\n", query_length);
			SPA->send_error_msg_to_client(sess, "Malformed query packet");
			run_query = false;
			goto __run_query;
		}

		query = (char*)l_alloc(query_length);
		memcpy(query, (char*)hdr.data.ptr, query_length - 1);
	} else {
		assert(0);
	}

	query[query_length-1]=0;
	query_no_space=(char *)l_alloc(query_length);
	memcpy(query_no_space,query,query_length);

	query_no_space_length=remove_spaces(query_no_space);
	//fprintf(stderr,"%s----\n",query_no_space);

	if (query_no_space_length) {
		// fix bug #925
		while (query_no_space_length &&
			(query_no_space[query_no_space_length-1]==';' || query_no_space[query_no_space_length-1]==' ')) {
			query_no_space_length--;
			query_no_space[query_no_space_length]=0;
		}
	}

	if (query_no_space_length == 0) {
		proxy_warning("Empty query\n");
		SPA->send_error_msg_to_client(sess, "Empty query");
		run_query = false;
		goto __run_query;
	}

	// add global mutex, see bug #1188. The depth counter records the
	// per-thread ownership so every re-entrant door of the same mutex
	// (plugin services reached from this statement) re-enters instead of
	// double-locking the non-recursive mutex; see
	// include/proxysql_admin_global_sql_lock.h.
#ifdef PROXYSQL40
	// Plugin init/start/runtime_ready may call back into Admin and the
	// Hostgroup Manager. Wait for the plugin lifecycle to finish before running
	// any command, and do so before taking sql_query_global_mutex, so a plugin
	// callback that needs it cannot be blocked by a waiting session.
	//
	// The gate is re-checked once the mutex is held: with --no-start, a
	// session queued on the mutex while PROXYSQL START closed the gate must not
	// run during the plugin lifecycle, or plugin init() (which can need this
	// mutex while holding the plugin manager) and this statement (which can
	// need the plugin manager while holding this mutex) deadlock. Such a
	// session releases the mutex and waits for the gate to reopen.
	proxysql_startup_gate_lock_for_admin(
		[pa] { proxysql_admin_global_sql_lock(pa->sql_query_global_mutex); },
		[pa] { proxysql_admin_global_sql_unlock(pa->sql_query_global_mutex); },
		[] { return glovars.shutdown != 0; });
#else
	proxysql_admin_global_sql_lock(pa->sql_query_global_mutex);
#endif /* PROXYSQL40 */

	// Before anything prepares the client's text: SQLite applies some PRAGMAs at prepare.
	if (admin_statement_is_pragma(query)) {
		proxy_warning("PRAGMA is not allowed on the Admin interface: \"%s\"\n", query_no_space);
		SPA->send_error_msg_to_client(sess, "PRAGMA is not allowed");
		run_query = false;
		goto __run_query;
	}

	{
		// The internal cluster handshake carries a semicolon-separated list of
		// admin interfaces as its second argument.
		const bool is_cluster_uuid_cmd =
			strncasecmp(query_no_space, "PROXYSQL CLUSTER_NODE_UUID ",
				sizeof("PROXYSQL CLUSTER_NODE_UUID ") - 1) == 0;
		SQLite3DB *checkdb = (sess->session_type == PROXYSQL_SESSION_ADMIN)
			? pa->admindb : pa->statsdb_reader;
		if (!is_cluster_uuid_cmd && admin_query_has_multiple_statements(checkdb, query)) {
			proxy_warning("Multiple statements in a single Admin query are not supported\n");
			SPA->send_error_msg_to_client(sess, "Multiple statements are not supported in a single query");
			run_query = false;
			goto __run_query;
		}
	}

		if (strcasestr(query_no_space, "INFORMATION_SCHEMA.TABLES") != nullptr) {
			const char* info_table_name = "SELECT table_name FROM INFORMATION_SCHEMA.TABLES WHERE table_schema = DATABASE() AND table_name = '";
			const size_t info_table_name_len = sizeof("SELECT table_name FROM INFORMATION_SCHEMA.TABLES WHERE table_schema = DATABASE() AND table_name = '") - 1;
			const char* info_engine_table_type = "SELECT engine, table_type FROM INFORMATION_SCHEMA.TABLES WHERE table_schema = DATABASE() AND table_name = '";
			const size_t info_engine_table_type_len = sizeof("SELECT engine, table_type FROM INFORMATION_SCHEMA.TABLES WHERE table_schema = DATABASE() AND table_name = '") - 1;

			if (query_no_space_length > static_cast<int>(info_table_name_len) &&
				strncasecmp(query_no_space, info_table_name, info_table_name_len) == 0) {
				std::string query_str(query_no_space, query_no_space_length);

				size_t start_pos = info_table_name_len;
			size_t end_pos = query_str.find('\'', start_pos);

			if (end_pos != std::string::npos) {
				std::string table_name_value = query_str.substr(start_pos, end_pos - start_pos);

				char buf[256];
				snprintf(buf, sizeof(buf),
						"SELECT name as TABLE_NAME FROM sqlite_master WHERE type = 'table' AND name = '%s'",
						table_name_value.c_str());

				l_free(query_length, query);
				query = l_strdup(buf);
				query_length = strlen(query) + 1;
				goto __run_query;
			}
		}

			if (query_no_space_length > static_cast<int>(info_engine_table_type_len) &&
				strncasecmp(query_no_space, info_engine_table_type, info_engine_table_type_len) == 0) {
				std::string query_str(query_no_space, query_no_space_length);

				size_t start_pos = info_engine_table_type_len;
			size_t end_pos = query_str.find('\'', start_pos);

			if (end_pos != std::string::npos) {
				std::string table_name_value = query_str.substr(start_pos, end_pos - start_pos);

				char buf[256];
				snprintf(buf, sizeof(buf),
						"SELECT 'SQLite' as ENGINE, 'BASE TABLE' as TABLE_TYPE FROM sqlite_master WHERE type = 'table' AND name = '%s'",
						table_name_value.c_str());

				l_free(query_length, query);
				query = l_strdup(buf);
				query_length = strlen(query) + 1;
				goto __run_query;
			}
		}
	}

	if (strcasestr(query_no_space, "INFORMATION_SCHEMA.COLUMNS") != nullptr) {
			const char* info_column_data_type = "SELECT column_name, extra, generation_expression, data_type FROM INFORMATION_SCHEMA.COLUMNS WHERE table_schema=database() AND table_name='";
			const size_t info_column_data_type_len = sizeof("SELECT column_name, extra, generation_expression, data_type FROM INFORMATION_SCHEMA.COLUMNS WHERE table_schema=database() AND table_name='") - 1;

			if (query_no_space_length > static_cast<int>(info_column_data_type_len) &&
				strncasecmp(query_no_space, info_column_data_type, info_column_data_type_len) == 0) {
				std::string query_str(query_no_space, query_no_space_length);

				size_t start_pos = info_column_data_type_len;
			size_t end_pos = query_str.find('\'', start_pos);

			if (end_pos != std::string::npos) {
				std::string table_name_value = query_str.substr(start_pos, end_pos - start_pos);

				char buf[256];
				snprintf(buf, sizeof(buf),
						"SELECT name as COLUMN_NAME, '' as EXTRA, '' as GENERATION_EXPRESSION, type as DATA_TYPE FROM pragma_table_info('%s') ORDER BY cid",
						table_name_value.c_str());

				l_free(query_length, query);
				query = l_strdup(buf);
				query_length = strlen(query) + 1;
				stats_metadata_pragma = true;
				goto __run_query;
			}
		}
	}

	if (!strncasecmp("SELECT LOGFILE", query_no_space, sizeof("SELECT LOGFILE") - 1) && strcasestr(query_no_space, "FROM INFORMATION_SCHEMA.FILES") != nullptr) {
		string err_msg = "Invalid command - SELECT .. FROM INFORMATION_SCHEMA.FILES. ";
		err_msg += "If you are using mysqldump, use --no-tablespaces flag to avoid this error message";
		SPA->send_error_msg_to_client(sess, const_cast<char*>(err_msg.c_str()));
		run_query = false;
		goto __run_query;
	}

	if (sess->session_type == PROXYSQL_SESSION_ADMIN) { // no stats
		if (!strncasecmp("LOGENTRY ", query_no_space, sizeof("LOGENTRY ") - 1)) {
			proxy_debug(PROXY_DEBUG_ADMIN, 4, "Received command LOGENTRY: %s\n", query_no_space + sizeof("LOGENTRY ") - 1);
			proxy_info("Received command LOGENTRY: %s\n", query_no_space + sizeof("LOGENTRY ") - 1);
			SPA->send_ok_msg_to_client(sess, NULL, 0, query_no_space);
			run_query=false;
			goto __run_query;
		 }
	 }


	if (!strncasecmp("DUMP EVENTSLOG ", query_no_space, sizeof("DUMP EVENTSLOG ") - 1)) {
		int num_rows = 0;
		proxy_debug(PROXY_DEBUG_ADMIN, 4, "Received command DUMP EVENTSLOG: %s\n", query_no_space);
		proxy_info("Received command DUMP EVENTSLOG: %s\n", query_no_space);

		// Use a map for better efficiency and readability
		std::map<std::string, std::pair<SQLite3DB*, SQLite3DB*>> commandMap = {
			{"DUMP EVENTSLOG FROM BUFFER TO MEMORY", {SPA->statsdb, nullptr}},
			{"DUMP EVENTSLOG FROM BUFFER TO DISK",   {nullptr,      SPA->statsdb_disk}},
			{"DUMP EVENTSLOG FROM BUFFER TO BOTH",   {SPA->statsdb, SPA->statsdb_disk}}
		};

		string s = string(query_no_space);
		auto it = commandMap.find(s);
		if (it != commandMap.end()) {
			num_rows = GloMyLogger->processEvents(it->second.first, it->second.second);
			SPA->send_ok_msg_to_client(sess, NULL, num_rows, query_no_space);
		} else {
			proxy_warning("Received invalid command DUMP EVENTSLOG: %s\n", query_no_space);
			const string err_msg = "Invalid DUMP EVENTSLOG command";
			SPA->send_error_msg_to_client(sess, const_cast<char*>(err_msg.c_str()));
		}
		run_query = false;
		goto __run_query;
	}

	if (!strncasecmp("DUMP PGSQL EVENTSLOG ", query_no_space, sizeof("DUMP PGSQL EVENTSLOG ") - 1)) {
		int num_rows = 0;
		proxy_debug(PROXY_DEBUG_ADMIN, 4, "Received command DUMP PGSQL EVENTSLOG: %s\n", query_no_space);
		proxy_info("Received command DUMP PGSQL EVENTSLOG: %s\n", query_no_space);

		std::map<std::string, std::pair<SQLite3DB*, SQLite3DB*>> commandMap = {
			{"DUMP PGSQL EVENTSLOG FROM BUFFER TO MEMORY", {SPA->statsdb, nullptr}},
			{"DUMP PGSQL EVENTSLOG FROM BUFFER TO DISK",   {nullptr,      SPA->statsdb_disk}},
			{"DUMP PGSQL EVENTSLOG FROM BUFFER TO BOTH",   {SPA->statsdb, SPA->statsdb_disk}}
		};

		string s = string(query_no_space);
		auto it = commandMap.find(s);
		if (it != commandMap.end()) {
			if (GloPgSQL_Logger == nullptr) {
				proxy_warning("PgSQL logger not initialized for command: %s\n", query_no_space);
				const string err_msg = "PgSQL logger not initialized";
				SPA->send_error_msg_to_client(sess, const_cast<char*>(err_msg.c_str()));
			} else {
				num_rows = GloPgSQL_Logger->processEvents(it->second.first, it->second.second);
				SPA->send_ok_msg_to_client(sess, NULL, num_rows, query_no_space);
			}
		} else {
			proxy_warning("Received invalid command DUMP PGSQL EVENTSLOG: %s\n", query_no_space);
			const string err_msg = "Invalid DUMP PGSQL EVENTSLOG command";
			SPA->send_error_msg_to_client(sess, const_cast<char*>(err_msg.c_str()));
		}
		run_query = false;
		goto __run_query;
	}


	// handle special queries from Cluster
	// for bug #1188 , ProxySQL Admin needs to know the exact query

		if (sess->session_type == PROXYSQL_SESSION_ADMIN) { // no stats
			string tn = "";
			if (!strncasecmp(CLUSTER_QUERY_RUNTIME_MYSQL_SERVERS, query_no_space, sizeof(CLUSTER_QUERY_RUNTIME_MYSQL_SERVERS) - 1)) {
				tn = "cluster_mysql_servers";
			} else if (!strncasecmp(CLUSTER_QUERY_MYSQL_REPLICATION_HOSTGROUPS, query_no_space, sizeof(CLUSTER_QUERY_MYSQL_REPLICATION_HOSTGROUPS) - 1)) {
				tn = "mysql_replication_hostgroups";
			} else if (!strncasecmp(CLUSTER_QUERY_MYSQL_GROUP_REPLICATION_HOSTGROUPS, query_no_space, sizeof(CLUSTER_QUERY_MYSQL_GROUP_REPLICATION_HOSTGROUPS) - 1)) {
				tn = "mysql_group_replication_hostgroups";
			} else if (!strncasecmp(CLUSTER_QUERY_MYSQL_GALERA, query_no_space, sizeof(CLUSTER_QUERY_MYSQL_GALERA) - 1)) {
				tn = "mysql_galera_hostgroups";
			} else if (!strncasecmp(CLUSTER_QUERY_MYSQL_AWS_AURORA, query_no_space, sizeof(CLUSTER_QUERY_MYSQL_AWS_AURORA) - 1)) {
				tn = "mysql_aws_aurora_hostgroups";
			} else if (!strncasecmp(CLUSTER_QUERY_MYSQL_HOSTGROUP_ATTRIBUTES, query_no_space, sizeof(CLUSTER_QUERY_MYSQL_HOSTGROUP_ATTRIBUTES) - 1)) {
				tn = "mysql_hostgroup_attributes";
			} else if (!strncasecmp(CLUSTER_QUERY_MYSQL_SERVERS_SSL_PARAMS, query_no_space, sizeof(CLUSTER_QUERY_MYSQL_SERVERS_SSL_PARAMS) - 1)) {
				tn = "mysql_servers_ssl_params";
			} else if (!strncasecmp(CLUSTER_QUERY_MYSQL_AWS_RDS_BGD, query_no_space, sizeof(CLUSTER_QUERY_MYSQL_AWS_RDS_BGD) - 1)) {
				tn = "mysql_aws_rds_bgd_hostgroups";
			} else if (!strncasecmp(CLUSTER_QUERY_MYSQL_SERVERS_V2, query_no_space, sizeof(CLUSTER_QUERY_MYSQL_SERVERS_V2) - 1)) {
				tn = "mysql_servers_v2";
			}
		if (tn != "") {
			GloAdmin->mysql_servers_wrlock();
			resultset = MyHGM->get_current_mysql_table(tn);
			GloAdmin->mysql_servers_wrunlock();

			if (resultset == nullptr) {
				// 'mysql_servers_v2' is a virtual table that represents the latest 'main.mysql_servers'
				// records promoted by the user. This section shouldn't be reached, since the initial resulset
				// for this table ('MySQL_HostGroups_Manager::incoming_mysql_servers') is generated during
				// initialization, and it's only updated in subsequent user config promotions. In case we
				// reach here, an empty resultset should be replied, as it would mean that no user
				// config has ever been promoted to runtime, and thus, this virtual table should remain empty.
				if (tn == "mysql_servers_v2") {
					const string query_empty_resultset {
						string { MYHGM_GEN_CLUSTER_ADMIN_RUNTIME_SERVERS } + " LIMIT 0"
					};

					char *error=NULL;
					int cols=0;
					int affected_rows=0;
					proxy_debug(PROXY_DEBUG_MYSQL_CONNPOOL, 4, "%s\n", query);
					GloAdmin->mysql_servers_wrlock();
					GloAdmin->admindb->execute_statement(query_empty_resultset.c_str(), &error, &cols, &affected_rows, &resultset);
					GloAdmin->mysql_servers_wrunlock();
				} else {
					resultset = MyHGM->dump_table_mysql(tn);
				}

				if (resultset) {
					admin_send_resultset(sess, resultset, error, affected_rows);
					delete resultset;
					run_query=false;
					goto __run_query;
				}
			} else {
				admin_send_resultset(sess, resultset, error, affected_rows);
				run_query=false;
				goto __run_query;
			}

		}
	}

	if (sess->session_type == PROXYSQL_SESSION_ADMIN) { // no stats
		string tn = "";
		if (!strncasecmp(CLUSTER_QUERY_RUNTIME_PGSQL_SERVERS, query_no_space, sizeof(CLUSTER_QUERY_RUNTIME_PGSQL_SERVERS) - 1)) {
			tn = "cluster_pgsql_servers";
		} else if (!strncasecmp(CLUSTER_QUERY_PGSQL_REPLICATION_HOSTGROUPS, query_no_space, sizeof(CLUSTER_QUERY_PGSQL_REPLICATION_HOSTGROUPS) - 1)) {
			tn = "pgsql_replication_hostgroups";
		} else if (!strncasecmp(CLUSTER_QUERY_PGSQL_HOSTGROUP_ATTRIBUTES, query_no_space, sizeof(CLUSTER_QUERY_PGSQL_HOSTGROUP_ATTRIBUTES) - 1)) {
			tn = "pgsql_hostgroup_attributes";
		} else if (!strncasecmp(CLUSTER_QUERY_PGSQL_SERVERS_V2, query_no_space, sizeof(CLUSTER_QUERY_PGSQL_SERVERS_V2) - 1)) {
			tn = "pgsql_servers_v2";
		} else if (!strncasecmp(CLUSTER_QUERY_PGSQL_SERVERS_SSL_PARAMS, query_no_space, sizeof(CLUSTER_QUERY_PGSQL_SERVERS_SSL_PARAMS) - 1)) {
			tn = "pgsql_servers_ssl_params";
		}
		if (tn != "") {
			GloAdmin->pgsql_servers_wrlock();
			resultset = PgHGM->get_current_pgsql_table(tn);
			GloAdmin->pgsql_servers_wrunlock();

			if (resultset == nullptr) {
				if (tn == "pgsql_servers_v2") {
					const string query_empty_resultset {
						string { PGHGM_GEN_CLUSTER_ADMIN_PGSQL_SERVERS } + " LIMIT 0"
					};

					char* exec_error = NULL;
					int cols = 0;
					int affected_rows = 0;
					proxy_debug(PROXY_DEBUG_MYSQL_CONNPOOL, 4, "%s\n", query);
					GloAdmin->pgsql_servers_wrlock();
					GloAdmin->admindb->execute_statement(query_empty_resultset.c_str(), &exec_error, &cols, &affected_rows, &resultset);
					GloAdmin->pgsql_servers_wrunlock();
					if (exec_error) {
						proxy_error("Cluster: execute_statement failed for pgsql_servers_v2 fallback: %s\n", exec_error);
						free(exec_error);
					}
				} else {
					resultset = PgHGM->dump_table_pgsql(tn);
				}

				if (resultset) {
					admin_send_resultset(sess, resultset, error, affected_rows);
					delete resultset;
					run_query = false;
					goto __run_query;
				}
			} else {
				admin_send_resultset(sess, resultset, error, affected_rows);
				run_query = false;
				goto __run_query;
			}
		}
	}

	if (!strncasecmp(CLUSTER_QUERY_MYSQL_USERS, query_no_space, sizeof(CLUSTER_QUERY_MYSQL_USERS) - 1)) {
		if (sess->session_type == PROXYSQL_SESSION_ADMIN) {
			pthread_mutex_lock(&users_mutex);
			resultset = GloMyAuth->get_current_mysql_users();
			pthread_mutex_unlock(&users_mutex);
			if (resultset != nullptr) {
				admin_send_resultset(sess, resultset, error, affected_rows);
				run_query=false;
				goto __run_query;
			}
		}
	}

	if (!strncasecmp(CLUSTER_QUERY_PGSQL_USERS, query_no_space, sizeof(CLUSTER_QUERY_PGSQL_USERS) - 1)) {
		if (sess->session_type == PROXYSQL_SESSION_ADMIN) {
			pthread_mutex_lock(&users_mutex);
			resultset = GloPgAuth->get_current_pgsql_users();
			pthread_mutex_unlock(&users_mutex);
			if (resultset != nullptr) {
				admin_send_resultset(sess, resultset, error, affected_rows);
				run_query = false;
				goto __run_query;
			}
		}
	}

	if (sess->session_type == PROXYSQL_SESSION_ADMIN) { // no stats
		if (GloMyQPro && !strncasecmp(CLUSTER_QUERY_MYSQL_QUERY_RULES, query_no_space, sizeof(CLUSTER_QUERY_MYSQL_QUERY_RULES) - 1)) {
			GloMyQPro->wrlock();
			resultset = GloMyQPro->get_current_query_rules_inner();
			if (resultset == NULL) {
				GloMyQPro->wrunlock(); // unlock first
				resultset = GloMyQPro->get_current_query_rules();
				if (resultset) {
					admin_send_resultset(sess, resultset, error, affected_rows);
					delete resultset;
					run_query=false;
					goto __run_query;
				}
			} else {
				admin_send_resultset(sess, resultset, error, affected_rows);
				//delete resultset; // DO NOT DELETE . This is the inner resultset of Query_Processor
				GloMyQPro->wrunlock();
				run_query=false;
				goto __run_query;
			}
		}
		if (GloMyQPro && !strncasecmp(CLUSTER_QUERY_MYSQL_QUERY_RULES_FAST_ROUTING, query_no_space, sizeof(CLUSTER_QUERY_MYSQL_QUERY_RULES_FAST_ROUTING) - 1)) {
			GloMyQPro->wrlock();
			resultset = GloMyQPro->get_current_query_rules_fast_routing_inner();
			if (resultset == NULL) {
				GloMyQPro->wrunlock(); // unlock first
				resultset = GloMyQPro->get_current_query_rules_fast_routing();
				if (resultset) {
					admin_send_resultset(sess, resultset, error, affected_rows);
					delete resultset;
					run_query=false;
					goto __run_query;
				}
			} else {
				admin_send_resultset(sess, resultset, error, affected_rows);
				//delete resultset; // DO NOT DELETE . This is the inner resultset of Query_Processor
				GloMyQPro->wrunlock();
				run_query=false;
				goto __run_query;
			}
		}
	}

	if (sess->session_type == PROXYSQL_SESSION_ADMIN) { // no stats
		if (GloPgQPro && !strncasecmp(CLUSTER_QUERY_PGSQL_QUERY_RULES, query_no_space, sizeof(CLUSTER_QUERY_PGSQL_QUERY_RULES) - 1)) {
			GloPgQPro->wrlock();
			resultset = GloPgQPro->get_current_query_rules_inner();
			if (resultset == NULL) {
				GloPgQPro->wrunlock(); // unlock first
				resultset = GloPgQPro->get_current_query_rules();
				if (resultset) {
					admin_send_resultset(sess, resultset, error, affected_rows);
					delete resultset;
					run_query = false;
					goto __run_query;
				} else {
					proxy_error("Cluster: Both get_current_query_rules_inner() and "
						"get_current_query_rules() returned NULL for pgsql query rules\n");
				}
			} else {
				admin_send_resultset(sess, resultset, error, affected_rows);
				// DO NOT DELETE: this is the inner resultset of Query_Processor
				GloPgQPro->wrunlock();
				run_query = false;
				goto __run_query;
			}
		}
		if (GloPgQPro && !strncasecmp(CLUSTER_QUERY_PGSQL_QUERY_RULES_FAST_ROUTING, query_no_space, sizeof(CLUSTER_QUERY_PGSQL_QUERY_RULES_FAST_ROUTING) - 1)) {
			GloPgQPro->wrlock();
			resultset = GloPgQPro->get_current_query_rules_fast_routing_inner();
			if (resultset == NULL) {
				GloPgQPro->wrunlock(); // unlock first
				resultset = GloPgQPro->get_current_query_rules_fast_routing();
				if (resultset) {
					admin_send_resultset(sess, resultset, error, affected_rows);
					delete resultset;
					run_query = false;
					goto __run_query;
				} else {
					proxy_error("Cluster: Both get_current_query_rules_fast_routing_inner() and "
						"get_current_query_rules_fast_routing() returned NULL for pgsql fast routing\n");
				}
			} else {
				admin_send_resultset(sess, resultset, error, affected_rows);
				// DO NOT DELETE: this is the inner resultset of Query_Processor
				GloPgQPro->wrunlock();
				run_query = false;
				goto __run_query;
			}
		}
	}

	if (!strncasecmp(CLUSTER_QUERY_PGSQL_VARIABLES, query_no_space, sizeof(CLUSTER_QUERY_PGSQL_VARIABLES) - 1)) {
		if (sess->session_type == PROXYSQL_SESSION_ADMIN) {
			pthread_mutex_lock(&GloVars.checksum_mutex);
			GloAdmin->flush_pgsql_variables___runtime_to_database(GloAdmin->admindb, false, false, false, true, true);
			pthread_mutex_unlock(&GloVars.checksum_mutex);

			l_free(query_length, query);
			string q {
				"SELECT variable_name, variable_value FROM runtime_global_variables WHERE variable_name LIKE 'pgsql-%'"
			};
			if (GloVars.cluster_sync_interfaces == false) {
				q += " AND variable_name NOT IN " + string(CLUSTER_SYNC_INTERFACES_PGSQL);
			}
			q += " ORDER BY variable_name";
			query = l_strdup(q.c_str());
			query_length = strlen(query) + 1;
			goto __run_query;
		}
	}

	// if the client simply executes:
	// SELECT COUNT(*) FROM runtime_mysql_query_rules_fast_routing
	// we just return the count
	if (strcmp("SELECT COUNT(*) FROM runtime_mysql_query_rules_fast_routing", query_no_space)==0) {
		int cnt = GloMyQPro ? GloMyQPro->get_current_query_rules_fast_routing_count() : 0;
		l_free(query_length,query);
		char buf[256];
		snprintf(buf, sizeof(buf), "SELECT %d AS 'COUNT(*)'", cnt);
		query=l_strdup(buf);
		query_length=strlen(query)+1;
		goto __run_query;
	}

	// if the client simply executes:
	// SELECT COUNT(*) FROM runtime_pgsql_query_rules_fast_routing
	// we just return the count
	if (strcmp("SELECT COUNT(*) FROM runtime_pgsql_query_rules_fast_routing", query_no_space) == 0) {
		int cnt = GloPgQPro ? GloPgQPro->get_current_query_rules_fast_routing_count() : 0;
		l_free(query_length, query);
		char buf[256];
		snprintf(buf, sizeof(buf), "SELECT %d AS 'COUNT(*)'", cnt);
		query = l_strdup(buf);
		query_length = strlen(query) + 1;
		goto __run_query;
	}

	if (!strncasecmp("TRUNCATE ", query_no_space, sizeof("TRUNCATE ") - 1)) {
		if (sess->session_type == PROXYSQL_SESSION_ADMIN) { // no stats
			if (strstr(query_no_space,"stats_mysql_query_digest")) {
				bool truncate_digest_table = false;
				static char * truncate_digest_table_queries[] = {
					(char *)"TRUNCATE TABLE stats.stats_mysql_query_digest",
					(char *)"TRUNCATE TABLE stats.stats_mysql_query_digest_reset",
					(char *)"TRUNCATE TABLE stats_mysql_query_digest",
					(char *)"TRUNCATE TABLE stats_mysql_query_digest_reset",
					(char *)"TRUNCATE stats.stats_mysql_query_digest",
					(char *)"TRUNCATE stats.stats_mysql_query_digest_reset",
					(char *)"TRUNCATE stats_mysql_query_digest",
					(char *)"TRUNCATE stats_mysql_query_digest_reset"
				};
				size_t l=sizeof(truncate_digest_table_queries)/sizeof(char *);
				unsigned int i;
				for (i=0;i<l;i++) {
					if (truncate_digest_table == false) {
						if (strcasecmp(truncate_digest_table_queries[i], query_no_space)==0) {
							truncate_digest_table = true;
						}
					}
				}
				if (truncate_digest_table==true) {
					ProxySQL_Admin *SPA=(ProxySQL_Admin *)pa;
					SPA->admindb->execute("DELETE FROM stats.stats_mysql_query_digest");
					SPA->admindb->execute("DELETE FROM stats.stats_mysql_query_digest_reset");
					SPA->vacuum_stats(true);
					// purge the digest map, asynchronously, in single thread
					int r1 = GloMyQPro ? GloMyQPro->purge_query_digests(true, false) : 0;
					SPA->send_ok_msg_to_client(sess, NULL, r1, query_no_space);
					run_query=false;
					goto __run_query;
				}
			}

			if (strstr(query_no_space, "stats_pgsql_query_digest")) {
				bool truncate_digest_table = false;
				static char* truncate_digest_table_queries[] = {
					(char*)"TRUNCATE TABLE stats.stats_pgsql_query_digest",
					(char*)"TRUNCATE TABLE stats.stats_pgsql_query_digest_reset",
					(char*)"TRUNCATE TABLE stats_pgsql_query_digest",
					(char*)"TRUNCATE TABLE stats_pgsql_query_digest_reset",
					(char*)"TRUNCATE stats.stats_pgsql_query_digest",
					(char*)"TRUNCATE stats.stats_pgsql_query_digest_reset",
					(char*)"TRUNCATE stats_pgsql_query_digest",
					(char*)"TRUNCATE stats_pgsql_query_digest_reset"
				};
				size_t l = sizeof(truncate_digest_table_queries) / sizeof(char*);
				unsigned int i;
				for (i = 0; i < l; i++) {
					if (truncate_digest_table == false) {
						if (strcasecmp(truncate_digest_table_queries[i], query_no_space) == 0) {
							truncate_digest_table = true;
						}
					}
				}
				if (truncate_digest_table == true) {
					ProxySQL_Admin* SPA = (ProxySQL_Admin*)pa;
					SPA->admindb->execute("DELETE FROM stats.stats_pgsql_query_digest");
					SPA->admindb->execute("DELETE FROM stats.stats_pgsql_query_digest_reset");
					SPA->vacuum_stats(true);
					// purge the digest map, asynchronously, in single thread
					int r1 = GloPgQPro ? GloPgQPro->purge_query_digests(true, false) : 0;
					SPA->send_ok_msg_to_client(sess, NULL, r1, query_no_space);
					run_query = false;
					goto __run_query;
				}
			}
		}
	}

	// handles 'PURGE stats_mysql_query_digest TO <value>'.
	// any entry in stats_mysql_query_digest where last_seen is less than <value> will be deleted.
	if (!strncasecmp("PURGE ", query_no_space, sizeof("PURGE ") - 1)
		&& sess->session_type == PROXYSQL_SESSION_ADMIN
	) {
		auto result = parse_command_purge_query_digests(query_no_space, query_no_space_length);
		bool match = std::get<0>(result);

		if (match == true) {
			int ret = 0;
			enum SERVER_TYPE type = std::get<1>(result);
			time_t last_seen = std::get<2>(result);

			if (last_seen <= 0) {
				pa->send_error_msg_to_client(sess, "Invalid timestamp");
				run_query = false;
				goto __run_query;
			}
			if (type == SERVER_TYPE_MYSQL && GloMyQPro) {
				ret = GloMyQPro->purge_query_digests(true, false, last_seen);
			} else if (type == SERVER_TYPE_PGSQL && GloPgQPro) {
				ret = GloPgQPro->purge_query_digests(true, false, last_seen);
			}
			pa->send_ok_msg_to_client(sess, NULL, ret, query_no_space);

			run_query = false;
			goto __run_query;
		}
	}

#ifdef DEBUG
	/**
	 * @brief Handles the 'PROXYSQL_SIMULATOR' command. Performing the operation specified in the payload
	 *   format.
	 * @details The 'PROXYSQL_SIMULATOR' command is specified the following format. Allowing to perform a
	 *   certain internal state changing operation. Payload spec:
	 *   ```
	 *   PROXYSQL_SIMULATOR ${operation} ${hg} ${address}:${port} ${operation_params}
	 *   ```
	 *
	 *   Supported operations include:
	 *     - mysql_error: Find the server specified by 'hostname:port' in the specified hostgroup and calls
	 *       'MySrvC::connect_error()' with the provider 'error_code'.
	 *
	 *   Payload example:
	 *   ```
	 *   PROXYSQL_SIMULATOR mysql_error 1 127.0.0.1 3306 1234
	 *   ```
	 */
	if (!strncasecmp("PROXYSQL_SIMULATOR ", query_no_space, sizeof("PROXYSQL_SIMULATOR ") - 1)) {
		if (sess->session_type == PROXYSQL_SESSION_ADMIN) { // no stats
			proxy_warning("Received PROXYSQL_SIMULATOR command: %s\n", query_no_space);

			re2::RE2::Options opts = re2::RE2::Options(RE2::Quiet);
			re2::RE2 pattern("\\s*(\\w+) (\\d+) (\\d+\\.\\d+\\.\\d+\\.\\d+):(\\d+) (\\d+)\\s*\\;*", opts);
			re2::StringPiece input(query_no_space + sizeof("PROXYSQL_SIMULATOR") - 1);

			std::string command, s_hg, srv_addr, s_port, s_errcode {};
			bool c_res = re2::RE2::Consume(&input, pattern, &command, &s_hg, &srv_addr, &s_port, &s_errcode);

			long i_hg = 0;
			long i_port = 0;
			long i_errcode = 0;

			if (c_res == true) {
				char* endptr = nullptr;
				i_hg = std::strtol(s_hg.c_str(), &endptr, 10);
				if (errno == ERANGE || errno == EINVAL) i_hg = LONG_MIN;
				i_port = std::strtol(s_port.c_str(), &endptr, 10);
				if (errno == ERANGE || errno == EINVAL) i_port = LONG_MIN;
				i_errcode = std::strtol(s_errcode.c_str(), &endptr, 10);
				if (errno == ERANGE || errno == EINVAL) i_errcode = LONG_MIN;
			}

			if (c_res == true && i_hg != LONG_MIN && i_port != LONG_MIN && i_errcode != LONG_MIN) {
				if constexpr (std::is_same_v<S, MySQL_Session>) {
					MyHGM->wrlock();

					MySrvC* mysrvc = MyHGM->find_server_in_hg(i_hg, srv_addr, i_port);
					if (mysrvc != nullptr) {
						int backup_shun_on_failures;
						backup_shun_on_failures = mysql_thread___shun_on_failures;
						mysql_thread___shun_on_failures = 1;
						// Set the error twice to surpass 'mysql_thread___shun_on_failures' value.
						mysrvc->connect_error(i_errcode, false);
						mysrvc->connect_error(i_errcode, false);
						mysql_thread___shun_on_failures = backup_shun_on_failures;
						SPA->send_ok_msg_to_client(sess, NULL, 0, query_no_space);
					} else {
						std::string t_err_msg{ "Supplied server '%s:%d' wasn't found in hg '%d'" };
						std::string err_msg{};
						string_format(t_err_msg, err_msg, srv_addr.c_str(), i_port, i_hg);

						proxy_info("%s\n", err_msg.c_str());
						SPA->send_error_msg_to_client(sess, const_cast<char*>(err_msg.c_str()));
					}
					MyHGM->wrunlock();
				} else if constexpr (std::is_same_v<S, PgSQL_Session>) {
					PgHGM->wrlock();

					PgSQL_SrvC* pgsrvc = PgHGM->find_server_in_hg(i_hg, srv_addr, i_port);

					if (pgsrvc != nullptr) {
						int backup_shun_on_failures;
						backup_shun_on_failures = pgsql_thread___shun_on_failures;
						pgsql_thread___shun_on_failures = 1;
						// Set the error twice to surpass 'pgsql_thread___shun_on_failures' value.
						// The error number is MySQL's, which means nothing to PgSQL: use a code that counts.
						pgsrvc->connect_error(PGSQL_ERROR_CODES::ERRCODE_UNKNOWN, nullptr, false);
						pgsrvc->connect_error(PGSQL_ERROR_CODES::ERRCODE_UNKNOWN, nullptr, false);
						pgsql_thread___shun_on_failures = backup_shun_on_failures;
						SPA->send_ok_msg_to_client(sess, NULL, 0, query_no_space);
					} else {
						std::string t_err_msg{ "Supplied server '%s:%d' wasn't found in hg '%d'" };
						std::string err_msg{};
						string_format(t_err_msg, err_msg, srv_addr.c_str(), i_port, i_hg);

						proxy_info("%s\n", err_msg.c_str());
						SPA->send_error_msg_to_client(sess, const_cast<char*>(err_msg.c_str()));
					}
					PgHGM->wrunlock();
				} else {
					assert(0);
				}
			} else {
				SPA->send_error_msg_to_client(sess, (char*)"Invalid arguments supplied with query 'PROXYSQL_SIMULATOR'");
			}

			run_query=false;
			goto __run_query;
		}
	}
#endif // DEBUG
	if (!strncasecmp("PROXYSQLTEST ", query_no_space, sizeof("PROXYSQLTEST ") - 1)) {
		if (sess->session_type == PROXYSQL_SESSION_ADMIN) { // no stats
			ProxySQL_Admin *SPA=(ProxySQL_Admin *)pa;
			SPA->ProxySQL_Test_Handler(SPA, sess, query_no_space, run_query);
			goto __run_query;
		}
	}
	{
		ProxySQL_Admin *SPA=(ProxySQL_Admin *)pa;
		needs_vacuum = SPA->GenericRefreshStatistics(query_no_space,query_no_space_length, ( sess->session_type == PROXYSQL_SESSION_ADMIN ? true : false )  );
	}


	if (!strncasecmp("SHOW GLOBAL VARIABLES LIKE 'read_only'", query_no_space, sizeof("SHOW GLOBAL VARIABLES LIKE 'read_only'") - 1)) {
		l_free(query_length,query);
		char *q=(char *)"SELECT 'read_only' Variable_name, '%s' Value FROM global_variables WHERE Variable_name='admin-read_only'";
		query_length=strlen(q)+5;
		query=(char *)l_alloc(query_length);
		ProxySQL_Admin *SPA=(ProxySQL_Admin *)pa;
#ifdef PROXYSQL40
		bool ro=SPA->effective_read_only();
#else
		bool ro=SPA->get_read_only();
#endif /* PROXYSQL40 */
		//sprintf(query,q,( ro ? "ON" : "OFF"));
		PtrSize_t pkt_2;
		if (ro) {
			pkt_2.size=110;
			pkt_2.ptr=l_alloc(pkt_2.size);
			memcpy(pkt_2.ptr,READ_ONLY_ON,pkt_2.size);
		} else {
			pkt_2.size=111;
			pkt_2.ptr=l_alloc(pkt_2.size);
			memcpy(pkt_2.ptr,READ_ONLY_OFF,pkt_2.size);
		}
		sess->status=WAITING_CLIENT_DATA;
		sess->client_myds->DSS=STATE_SLEEP;
		sess->client_myds->PSarrayOUT->add(pkt_2.ptr,pkt_2.size);
		run_query=false;
		goto __run_query;
	}

	if (!strncasecmp("SELECT @@global.read_only", query_no_space, sizeof("SELECT @@global.read_only") - 1)) {
		l_free(query_length,query);
		char *q=(char *)"SELECT 'read_only' Variable_name, '%s' Value FROM global_variables WHERE Variable_name='admin-read_only'";
		query_length=strlen(q)+5;
		query=(char *)l_alloc(query_length);
		ProxySQL_Admin *SPA=(ProxySQL_Admin *)pa;
#ifdef PROXYSQL40
		bool ro=SPA->effective_read_only();
#else
		bool ro=SPA->get_read_only();
#endif /* PROXYSQL40 */
		//sprintf(query,q,( ro ? "ON" : "OFF"));
		PtrSize_t pkt_2;
		std::string alias;
		if (read_only_query_alias(query_no_space + sizeof("SELECT @@global.read_only") - 1, alias)) {
			read_only_pkt_with_alias(ro ? READ_ONLY_1 : READ_ONLY_0, alias, pkt_2);
		} else if (ro) {
			pkt_2.size=73;
			pkt_2.ptr=l_alloc(pkt_2.size);
			memcpy(pkt_2.ptr,READ_ONLY_1,pkt_2.size);
		} else {
			pkt_2.size=73;
			pkt_2.ptr=l_alloc(pkt_2.size);
			memcpy(pkt_2.ptr,READ_ONLY_0,pkt_2.size);
		}
		sess->status=WAITING_CLIENT_DATA;
		sess->client_myds->DSS=STATE_SLEEP;
		sess->client_myds->PSarrayOUT->add(pkt_2.ptr,pkt_2.size);
		run_query=false;
		goto __run_query;
	}

	if (sess->session_type == PROXYSQL_SESSION_ADMIN) { // no stats
		if ((query_no_space_length>13) && (!strncasecmp("PULL VERSION ", query_no_space, 13))) {
			proxy_debug(PROXY_DEBUG_ADMIN, 4, "Received PULL command\n");
			if ((query_no_space_length>27) && (!strncasecmp("PULL VERSION MYSQL SERVERS ", query_no_space, 27))) {
				proxy_debug(PROXY_DEBUG_ADMIN, 4, "Received PULL VERSION MYSQL SERVERS command\n");
				unsigned int wait_mysql_servers_version = 0;
				unsigned int wait_timeout = 0;
				int rc = sscanf(query_no_space+27,"%u %u",&wait_mysql_servers_version, &wait_timeout);
				if (rc < 2) {
					SPA->send_error_msg_to_client(sess, (char *)"Invalid argument");
					run_query=false;
					goto __run_query;
				} else {
					MyHGM->wait_servers_table_version(wait_mysql_servers_version, wait_timeout);
					l_free(query_length,query);
					unsigned int curver = MyHGM->get_servers_table_version();
					char buf[256];
					snprintf(buf, sizeof(buf), "SELECT %u AS 'version'", curver);
					query=l_strdup(buf);
					query_length=strlen(query)+1;
					//SPA->send_ok_msg_to_client(sess,  , NULL);
					//run_query=false;
					goto __run_query;
				}
			}
		}


		if ((query_no_space_length == sizeof("SELECT GLOBAL_CHECKSUM()") - 1) && (!strncasecmp("SELECT GLOBAL_CHECKSUM()", query_no_space, sizeof("SELECT GLOBAL_CHECKSUM()") - 1))) {
			char buf[32];
			pthread_mutex_lock(&GloVars.checksum_mutex);
			snprintf(buf, sizeof(buf), "%llu", static_cast<unsigned long long>(GloVars.checksums_values.global_checksum));
			pthread_mutex_unlock(&GloVars.checksum_mutex);
			uint16_t setStatus = 0;
			auto *myds=sess->client_myds;
			auto *myprot=&sess->client_myds->myprot;
			myds->DSS=STATE_QUERY_SENT_DS;
			int sid=1;
			myprot->generate_pkt_column_count(true,NULL,NULL,sid,1); sid++;
			myprot->generate_pkt_field(true,NULL,NULL,sid,(char *)"",(char *)"",(char *)"",(char *)"CHECKSUM",(char *)"",63,31,MYSQL_TYPE_LONGLONG,161,0,false,0,NULL); sid++;
			myds->DSS=STATE_COLUMN_DEFINITION;
			myprot->generate_pkt_EOF(true,NULL,NULL,sid,0, setStatus); sid++;
			char **p=(char **)malloc(sizeof(char*)*1);
			unsigned long *l=(unsigned long *)malloc(sizeof(unsigned long *)*1);
			l[0]=strlen(buf);;
			p[0]=buf;
			myprot->generate_pkt_row(true,NULL,NULL,sid,1,l,p); sid++;
			myds->DSS=STATE_ROW;
			myprot->generate_pkt_EOF(true,NULL,NULL,sid,0, setStatus); sid++;
			myds->DSS=STATE_SLEEP;
			run_query=false;
			free(l);
			free(p);
			goto __run_query;
		}


#ifdef PROXYSQL40
		if ((query_no_space_length == strlen("SELECT GLOBAL_UUID()")) && (!strncasecmp("SELECT GLOBAL_UUID()", query_no_space, strlen("SELECT GLOBAL_UUID()")))) {
			const char *uuid_val = (GloVars.uuid ? GloVars.uuid : "");
			uint16_t setStatus = 0;
			auto *myds=sess->client_myds;
			auto *myprot=&sess->client_myds->myprot;
			myds->DSS=STATE_QUERY_SENT_DS;
			int sid=1;
			myprot->generate_pkt_column_count(true,NULL,NULL,sid,1); sid++;
			myprot->generate_pkt_field(true,NULL,NULL,sid,(char *)"",(char *)"",(char *)"",(char *)"UUID",(char *)"",33,36,MYSQL_TYPE_VAR_STRING,0,0,false,0,NULL); sid++;
			myds->DSS=STATE_COLUMN_DEFINITION;
			myprot->generate_pkt_EOF(true,NULL,NULL,sid,0, setStatus); sid++;
			char **p=(char **)malloc(sizeof(char*)*1);
			unsigned long *l=(unsigned long *)malloc(sizeof(unsigned long)*1);
			l[0]=strnlen(uuid_val, 64);
			p[0]=(char *)uuid_val;
			myprot->generate_pkt_row(true,NULL,NULL,sid,1,l,p); sid++;
			myds->DSS=STATE_ROW;
			myprot->generate_pkt_EOF(true,NULL,NULL,sid,0, setStatus); sid++;
			myds->DSS=STATE_SLEEP;
			run_query=false;
			free(l);
			free(p);
			goto __run_query;
		}


#endif /* PROXYSQL40 */

		if (is_clear_lockout_command(std::string_view(query_no_space, query_no_space_length))) {
			clear_passthrough_auth_lockout(std::string_view(query, query_length - 1), sess, pa);
			run_query = false;
			goto __run_query;
		}

		if ((query_no_space_length>8) && (!strncasecmp("PROXYSQL ", query_no_space, 8))) {
			proxy_debug(PROXY_DEBUG_ADMIN, 4, "Received PROXYSQL command\n");
			//pthread_mutex_lock(&admin_mutex);
			run_query=admin_handler_command_proxysql(query_no_space, query_no_space_length, sess, pa);
			//pthread_mutex_unlock(&admin_mutex);
			goto __run_query;
		}
#ifdef PROXYSQL40
		// Generic plugin admin-command dispatch.  Each loaded plugin
		// registers its admin commands (plus user-friendly aliases) with
		// the plugin manager during init; the manager resolves an
		// incoming query to the canonical SQL a plugin registered.  No
		// per-plugin knowledge in core.
		//
		// v3.0/v3.1 builds have no plugin loader at all -- this whole
		// branch compiles out.
		{
			std::string query_str(query_no_space, query_no_space_length);
			std::string plugin_canonical = proxysql_resolve_configured_plugin_admin_alias(query_str);
			if (!plugin_canonical.empty()) {
				// Hold a std::string by value (not a borrowed c_str())
				// so a concurrent plugin-manager reload between resolve
				// and dispatch can't dangle the canonical-SQL pointer.
				ProxySQL_Admin *SPA=(ProxySQL_Admin *)pa;
				if (SPA->dispatch_plugin_admin_command(sess, plugin_canonical.c_str())) {
					run_query = false;
					goto __run_query;
				}
				// Reachable only if the command's plugin uninstalled its
				// callback between resolve() and dispatch(). Treat as
				// generic "plugin failed to handle command".
				SPA->send_error_msg_to_client(sess, (char*)"Plugin failed to handle registered command");
				run_query = false;
				goto __run_query;
			}
		}
#endif /* PROXYSQL40 */

		if ((query_no_space_length>5) && ( (!strncasecmp("SAVE ", query_no_space, 5)) || (!strncasecmp("LOAD ", query_no_space, 5))) ) {
			proxy_debug(PROXY_DEBUG_ADMIN, 4, "Received LOAD or SAVE command\n");
			run_query=admin_handler_command_load_or_save(query_no_space, query_no_space_length, sess, pa, &query, &query_length);
			goto __run_query;
		}

		if ((query_no_space_length > 22) &&
			!strncasecmp("KILL PGSQL CONNECTION ", query_no_space, 22))
		{
			proxy_debug(PROXY_DEBUG_ADMIN, 4, "Received KILL PGSQL CONNECTION command\n");
			const char* id_str = query_no_space + 22;
			run_query = admin_handler_command_kill_pgsql_connection(atoi(id_str), sess, pa);
			goto __run_query;
		}

		if ((query_no_space_length > 16) && (
			!strncasecmp("KILL CONNECTION ", query_no_space, 16) ||
			!strncasecmp("KILL MYSQL CONNECTION ", query_no_space, 22)
			)) {
			proxy_debug(PROXY_DEBUG_ADMIN, 4, "Received KILL MYSQL CONNECTION command\n");
			// For both "KILL CONNECTION" and "KILL MYSQL CONNECTION"
			const char* id_str = (tolower(query_no_space[5]) == 'm')    // check MYSQL
				? query_no_space + 22
				: query_no_space + 16;
			run_query=admin_handler_command_kill_mysql_connection(atoi(id_str), sess, pa);
			goto __run_query;
		}


	// queries generated by mysqldump
		ProxySQL_Admin *SPA=(ProxySQL_Admin *)pa;
		if (
			!strncmp("/*!40014 SET ", query_no_space, 13) ||
			!strncmp("/*!40100 SET ", query_no_space, 13) ||
			!strncmp("/*!40101 SET ", query_no_space, 13) ||
			!strncmp("/*!40103 SET ", query_no_space, 13) ||
			!strncmp("/*!40111 SET ", query_no_space, 13) ||
			!strncmp("/*!80000 SET ", query_no_space, 13) ||
			!strncmp("/*!50503 SET ", query_no_space, 13) ||
			!strncmp("/*!50717 SET ", query_no_space, 13) ||
			!strncmp("/*M!100100 SET ", query_no_space, 15) ||
			!strncmp("/*!50717 SELECT ", query_no_space, sizeof("/*!50717 SELECT ") - 1) ||
			!strncmp("/*!50717 PREPARE ", query_no_space, sizeof("/*!50717 PREPARE ") - 1) ||
			!strncmp("/*!50717 EXECUTE ", query_no_space, sizeof("/*!50717 EXECUTE ") - 1) ||
			!strncmp("/*!50717 DEALLOCATE ", query_no_space, sizeof("/*!50717 DEALLOCATE ") - 1) ||
			!strncmp("/*!50112 SET ", query_no_space, sizeof("/*!50112 SET ") - 1) ||
			!strncmp("/*!50112 PREPARE ", query_no_space, sizeof("/*!50112 PREPARE ") - 1) ||
			!strncmp("/*!50112 EXECUTE ", query_no_space, sizeof("/*!50112 EXECUTE ") - 1) ||
			!strncmp("/*!50112 DEALLOCATE ", query_no_space, sizeof("/*!50112 DEALLOCATE ") - 1) ||
			!strncmp("/*!40000 ALTER TABLE", query_no_space, sizeof("/*!40000 ALTER TABLE") - 1)
				||
			!strncmp("/*!40100 SET @@SQL_MODE='' */", query_no_space, sizeof("/*!40100 SET @@SQL_MODE='' */") - 1)
				||
			!strncmp("/*!40103 SET TIME_ZONE=", query_no_space, sizeof("/*!40103 SET TIME_ZONE=") - 1)
				||
			!strncmp("LOCK TABLES", query_no_space, sizeof("LOCK TABLES") - 1)
				||
			!strncmp("UNLOCK TABLES", query_no_space, sizeof("UNLOCK TABLES") - 1)
				||
			!strncmp("SET SQL_QUOTE_SHOW_CREATE=1", query_no_space, sizeof("SET SQL_QUOTE_SHOW_CREATE=1") - 1)
				||
			!strncmp("SET SESSION character_set_results", query_no_space, sizeof("SET SESSION character_set_results") - 1)
				||
			!strncasecmp("FLUSH /*!40101 LOCAL */ TABLES", query_no_space, sizeof("FLUSH /*!40101 LOCAL */ TABLES") - 1)
				||
			!strncasecmp("FLUSH /*!40101 LOCAL */ LOGS", query_no_space, sizeof("FLUSH /*!40101 LOCAL */ LOGS") - 1)
				||
			!strncasecmp("FLUSH TABLES WITH READ LOCK", query_no_space, sizeof("FLUSH TABLES WITH READ LOCK") - 1)
				||
			!strncasecmp("USE ", query_no_space, sizeof("USE ") - 1) // this applies to all clients, not only mysqldump
		) {
			SPA->send_ok_msg_to_client(sess, NULL, 0, query_no_space);
			run_query=false;
			goto __run_query;
		}

		if (query_no_space_length == sizeof("SHOW MASTER STATUS") - 1 && !strncasecmp("SHOW MASTER STATUS", query_no_space, query_no_space_length)) {
			l_free(query_length, query);
			query = l_strdup("SELECT '' AS 'File', 0 AS 'Position', '' AS 'Binlog_Do_DB', '' AS 'Binlog_Ignore_DB', '' AS 'Executed_Gtid_Set' WHERE 1=0");
			query_length = strlen(query) + 1;
			goto __run_query;
		}

		if (query_no_space_length == sizeof("SHOW BINARY LOG STATUS") - 1 && !strncasecmp("SHOW BINARY LOG STATUS", query_no_space, query_no_space_length)) {
			l_free(query_length, query);
			query = l_strdup("SELECT '' AS 'File', 0 AS 'Position', '' AS 'Binlog_Do_DB', '' AS 'Binlog_Ignore_DB', '' AS 'Executed_Gtid_Set' WHERE 1=0");
			query_length = strlen(query) + 1;
			goto __run_query;
		}

		if (query_no_space_length >= sizeof("SHOW FUNCTION STATUS") - 1 && !strncasecmp("SHOW FUNCTION STATUS", query_no_space, sizeof("SHOW FUNCTION STATUS") - 1)) {
			l_free(query_length, query);
			query = l_strdup("SELECT '' AS 'Db', '' AS 'Name', '' AS 'Type', '' AS 'Definer', '' AS 'Modified', '' AS 'Created', '' AS 'Security_type', '' AS 'Comment', '' AS 'character_set_client', '' AS 'collation_connection', '' AS 'Database Collation' WHERE 1=0");
			query_length = strlen(query) + 1;
			goto __run_query;
		}

		if (query_no_space_length >= sizeof("SHOW PROCEDURE STATUS") - 1 && !strncasecmp("SHOW PROCEDURE STATUS", query_no_space, sizeof("SHOW PROCEDURE STATUS") - 1)) {
			l_free(query_length, query);
			query = l_strdup("SELECT '' AS 'Db', '' AS 'Name', '' AS 'Type', '' AS 'Definer', '' AS 'Modified', '' AS 'Created', '' AS 'Security_type', '' AS 'Comment', '' AS 'character_set_client', '' AS 'collation_connection', '' AS 'Database Collation' WHERE 1=0");
			query_length = strlen(query) + 1;
			goto __run_query;
		}

		if (query_no_space_length >= sizeof("SHOW TRIGGERS") - 1 && !strncasecmp("SHOW TRIGGERS", query_no_space, sizeof("SHOW TRIGGERS") - 1)) {
			l_free(query_length, query);
			query = l_strdup("SELECT '' AS 'Trigger', '' AS 'Event', '' AS 'Table', '' AS 'Statement', '' AS 'Timing', '' AS 'Created', '' AS 'sql_mode', '' AS 'Definer', '' AS 'character_set_client', '' AS 'collation_connection', '' AS 'Database Collation' WHERE 1=0");
			query_length = strlen(query) + 1;
			goto __run_query;
		}

		if (query_no_space_length >= sizeof("SELECT TRIGGER_NAME FROM INFORMATION_SCHEMA.TRIGGERS") - 1 && !strncasecmp("SELECT TRIGGER_NAME FROM INFORMATION_SCHEMA.TRIGGERS", query_no_space, sizeof("SELECT TRIGGER_NAME FROM INFORMATION_SCHEMA.TRIGGERS") - 1)) {
			l_free(query_length, query);
			query = l_strdup("SELECT '' AS 'TRIGGER_NAME' WHERE 1=0");
			query_length = strlen(query) + 1;
			goto __run_query;
		}

		if (query_no_space_length >= sizeof("SHOW EVENTS") - 1 && !strncasecmp("SHOW EVENTS", query_no_space, sizeof("SHOW EVENTS") - 1)) {
			l_free(query_length, query);
			query = l_strdup("SELECT '' AS 'Db', '' AS 'Name', '' AS 'Definer', '' AS 'Time zone', '' AS 'Type', '' AS 'Execute at', '' AS 'Interval value', '' AS 'Interval field', '' AS 'Starts', '' AS 'Ends', '' AS 'Status', '' AS 'Originator', '' AS 'character_set_client', '' AS 'collation_connection', '' AS 'Database Collation' WHERE 1=0");
			query_length = strlen(query) + 1;
			goto __run_query;
		}

		if (!strncmp("SHOW STATUS LIKE 'binlog_snapshot_gtid_executed'", query_no_space, sizeof("SHOW STATUS LIKE 'binlog_snapshot_gtid_executed'") - 1)) {
			l_free(query_length, query);
			query = l_strdup("SELECT variable_name AS Variable_name, Variable_value AS Value FROM global_variables WHERE 1=0");
			query_length = strlen(query)+1;
			goto __run_query;
		}
			constexpr size_t select_column_statistics_len =
				sizeof("SELECT COLUMN_NAME, JSON_EXTRACT(HISTOGRAM, '$.\"number-of-buckets-specified\"') FROM information_schema.COLUMN_STATISTICS") - 1;
			if (
				!strncmp(
					"SELECT COLUMN_NAME, JSON_EXTRACT(HISTOGRAM, '$.\"number-of-buckets-specified\"') FROM information_schema.COLUMN_STATISTICS",
					query_no_space,
					select_column_statistics_len)
			) {
			l_free(query_length, query);
			query = l_strdup("SELECT variable_name AS COLUMN_NAME, Variable_value AS 'JSON_EXTRACT(HISTOGRAM, ''$.\"number-of-buckets-specified\"'')' FROM global_variables WHERE 1=0");
			query_length = strlen(query)+1;
			goto __run_query;
		}
		if (!strncmp("SELECT COUNT(*) FROM INFORMATION_SCHEMA.TABLES WHERE table_schema = 'performance_schema' AND table_name = 'session_variables'", query_no_space, sizeof("SELECT COUNT(*) FROM INFORMATION_SCHEMA.TABLES WHERE table_schema = 'performance_schema' AND table_name = 'session_variables'") - 1))  {
			l_free(query_length,query);
			query=l_strdup("SELECT 0 as 'COUNT(*)'");
			query_length=strlen(query)+1;
			goto __run_query;
		}
		if (!strncmp("SHOW VARIABLES LIKE 'gtid\\_mode'", query_no_space, sizeof("SHOW VARIABLES LIKE 'gtid\\_mode'") - 1)) {
			l_free(query_length,query);
			query=l_strdup("SELECT variable_name Variable_name, Variable_value Value FROM global_variables WHERE Variable_name='gtid_mode'");
			query_length=strlen(query)+1;
			goto __run_query;
		}
		if (!strncmp("select @@collation_database", query_no_space, sizeof("select @@collation_database") - 1)) {
			l_free(query_length,query);
			query=l_strdup("SELECT Collation '@@collation_database' FROM mysql_collations WHERE Collation='utf8_general_ci' LIMIT 1");
			query_length=strlen(query)+1;
			goto __run_query;
		}
		if (!strncmp("SHOW VARIABLES LIKE 'ndbinfo\\_version'", query_no_space, sizeof("SHOW VARIABLES LIKE 'ndbinfo\\_version'") - 1)) {
			l_free(query_length,query);
			query=l_strdup("SELECT variable_name Variable_name, Variable_value Value FROM global_variables WHERE Variable_name='ndbinfo_version'");
			query_length=strlen(query)+1;
			goto __run_query;
		}
		if (!strncasecmp("show table status like '", query_no_space, sizeof("show table status like '") - 1)) {
			char *strA=query_no_space+24;
			int strAl=strlen(strA);
			if (strAl<2) { // error
				goto __run_query;
			}
			char *err=NULL;
			SQLite3_result *resultset=SPA->generate_show_table_status(strA, &err);
			// Pass the normalized statement so PostgreSQL clients get a 'SHOW' CommandComplete tag.
			admin_send_resultset(sess, resultset, err, 0, query_no_space);
			if (resultset) delete resultset;
			if (err) free(err);
			run_query=false;
			goto __run_query;
		}
		if (!strncasecmp("show fields from ", query_no_space, sizeof("show fields from ") - 1)) {
			char *strA=query_no_space+17;
			int strAl=strlen(strA);
			if (strAl==0) { // error
				goto __run_query;
			}
			if (strA[0]=='`') {
				strA++;
				strAl--;
			}
			if (strAl<2) { // error
				goto __run_query;
			}
			char *err=NULL;
			SQLite3_result *resultset=SPA->generate_show_fields_from(strA, &err);
			admin_send_resultset(sess, resultset, err, 0, query_no_space);
			if (resultset) delete resultset;
			if (err) free(err);
			run_query=false;
			goto __run_query;
		}
	}

	// FIXME: this should be removed, it is just a POC for issue #253 . What is important is the call to GloMTH->signal_all_threads();
	if (!strncasecmp("SIGNAL MYSQL THREADS", query_no_space, sizeof("SIGNAL MYSQL THREADS") - 1)) {
		GloMTH->signal_all_threads();
		proxy_debug(PROXY_DEBUG_ADMIN, 4, "Received %s command\n", query_no_space);
		ProxySQL_Admin *SPA=(ProxySQL_Admin *)pa;
		SPA->save_admin_variables_from_runtime();
		proxy_debug(PROXY_DEBUG_ADMIN, 4, "Sent signal to all mysql threads\n");
		SPA->send_ok_msg_to_client(sess, NULL, 0, query_no_space);
		run_query=false;
		goto __run_query;
	}

	// Strip leading SQL comments once for the two connect-setup accept
	// blocks below, so clients that prepend SQL tracing comments
	// (SQLCommenter, Datadog Agent's mysql integration CommenterCursor,
	// Sequelize, Hibernate, …) are recognised. The original
	// `query_no_space` is unchanged and is what gets passed to
	// `send_ok_msg_to_client` for audit/digest fidelity. The local
	// `mb` is wrapped in its own block scope so the existing `goto
	// __run_query` statements earlier in this function do not jump
	// past its initialiser (cpp:S1036).
	// See sysown/proxysql#5786.
	{
		const char *mb = skip_leading_sql_comments(query_no_space, query_no_space_length);

		// fix bug #442
		if (!strncmp("SET SQL_SAFE_UPDATES=1", mb, sizeof("SET SQL_SAFE_UPDATES=1") - 1)) {
			SPA->send_ok_msg_to_client(sess, NULL, 0, query_no_space);
			run_query=false;
			goto __run_query;
		}

		// fix bug #1047
		if (
			(!strncasecmp("BEGIN", mb, sizeof("BEGIN") - 1))
			||
			(!strncasecmp("START TRANSACTION", mb, sizeof("START TRANSACTION") - 1))
			||
			(!strncasecmp("COMMIT", mb, sizeof("COMMIT") - 1))
			||
			(!strncasecmp("ROLLBACK", mb, sizeof("ROLLBACK") - 1))
			||
			(!strncasecmp("SET character_set_results", mb, sizeof("SET character_set_results") - 1))
			||
			(!strncasecmp("SET SQL_AUTO_IS_NULL", mb, sizeof("SET SQL_AUTO_IS_NULL") - 1))
			||
			(!strncasecmp("SET NAMES", mb, sizeof("SET NAMES") - 1))
			||
			(!strncasecmp("SET AUTOCOMMIT", mb, sizeof("SET AUTOCOMMIT") - 1))
			||
			(!strncasecmp("SET @@session.autocommit", mb, sizeof("SET @@session.autocommit") - 1))
			||
			(!strncasecmp("SET LOCK_WAIT_TIMEOUT", mb, sizeof("SET LOCK_WAIT_TIMEOUT") - 1))
		) {
			SPA->send_ok_msg_to_client(sess, NULL, 0, query_no_space);
			run_query=false;
			goto __run_query;
		}
	}

	// MySQL client check command for dollars quote support, starting at version '8.1.0'. See #4300.
	if (!strncasecmp("SELECT $$", query_no_space, sizeof("SELECT $$") - 1)) {
		pair<int,const char*> err_info { get_dollar_quote_error(mysql_thread___server_version) };
		SPA->send_error_msg_to_client(sess, const_cast<char*>(err_info.second), err_info.first);
		run_query=false;
		goto __run_query;
	}

	if (query_no_space_length==SELECT_VERSION_COMMENT_LEN) {
		if (!strncasecmp(SELECT_VERSION_COMMENT, query_no_space, query_no_space_length)) {
			l_free(query_length,query);
			query=l_strdup("SELECT '(ProxySQL Admin Module)'");
			query_length=strlen(query)+1;
			goto __run_query;
		}
	}

	if (!strncasecmp("select concat(@@version, ' ', @@version_comment)", query_no_space, sizeof("select concat(@@version, ' ', @@version_comment)") - 1)) {
		l_free(query_length,query);
		char *q = const_cast<char*>("SELECT '%s Admin Module'");
		query_length = strlen(q) + strlen(PROXYSQL_VERSION) + 1;
		query = static_cast<char*>(l_alloc(query_length));
		sprintf(query, q, PROXYSQL_VERSION);
		goto __run_query;
	}

	// add support for SELECT current_user() and SELECT user()
	// see https://github.com/sysown/proxysql/issues/1105#issuecomment-990940585
	if (
		(strcasecmp("SELECT current_user()", query_no_space) == 0)
		||
		(strcasecmp("SELECT user()", query_no_space) == 0)
	) {
		bool current = false;
		if (strcasestr(query_no_space, "current") != NULL)
			current = true;
		l_free(query_length,query);
		std::string s = "SELECT '";
		s += sess->client_myds->myconn->userinfo->username ;
		if (strlen(sess->client_myds->addr.addr) > 0) {
			s += "@";
			s += sess->client_myds->addr.addr;
		}
		s += "' AS '";
		if (current == true) {
			s+= "current_";
		}
		s += "user()'";
		query=l_strdup(s.c_str());
		query_length=strlen(query)+1;
		goto __run_query;
	}

	if (!strncasecmp("select @@sql_mode", query_no_space, sizeof("select @@sql_mode") - 1)) {
		l_free(query_length,query);
		char *q = const_cast<char*>("SELECT \"\" as \"@@sql_mode\"");
		query_length = strlen(q) + strlen(PROXYSQL_VERSION) + 1;
		query = static_cast<char*>(l_alloc(query_length));
		sprintf(query, q, PROXYSQL_VERSION);
		goto __run_query;
	}

	// trivial implementation for 'connection_id()' to support 'mycli'. See #3247
	if (!strncasecmp("select connection_id()", query_no_space, sizeof("select connection_id()") - 1)) {
		l_free(query_length,query);
		// 'connection_id()' is always forced to be '0'
		query=l_strdup("SELECT 0 AS 'CONNECTION_ID()'");
		query_length=strlen(query)+1;
		goto __run_query;
	}

	// implementation for 'SELECT TIMEDIFF(NOW(), UTC_TIMESTAMP())' in order to support'csharp' connector. See #2543
	if (!strncasecmp("SELECT TIMEDIFF(NOW(), UTC_TIMESTAMP())", query_no_space, sizeof("SELECT TIMEDIFF(NOW(), UTC_TIMESTAMP())") - 1)) {
		l_free(query_length,query);
		char *query1=(char*)"SELECT '%s' as 'TIMEDIFF(NOW(), UTC_TIMESTAMP()'";

		// compute the timezone diff
		std::string timezone_offset_str = timediff_timezone_offset();
		char *query2=(char *)malloc(strlen(query1) + strlen(timezone_offset_str.c_str()) + 1);

		// format the query
		sprintf(query2, query1, timezone_offset_str.c_str());

		// copy the resulting query
		query=l_strdup(query2);
		query_length=strlen(query2) + 1;

		// free the buffer used to format
		free(query2);
		goto __run_query;
	}

	// implementation for '"select @@max_allowed_packet, @@character_set_client, @@character_set_connection, @@license, @@sql_mode, @@lower_case_table_names"'
	// in order to support 'csharp' connector. See #2543
	if (
		!strncasecmp(
			"select @@max_allowed_packet, @@character_set_client, @@character_set_connection, @@license, @@sql_mode, @@lower_case_table_names",
			query_no_space,
			sizeof("select @@max_allowed_packet, @@character_set_client, @@character_set_connection, @@license, @@sql_mode, @@lower_case_table_names") - 1
		)
	) {
		l_free(query_length,query);
		char *query1=
			const_cast<char*>(
				"select '67108864' as '@@max_allowed_packet', 'utf8' as '@@character_set_client', 'utf8' as '@@character_set_connection', '' as '@@license', '' as '@@sql_mode', '' as '@@lower_case_table_names'"
			);
		query=l_strdup(query1);
		query_length=strlen(query1)+1;
		goto __run_query;
	}

	if (query_no_space_length==SELECT_DB_USER_LEN) {
		if (!strncasecmp(SELECT_DB_USER, query_no_space, query_no_space_length)) {
			l_free(query_length,query);
			char *query1=(char *)"SELECT \"admin\" AS 'DATABASE()', \"%s\" AS 'USER()'";
			char *query2=(char *)malloc(strlen(query1)+strlen(sess->client_myds->myconn->userinfo->username)+10);
			sprintf(query2,query1,sess->client_myds->myconn->userinfo->username);
			query=l_strdup(query2);
			query_length=strlen(query2)+1;
			free(query2);
			goto __run_query;
		}
	}

	if (query_no_space_length==SELECT_CHARSET_VARIOUS_LEN) {
		if (!strncasecmp(SELECT_CHARSET_VARIOUS, query_no_space, query_no_space_length)) {
			l_free(query_length,query);
			char *query1=(char *)"select 'utf8' as '@@character_set_client', 'utf8' as '@@character_set_connection', 'utf8' as '@@character_set_server', 'utf8' as '@@character_set_database' limit 1";
			query=l_strdup(query1);
			query_length=strlen(query1)+1;
			goto __run_query;
		}
	}

#ifdef PROXYSQL40
	// Cluster peer identity: version and plugin-set hash in one row. Must
	// precede the "SELECT @@version" prefix match below. The hash is empty
	// until the plugin lifecycle has finished.
	if (query_no_space_length == sizeof(PROXYSQL_CLUSTER_PEER_IDENTITY_QUERY) - 1 &&
		!strncasecmp(PROXYSQL_CLUSTER_PEER_IDENTITY_QUERY, query_no_space, query_no_space_length)) {
		l_free(query_length,query);
		const std::string q = std::string("SELECT '") +
			(GloMyLdapAuth == nullptr ? PROXYSQL_VERSION : PROXYSQL_VERSION "-Enterprise") +
			"' AS '@@version', '" + proxysql_cluster_local_plugin_set_hash() +
			"' AS '@@proxysql_plugin_set_hash'";
		query = l_strdup(q.c_str());
		query_length = q.size() + 1;
		goto __run_query;
	}
#endif /* PROXYSQL40 */

	if (!strncasecmp("SELECT @@version", query_no_space, sizeof("SELECT @@version") - 1)) {
		l_free(query_length,query);
		char *q=(char *)"SELECT '%s' AS '@@version'";
		if (GloMyLdapAuth == nullptr) {
			query_length=strlen(q)+20+strlen(PROXYSQL_VERSION);
		} else {
			query_length=strlen(q)+20+strlen(PROXYSQL_VERSION)+sizeof("-Enterprise") - 1;
		}
		query=(char *)l_alloc(query_length);
		if (GloMyLdapAuth == nullptr) {
			sprintf(query, q, PROXYSQL_VERSION);
		} else {
			sprintf(query, q, PROXYSQL_VERSION"-Enterprise");
		}
		goto __run_query;
	}

	if (!strncasecmp("SELECT version()", query_no_space, sizeof("SELECT version()") - 1)) {
		l_free(query_length,query);
		char *q=(char *)"SELECT '%s' AS 'version()'";
		if (GloMyLdapAuth == nullptr) {
			query_length=strlen(q)+20+strlen(PROXYSQL_VERSION);
		} else {
			query_length=strlen(q)+20+strlen(PROXYSQL_VERSION)+sizeof("-Enterprise") - 1;
		}
		query=(char *)l_alloc(query_length);
		if (GloMyLdapAuth == nullptr) {
			sprintf(query, q, PROXYSQL_VERSION);
		} else {
			sprintf(query, q, PROXYSQL_VERSION"-Enterprise");
		}
		goto __run_query;
	}

	if (!strncasecmp("SHOW VARIABLES WHERE Variable_name in", query_no_space, sizeof("SHOW VARIABLES WHERE Variable_name in") - 1)) {
		// Allow MariaDB ConnectorJ to connect to Admin #743
		if (!strncasecmp("SHOW VARIABLES WHERE Variable_name in ('max_allowed_packet','system_time_zone','time_zone','sql_mode')", query_no_space, sizeof("SHOW VARIABLES WHERE Variable_name in ('max_allowed_packet','system_time_zone','time_zone','sql_mode')") - 1)) {
			l_free(query_length,query);
			char *q=(char *)"SELECT 'max_allowed_packet' Variable_name,'4194304' Value UNION ALL SELECT 'sql_mode', 'STRICT_TRANS_TABLES,NO_ENGINE_SUBSTITUTION' UNION ALL SELECT 'system_time_zone', 'UTC' UNION ALL SELECT 'time_zone','SYSTEM'";
			query_length=strlen(q)+20;
			query=(char *)l_alloc(query_length);
			sprintf(query,q,PROXYSQL_VERSION);
			goto __run_query;
		}
		// Allow MariaDB ConnectorJ 2.4.1 to connect to Admin #2009
		if (!strncasecmp("SHOW VARIABLES WHERE Variable_name in ('max_allowed_packet','system_time_zone','time_zone','auto_increment_increment')", query_no_space, sizeof("SHOW VARIABLES WHERE Variable_name in ('max_allowed_packet','system_time_zone','time_zone','auto_increment_increment')") - 1)) {
			l_free(query_length,query);
			char *q=(char *)"SELECT 'max_allowed_packet' Variable_name,'4194304' Value UNION ALL SELECT 'auto_increment_increment', '1' UNION ALL SELECT 'system_time_zone', 'UTC' UNION ALL SELECT 'time_zone','SYSTEM'";
			query_length=strlen(q)+20;
			query=(char *)l_alloc(query_length);
			sprintf(query,q,PROXYSQL_VERSION);
			goto __run_query;
		}
	}

	{
		bool rc;
		rc=RE2::PartialMatch(query_no_space,*(RE2 *)(pa->match_regexes.re[0]));
		if (rc) {
			string *new_query=new std::string(query_no_space);
			RE2::Replace(new_query,(char *)"^(\\w+)\\s+@@(\\w+)\\s*",(char *)"SELECT variable_value AS '@@max_allowed_packet' FROM global_variables WHERE variable_name='mysql-max_allowed_packet'");
			free(query);
			query_length=new_query->length()+1;
			query=(char *)malloc(query_length);
			memcpy(query,new_query->c_str(),query_length-1);
			query[query_length-1]='\0';
			delete new_query;
			goto __run_query;
		}
	}
	{
		bool rc;
		rc=RE2::PartialMatch(query_no_space,*(RE2 *)(pa->match_regexes.re[1]));
		if (rc) {
			string *new_query=new std::string(query_no_space);
			RE2::Replace(new_query,(char *)"^(\\w+)  *@@([0-9A-Za-z_-]+) *",(char *)"SELECT variable_value AS '@@\\2' FROM global_variables WHERE variable_name='\\2' COLLATE NOCASE UNION ALL SELECT variable_value AS '@@\\2' FROM stats.stats_mysql_global WHERE variable_name='\\2' COLLATE NOCASE");
			free(query);
			query_length=new_query->length()+1;
			query=(char *)malloc(query_length);
			memcpy(query,new_query->c_str(),query_length-1);
			query[query_length-1]='\0';
			GloAdmin->stats___mysql_global();
			delete new_query;
			goto __run_query;
		}
	}
	{
		bool rc;
		rc = RE2::PartialMatch(query_no_space, *(RE2*)(pa->match_regexes.re[1]));
		if (rc) {
			string* new_query = new std::string(query_no_space);
			RE2::Replace(new_query, (char*)"^(\\w+)  *@@([0-9A-Za-z_-]+) *", (char*)"SELECT variable_value AS '@@\\2' FROM global_variables WHERE variable_name='\\2' COLLATE NOCASE UNION ALL SELECT variable_value AS '@@\\2' FROM stats.stats_pgsql_global WHERE variable_name='\\2' COLLATE NOCASE");
			free(query);
			query_length = new_query->length() + 1;
			query = (char*)malloc(query_length);
			memcpy(query, new_query->c_str(), query_length - 1);
			query[query_length - 1] = '\0';
			GloAdmin->stats___pgsql_global();
			delete new_query;
			goto __run_query;
		}
	}
	{
		bool rc;
		rc=RE2::PartialMatch(query_no_space,*(RE2 *)(pa->match_regexes.re[2]));
		if (rc) {
			string *new_query=new std::string(query_no_space);
			RE2::Replace(new_query,(char *)"([Ss][Hh][Oo][Ww]\\s+[Vv][Aa][Rr][Ii][Aa][Bb][Ll][Ee][Ss]\\s+[Ww][Hh][Ee][Rr][Ee])",(char *)"SELECT variable_name AS Variable_name, variable_value AS Value FROM global_variables WHERE");
			free(query);
			query_length=new_query->length()+1;
			query=(char *)malloc(query_length);
			memcpy(query,new_query->c_str(),query_length-1);
			query[query_length-1]='\0';
			delete new_query;
			goto __run_query;
		}
	}
	{
		bool rc;
		rc=RE2::PartialMatch(query_no_space,*(RE2 *)(pa->match_regexes.re[3]));
		if (rc) {
			string *new_query=new std::string(query_no_space);
			RE2::Replace(new_query,(char *)"([Ss][Hh][Oo][Ww]\\s+[Vv][Aa][Rr][Ii][Aa][Bb][Ll][Ee][Ss]\\s+[Ll][Ii][Kk][Ee])",(char *)"SELECT variable_name AS Variable_name, variable_value AS Value FROM global_variables WHERE variable_name LIKE");
			free(query);
			query_length=new_query->length()+1;
			query=(char *)malloc(query_length);
			memcpy(query,new_query->c_str(),query_length-1);
			query[query_length-1]='\0';
			delete new_query;
			goto __run_query;
		}
	}

	if (!strncasecmp("SET ", query_no_space, 4)) {
		proxy_debug(PROXY_DEBUG_ADMIN, 4, "Received SET\n");
		run_query = admin_handler_command_set(query_no_space, query_no_space_length, sess, pa, &query, &query_length);
		goto __run_query;
	}

	if(!strncasecmp("CHECKSUM ", query_no_space, 9)){
		proxy_debug(PROXY_DEBUG_ADMIN, 4, "Received CHECKSUM command\n");
		ProxySQL_Admin *SPA=(ProxySQL_Admin *)pa;
		SQLite3_result *resultset=NULL;
		char *tablename=NULL;
		char *error=NULL;
		int affected_rows=0;
		int cols=0;
		if (query_no_space_length==sizeof("CHECKSUM DISK MYSQL SERVERS") - 1 && !strncasecmp("CHECKSUM DISK MYSQL SERVERS", query_no_space, query_no_space_length)){
			char *q=(char *)"SELECT * FROM mysql_servers ORDER BY hostgroup_id, hostname, port";
			tablename=(char *)"MYSQL SERVERS";
			SPA->configdb->execute_statement(q, &error, &cols, &affected_rows, &resultset);
		}

		if (query_no_space_length==sizeof("CHECKSUM DISK MYSQL USERS") - 1 && !strncasecmp("CHECKSUM DISK MYSQL USERS", query_no_space, query_no_space_length)){
			char *q=(char *)"SELECT * FROM mysql_users ORDER BY username";
			tablename=(char *)"MYSQL USERS";
			SPA->configdb->execute_statement(q, &error, &cols, &affected_rows, &resultset);
		}

		if (query_no_space_length==sizeof("CHECKSUM DISK MYSQL QUERY RULES") - 1 && !strncasecmp("CHECKSUM DISK MYSQL QUERY RULES", query_no_space, query_no_space_length)){
			char *q=(char *)"SELECT * FROM mysql_query_rules ORDER BY rule_id";
			tablename=(char *)"MYSQL QUERY RULES";
			SPA->configdb->execute_statement(q, &error, &cols, &affected_rows, &resultset);
		}

		if (query_no_space_length==sizeof("CHECKSUM DISK MYSQL VARIABLES") - 1 && !strncasecmp("CHECKSUM DISK MYSQL VARIABLES", query_no_space, query_no_space_length)){
			char *q=(char *)"SELECT * FROM global_variables WHERE variable_name LIKE 'mysql-%' ORDER BY variable_name";
			tablename=(char *)"MYSQL VARIABLES";
			SPA->configdb->execute_statement(q, &error, &cols, &affected_rows, &resultset);
		}

		if (query_no_space_length==sizeof("CHECKSUM DISK MYSQL REPLICATION HOSTGROUPS") - 1 && !strncasecmp("CHECKSUM DISK MYSQL REPLICATION HOSTGROUPS", query_no_space, query_no_space_length)){
			char *q=(char *)"SELECT * FROM mysql_replication_hostgroups ORDER BY writer_hostgroup";
			tablename=(char *)"MYSQL REPLICATION HOSTGROUPS";
			SPA->configdb->execute_statement(q, &error, &cols, &affected_rows, &resultset);
		}

		if ((query_no_space_length==sizeof("CHECKSUM MEMORY MYSQL SERVERS") - 1 && !strncasecmp("CHECKSUM MEMORY MYSQL SERVERS", query_no_space, query_no_space_length))
		||
		(query_no_space_length==sizeof("CHECKSUM MEM MYSQL SERVERS") - 1 && !strncasecmp("CHECKSUM MEM MYSQL SERVERS", query_no_space, query_no_space_length))
		||
		(query_no_space_length==sizeof("CHECKSUM MYSQL SERVERS") - 1 && !strncasecmp("CHECKSUM MYSQL SERVERS", query_no_space, query_no_space_length))){
			char *q=(char *)"SELECT * FROM mysql_servers ORDER BY hostgroup_id, hostname, port";
			tablename=(char *)"MYSQL SERVERS";
			SPA->admindb->execute_statement(q, &error, &cols, &affected_rows, &resultset);
		}

		if ((query_no_space_length==sizeof("CHECKSUM MEMORY MYSQL USERS") - 1 && !strncasecmp("CHECKSUM MEMORY MYSQL USERS", query_no_space, query_no_space_length))
		||
		(query_no_space_length==sizeof("CHECKSUM MEM MYSQL USERS") - 1 && !strncasecmp("CHECKSUM MEM MYSQL USERS", query_no_space, query_no_space_length))
		||
		(query_no_space_length==sizeof("CHECKSUM MYSQL USERS") - 1 && !strncasecmp("CHECKSUM MYSQL USERS", query_no_space, query_no_space_length))){
			char *q=(char *)"SELECT * FROM mysql_users ORDER BY username";
			tablename=(char *)"MYSQL USERS";
			SPA->admindb->execute_statement(q, &error, &cols, &affected_rows, &resultset);
		}

		if ((query_no_space_length==sizeof("CHECKSUM MEMORY MYSQL QUERY RULES") - 1 && !strncasecmp("CHECKSUM MEMORY MYSQL QUERY RULES", query_no_space, query_no_space_length))
		||
		(query_no_space_length==sizeof("CHECKSUM MEM MYSQL QUERY RULES") - 1 && !strncasecmp("CHECKSUM MEM MYSQL QUERY RULES", query_no_space, query_no_space_length))
		||
		(query_no_space_length==sizeof("CHECKSUM MYSQL QUERY RULES") - 1 && !strncasecmp("CHECKSUM MYSQL QUERY RULES", query_no_space, query_no_space_length))){
			char *q=(char *)"SELECT * FROM mysql_query_rules ORDER BY rule_id";
			tablename=(char *)"MYSQL QUERY RULES";
			SPA->admindb->execute_statement(q, &error, &cols, &affected_rows, &resultset);
		}

		if ((query_no_space_length==sizeof("CHECKSUM MEMORY MYSQL VARIABLES") - 1 && !strncasecmp("CHECKSUM MEMORY MYSQL VARIABLES", query_no_space, query_no_space_length))
		||
		(query_no_space_length==sizeof("CHECKSUM MEM MYSQL VARIABLES") - 1 && !strncasecmp("CHECKSUM MEM MYSQL VARIABLES", query_no_space, query_no_space_length))
		||
		(query_no_space_length==sizeof("CHECKSUM MYSQL VARIABLES") - 1 && !strncasecmp("CHECKSUM MYSQL VARIABLES", query_no_space, query_no_space_length))){
			char *q=(char *)"SELECT * FROM global_variables WHERE variable_name LIKE 'mysql-%' ORDER BY variable_name";
			tablename=(char *)"MYSQL VARIABLES";
			SPA->admindb->execute_statement(q, &error, &cols, &affected_rows, &resultset);
		}

		if ((query_no_space_length==sizeof("CHECKSUM MEMORY MYSQL REPLICATION HOSTGROUPS") - 1 && !strncasecmp("CHECKSUM MEMORY MYSQL REPLICATION HOSTGROUPS", query_no_space, query_no_space_length))
			||
			(query_no_space_length==sizeof("CHECKSUM MEM MYSQL REPLICATION HOSTGROUPS") - 1 && !strncasecmp("CHECKSUM MEM MYSQL REPLICATION HOSTGROUPS", query_no_space, query_no_space_length))
			||
			(query_no_space_length==sizeof("CHECKSUM MYSQL REPLICATION HOSTGROUPS") - 1 && !strncasecmp("CHECKSUM MYSQL REPLICATION HOSTGROUPS", query_no_space, query_no_space_length))){
			char *q=(char *)"SELECT * FROM mysql_replication_hostgroups ORDER BY writer_hostgroup";
			tablename=(char *)"MYSQL REPLICATION HOSTGROUPS";
			SPA->admindb->execute_statement(q, &error, &cols, &affected_rows, &resultset);
		}

		if ((query_no_space_length==sizeof("CHECKSUM MEMORY MYSQL GROUP REPLICATION HOSTGROUPS") - 1 && !strncasecmp("CHECKSUM MEMORY MYSQL GROUP REPLICATION HOSTGROUPS", query_no_space, query_no_space_length))
			||
			(query_no_space_length==sizeof("CHECKSUM MEM MYSQL GROUP REPLICATION HOSTGROUPS") - 1 && !strncasecmp("CHECKSUM MEM MYSQL GROUP REPLICATION HOSTGROUPS", query_no_space, query_no_space_length))
			||
			(query_no_space_length==sizeof("CHECKSUM MYSQL GROUP REPLICATION HOSTGROUPS") - 1 && !strncasecmp("CHECKSUM MYSQL GROUP REPLICATION HOSTGROUPS", query_no_space, query_no_space_length))){
			char *q=(char *)"SELECT * FROM mysql_group_replication_hostgroups ORDER BY writer_hostgroup";
			tablename=(char *)"MYSQL GROUP REPLICATION HOSTGROUPS";
			SPA->admindb->execute_statement(q, &error, &cols, &affected_rows, &resultset);
		}

		if ((query_no_space_length==sizeof("CHECKSUM MEMORY MYSQL GALERA HOSTGROUPS") - 1 && !strncasecmp("CHECKSUM MEMORY MYSQL GALERA HOSTGROUPS", query_no_space, query_no_space_length))
			||
			(query_no_space_length==sizeof("CHECKSUM MEM MYSQL GALERA HOSTGROUPS") - 1 && !strncasecmp("CHECKSUM MEM MYSQL GALERA HOSTGROUPS", query_no_space, query_no_space_length))
			||
			(query_no_space_length==sizeof("CHECKSUM MYSQL GALERA HOSTGROUPS") - 1 && !strncasecmp("CHECKSUM MYSQL GALERA HOSTGROUPS", query_no_space, query_no_space_length))){
			char *q=(char *)"SELECT * FROM mysql_galera_hostgroups ORDER BY writer_hostgroup";
			tablename=(char *)"MYSQL GALERA HOSTGROUPS";
			SPA->admindb->execute_statement(q, &error, &cols, &affected_rows, &resultset);
		}
		if ((query_no_space_length==sizeof("CHECKSUM MEMORY MYSQL AURORA HOSTGROUPS") - 1 && !strncasecmp("CHECKSUM MEMORY MYSQL AURORA HOSTGROUPS", query_no_space, query_no_space_length))
			||
			(query_no_space_length==sizeof("CHECKSUM MEM MYSQL AURORA HOSTGROUPS") - 1 && !strncasecmp("CHECKSUM MEM MYSQL AURORA HOSTGROUPS", query_no_space, query_no_space_length))
			||
			(query_no_space_length==sizeof("CHECKSUM MYSQL AURORA HOSTGROUPS") - 1 && !strncasecmp("CHECKSUM MYSQL AURORA HOSTGROUPS", query_no_space, query_no_space_length))){
			char *q=(char *)"SELECT * FROM mysql_aws_aurora_hostgroups ORDER BY writer_hostgroup";
			tablename=(char *)"MYSQL AURORA HOSTGROUPS";
			SPA->admindb->execute_statement(q, &error, &cols, &affected_rows, &resultset);
		}
		if ((query_no_space_length==sizeof("CHECKSUM MEMORY MYSQL RDS BGD HOSTGROUPS") - 1 && !strncasecmp("CHECKSUM MEMORY MYSQL RDS BGD HOSTGROUPS", query_no_space, query_no_space_length))
			||
			(query_no_space_length==sizeof("CHECKSUM MEM MYSQL RDS BGD HOSTGROUPS") - 1 && !strncasecmp("CHECKSUM MEM MYSQL RDS BGD HOSTGROUPS", query_no_space, query_no_space_length))
			||
			(query_no_space_length==sizeof("CHECKSUM MYSQL RDS BGD HOSTGROUPS") - 1 && !strncasecmp("CHECKSUM MYSQL RDS BGD HOSTGROUPS", query_no_space, query_no_space_length))){
			char *q=(char *)"SELECT * FROM mysql_aws_rds_bgd_hostgroups ORDER BY writer_hostgroup";
			tablename=(char *)"MYSQL RDS BGD HOSTGROUPS";
			SPA->admindb->execute_statement(q, &error, &cols, &affected_rows, &resultset);
		}
		if ((query_no_space_length==sizeof("CHECKSUM MEMORY MYSQL HOSTGROUP ATTRIBUTES") - 1 && !strncasecmp("CHECKSUM MEMORY MYSQL HOSTGROUP ATTRIBUTES", query_no_space, query_no_space_length))
			||
			(query_no_space_length==sizeof("CHECKSUM MEM MYSQL HOSTGROUP ATTRIBUTES") - 1 && !strncasecmp("CHECKSUM MEM MYSQL HOSTGROUP ATTRIBUTES", query_no_space, query_no_space_length))
			||
			(query_no_space_length==sizeof("CHECKSUM MYSQL HOSTGROUP ATTRIBUTES") - 1 && !strncasecmp("CHECKSUM MYSQL HOSTGROUP ATTRIBUTES", query_no_space, query_no_space_length))){
			char *q=(char *)"SELECT * FROM mysql_hostgroup_attributes ORDER BY hostgroup_id";
			tablename=(char *)"MYSQL HOSTGROUP ATTRIBUTES";
			SPA->admindb->execute_statement(q, &error, &cols, &affected_rows, &resultset);
		}
		if ((query_no_space_length==sizeof("CHECKSUM MEMORY MYSQL SERVERS SSL PARAMS") - 1 && !strncasecmp("CHECKSUM MEMORY MYSQL SERVERS SSL PARAMS", query_no_space, query_no_space_length))
			||
			(query_no_space_length==sizeof("CHECKSUM MEM MYSQL SERVERS SSL PARAMS") - 1 && !strncasecmp("CHECKSUM MEM MYSQL SERVERS SSL PARAMS", query_no_space, query_no_space_length))
			||
			(query_no_space_length==sizeof("CHECKSUM MYSQL SERVERS SSL PARAMS") - 1 && !strncasecmp("CHECKSUM MYSQL SERVERS SSL PARAMS", query_no_space, query_no_space_length))){
			char *q=(char *)"SELECT * FROM mysql_servers_ssl_params ORDER BY hostname, port, username";
			tablename=(char *)"MYSQL HOSTGROUP ATTRIBUTES";
			SPA->admindb->execute_statement(q, &error, &cols, &affected_rows, &resultset);
		}

		// MCP (Model Context Protocol) VARIABLES CHECKSUM
		if (query_no_space_length==sizeof("CHECKSUM DISK MCP VARIABLES") - 1 && !strncasecmp("CHECKSUM DISK MCP VARIABLES", query_no_space, query_no_space_length)){
			char *q=(char *)"SELECT * FROM global_variables WHERE variable_name LIKE 'mcp-%' ORDER BY variable_name";
			tablename=(char *)"MCP VARIABLES";
			SPA->configdb->execute_statement(q, &error, &cols, &affected_rows, &resultset);
		}

		if ((query_no_space_length==sizeof("CHECKSUM MEMORY MCP VARIABLES") - 1 && !strncasecmp("CHECKSUM MEMORY MCP VARIABLES", query_no_space, query_no_space_length))
			||
			(query_no_space_length==sizeof("CHECKSUM MEM MCP VARIABLES") - 1 && !strncasecmp("CHECKSUM MEM MCP VARIABLES", query_no_space, query_no_space_length))
			||
			(query_no_space_length==sizeof("CHECKSUM MCP VARIABLES") - 1 && !strncasecmp("CHECKSUM MCP VARIABLES", query_no_space, query_no_space_length))){
			char *q=(char *)"SELECT * FROM global_variables WHERE variable_name LIKE 'mcp-%' ORDER BY variable_name";
			tablename=(char *)"MCP VARIABLES";
			SPA->admindb->execute_statement(q, &error, &cols, &affected_rows, &resultset);
		}

		if (error) {
			proxy_error("Error: %s\n", error);
			char buf[1024];
			snprintf(buf,sizeof(buf),"%s", error);
			SPA->send_error_msg_to_client(sess, buf);
			run_query=false;
		} else if (resultset) {
			l_free(query_length,query);
			char *q=(char *)"SELECT '%s' AS 'table', '%s' AS 'checksum'";
			char *checksum=(char *)resultset->checksum();
			query=(char *)malloc(strlen(q)+strlen(tablename)+strlen(checksum)+1);
			sprintf(query,q,tablename,checksum);
			query_length = strlen(query);
			free(checksum);
			delete resultset;
		}
		goto __run_query;
	}

	if (!strncasecmp("SELECT CONFIG INTO OUTFILE", query_no_space, sizeof("SELECT CONFIG INTO OUTFILE") - 1)) {
		if (sess->session_type != PROXYSQL_SESSION_ADMIN) {
			SPA->send_error_msg_to_client(sess, "Command not allowed");
			run_query = false;
			goto __run_query;
		}
		std::string fileName = query_no_space + sizeof("SELECT CONFIG INTO OUTFILE") - 1;
		fileName.erase(0, fileName.find_first_not_of("\t\n\v\f\r "));
		fileName.erase(fileName.find_last_not_of("\t\n\v\f\r ") + 1);
		if (fileName.size() == 0) {
			std::stringstream ss;
			ss << "ProxySQL Admin Error: empty file name";
			admin_send_resultset(sess, resultset, (char*)ss.str().c_str(), affected_rows);
			run_query = false;
			goto __run_query;
		}
		std::string data;
		data.reserve(100000);
		data += config_header;
		int rc = pa->proxysql_config().Write_Global_Variables_to_configfile(data);
		rc = pa->proxysql_config().Write_MySQL_Users_to_configfile(data);
		rc = pa->proxysql_config().Write_MySQL_Query_Rules_to_configfile(data);
		rc = pa->proxysql_config().Write_MySQL_Servers_to_configfile(data);
		rc = pa->proxysql_config().Write_PgSQL_Users_to_configfile(data);
		rc = pa->proxysql_config().Write_PgSQL_Query_Rules_to_configfile(data);
		rc = pa->proxysql_config().Write_PgSQL_Servers_to_configfile(data);
		rc = pa->proxysql_config().Write_Scheduler_to_configfile(data);
		rc = pa->proxysql_config().Write_Restapi_to_configfile(data);
		rc = pa->proxysql_config().Write_ProxySQL_Servers_to_configfile(data);
		if (rc == 0) rc = pa->proxysql_config().Write_MySQL_Query_Rules_Fast_Routing_to_configfile(data);
		if (rc == 0) rc = pa->proxysql_config().Write_PgSQL_Query_Rules_Fast_Routing_to_configfile(data);
		if (rc == 0) rc = pa->proxysql_config().Write_MySQL_Firewall_to_configfile(data);
		if (rc == 0) rc = pa->proxysql_config().Write_PgSQL_Firewall_to_configfile(data);
		if (rc) {
			std::stringstream ss;
			ss << "ProxySQL Admin Error: Cannot extract configuration";
			admin_send_resultset(sess, resultset, (char*)ss.str().c_str(), affected_rows);
		} else {
			std::ofstream out;
			out.open(fileName);
			if (out.is_open()) {
				out << data;
				out.close();
				if (!out) {
					std::stringstream ss;
					ss << "ProxySQL Admin Error: Error writing file " << fileName;
					admin_send_resultset(sess, resultset, (char*)ss.str().c_str(), affected_rows);
				} else {
					std::stringstream ss;
					ss << "File " << fileName << " is saved.";
					SPA->send_ok_msg_to_client(sess, (char*)ss.str().c_str(), data.size(), query_no_space);
				}
			} else {
				std::stringstream ss;
				ss << "ProxySQL Admin Error: Cannot open file " << fileName;
				admin_send_resultset(sess, resultset, (char*)ss.str().c_str(), affected_rows);
			}
		}
		run_query = false;
		goto __run_query;
	}

	if (query_no_space_length==sizeof("SELECT CONFIG FILE") - 1 && !strncasecmp("SELECT CONFIG FILE", query_no_space, query_no_space_length)) {
		if (sess->session_type != PROXYSQL_SESSION_ADMIN) {
			SPA->send_error_msg_to_client(sess, "Command not allowed");
			run_query = false;
			goto __run_query;
		}
		std::string data;
		data.reserve(100000);
		data += config_header;
		int rc = pa->proxysql_config().Write_Global_Variables_to_configfile(data);
		rc = pa->proxysql_config().Write_MySQL_Users_to_configfile(data);
		rc = pa->proxysql_config().Write_MySQL_Query_Rules_to_configfile(data);
		rc = pa->proxysql_config().Write_MySQL_Servers_to_configfile(data);
		rc = pa->proxysql_config().Write_PgSQL_Users_to_configfile(data);
		rc = pa->proxysql_config().Write_PgSQL_Query_Rules_to_configfile(data);
		rc = pa->proxysql_config().Write_PgSQL_Servers_to_configfile(data);
		rc = pa->proxysql_config().Write_Scheduler_to_configfile(data);
		rc = pa->proxysql_config().Write_Restapi_to_configfile(data);
		rc = pa->proxysql_config().Write_ProxySQL_Servers_to_configfile(data);
		if (rc == 0) rc = pa->proxysql_config().Write_MySQL_Query_Rules_Fast_Routing_to_configfile(data);
		if (rc == 0) rc = pa->proxysql_config().Write_PgSQL_Query_Rules_Fast_Routing_to_configfile(data);
		if (rc == 0) rc = pa->proxysql_config().Write_MySQL_Firewall_to_configfile(data);
		if (rc == 0) rc = pa->proxysql_config().Write_PgSQL_Firewall_to_configfile(data);
		if (rc) {
			std::stringstream ss;
			ss << "ProxySQL Admin Error: Cannot write proxysql.cnf";
			admin_send_resultset(sess, resultset, (char*)ss.str().c_str(), affected_rows);
		} else {
			char *pta[1];
			pta[0]=NULL;
			pta[0]=(char*)data.c_str();
			SQLite3_result* resultset = new SQLite3_result(1);
			resultset->add_column_definition(SQLITE_TEXT,"Data");
			resultset->add_row(pta);
			admin_send_resultset(sess, resultset, error, affected_rows);
			delete resultset;
		}
		run_query = false;
		goto __run_query;
	}


	// Handle PostgreSQL meta commands expanded by psql client
	// These commands are intercepted and converted to appropriate SQLite queries
	if constexpr (std::is_same_v<S, PgSQL_Session>) {
		if (query_no_space_length >= sizeof("SELECT") - 1 && !strncasecmp("SELECT", query_no_space, sizeof("SELECT") - 1)) {
			// Track if this query is the FIRST describe query (sets describe_mode)
			// and if it matches ANY describe pattern (prevents reset during sequence)
			bool is_describe_query = false;
			bool matched_describe_pattern = false;

			// \l, \l+ : List databases
			// psql: SELECT ... FROM pg_catalog.pg_database ...
			// sqlite: PRAGMA DATABASE_LIST
			if (strcasestr(query_no_space, "FROM pg_catalog.pg_database") != nullptr ||
				strcasestr(query_no_space, "FROM pg_database") != nullptr) {
				l_free(query_length, query);
				query = l_strdup("PRAGMA DATABASE_LIST");
				stats_metadata_pragma = true;
				query_length = strlen(query) + 1;
				goto __run_query;
			}

			// \d : List all relations (without table name)
			// psql: SELECT ... FROM pg_catalog.pg_class c ... WHERE c.relkind IN ('r','p','v','m','S','f','')
			// sqlite: SELECT name, type FROM sqlite_master WHERE type IN ('table', 'view', 'index', 'trigger') ...
			// Note: \d includes 'v' (views) in relkind, \dt does not
			if ((strcasestr(query_no_space, "FROM pg_catalog.pg_class c") != nullptr ||
				strcasestr(query_no_space, "FROM pg_class c") != nullptr) &&
				strcasestr(query_no_space, "c.relkind IN ('r','p','v'") != nullptr) {

				l_free(query_length, query);
				// List all relations
				query = l_strdup("SELECT name, type FROM sqlite_master WHERE type IN ('table', 'view', 'index', 'trigger') AND name NOT LIKE 'sqlite_%' ORDER BY type, name");
				query_length = strlen(query) + 1;
				goto __run_query;
			}

			// \dt [pattern] : List tables (with optional pattern)
			// psql: SELECT ... FROM pg_catalog.pg_class c ... WHERE c.relkind IN ('r','p', ...)
			if ((strcasestr(query_no_space, "FROM pg_catalog.pg_class c") != nullptr ||
				strcasestr(query_no_space, "FROM pg_class c") != nullptr) &&
				strcasestr(query_no_space, "c.relkind IN ('r'") != nullptr) {
				l_free(query_length, query);
				handle_psql_list_command(query_no_space, &query, &query_length, "table", "name");
				goto __run_query;
			}

			// \di [pattern] : List indexes (with optional pattern)
			if ((strcasestr(query_no_space, "FROM pg_catalog.pg_class c") != nullptr ||
				 strcasestr(query_no_space, "FROM pg_class c") != nullptr) &&
				strcasestr(query_no_space, "c.relkind IN ('i'") != nullptr) {
				l_free(query_length, query);
				handle_psql_list_command(query_no_space, &query, &query_length, "index", "name, tbl_name");
				goto __run_query;
			}

			// \dv [pattern] : List views (with optional pattern)
			if ((strcasestr(query_no_space, "FROM pg_catalog.pg_class c") != nullptr ||
				 strcasestr(query_no_space, "FROM pg_class c") != nullptr) &&
				strcasestr(query_no_space, "c.relkind IN ('v'") != nullptr) {
				l_free(query_length, query);
				handle_psql_list_command(query_no_space, &query, &query_length, "view", "name");
				goto __run_query;
			}

			// \d tablename : Describe table (first query from psql)
			// psql: SELECT c.oid, n.nspname, c.relname FROM pg_catalog.pg_class c
			//       LEFT JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
			//       WHERE c.relname OPERATOR(pg_catalog.~) '^(tablename)' ...
			//       AND pg_catalog.pg_table_is_visible(c.oid) ORDER BY 2, 3;
			// We return: c.oid as table name, n.nspname as 'public', c.relname as table name
			// Key identifiers: has pg_catalog.pg_class, c.relname OPERATOR, and pg_table_is_visible
			if ((strcasestr(query_no_space, "FROM pg_catalog.pg_class c") != nullptr ||
				 strcasestr(query_no_space, "FROM pg_class c") != nullptr) &&
				strcasestr(query_no_space, "c.relname OPERATOR") != nullptr &&
				strcasestr(query_no_space, "pg_catalog.pg_table_is_visible") != nullptr) {
				is_describe_query = true;
				matched_describe_pattern = true;

				// Extract table name from c.relname OPERATOR clause and save to session
				const char* relname_pos = strcasestr(query_no_space, "c.relname");
				if (relname_pos) {
					// Find the pattern value after OPERATOR(...)
					const char* pattern_pos = strcasestr(relname_pos, "OPERATOR");
					if (pattern_pos) {
						// Find the opening quote after OPERATOR
						const char* quote_start = strchr(pattern_pos, '\'');
						if (quote_start) {
							// Skip leading regex characters like ^( and ^
							const char* start = quote_start + 1;
							while (*start && (*start == '^' || *start == '(')) start++;

							// Find end of pattern (closing quote or whitespace)
							const char* end = start;
							while (*end && *end != '\'' && *end != ')' && *end != ' ' &&
								   *end != '\t' && *end != '\n' && *end != '\r') end++;

							// Copy table name to session (limit to 256 chars)
							size_t len = end - start;
							if (len > 0 && len < sizeof(sess->describe_table_name) - 1) {
								// Extract and escape table name for SQL safety (escape once, use everywhere)
								char temp_table[256] = { 0 };
								memcpy(temp_table, start, len);
								temp_table[len] = '\0';

								char* escaped = escape_string_single_quotes(temp_table, false);
								snprintf(sess->describe_table_name, sizeof(sess->describe_table_name), "%s", escaped);
								// Only free if escape_string_single_quotes allocated new memory
								if (escaped != temp_table) {
									free(escaped);
								}

								// Only report a hit if the relation exists in sqlite_master.
								// Query sqlite_master to verify the table exists before arming describe mode.
								char buf[768] = { 0 };
								snprintf(buf, sizeof(buf),
									 "SELECT name AS oid, 'public' AS nspname, name AS relname "
									 "FROM sqlite_master "
									 "WHERE name='%s' AND type IN ('table','view','index') "
									 "AND name NOT LIKE 'sqlite_%%' "
									 "LIMIT 1",
									 sess->describe_table_name);
								l_free(query_length, query);
								query = l_strdup(buf);
								query_length = strlen(query) + 1;
								sess->describe_mode = true;
								goto __run_query;
							}
						}
					}
				}

				// If we couldn't extract the table name, return error
				error = strdup("could not extract table name from pattern");
				proxy_error("Error: %s\n", error);
				SPA->send_error_msg_to_client(sess, error);
				run_query = false;
				free(error);
				error = nullptr;
				goto __run_query;
			}

			// \d tablename : Second query - get table attributes
			// psql: SELECT c.relchecks, c.relkind, c.relhasindex, c.relhasrules, c.relhastriggers,
			//       c.relrowsecurity, c.relforcerowsecurity, false AS relhasoids, c.relispartition,
			//       '', c.reltablespace, CASE WHEN ..., c.relpersistence, c.relreplident, am.amname
			//       FROM pg_catalog.pg_class c ... WHERE c.oid = 'tablename';
			// We return appropriate default values based on detected type
			// Key identifiers: has pg_catalog.pg_class c, WHERE c.oid = (with quotes)
			if ((strcasestr(query_no_space, "FROM pg_catalog.pg_class c") != nullptr ||
				 strcasestr(query_no_space, "FROM pg_class c") != nullptr) &&
				strcasestr(query_no_space, "WHERE c.oid =") != nullptr &&
				strcasestr(query_no_space, "c.relchecks") != nullptr &&
				strcasestr(query_no_space, "am.amname") != nullptr) {
				matched_describe_pattern = true;

				// Use table name from session (already escaped in first query)
				if (sess->describe_mode && sess->describe_table_name[0] != '\0') {
					// Build SELECT returning all columns psql expects
					// Using actual SQLite metadata where possible:
					// - relkind: determined from sqlite_master type
					// - relhasindex: check if table has indexes
					// - relhastriggers: check if table has triggers
					// Buffer: ~400 fixed + 5*255 table names = ~1675, round to 2048
					char buf[2048] = { 0 };
					snprintf(buf, sizeof(buf),
						"SELECT 0 AS relchecks, "
						"CASE WHEN (SELECT type FROM sqlite_master WHERE name='%s' AND type='table' LIMIT 1) = 'table' THEN 'r' "
						"WHEN (SELECT type FROM sqlite_master WHERE name='%s' AND type='view' LIMIT 1) = 'view' THEN 'v' "
						"WHEN (SELECT type FROM sqlite_master WHERE name='%s' AND type='index' LIMIT 1) = 'index' THEN 'i' "
						"ELSE 'r' END AS relkind, "
						"(SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='index' AND tbl_name='%s')) AS relhasindex, "
						"0 AS relhasrules, "
						"(SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='trigger' AND tbl_name='%s')) AS relhastriggers, "
						"0 AS relrowsecurity, 0 AS relforcerowsecurity, 0 AS relhasoids, 0 AS relispartition, "
						"'' AS empty1, 0 AS reltablespace, '' AS reloftype, "
						"'p' AS relpersistence, 'd' AS relreplident, 'heap' AS amname",
						sess->describe_table_name, sess->describe_table_name, sess->describe_table_name,
						sess->describe_table_name, sess->describe_table_name);
					l_free(query_length, query);
					query = l_strdup(buf);
					query_length = strlen(query) + 1;
					goto __run_query;
				}

				// Not in describe mode or no table name - return error
				error = strdup("describe mode not initialized - first describe query not executed");
				proxy_error("Error: %s\n", error);
				SPA->send_error_msg_to_client(sess, error);
				run_query = false;
				free(error);
				error = nullptr;
				goto __run_query;
			}

			// \\d tablename : Third query - get column attributes
			// psql: SELECT a.attname, pg_catalog.format_type(...), pg_catalog.pg_get_expr(...),
			//       (SELECT pg_catalog.pg_collation c...) AS attcollation, a.attidentity, a.attgenerated
			//       FROM pg_catalog.pg_attribute a WHERE a.attrelid = 'tablename' ...
			// We return all columns PostgreSQL expects, extracting real type from SQLite
			// Key identifiers: pg_attribute a, a.attrelid =, a.attname, pg_get_expr
			if ((strcasestr(query_no_space, "FROM pg_catalog.pg_attribute a") != nullptr ||
				 strcasestr(query_no_space, "FROM pg_attribute a") != nullptr) &&
				strcasestr(query_no_space, "a.attrelid =") != nullptr &&
				strcasestr(query_no_space, "a.attname") != nullptr &&
				strcasestr(query_no_space, "pg_get_expr") != nullptr) {
				matched_describe_pattern = true;

				// Use table name from session (already escaped in first query)
				// Execute PRAGMA table_info and transform result
				if (sess->describe_mode && sess->describe_table_name[0] != '\0') {
					// Buffer: 25 fixed + 255 table name + null = 281, round to 320
					char buf[320];
					snprintf(buf, sizeof(buf), "PRAGMA table_info('%s')", sess->describe_table_name);
					l_free(query_length, query);
					query = l_strdup(buf);
					query_length = strlen(query) + 1;
					transform_pg_attribute_result = true;
					stats_metadata_pragma = true;
					goto __run_query;
				}

				// If we couldn't match table name, return error
				error = strdup("describe mode not initialized - first describe query not executed");
				proxy_error("Error: %s\n", error);
				SPA->send_error_msg_to_client(sess, error);
				run_query = false;
				free(error);
				error = nullptr;
				goto __run_query;
			}
			// \\d tablename : Fourth query - get row-level security policies
			// psql: SELECT pol.polname, pol.polpermissive, CASE WHEN pol.polroles...,
			//       pg_get_expr(pol.polqual, ...), pg_get_expr(pol.polwithcheck, ...),
			//       CASE pol.polcmd WHEN 'r' THEN 'SELECT' ... END AS cmd
			//       FROM pg_catalog.pg_policy pol WHERE pol.polrelid = 'tablename'
			// SQLite doesn't have RLS policies, so return empty result
			if (strcasestr(query_no_space, "FROM pg_catalog.pg_policy pol") != nullptr &&
				strcasestr(query_no_space, "pol.polrelid =") != nullptr) {
				matched_describe_pattern = true;

				// Return empty result with correct column names and types
				l_free(query_length, query);
				query = l_strdup("SELECT '' AS polname, 't' AS polpermissive, NULL AS polroles, "
								"NULL AS pg_get_expr_1, NULL AS pg_get_expr_2, '' AS cmd WHERE 0=1");
				query_length = strlen(query) + 1;
				goto __run_query;
			}

			// \\d tablename : Fifth query - get extended statistics objects
			// psql: SELECT oid, stxrelid::regclass, stxnamespace::regnamespace::text AS nsp, stxname,
			//       pg_get_statisticsobjdef_columns(oid) AS columns,
			//       'd' = any(stxkind) AS ndist_enabled, 'f' = any(stxkind) AS deps_enabled,
			//       'm' = any(stxkind) AS mcv_enabled, stxstattarget
			//       FROM pg_catalog.pg_statistic_ext WHERE stxrelid = 'tablename'
			// SQLite doesn't have extended statistics, so return empty result
			if (strcasestr(query_no_space, "FROM pg_catalog.pg_statistic_ext") != nullptr &&
				strcasestr(query_no_space, "stxrelid =") != nullptr) {
				matched_describe_pattern = true;

				// Return empty result with correct column names
				l_free(query_length, query);
				query = l_strdup("SELECT 0 AS oid, '' AS stxrelid, '' AS nsp, '' AS stxname, "
								"NULL AS columns, 0 AS ndist_enabled, 0 AS deps_enabled, "
								"0 AS mcv_enabled, 0 AS stxstattarget WHERE 0=1");
				query_length = strlen(query) + 1;
				goto __run_query;
			}

			// \\d tablename : Sixth query - get logical replication publications
			// psql: Complex query joining pg_publication, pg_publication_namespace, pg_publication_rel, pg_class
			//       to find publications that include the table
			// SQLite doesn't have logical replication, so return empty result
			if (strcasestr(query_no_space, "FROM pg_catalog.pg_publication p") != nullptr &&
				strcasestr(query_no_space, "pg_relation_is_publishable") != nullptr) {
				matched_describe_pattern = true;

				// Return empty result with correct column names (3 columns: pubname, expr1, expr2)
				l_free(query_length, query);
				query = l_strdup("SELECT '' AS pubname, NULL AS prqual, NULL AS prattrs WHERE 0=1");
				query_length = strlen(query) + 1;
				goto __run_query;
			}

			// \\d tablename : Seventh query - get inheritance parents
			// psql: SELECT c.oid::regclass FROM pg_class c, pg_inherits i
			//       WHERE c.oid = i.inhparent AND i.inhrelid = 'tablename'
			//       AND c.relkind != 'p' AND c.relkind != 'I' ORDER BY inhseqno
			// SQLite doesn't have table inheritance, so return empty result
			if (strcasestr(query_no_space, "FROM pg_catalog.pg_class c") != nullptr &&
				strcasestr(query_no_space, "pg_catalog.pg_inherits i") != nullptr &&
				strcasestr(query_no_space, "c.oid = i.inhparent") != nullptr &&
				strcasestr(query_no_space, "i.inhrelid =") != nullptr) {
				matched_describe_pattern = true;

				// Return empty result with correct column name (oid as regclass)
				l_free(query_length, query);
				query = l_strdup("SELECT '' AS oid WHERE 0=1");
				query_length = strlen(query) + 1;
				goto __run_query;
			}

			// \\d tablename : Eighth query - get table partitions (child tables)
			// psql: SELECT c.oid::regclass, c.relkind, inhdetachpending, pg_get_expr(c.relpartbound, c.oid)
			//       FROM pg_class c, pg_inherits i WHERE c.oid = i.inhrelid AND i.inhparent = 'tablename'
			//       ORDER BY pg_get_expr(c.relpartbound, c.oid) = 'DEFAULT', c.oid::regclass::text
			// SQLite doesn't have table partitioning, so return empty result
			if (strcasestr(query_no_space, "FROM pg_catalog.pg_class c") != nullptr &&
				strcasestr(query_no_space, "pg_catalog.pg_inherits i") != nullptr &&
				strcasestr(query_no_space, "c.oid = i.inhrelid") != nullptr &&
				strcasestr(query_no_space, "i.inhparent =") != nullptr) {
				matched_describe_pattern = true;

				// Return empty result with correct column names
				l_free(query_length, query);
				query = l_strdup("SELECT '' AS oid, '' AS relkind, 0 AS inhdetachpending, NULL AS pg_get_expr WHERE 0=1");
				query_length = strlen(query) + 1;
				goto __run_query;
			}

			// \d tablename : Ninth query - get foreign key constraints (variant 1)
			// psql: SELECT true as sametable, conname, pg_catalog.pg_get_constraintdef(r.oid, true) as condef,
			//       conrelid::pg_catalog.regclass AS ontable FROM pg_catalog.pg_constraint r
			//       WHERE r.conrelid = 'tablename' AND r.contype = 'f' AND conparentid = 0 ORDER BY conname
			// SQLite doesn't have pg_constraint catalog, so return empty result
			if (strcasestr(query_no_space, "FROM pg_catalog.pg_constraint r") != nullptr &&
			    strcasestr(query_no_space, "r.contype = 'f'") != nullptr) {
				matched_describe_pattern = true;

				// Return empty result with correct column names
				l_free(query_length, query);
				query = l_strdup("SELECT 1 AS sametable, '' AS conname, '' AS condef, '' AS ontable WHERE 0=1");
				query_length = strlen(query) + 1;
				goto __run_query;
			}

			// \d tablename : Tenth query - get foreign key constraints referencing table (variant 2 with partition ancestors)
			// psql: SELECT conname, conrelid::pg_catalog.regclass AS ontable,
			//       pg_catalog.pg_get_constraintdef(oid, true) AS condef FROM pg_catalog.pg_constraint c
			//       WHERE confrelid IN (SELECT pg_catalog.pg_partition_ancestors('tablename')
			//       UNION ALL VALUES ('tablename'::pg_catalog.regclass)) AND contype = 'f' AND conparentid = 0
			// SQLite doesn't have pg_constraint or partitioning, so return empty result
			if (strcasestr(query_no_space, "FROM pg_catalog.pg_constraint c") != nullptr &&
			    strcasestr(query_no_space, "contype = 'f'") != nullptr &&
			    strcasestr(query_no_space, "pg_partition_ancestors") != nullptr) {
				matched_describe_pattern = true;

				// Return empty result with correct column names
				l_free(query_length, query);
				query = l_strdup("SELECT '' AS conname, '' AS ontable, '' AS condef WHERE 0=1");
				query_length = strlen(query) + 1;
				goto __run_query;
			}

			// If this query didn't match any describe pattern, reset describe mode and clear table name
			// This ensures the state is cleaned up after the \d sequence completes
			if (!matched_describe_pattern) {
				sess->describe_mode = false;
				sess->describe_table_name[0] = '\0';
			}
		}
	}

	if (strncasecmp("SHOW ", query_no_space, 5)) {
		goto __end_show_commands; // in the next block there are only SHOW commands
	}

	if (!strncasecmp("SHOW PROMETHEUS METRICS", query_no_space, sizeof("SHOW PROMETHEUS METRICS") - 1)) {
		char* pta[1];
		pta[0] = NULL;
		SQLite3_result* resultset = new SQLite3_result(1);
		resultset->add_column_definition(SQLITE_TEXT,"Data");

		if (GloVars.prometheus_registry) {
			// Collected with the global SQL mutex held. The Cluster node metrics
			// refresh reached from here only tries 'ProxySQL_Cluster_Nodes::mutex'
			// (see ProxySQL_Cluster_Nodes::update_prometheus_nodes_metrics()), so
			// this statement never waits for a Cluster peer thread.
			auto result = pa->serial_exposer({});
			pta[0] = (char*)result.second.c_str();
			resultset->add_row(pta);
		} else {
			resultset->add_row(pta);
		}

		admin_send_resultset(sess, resultset, error, affected_rows, query_no_space);
		delete resultset;
		run_query = false;

		goto __run_query;
	}

	if (!strncasecmp("SHOW GLOBAL VARIABLES LIKE 'version'", query_no_space, sizeof("SHOW GLOBAL VARIABLES LIKE 'version'") - 1)) {
		l_free(query_length,query);
		char *q=(char *)"SELECT 'version' Variable_name, '%s' Value FROM global_variables WHERE Variable_name='admin-version'";
		query_length=strlen(q)+20+strlen(PROXYSQL_VERSION);
		query=(char *)l_alloc(query_length);
		sprintf(query,q,PROXYSQL_VERSION);
		goto __run_query;
	}


	if (query_no_space_length==sizeof("SHOW TABLES") - 1 && !strncasecmp("SHOW TABLES",query_no_space, query_no_space_length)) {
		l_free(query_length,query);
		query=l_strdup("SELECT name AS tables FROM sqlite_master WHERE type='table' AND name NOT IN ('sqlite_sequence') ORDER BY name");
		query_length=strlen(query)+1;
		goto __run_query;
	}

	if (query_no_space_length==sizeof("SHOW CHARSET") - 1 && !strncasecmp("SHOW CHARSET",query_no_space, query_no_space_length)) {
		l_free(query_length,query);
		query=l_strdup("SELECT Charset, Collation AS 'Default collation' FROM mysql_collations WHERE `Default`='Yes'");
		query_length=strlen(query)+1;
		goto __run_query;
	}

	if (query_no_space_length==sizeof("SHOW COLLATION") - 1 && !strncasecmp("SHOW COLLATION",query_no_space, query_no_space_length)) {
		l_free(query_length,query);
		query=l_strdup("SELECT * FROM mysql_collations");
		query_length=strlen(query)+1;
		goto __run_query;
	}

	if ((query_no_space_length>15) && (!strncasecmp("SHOW TABLES IN ", query_no_space, 15))) {
		strA=query_no_space+15;
		strAl=strlen(strA);
		strB=(char *)"SELECT name AS tables FROM %s.sqlite_master WHERE type='table' AND name NOT IN ('sqlite_sequence') ORDER BY name";
		strBl=strlen(strB);
		int l=strBl+strAl-2;
		char *b=(char *)l_alloc(l+1);
		snprintf(b,l+1,strB,strA);
		b[l]=0;
		l_free(query_length,query);
		query=b;
		query_length=l+1;
		goto __run_query;
	}

	if ((query_no_space_length>17) && (!strncasecmp("SHOW TABLES FROM ", query_no_space, 17))) {
		strA=query_no_space+17;
		strAl=strlen(strA);
		strB=(char *)"SELECT name AS tables FROM %s.sqlite_master WHERE type='table' AND name NOT IN ('sqlite_sequence') ORDER BY name";
		strBl=strlen(strB);
		int l=strBl+strAl-2;
		char *b=(char *)l_alloc(l+1);
		snprintf(b,l+1,strB,strA);
		b[l]=0;
		l_free(query_length,query);
		query=b;
		query_length=l+1;
		goto __run_query;
	}

	if ((query_no_space_length>17) && (!strncasecmp("SHOW TABLES LIKE ", query_no_space, 17))) {
		strA=query_no_space+17;
		strAl=strlen(strA);
		strB=(char *)"SELECT name AS tables FROM sqlite_master WHERE type='table' AND name LIKE '%s'";
		strBl=strlen(strB);
		char *tn=NULL; // tablename
		tn=(char *)malloc(strAl+1);
		unsigned int i=0, j=0;
		while (i<(unsigned int)strAl) {
			if (strA[i]!='\\' && strA[i]!='`' && strA[i]!='\'') {
				tn[j]=strA[i];
				j++;
			}
			i++;
		}
		tn[j]=0;
		int l=strBl+strlen(tn)-2;
		char *b=(char *)l_alloc(l+1);
		snprintf(b,l+1,strB,tn);
		b[l]=0;
		free(tn);
		l_free(query_length,query);
		query=b;
		query_length=l+1;
		goto __run_query;
	}

	if (query_no_space_length==sizeof("SHOW MYSQL USERS") - 1 && !strncasecmp("SHOW MYSQL USERS",query_no_space, query_no_space_length)) {
		l_free(query_length,query);
		query=l_strdup("SELECT * FROM mysql_users ORDER BY username, active DESC, username ASC");
		query_length=strlen(query)+1;
		goto __run_query;
	}

	if (query_no_space_length==sizeof("SHOW MYSQL SERVERS") - 1 && !strncasecmp("SHOW MYSQL SERVERS",query_no_space, query_no_space_length)) {
		l_free(query_length,query);
		query=l_strdup("SELECT * FROM mysql_servers ORDER BY hostgroup_id, hostname, port");
		query_length=strlen(query)+1;
		goto __run_query;
	}

	if (
		(query_no_space_length==sizeof("SHOW GLOBAL VARIABLES") - 1 && !strncasecmp("SHOW GLOBAL VARIABLES",query_no_space, query_no_space_length))
		||
		(query_no_space_length==sizeof("SHOW ALL VARIABLES") - 1 && !strncasecmp("SHOW ALL VARIABLES",query_no_space, query_no_space_length))
		||
		(query_no_space_length==sizeof("SHOW VARIABLES") - 1 && !strncasecmp("SHOW VARIABLES",query_no_space, query_no_space_length))
	) {
		l_free(query_length,query);
		query=l_strdup("SELECT variable_name AS Variable_name, variable_value AS Value FROM global_variables ORDER BY variable_name");
		query_length=strlen(query)+1;
		goto __run_query;
	}

	if (GloMyLdapAuth) {
		if (query_no_space_length==sizeof("SHOW LDAP VARIABLES") - 1 && !strncasecmp("SHOW LDAP VARIABLES",query_no_space, query_no_space_length)) {
			l_free(query_length,query);
			query=l_strdup("SELECT variable_name AS Variable_name, variable_value AS Value FROM global_variables WHERE variable_name LIKE 'ldap-\%' ORDER BY variable_name");
			query_length=strlen(query)+1;
			goto __run_query;
		}
	}

	if (query_no_space_length==sizeof("SHOW ADMIN VARIABLES") - 1 && !strncasecmp("SHOW ADMIN VARIABLES",query_no_space, query_no_space_length)) {
		l_free(query_length,query);
		query=l_strdup("SELECT variable_name AS Variable_name, variable_value AS Value FROM global_variables WHERE variable_name LIKE 'admin-\%' ORDER BY variable_name");
		query_length=strlen(query)+1;
		goto __run_query;
	}

	if (query_no_space_length==sizeof("SHOW MYSQL VARIABLES") - 1 && !strncasecmp("SHOW MYSQL VARIABLES",query_no_space, query_no_space_length)) {
		l_free(query_length,query);
		query=l_strdup("SELECT variable_name AS Variable_name, variable_value AS Value FROM global_variables WHERE variable_name LIKE 'mysql-\%' ORDER BY variable_name");
		query_length=strlen(query)+1;
		goto __run_query;
	}

	if (query_no_space_length==sizeof("SHOW MYSQL STATUS") - 1 && !strncasecmp("SHOW MYSQL STATUS",query_no_space, query_no_space_length)) {
		l_free(query_length,query);
		query=l_strdup("SELECT Variable_Name AS Variable_name, Variable_Value AS Value FROM stats_mysql_global ORDER BY variable_name");
		query_length=strlen(query)+1;
		GloAdmin->stats___mysql_global();
		goto __run_query;
	}

	if (query_no_space_length == sizeof("SHOW PGSQL VARIABLES") - 1 && !strncasecmp("SHOW PGSQL VARIABLES", query_no_space, query_no_space_length)) {
		l_free(query_length, query);
		query = l_strdup("SELECT variable_name AS Variable_name, variable_value AS Value FROM global_variables WHERE variable_name LIKE 'pgsql-\%' ORDER BY variable_name");
		query_length = strlen(query) + 1;
		goto __run_query;
	}

#ifdef PROXYSQLTSDB
	if (query_no_space_length == sizeof("SHOW TSDB VARIABLES") - 1 && !strncasecmp("SHOW TSDB VARIABLES", query_no_space, query_no_space_length)) {
		l_free(query_length, query);
		query = l_strdup("SELECT variable_name AS Variable_name, variable_value AS Value FROM global_variables WHERE variable_name LIKE 'tsdb-%' ORDER BY variable_name");
		query_length = strlen(query) + 1;
		goto __run_query;
	}
#endif

#ifdef PROXYSQLTSDB
	if (query_no_space_length == sizeof("SHOW TSDB STATUS") - 1 && !strncasecmp("SHOW TSDB STATUS", query_no_space, query_no_space_length)) {
		l_free(query_length, query);
		query = l_strdup("SELECT Variable_Name AS Variable_name, Variable_Value AS Value FROM stats_tsdb ORDER BY Variable_name");
		query_length = strlen(query) + 1;
		SPA->stats___tsdb();
		goto __run_query;
	}
#endif

	if (query_no_space_length == sizeof("SHOW PGSQL STATUS") - 1 && !strncasecmp("SHOW PGSQL STATUS", query_no_space, query_no_space_length)) {
		l_free(query_length, query);
		query = l_strdup("SELECT Variable_Name AS Variable_name, Variable_Value AS Value FROM stats_pgsql_global ORDER BY variable_name");
		query_length = strlen(query) + 1;
		GloAdmin->stats___pgsql_global();
		goto __run_query;
	}

	if (query_no_space_length == sizeof("SHOW MCP VARIABLES") - 1 && !strncasecmp("SHOW MCP VARIABLES", query_no_space, query_no_space_length)) {
		l_free(query_length, query);
		query = l_strdup("SELECT variable_name AS Variable_name, variable_value AS Value FROM global_variables WHERE variable_name LIKE 'mcp-%' ORDER BY variable_name");
		query_length = strlen(query) + 1;
		goto __run_query;
	}

	strA=(char *)"SHOW CREATE TABLE ";
	strB=(char *)"SELECT name AS 'table' , REPLACE(REPLACE(sql,' , ', X'2C0A20202020'),'CREATE TABLE %s (','CREATE TABLE %s ('||X'0A20202020') AS 'Create Table' FROM %s.sqlite_master WHERE type='table' AND name='%s'";
	strAl=strlen(strA);
  if (strncasecmp("SHOW CREATE TABLE ", query_no_space, strAl)==0) {
		strBl=strlen(strB);
		char *dbh=NULL;
		char *tbh=NULL;
		bool tbh_uses_l_alloc = false;
		c_split_2(query_no_space+strAl,".",&dbh,&tbh);

		if (std::string_view(tbh).empty()) {
			free(tbh);
			tbh=dbh;
			dbh=strdup("main");
		}
	const size_t tbh_len = std::string_view(tbh).size();
	if (tbh_len>=3 && tbh[0]=='`' && tbh[tbh_len-1]=='`') { // tablename is quoted
		char *tbh_tmp=(char *)l_alloc(tbh_len-1);
		size_t quoted_len = tbh_len - 2;
		memcpy(tbh_tmp,tbh+1,quoted_len);
		tbh_tmp[quoted_len]=0;
		free(tbh);
		tbh=tbh_tmp;
		tbh_uses_l_alloc = true;
	}
		int l=strBl+strlen(tbh)*3+strlen(dbh)-8;
		char *buff=(char *)l_alloc(l+1);
		snprintf(buff,l+1,strB,tbh,tbh,dbh,tbh);
		buff[l]=0;
		if (tbh_uses_l_alloc) {
			l_free(tbh_len-1,tbh);
		} else {
			free(tbh);
		}
		free(dbh);
		l_free(query_length,query);
		query=buff;
		query_length=l+1;
		goto __run_query;
	}

	if (
		(query_no_space_length==sizeof("SHOW DATABASES") - 1 && !strncasecmp("SHOW DATABASES",query_no_space, query_no_space_length))
		||
		(query_no_space_length==sizeof("SHOW SCHEMAS") - 1 && !strncasecmp("SHOW SCHEMAS",query_no_space, query_no_space_length))
	) {
		l_free(query_length,query);
		query=l_strdup("PRAGMA DATABASE_LIST");
		stats_metadata_pragma = true;
		query_length=strlen(query)+1;
		goto __run_query;
	}

	if (query_no_space_length==sizeof("SHOW FULL PROCESSLIST") - 1 && !strncasecmp("SHOW FULL PROCESSLIST",query_no_space, query_no_space_length)) {
		l_free(query_length,query);
		query=l_strdup("SELECT * FROM stats_mysql_processlist");
		query_length=strlen(query)+1;
		goto __run_query;
	}

	if (query_no_space_length==sizeof("SHOW PROCESSLIST") - 1 && !strncasecmp("SHOW PROCESSLIST",query_no_space, query_no_space_length)) {
		l_free(query_length,query);
		query=l_strdup("SELECT SessionID, user, db, hostgroup, command, time_ms, info FROM stats_mysql_processlist");
		query_length=strlen(query)+1;
		goto __run_query;
	}

	if (query_no_space_length == sizeof("SHOW FULL PGSQL PROCESSLIST") - 1 && !strncasecmp("SHOW FULL PGSQL PROCESSLIST", query_no_space, query_no_space_length)) {
		l_free(query_length, query);
		query = l_strdup("SELECT * FROM stats_pgsql_processlist");
		query_length = strlen(query) + 1;
		goto __run_query;
	}

	if (query_no_space_length == sizeof("SHOW FULL PGSQL ACTIVITY") - 1 && !strncasecmp("SHOW FULL PGSQL ACTIVITY", query_no_space, query_no_space_length)) {
		l_free(query_length, query);
		query = l_strdup("SELECT * FROM stats_pgsql_stat_activity");
		query_length = strlen(query) + 1;
		goto __run_query;
	}

	if (query_no_space_length == sizeof("SHOW PGSQL PROCESSLIST") - 1 && !strncasecmp("SHOW PGSQL PROCESSLIST", query_no_space, query_no_space_length)) {
		l_free(query_length, query);
		query = l_strdup("SELECT SessionID, user, database, hostgroup, backend_pid, backend_state, command, time_ms, info FROM stats_pgsql_processlist");
		query_length = strlen(query) + 1;
		goto __run_query;
	}

	if (query_no_space_length == sizeof("SHOW PGSQL ACTIVITY") - 1 && !strncasecmp("SHOW PGSQL ACTIVITY", query_no_space, query_no_space_length)) {
		l_free(query_length, query);
		query = l_strdup("SELECT datname, pid, usename, hostgroup, backend_pid, state, command, duration_ms, query FROM stats_pgsql_stat_activity");
		query_length = strlen(query) + 1;
		goto __run_query;
	}

__end_show_commands:

	if (query_no_space_length==sizeof("SELECT DATABASE()") - 1 && !strncasecmp("SELECT DATABASE()",query_no_space, query_no_space_length)) {
		l_free(query_length,query);
		if (sess->session_type == PROXYSQL_SESSION_ADMIN) { // no stats
			query=l_strdup("SELECT \"admin\" AS 'DATABASE()'");
		} else {
			query=l_strdup("SELECT \"stats\" AS 'DATABASE()'");
		}
		query_length=strlen(query)+1;
		goto __run_query;
	}

	// see issue #1022
	if (query_no_space_length==sizeof("SELECT DATABASE() AS name") - 1 && !strncasecmp("SELECT DATABASE() AS name",query_no_space, query_no_space_length)) {
		l_free(query_length,query);
		if (sess->session_type == PROXYSQL_SESSION_ADMIN) { // no stats
			query=l_strdup("SELECT \"admin\" AS 'name'");
		} else {
			query=l_strdup("SELECT \"stats\" AS 'name'");
		}
		query_length=strlen(query)+1;
		goto __run_query;
	}

	if (sess->session_type == PROXYSQL_SESSION_STATS) { // no admin
		if (
			(strncasecmp("PRAGMA",query_no_space,6)==0)
			||
			(strncasecmp("ATTACH",query_no_space,6)==0)
		) {
			proxy_error("[WARNING]: Commands executed from stats interface in Admin Module: \"%s\"\n", query_no_space);
			SPA->send_error_msg_to_client(sess, "Command not allowed");
			run_query=false;
		}
	}

__run_query:
	if (sess->proxysql_node_address && (__sync_fetch_and_add(&glovars.shutdown,0)==0)) {
		if (sess->client_myds->active) {
			const string uuid { sess->proxysql_node_address->uuid };
			const string hostname { sess->proxysql_node_address->hostname };
			const string port { std::to_string(sess->proxysql_node_address->port) };
			const string mysql_ifaces { sess->proxysql_node_address->admin_mysql_ifaces };

			time_t now = time(NULL);
			string q = "INSERT OR REPLACE INTO stats_proxysql_servers_clients_status (uuid, hostname, port, admin_mysql_ifaces, last_seen_at) VALUES (\"";
			q += uuid;
			q += "\",\"";
			q += hostname;
			q += "\",";
			q += port;
			q += ",\"";
			q += mysql_ifaces;
			q += "\",";
			q += std::to_string(now) + ")";
			SPA->statsdb->execute(q.c_str());

			std::map<string, string> m_labels { { "uuid", uuid }, { "hostname", hostname }, { "port", port } };
			const string m_id { uuid + ":" + hostname + ":" + port };

			p_update_map_gauge(
				SPA->metrics.p_proxysql_servers_clients_status_map,
				SPA->metrics.p_dyn_gauge_array[p_admin_dyn_gauge::proxysql_servers_clients_status_last_seen_at],
				m_id, m_labels, now
			);
		}
	}
	if (run_query) {
		ProxySQL_Admin *SPA=(ProxySQL_Admin *)pa;
		if (sess->session_type == PROXYSQL_SESSION_ADMIN) { // no stats
#ifdef PROXYSQL40
			if (SPA->effective_read_only()) { // disable writes if the admin interface is in read_only mode
#else
			if (SPA->get_read_only()) { // disable writes if the admin interface is in read_only mode
#endif /* PROXYSQL40 */
				SPA->admindb->execute("PRAGMA query_only = ON");
				SPA->admindb->execute_statement(query, &error , &cols , &affected_rows , &resultset);
				SPA->admindb->execute("PRAGMA query_only = OFF");
			} else {
				SPA->admindb->execute_statement(query, &error , &cols , &affected_rows , &resultset);
			}
			if (needs_vacuum) {
				SPA->vacuum_stats(true);
			}
		} else { // PROXYSQL_SESSION_STATS
			std::string q = strip_schema_from_query(query, "stats");
			l_free(query_length, query);
			query = l_strdup(q.c_str());
			query_length = strlen(query) + 1;
			proxy_debug(PROXY_DEBUG_ADMIN, 4, "\nExecuting %s command in stats user session\n\n", query);
			execute_stats_statement(*SPA->statsdb_reader, query, stats_metadata_pragma,
				&error, &cols, &affected_rows, &resultset);
			if (needs_vacuum) {
				SPA->vacuum_stats(false);
			}
		}
		if (error == NULL) {
			// Transform PRAGMA table_info result to pg_attribute format if needed
			if (transform_pg_attribute_result && resultset) {
				SQLite3_result* transformed = transform_pragma_table_info_to_pg_attribute(resultset);
				if (transformed != resultset) {
					delete resultset;
					resultset = transformed;
				}
			}

			admin_send_resultset(sess, resultset, error, affected_rows, query);
		} else {
			char *a = (char *)"ProxySQL Admin Error: ";
			char *new_msg = (char *)malloc(strlen(error)+strlen(a)+1);
			snprintf(new_msg, strlen(error)+strlen(a)+1, "%s%s", a, error);

			admin_send_resultset(sess, resultset, new_msg, affected_rows, query);

			free(new_msg);
			free(error);
		}
		delete resultset;
	}
	// Main drains Admin clients before destroying this object, including
	// the session issuing STOP. Every statement releases its own acquisition.
	proxysql_admin_global_sql_unlock(pa->sql_query_global_mutex);

	if (query_no_space) {
		l_free(query_length, query_no_space);
	}
	if (query) {
		l_free(query_length, query);
	}
}

// Explicitly instantiate the required template class and member functions
template void admin_session_handler<MySQL_Session>(MySQL_Session* sess, void *_pa, PtrSize_t *pkt);
template void admin_session_handler<PgSQL_Session>(PgSQL_Session* sess, void *_pa, PtrSize_t *pkt);
