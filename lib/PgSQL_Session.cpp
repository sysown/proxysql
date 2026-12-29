#include "Embedded_Plugin_Service.h"
#ifdef PROXYSQL40
#include "Embedded_Admin_PgSQL_Prepared.h"
#endif
#include "Embedded_PgSQL_Frontend.h"
#include "../deps/json/json.hpp"
using json = nlohmann::json;
#define PROXYJSON
#include <variant>
#include "PgSQL_HostGroups_Manager.h"
#include "PgSQL_Thread.h"
#include "ProxySQL_PluginManager.h"
#include "proxysql.h"
#include "cpp.h"
#include "proxysql_utils.h"
#include "re2/re2.h"
#include "re2/regexp.h"
#include "mysqld_error.h"

#include "PgSQL_Data_Stream.h"
#include "MySQL_Data_Stream.h"
#include "DataStreamOutputPending.h"
#include "Session_Scheduler.h"
#include "PgSQL_Query_Processor.h"
#include "PgSQL_PreparedStatement.h"
#include "Query_Processor_ParserSQL.h"
#include "PgSQL_Logger.hpp"
#include "StatCounters.h"
#include "PgSQL_Authentication.h"
#include "MySQL_LDAP_Authentication.hpp"
#include "MySQL_Protocol.h"
#include "SQLite3_Server.h"
#include "PgSQL_Variables.h"
#include "ProxySQL_Cluster.hpp"
#include "PgSQL_Query_Cache.h"
#ifdef PROXYSQLFFTO
#include "PgSQLFFTO.hpp"
#endif
#include "PgSQL_Variables_Validator.h"
#include "PgSQL_ExplicitTxnStateMgr.h"
#include "PgSQLTxnEndClassifier.h"
#include "PgSQL_Extended_Query_Message.h"
#include "libinjection.h"
#include "libinjection_sqli.h"

#define EXPMARIA

const char* PROXYSQL_PS_PREFIX = "proxysql_ps_";

using std::function;
using std::vector;

// The backend refused statement s that ProxySQL keeps prepared on it: it no longer has it (26000), or
// its result columns changed since it was prepared (a schema change). Either way the connection has
// to prepare it again.
// A client running s under another search_path than s was prepared under gets the second error from
// PostgreSQL too, every time. s is still right for the clients on its own path, so it stays: the
// client's current path must give s's key. Hashed only here, on the error.
// ponytail: the refused one is never closed, it stays on the backend unused. It still counts toward
// max_stmts_per_connection, so the reset on return to the pool frees it once too many pile up.
// Send it a Close instead if those resets ever show up.
static bool backend_stmt_is_stale(const PgSQL_Connection* conn, const PgSQL_Connection* client,
	const PgSQL_STMT_Global_info* s) {
	if (conn->get_error_code() == PGSQL_ERROR_CODES::ERRCODE_INVALID_SQL_STATEMENT_NAME) {
		return true;
	}
	return s && conn->is_stale_stmt_error() && PgSQL_STMT_Local::compute_hash(client->userinfo->username,
		client->userinfo->dbname, s->query, s->query_length, s->parse_param_types,
		client->var_hash[PGSQL_SEARCH_PATH], static_cast<uint8_t>(pgsql_pooling_mode(conn->pooling_policy))) == s->hash;
}

// set_config() is followed only with the ParserSQL SET walker; the legacy SET parsers do not.
static inline bool set_config_tracking_on() {
	return pgsql_thread___set_parser_algorithm == 3 || pgsql_thread___query_processor_parser == 1;
}

// Retained with prepared statements so a later search_path change cannot hide Parse-time ambiguity.
static constexpr uint32_t PGSQL_SCAN_SET_CONFIG_SHADOWABLE = 1u << 31;

static bool set_config_search_path_ambiguous(PgSQL_Session* session) {
	const char* path = pgsql_variables.client_get_value(session, PGSQL_SEARCH_PATH);
	// A substring match is conservative for quoted identifiers and unusual schema names.
	return path == nullptr || strcasestr(path, "pg_catalog") != nullptr;
}

#if PROXYSQL_PGSQL_TRANSACTION_POOLING
// The messages that need a backend. Without one, a Sync or Flush has nothing to end, and COPY data
// is left over from a COPY that already ended: normal processing answers or drops them.
static bool relay_needs_backend(const PtrSize_t& pkt) {
	return pkt.size && strchr("QPBDECF", *static_cast<const char*>(pkt.ptr)) && *static_cast<const char*>(pkt.ptr);
}

#endif

static uint32_t session_query_scan(PgSQL_Session* session, const char* digest, const char* query,
	uint32_t targets = PGSQL_SCAN_ALL) {
	const uint32_t found = pgsql_query_scan(digest, query, targets);
	return found | ((found & PGSQL_SCAN_SET_CONFIG) && set_config_search_path_ambiguous(session) ?
		PGSQL_SCAN_SET_CONFIG_SHADOWABLE : 0);
}

// What a Simple Query is scanned for. With tracking off only LISTEN is used: a query too long for
// its digest is then digested in full only when it holds the word LISTEN, as before set_config.
// A Parse scans for every target: the bits stay with the statement after tracking is turned on.
// Only a Simple Query can hold a statement after its first (PGSQL_SCAN_SET_RESET, D8), and only one
// with a digest uses it: D8 runs where handle_special_commands() does.
static inline uint32_t simple_query_scan_targets(const char* digest) {
	return (set_config_tracking_on() ? PGSQL_SCAN_ALL : PGSQL_SCAN_LISTEN) | (digest ? PGSQL_SCAN_SET_RESET : 0);
}

/*
static inline char is_digit(char c) {
	if (c >= '0' && c <= '9')
		return 1;
	return 0;
}
static inline char is_normal_char(char c) {
	if (c >= 'a' && c <= 'z')
		return 1;
	if (c >= 'A' && c <= 'Z')
		return 1;
	if (c >= '0' && c <= '9')
		return 1;
	if (c == '$' || c == '_')
		return 1;
	return 0;
}
*/

static const std::array<std::string,8> pgsql_critical_variables = {
	"client_encoding",
	"names",
	"datestyle",
	"intervalstyle",
	"search_path",
	"standard_conforming_strings",
	"timezone",
	"time zone"
};

static const std::set<std::string> pgsql_other_variables = {
	"allow_in_place_tablespaces",
	"bytea_output",
	"client_min_messages",
	"enable_bitmapscan",
	"enable_hashjoin",
	"enable_indexscan",
	"enable_nestloop",
	"enable_seqscan",
	"enable_sort",
	"escape_string_warning",
	"extra_float_digits",
	"maintenance_work_mem",
#ifdef PROXYSQL31
	"statement_timeout",
#endif
	"synchronous_commit"
};

static const RE2 re_inline_comment("(?U)/\\*.*\\*/");
static const RE2 re_versioned_set_comment("^/\\*!\\d\\d\\d\\d\\d SET(.*)\\*/");
static const RE2 re_set_time_zone_interval("(?i)^\\s*SET\\s+(?:SESSION\\s+|LOCAL\\s+)?TIME\\s+ZONE\\s+INTERVAL\\b");
static const RE2 re_set_time_zone_local("(?i)^\\s*SET\\s+(?:SESSION\\s+)?TIME\\s+ZONE\\s+LOCAL(?:[\\s;\\x00]|--[^\\n]*)*$");
static const RE2 re_reset_keyword("(?i)\\bRESET\\b");
static const RE2 re_discard_keyword("(?i)\\bDISCARD\\b");
static const RE2 re_deallocate_keyword("(?i)\\bDEALLOCATE\\b(\\s+PREPARE)?");
static const RE2 re_non_word_chars("[^\\w]*");

#include "proxysql_find_charset.h"

// --- tx-poisoned helpers ---------------------------------------------------
// Local helpers shared by the tx_poisoned feature's four wire-synthesis sites
// (poison helper + simple-query reject branch + simple-query malformed branch
// + extended-query Sync branch). The feature synthesizes a small fixed palette
// of PostgreSQL protocol messages; these helpers centralize the palette so a
// change to (for example) the SQLSTATE of the informational NoticeResponse
// lands in exactly one place.

// Upper bound on how much of the backend's original error text we re-embed in
// the NoticeResponse we send to the client. A compromised/rogue backend could
// send a multi-megabyte error message and cause an unbounded reallocation in
// the PG_pkt buffer. 4 KB is well above the size of every real-world Postgres
// error text and keeps us protocol-compliant.
static constexpr unsigned int kTxPoisonedNoticeMaxLen = 4096;

// Strip NUL bytes and clamp length; return a std::string safe to embed.
// Postgres protocol serializes NoticeResponse fields as null-terminated strings
// (see PG_pkt::put_string -> strlen), so any embedded NUL in the backend
// message would silently truncate the NoticeResponse payload. Replace with '?'
// and cap to keep the wire format predictable.
static std::string sanitize_backend_err_msg(const std::string& src) {
	std::string out;
	const size_t cap = std::min<size_t>(src.size(), kTxPoisonedNoticeMaxLen);
	out.reserve(cap);
	for (size_t i = 0; i < cap; ++i) {
		char c = src[i];
		out.push_back(c == '\0' ? '?' : c);
	}
	if (src.size() > kTxPoisonedNoticeMaxLen) {
		out.append("...[truncated]");
	}
	return out;
}

// Append an ErrorResponse('E') at severity=ERROR with SQLSTATE 25P02
// (ERRCODE_IN_FAILED_SQL_TRANSACTION). Caller owns the PG_pkt and is
// responsible for the surrounding set_multi_pkt_mode / ReadyForQuery framing.
static void write_tx_poisoned_error(PG_pkt& pgpkt, const char* msg_override = nullptr) {
	const char* msg = msg_override ? msg_override
		: "current transaction is aborted, commands ignored until end of transaction block";
	pgpkt.write_generic('E', "cscscscsc",
		'S', "ERROR", 'V', "ERROR",
		'C', PgSQL_Error_Helper::get_error_code(PGSQL_ERROR_CODES::ERRCODE_IN_FAILED_SQL_TRANSACTION),
		'M', msg,
		0);
}

// Append a NoticeResponse('N') at severity=WARNING, for the relayed
// backend-error-context notice (ERRCODE_WARNING, 01000). SQLSTATE 00000 (which
// an earlier revision used) is semantically wrong for a WARNING-class notice.
static void write_tx_poisoned_warning_notice(PG_pkt& pgpkt, PGSQL_ERROR_CODES code, const char* msg) {
	pgpkt.write_generic('N', "cscscscsc",
		'S', "WARNING", 'V', "WARNING",
		'C', PgSQL_Error_Helper::get_error_code(code),
		'M', msg,
		0);
}

// Classify a statement sent while the session is poisoned: 'R' for a plain
// ROLLBACK / ABORT, 'C' for a plain COMMIT / END -- both end the aborted
// transaction -- and 0 for anything else, which is rejected with 25P02.
// Shared by the simple-query path (handler_poisoned_simple_query) and the
// extended-query one (classify_poisoned_extq_message).
static char classify_poisoned_txn_end(const char* sql, unsigned int sql_len) {
	// The grammar (and its rationale) lives in PgSQLTxnEndClassifier.h, shared with
	// handler_CommitRollback so both local answers accept exactly the same statements.
	return pgsql_classify_plain_txn_end(sql, sql_len);
}

// The answer to the plain ROLLBACK ('R') or COMMIT ('C') that ends a poisoned
// transaction, without the ReadyForQuery. PostgreSQL answers both the same way:
// COMMIT inside an aborted transaction is a silent rollback with the command tag
// ROLLBACK. (The "there is no transaction in progress" warning is only for a COMMIT
// outside any transaction.)
// ProxySQL ended the transaction itself (end_poisoned_transaction()), so no backend
// reply reaches the client: the ParameterStatus PostgreSQL's ROLLBACK sends for each
// setting it put back is written here, in both backend modes.
static void write_poisoned_txn_end(PG_pkt& pgpkt, char /*kind*/, PgSQL_Session* sess) {
	pgpkt.write_CommandComplete("ROLLBACK");
	PgSQL_Connection* backend = (sess->mybe && sess->mybe->server_myds) ? sess->mybe->server_myds->myconn : nullptr;
	for (const auto& [name, value] : sess->changed_settings(backend, ~0ULL)) {
		pgpkt.write_ParameterStatus(name.c_str(), value.c_str());
	}
}

// ---------------------------------------------------------------------------

extern PgSQL_Authentication* GloPgAuth;
extern MySQL_LDAP_Authentication* GloMyLdapAuth;
extern ProxySQL_Admin* GloAdmin;
extern PgSQL_Logger* GloPgSQL_Logger;
extern PgSQL_STMT_Manager* GloPgStmt;

extern SQLite3_Server* GloSQLite3Server;

#ifdef PROXYSQLCLICKHOUSE
extern ClickHouse_Authentication* GloClickHouseAuth;
extern ClickHouse_Server* GloClickHouseServer;
#endif /* PROXYSQLCLICKHOUSE */

extern PgSQL_Query_Processor* GloPgQPro;
extern PgSQL_Query_Cache *GloPgQC;
extern ProxySQL_Admin* GloAdmin;
extern PgSQL_Threads_Handler* GloPTH;

PgSQL_Query_Info::PgSQL_Query_Info() {
	PgQueryCmd=PGSQL_QUERY___NONE;
	QueryPointer=NULL;
	QueryLength=0;
	memset(&QueryParserArgs, 0, sizeof(QueryParserArgs));
	have_affected_rows=false; // if affected rows is set, last_insert_id is set too
	waiting_since = 0;
	affected_rows=0;
	rows_sent=0;
	start_time=0;
	end_time=0;
	reset_extended_query_info();
}

PgSQL_Query_Info::~PgSQL_Query_Info() {
	GloPgQPro->query_parser_free(&QueryParserArgs);
	reset_extended_query_info();
}

void PgSQL_Query_Info::begin(unsigned char *_p, int len, bool header, const PgSQL_STMT_Global_info* cached) {
	PgQueryCmd=PGSQL_QUERY___NONE;
	QueryPointer=NULL;
	QueryLength=0;
	simple_cache_seed = 0;
	scan_found = 0;
	memset(&QueryParserArgs, 0, sizeof(QueryParserArgs));
	start_time=sess->thread->curtime;
	init(_p, len, header);
#if PROXYSQL_PGSQL_TRANSACTION_POOLING
	if (sess->transaction_pooling()) {
		if (!sess->untracked_transaction_pooling()) {
			// Tracking needs normalized SQL text without digest statistics.
			const std::string text(reinterpret_cast<const char*>(QueryPointer), QueryLength);
			QueryParserArgs.digest_text = pgsql_query_full_digest(text.c_str());
		}
		PgQueryCmd = PGSQL_QUERY___NONE;
	} else
#endif
	{
		// A statement cached while commands_stats was off has no command type: parse in full then.
		if (cached && pgsql_thread___query_digests && cached->digest_text &&
			(pgsql_thread___commands_stats == false || cached->PgQueryCmd != PGSQL_QUERY__UNINITIALIZED)) {
			// Same text as a cached statement: copy what parsing it would produce. A short digest goes in
			// the inline buffer, as the parser puts it.
			const size_t len = strlen(cached->digest_text) + 1;
			QueryParserArgs.digest = cached->digest;
			QueryParserArgs.digest_text = len <= sizeof(QueryParserArgs.buf) ?
				(char*)memcpy(QueryParserArgs.buf, cached->digest_text, len) : strdup(cached->digest_text);
			QueryParserArgs.first_comment = cached->first_comment ? strdup(cached->first_comment) : nullptr;
			if (pgsql_thread___commands_stats)
				PgQueryCmd = cached->PgQueryCmd;
		} else if (pgsql_thread___commands_stats || pgsql_thread___query_digests) {
			query_parser_init();
			if (pgsql_thread___commands_stats)
				query_parser_command_type();
		}
	}

	have_affected_rows=false; // if affected rows is set, last_insert_id is set too
	//waiting_since = 0;
	//affected_rows=0;
	//rows_sent=0;
}

void PgSQL_Query_Info::end() {
	query_parser_update_counters();
	query_parser_free();
	if ((end_time-start_time) > (unsigned int)pgsql_thread___long_query_time *1000) {
		__sync_add_and_fetch(&sess->thread->status_variables.stvar[st_var_queries_slow],1);
	}
	reset_extended_query_info();
}

void PgSQL_Query_Info::swap(PgSQL_Query_Info& o) noexcept {
	std::swap(start_time, o.start_time);
	std::swap(end_time, o.end_time);
	std::swap(affected_rows, o.affected_rows);
	std::swap(rows_sent, o.rows_sent);
	std::swap(waiting_since, o.waiting_since);
	std::swap(extended_query_info, o.extended_query_info);
#ifdef PROXYSQL31
	std::swap(stmt_cache_key, o.stmt_cache_key);
	std::swap(stmt_cache_valid, o.stmt_cache_valid);
#endif
	std::swap(simple_cache_seed, o.simple_cache_seed);
	std::swap(scan_found, o.scan_found);
	std::swap(QueryPointer, o.QueryPointer);
	std::swap(QueryLength, o.QueryLength);
	std::swap(PgQueryCmd, o.PgQueryCmd);
	std::swap(have_affected_rows, o.have_affected_rows);
	// A short digest lives in the struct's own buffer, which the swap copies: its pointer has to
	// follow the copy.
	const bool mine_inline = (QueryParserArgs.digest_text == QueryParserArgs.buf);
	const bool theirs_inline = (o.QueryParserArgs.digest_text == o.QueryParserArgs.buf);
	std::swap(QueryParserArgs, o.QueryParserArgs);
	if (theirs_inline) QueryParserArgs.digest_text = QueryParserArgs.buf;
	if (mine_inline) o.QueryParserArgs.digest_text = o.QueryParserArgs.buf;
}

void PgSQL_Query_Info::reset_extended_query_info() {
#ifdef PROXYSQL31
	stmt_cache_valid = false;
#endif
	extended_query_info.bind_msg = nullptr;
	extended_query_info.stmt_client_name = nullptr;
	extended_query_info.stmt_client_portal_name = nullptr;
	extended_query_info.stmt_info = nullptr;
	extended_query_info.stmt_global_id = 0;
	extended_query_info.stmt_backend_id = 0;
	extended_query_info.max_rows = 0;
	extended_query_info.stmt_type = 'S';
	extended_query_info.flags = PGSQL_EXTENDED_QUERY_FLAG_NONE;
	extended_query_info.parse_param_types.clear();
}

void PgSQL_Query_Info::init(unsigned char *_p, int len, bool header) {
	QueryLength=(header ? len-5 : len);
	QueryPointer=(header ? _p+5 : _p);
	PgQueryCmd = PGSQL_QUERY__UNINITIALIZED;
	have_affected_rows=false; // if affected rows is set, last_insert_id is set too
	waiting_since = 0;
	affected_rows=0;
	rows_sent=0;
	reset_extended_query_info();
}

void PgSQL_Query_Info::query_parser_init() {
	GloPgQPro->query_parser_init(&QueryParserArgs,(char *)QueryPointer,QueryLength,0);
}

enum PGSQL_QUERY_command PgSQL_Query_Info::query_parser_command_type() {
	PgQueryCmd = GloPgQPro->query_parser_command_type(&QueryParserArgs);
	return PgQueryCmd;
}

void PgSQL_Query_Info::query_parser_free() {
	GloPgQPro->query_parser_free(&QueryParserArgs);
}

unsigned long long PgSQL_Query_Info::query_parser_update_counters() {
	if (sess->transaction_pooling()) return 0;
	if (extended_query_info.stmt_info) {
		PgQueryCmd= extended_query_info.stmt_info->PgQueryCmd;
	}
	if (PgQueryCmd==PGSQL_QUERY___NONE) return 0; // this means that it was never initialized
	if (PgQueryCmd==PGSQL_QUERY__UNINITIALIZED) return 0; // this means that it was never initialized
	unsigned long long ret=GloPgQPro->query_parser_update_counters(sess, PgQueryCmd, &QueryParserArgs, end_time-start_time);
	PgQueryCmd=PGSQL_QUERY___NONE;
	QueryPointer=NULL;
	QueryLength=0;
	return ret;
}

char * PgSQL_Query_Info::get_digest_text() {
	return GloPgQPro->get_digest_text(&QueryParserArgs);
}

void PgSQL_Session::set_status(enum session_status e) {
	if (e == session_status___NONE) {
		if (mybe) {
			if (mybe->server_myds) {
				assert(mybe->server_myds->myconn == 0);
				if (mybe->server_myds->myconn) {
					assert(mybe->server_myds->myconn->async_state_machine == ASYNC_IDLE);
				}
			}
		}
	}
	status = e;
}


PgSQL_Session::PgSQL_Session() {
	thread = nullptr;
	user_max_connections = 0;
	previous_hostgroup = -1;
	thread_session_id = 0;
	//handler_ret = 0;
	pause_until = 0;
	qpo = new PgSQL_Query_Processor_Output();
	qpo->init();
	start_time = 0;
	command_counters = new StatCounters(15, 10);
	healthy = 1;
	autocommit = true;
	autocommit_handled = false;
	sending_set_autocommit = false;
	killed = false;
	session_type = PROXYSQL_SESSION_PGSQL;
	//admin=false;
	connections_handler = false;
	max_connections_reached = false;
	//stats=false;
	client_authenticated = false;
	default_schema = NULL;
	user_attributes = NULL;
	schema_locked = false;
	session_fast_forward = SESSION_FORWARD_TYPE_NONE;
#if PROXYSQL_PGSQL_TRANSACTION_POOLING
	reset_relay();
	relay_exiting = false;
#endif
#ifdef PROXYSQLFFTO
	ffto_bypassed = false;
#endif
	//started_sending_data_to_client = false;
	handler_function = NULL;
	client_myds = NULL;
	to_process = 0;
	mybe = NULL;
	mirror = false;
	set_status(session_status___NONE);

	idle_since = 0;
	transaction_started_at = 0;

	CurrentQuery.sess = this;

	current_hostgroup = -1;
	default_hostgroup = -1;
	locked_on_hostgroup = -1;
	locked_on_hostgroup_and_all_variables_set = false;
	next_query_flagIN = -1;
	mirror_hostgroup = -1;
	mirror_flagOUT = -1;
	active_transactions = 0;

	use_ssl = false;

	match_regexes = NULL;
	copy_cmd_matcher = NULL;
	init(); // we moved this out to allow CHANGE_USER

	last_insert_id = 0; // #1093

	last_HG_affected_rows = -1; // #1421 : advanced support for LAST_INSERT_ID()
	proxysql_node_address = NULL;
	use_ldap_auth = false;
	transaction_state_manager = new PgSQL_ExplicitTxnStateMgr(this);
}

void PgSQL_Session::reset() {
#ifdef PROXYSQL40
	if (admin_prepared_registered) {
		embedded::unregister_admin_pgsql_prepared(*this);
		admin_prepared_registered = false;
	}
#endif
	if (session_type == PROXYSQL_SESSION_DUCKDB) {
		embedded::teardown_plugin_pgsql(*this);
		embedded::unregister_pgsql_prepared(*this);
	}
	autocommit = true;
	autocommit_handled = false;
	sending_set_autocommit = false;
	current_hostgroup = -1;
	default_hostgroup = -1;
	locked_on_hostgroup = -1;
	locked_on_hostgroup_and_all_variables_set = false;
	if (mybes) {
		reset_all_backends();
		delete mybes;
		mybes = NULL;
	}
	mybe = NULL;

	if (session_type == PROXYSQL_SESSION_SQLITE && thread) {
		SQLite3_Session* sqlite_sess = (SQLite3_Session*)thread->gen_args;
		if (sqlite_sess && sqlite_sess->sessdb) {
			sqlite3* db = sqlite_sess->sessdb->get_db();
			if ((*proxy_sqlite3_get_autocommit)(db) == 0) {
				sqlite_sess->sessdb->execute((char*)"COMMIT");
			}
		}
	}
	if (client_myds && client_myds->myconn) {
		client_myds->myconn->reset();
	}

	if (transaction_state_manager) {
		transaction_state_manager->reset_state();
	}
	extended_query_phase = EXTQ_PHASE_IDLE;
	extq_backend_used = false;
	extq_flush_segment = false;
	extq_group_open = false;
	extq_group_holds_work = false;
	extq_discard_until_sync = false;
	extq_query_ends_group = false;
	extq_clear();
	// Drop any named portals + in-flight named Bind (Task P1): a session reset is
	// well past the scope of any open portal.
	clear_named_portals();
	detached_portals.clear();
	pending_named_bind.bind_msg.reset();
	pending_named_bind.stmt_info.reset();
	pending_named_bind.portal_name.clear();
	pending_named_bind.active = false;
	closing_portal_name.clear();
	// Clear any poisoned-transaction state — if the session is being reset we're
	// past the scope of the poison.
	tx_poisoned = false;
	poisoned_extq.reset();
#if PROXYSQL_PGSQL_TRANSACTION_POOLING
	reset_relay();
	relay_exiting = false;
#endif
#ifdef PROXYSQLFFTO
	ffto_bypassed = false;
	if (m_ffto) {
		m_ffto->on_close();
	}
	m_ffto.reset();
#endif
}

PgSQL_Session::~PgSQL_Session() {
#ifdef PROXYSQL31
	if (thread) {
		thread->cancel_session_continuation(this);
		thread->leave_waiter(this);
#if PROXYSQL_WORKER_EPOLL
		thread->frontend_epoll.forget(this);
#endif
	}
#endif // PROXYSQL31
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
				//if (use_ldap_auth == false) {
				GloPgAuth->decrease_frontend_user_connections(client_myds->myconn->userinfo->username);
				//}
				//else {
				//	GloMyLdapAuth->decrease_frontend_user_connections(client_myds->myconn->userinfo->fe_username);
				//}
				break;
			}
		}
		delete client_myds;
		client_myds = nullptr;
	}
	// Important: Keep the reset order as-is
	reset();

	if (default_schema) {
		free(default_schema);
	}
	if (user_attributes) {
		free(user_attributes);
		user_attributes = NULL;
	}
	proxy_debug(PROXY_DEBUG_NET, 1, "Thread=%p, Session=%p -- Shutdown Session %p\n", this->thread, this, this);
	delete command_counters;
	if (session_type == PROXYSQL_SESSION_PGSQL && connections_handler == false && mirror == false) {
		__sync_fetch_and_sub(&PgHGM->status.client_connections, 1);
	}
	assert(qpo);
	delete qpo;
	match_regexes = NULL;
	copy_cmd_matcher = NULL;
	if (mirror) {
		__sync_sub_and_fetch(&GloPTH->status_variables.mirror_sessions_current, 1);
		//GloPTH->status_variables.p_gauge_array[p_th_gauge::mirror_concurrency]->Decrement();
	}
	if (proxysql_node_address) {
		delete proxysql_node_address;
		proxysql_node_address = NULL;
	}
	if (transaction_state_manager)
		delete transaction_state_manager;
}

// Called from handler_special_queries when tx_poisoned == true. Classifies the
// incoming simple-query packet and either recovers the session (ROLLBACK /
// COMMIT / ABORT family) or rejects with ERROR 25P02 (anything else, including
// RELEASE SAVEPOINT per Postgres native behavior). Returns true in all cases
// — the caller drops the packet and loops back to wait for the next client
// message.
//
// Response shape:
//   * Recovery (plain ROLLBACK / ABORT / COMMIT / END):
//       CommandComplete('ROLLBACK') + ReadyForQuery('I'), for COMMIT too, with no
//       notice -- matches Postgres native behavior for COMMIT inside an aborted tx.
//   * Rejection (anything else, incl. ROLLBACK TO SAVEPOINT / RELEASE SAVEPOINT):
//       ErrorResponse(25P02) + ReadyForQuery('E'), tx_poisoned stays true.
bool PgSQL_Session::handler_poisoned_simple_query(PtrSize_t* pkt) {
	if (pkt->size <= 5) {
		// malformed / empty — behave like rejection, keep poisoned.
		thread->status_variables.tx_poisoned_rejected_statements_total++;
		PG_pkt pgpkt{};
		pgpkt.set_multi_pkt_mode(true);
		write_tx_poisoned_error(pgpkt);
		pgpkt.write_ReadyForQuery('E');
		pgpkt.set_multi_pkt_mode(false);
		auto buff = pgpkt.detach();
		client_myds->PSarrayOUT->add((void*)buff.first, buff.second);
		client_myds->DSS = STATE_SLEEP;
		// CurrentQuery borrows pkt->ptr; finish logging/parser cleanup first.
		if (mirror == false) RequestEnd(NULL, false);
		l_free(pkt->size, pkt->ptr);
		return true;
	}

	const char kind = classify_poisoned_txn_end((char*)pkt->ptr + 5, pkt->size - 5);

	PG_pkt pgpkt{};
	pgpkt.set_multi_pkt_mode(true);

	if (kind == 0) {
		thread->status_variables.tx_poisoned_rejected_statements_total++;
		write_tx_poisoned_error(pgpkt);
		pgpkt.write_ReadyForQuery('E');
	} else {
		// Recovery. Clear the poison and issue a ROLLBACK-shaped response.
		end_poisoned_transaction();
		write_poisoned_txn_end(pgpkt, kind, this);
		pgpkt.write_ReadyForQuery('I');
	}

	pgpkt.set_multi_pkt_mode(false);
	auto buff = pgpkt.detach();
	client_myds->PSarrayOUT->add((void*)buff.first, buff.second);
	client_myds->DSS = STATE_SLEEP;
	// CurrentQuery borrows pkt->ptr; finish logging/parser cleanup first.
	if (mirror == false) RequestEnd(NULL, false);
	l_free(pkt->size, pkt->ptr);
	return true;
}

bool PgSQL_Session::handler_CommitRollback(PtrSize_t* pkt) {
	if (pkt->size <= 5) { return false; }
	char c = ((char*)pkt->ptr)[5];
	bool ret = false;
	if (c == 'c' || c == 'C' || c == 'e' || c == 'E') {
		if ((pkt->size >= 5 + 6 && strncasecmp("commit", (char*)pkt->ptr + 5, 6) == 0) ||
			(pkt->size >= 5 + 3 && strncasecmp("end", (char*)pkt->ptr + 5, 3) == 0)) {
			__sync_fetch_and_add(&PgHGM->status.commit_cnt, 1);
			ret = true;
		}
	} else if (c == 'r' || c == 'R' || c == 'a' || c == 'A') {
		if ((pkt->size >= 5 + 8 && strncasecmp("rollback", (char*)pkt->ptr + 5, 8) == 0) ||
			(pkt->size >= 5 + 5 && strncasecmp("abort", (char*)pkt->ptr + 5, 5) == 0)) {
			__sync_fetch_and_add(&PgHGM->status.rollback_cnt, 1);
			ret = true;
		}
	}

	if (ret == false) {
		return false;	// quick exit
	}
	// The group's extended messages hold a transaction no Sync concluded. Answered here, the Sync that
	// follows would commit it even for a ROLLBACK: the backend ends it, as PostgreSQL does.
	if (extq_group_holds_work) {
		if (PgSQL_Backend* held = extq_held_backend()) {
			current_hostgroup = held->hostgroup_id;
			return false;
		}
	}
	// in this part of the code (as at release 2.4.3) where we call
	// NumActiveTransactions() with the check_savepoint flag .
	// This to try to handle MySQL bug https://bugs.pgsql.com/bug.php?id=107875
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
	}
	else {
		// There is no active transaction. Only a lone, plain transaction end
		// (COMMIT | END | ROLLBACK | ABORT [WORK | TRANSACTION] [;]) is a no-op that
		// can be answered locally. The prefix match above also catches statements
		// that do real work outside a transaction block, and those must reach
		// PostgreSQL:
		//   - COMMIT PREPARED 'gid' / ROLLBACK PREPARED 'gid' (two-phase commit;
		//     PostgreSQL requires them to run outside a transaction block);
		//   - "COMMIT; INSERT ..." and other multi-statement queries;
		//   - ROLLBACK TO SAVEPOINT and AND [NO] CHAIN, which PostgreSQL rejects
		//     or warns about here, so the client must see its own answer;
		//   - words that only start with a verb, such as "ENDx".
		// Forwarding them goes through the normal query rules and routing.
		if (pgsql_classify_plain_txn_end((const char*)pkt->ptr + 5, pkt->size - 5) == 0) {
			return false;
		}
		// plain transaction end with no active transaction, we will just reply OK
		client_myds->DSS = STATE_QUERY_SENT_NET;
		//uint16_t setStatus = 0;
		//if (autocommit) setStatus |= SERVER_STATUS_AUTOCOMMIT;
		//client_myds->myprot.generate_pkt_OK(true, NULL, NULL, 1, 0, 0, setStatus, 0, NULL);
		client_myds->myprot.generate_ok_packet(true, true, NULL, 0, (const char*)pkt->ptr + 5);
		if (mirror == false) {
			RequestEnd(NULL, false);
		} else {
			client_myds->DSS = STATE_SLEEP;
			status = WAITING_CLIENT_DATA;
		}
		l_free(pkt->size, pkt->ptr);
		if (c == 'c' || c == 'C' || c == 'e' || c == 'E') {
			__sync_fetch_and_add(&PgHGM->status.commit_cnt_filtered, 1);
		} else {
			__sync_fetch_and_add(&PgHGM->status.rollback_cnt_filtered, 1);
		}
		return true;
	}
	return false;
}


void PgSQL_Session::generate_proxysql_internal_session_json(json& j) {
	char buff[32];
	snprintf(buff, sizeof(buff), "%p", static_cast<void*>(this));
	j["address"] = buff;
	j["version"] = PROXYSQL_VERSION;
	if (thread) {
		snprintf(buff, sizeof(buff), "%p", static_cast<void*>(thread));
		j["thread"] = buff;
	}
	const uint64_t age_ms = (thread->curtime - start_time) / 1000;
	j["age_ms"] = age_ms;
	j["status"] = status;
	j["thread_session_id"] = thread_session_id;
	j["current_hostgroup"] = current_hostgroup;
	j["default_hostgroup"] = default_hostgroup;
	j["pooling_mode"] = pgsql_pooling_mode_name(pooling_mode);
	j["locked_on_hostgroup"] = locked_on_hostgroup;
	j["active_transactions"] = active_transactions;
	j["transaction_time_ms"] = thread->curtime - transaction_started_at;
	j["qpo"]["create_new_connection"] = qpo->create_new_conn;
	j["qpo"]["reconnect"] = qpo->reconnect;
	j["qpo"]["sticky_conn"] = qpo->sticky_conn;
	j["qpo"]["cache_timeout"] = qpo->cache_timeout;
	j["qpo"]["cache_ttl"] = qpo->cache_ttl;
	j["qpo"]["delay"] = qpo->delay;
	j["qpo"]["destination_hostgroup"] = qpo->destination_hostgroup;
	j["qpo"]["firewall_whitelist_mode"] = qpo->firewall_whitelist_mode;
	j["qpo"]["multiplex"] = qpo->multiplex;
	j["qpo"]["timeout"] = qpo->timeout;
	j["qpo"]["retries"] = qpo->retries;
	j["qpo"]["max_lag_ms"] = qpo->max_lag_ms;
	j["user_attributes"] = (user_attributes ? user_attributes : "");
	j["transaction_persistent"] = transaction_persistent;

	transaction_state_manager->fill_internal_session(j["transaction_state"]);

	if (client_myds != NULL) { // only if client_myds is defined
		j["client"]["stream"]["pkts_recv"] = client_myds->pkts_recv;
		j["client"]["stream"]["pkts_sent"] = client_myds->pkts_sent;
		j["client"]["stream"]["bytes_recv"] = client_myds->bytes_info.bytes_recv;
		j["client"]["stream"]["bytes_sent"] = client_myds->bytes_info.bytes_sent;
		j["client"]["client_addr"]["address"] = (client_myds->addr.addr ? client_myds->addr.addr : "");
		j["client"]["client_addr"]["port"] = client_myds->addr.port;
		j["client"]["proxy_addr"]["address"] = (client_myds->proxy_addr.addr ? client_myds->proxy_addr.addr : "");
		j["client"]["proxy_addr"]["port"] = client_myds->proxy_addr.port;
#ifdef PROXYSQL31
		if (client_myds->PROXY_info != nullptr) {
			const ProxyProtocolInfo* ppi = client_myds->PROXY_info;
			j["client"]["PROXY_V1"]["source_address"] = ppi->source_address;
			j["client"]["PROXY_V1"]["destination_address"] = ppi->destination_address;
			j["client"]["PROXY_V1"]["proxy_address"] = ppi->proxy_address;
			j["client"]["PROXY_V1"]["source_port"] = ppi->source_port;
			j["client"]["PROXY_V1"]["destination_port"] = ppi->destination_port;
			j["client"]["PROXY_V1"]["proxy_port"] = ppi->proxy_port;
			j["client"]["PROXY_V1"]["header_was_unknown"] = ppi->header_was_unknown;
		}
#endif // PROXYSQL31
		j["client"]["encrypted"] = client_myds->encrypted;
		if (client_myds->encrypted) {
			const SSL_CIPHER* cipher = SSL_get_current_cipher(client_myds->ssl);
			if (cipher) {
				const char* name = SSL_CIPHER_get_name(cipher);
				if (name) {
					j["client"]["ssl_cipher"] = name;
				}
			}
		}
		j["client"]["DSS"] = client_myds->DSS;
		j["client"]["auth_method"] = AUTHENTICATION_METHOD_STR[(int)client_myds->auth_method];
		if (client_myds->myconn != NULL) { // only if myconn is defined
			if (client_myds->myconn->userinfo != NULL) { // only if userinfo is defined
				j["client"]["userinfo"]["username"] = (client_myds->myconn->userinfo->username ? client_myds->myconn->userinfo->username : "");
				j["client"]["userinfo"]["dbname"] = (client_myds->myconn->userinfo->dbname ? client_myds->myconn->userinfo->dbname : "");
#ifdef DEBUG
				j["client"]["userinfo"]["password"] = (client_myds->myconn->userinfo->password ? client_myds->myconn->userinfo->password : "");
#endif
			}
			for (auto idx = 0; idx < PGSQL_NAME_LAST_LOW_WM; idx++) {
				client_myds->myconn->variables[idx].fill_client_internal_session(j["client"], idx);
			}
			
			PgSQL_Connection* client_conn = client_myds->myconn;
			for (std::vector<uint32_t>::const_iterator it_c = client_conn->dynamic_variables_idx.begin(); 
				it_c != client_conn->dynamic_variables_idx.end(); it_c++) {
				client_conn->variables[*it_c].fill_client_internal_session(j["client"], *it_c);
			}
			//j["conn"]["no_backslash_escapes"] = client_myds->myconn->options.no_backslash_escapes;
			//j["conn"]["status"]["compression"] = client_myds->myconn->get_status(STATUS_PGSQL_CONNECTION_COMPRESSION);
			json& stmt_name_to_global_ids = j["client"]["ps"]["stmt_name_to_global_ids"];
			for (const auto& [stmt_name, global_stmt_info] : client_myds->myconn->local_stmts->stmt_name_to_global_info) {
				stmt_name_to_global_ids[stmt_name.c_str()] = global_stmt_info->statement_id;
			}
			//j["conn"]["ps"]["global_id_to_stmt_names"] = client_myds->myconn->local_stmts->global_id_to_stmt_names;

			const PgSQL_Conn_Param& conn_params = client_myds->myconn->conn_params;

			for (const auto& [key, val] : conn_params.connection_parameters) {
				j["client"]["conn"]["connection_options"][key.c_str()] = val.c_str();
			}
		}
	}
	for (unsigned int i = 0; i < mybes->len; i++) {
		PgSQL_Backend* _mybe = NULL;
		_mybe = (PgSQL_Backend*)mybes->index(i);
		j["backends"][i]["hostgroup_id"] = _mybe->hostgroup_id;
		if (_mybe->server_myds) {
			PgSQL_Data_Stream* _myds = _mybe->server_myds;
			snprintf(buff, sizeof(buff), "%p", static_cast<void*>(_myds));
			j["backends"][i]["stream"]["address"] = buff;
			j["backends"][i]["stream"]["questions"] = _myds->statuses.questions;
			j["backends"][i]["stream"]["pgconnpoll_get"] = _myds->statuses.pgconnpoll_get;
			j["backends"][i]["stream"]["pgconnpoll_put"] = _myds->statuses.pgconnpoll_put;
			/* when fast_forward is not used, these metrics are always 0. Explicitly disabled
			j["backend"][i]["stream"]["pkts_recv"] = _myds->pkts_recv;
			j["backend"][i]["stream"]["pkts_sent"] = _myds->pkts_sent;
			*/
			j["backends"][i]["stream"]["bytes_recv"] = _myds->bytes_info.bytes_recv;
			j["backends"][i]["stream"]["bytes_sent"] = _myds->bytes_info.bytes_sent;
			j["backends"][i]["stream"]["DSS"] = _myds->DSS;
			if (_myds->myconn) {
				PgSQL_Connection* _myconn = _myds->myconn;
				for (auto idx = 0; idx < PGSQL_NAME_LAST_LOW_WM; idx++) {
					_myconn->variables[idx].fill_server_internal_session(j["backends"], i, idx);
				}
				for (std::vector<uint32_t>::const_iterator it_c = _myconn->dynamic_variables_idx.begin(); it_c != _myconn->dynamic_variables_idx.end(); it_c++) {
					_myconn->variables[*it_c].fill_server_internal_session(j["backends"], i, *it_c);
				}
				snprintf(buff, sizeof(buff), "%p", static_cast<void*>(_myconn));
				j["backends"][i]["conn"]["address"] = buff;
				j["backends"][i]["conn"]["auto_increment_delay_token"] = _myconn->auto_increment_delay_token;
				j["backends"][i]["conn"]["bytes_recv"] = _myconn->bytes_info.bytes_recv;
				j["backends"][i]["conn"]["bytes_sent"] = _myconn->bytes_info.bytes_sent;
				j["backends"][i]["conn"]["questions"] = _myconn->statuses.questions;
				j["backends"][i]["conn"]["pgconnpoll_get"] = _myconn->statuses.pgconnpoll_get;
				j["backends"][i]["conn"]["pgconnpoll_put"] = _myconn->statuses.pgconnpoll_put;
				j["backends"][i]["conn"]["init_connect"] = (_myconn->options.init_connect ? _myconn->options.init_connect : "");
				j["backends"][i]["conn"]["init_connect_sent"] = _myds->myconn->options.init_connect_sent;
				j["backends"][i]["conn"]["status"]["advisory_lock"] = _myconn->get_status(STATUS_PGSQL_CONNECTION_ADVISORY_LOCK);
				j["backends"][i]["conn"]["status"]["advisory_xact_lock"] = _myconn->get_status(STATUS_PGSQL_CONNECTION_ADVISORY_XACT_LOCK);
				j["backends"][i]["conn"]["status"]["lock_tables"] = _myconn->get_status(STATUS_PGSQL_CONNECTION_LOCK_TABLES);
				j["backends"][i]["conn"]["status"]["has_savepoint"] = _myconn->get_status(STATUS_PGSQL_CONNECTION_HAS_SAVEPOINT);
				j["backends"][i]["conn"]["status"]["temporary_table"] = _myconn->get_status(STATUS_PGSQL_CONNECTION_TEMPORARY_TABLE);
				j["backends"][i]["conn"]["status"]["user_variable"] = _myconn->get_status(STATUS_PGSQL_CONNECTION_USER_VARIABLE);
				j["backends"][i]["conn"]["status"]["no_multiplex"] = _myconn->get_status(STATUS_PGSQL_CONNECTION_NO_MULTIPLEX);
				j["backends"][i]["conn"]["status"]["no_multiplex_HG"] = _myconn->get_status(STATUS_PGSQL_CONNECTION_NO_MULTIPLEX_HG);
				j["backends"][i]["conn"]["status"]["listen"] = _myconn->get_status(STATUS_PGSQL_CONNECTION_LISTEN);
				j["backends"][i]["conn"]["status"]["hold_cursor"] = _myconn->get_status(STATUS_PGSQL_CONNECTION_HOLD_CURSOR);
				j["backends"][i]["conn"]["status"]["has_sequences"] = _myconn->get_status(STATUS_PGSQL_CONNECTION_HAS_SEQUENCES);
				//j["backends"][i]["conn"]["status"]["compression"] = _myconn->get_status(STATUS_PGSQL_CONNECTION_COMPRESSION);
				j["backends"][i]["conn"]["status"]["prepared_statement"] = _myconn->get_status(STATUS_PGSQL_CONNECTION_PREPARED_STATEMENT);
				{
					// MultiplexDisabled : status returned by PgSQL_Connection::MultiplexDisabled();
					// MultiplexDisabled_ext : status returned by PgSQL_Connection::MultiplexDisabled() || PgSQL_Connection::isActiveTransaction()
					bool multiplex_disabled = _myconn->MultiplexDisabled();
					j["backends"][i]["conn"]["MultiplexDisabled"] = multiplex_disabled;
					if (multiplex_disabled == false) {
						if (_myconn->IsActiveTransaction() == true) {
							multiplex_disabled = true;
						}
					}
					j["backends"][i]["conn"]["MultiplexDisabled_ext"] = multiplex_disabled;
				}

				json& backend_stmt_to_global_ids = j["backends"][i]["conn"]["ps"]["backend_stmt_to_global_ids"];
				for (const auto& [backend_stmt, global_stmt_info] : client_myds->myconn->local_stmts->backend_stmt_to_global_info) {
					backend_stmt_to_global_ids[backend_stmt] = global_stmt_info->statement_id;
				}

				j["backends"][i]["conn"]["ps"]["global_stmt_to_backend_ids"] = _myconn->local_stmts->global_stmt_to_backend_ids;
				if (_myconn->is_connected()) {
					snprintf(buff, sizeof(buff), "%p", static_cast<const void*>(_myconn->get_pg_connection()));
					j["backends"][i]["conn"]["pgsql"]["address"] = buff;
					j["backends"][i]["conn"]["pgsql"]["host"] = _myconn->get_pg_host();
					j["backends"][i]["conn"]["pgsql"]["host_addr"] = _myconn->get_pg_hostaddr();
					j["backends"][i]["conn"]["pgsql"]["port"] = _myconn->get_pg_port();
					j["backends"][i]["conn"]["pgsql"]["user"] = _myconn->get_pg_user();
#ifdef DEBUG
					j["backends"][i]["conn"]["pgsql"]["password"] = _myconn->get_pg_password();
#endif
					j["backends"][i]["conn"]["pgsql"]["database"] = _myconn->get_pg_dbname();
					j["backends"][i]["conn"]["pgsql"]["backend_pid"] = _myconn->get_pg_backend_pid();
					j["backends"][i]["conn"]["pgsql"]["using_ssl"] = _myconn->get_pg_ssl_in_use() ? "YES" : "NO";
					j["backends"][i]["conn"]["pgsql"]["error_msg"] = _myconn->get_pg_error_message();
					j["backends"][i]["conn"]["pgsql"]["options"] = _myconn->get_pg_options();
					j["backends"][i]["conn"]["pgsql"]["fd"] = _myconn->get_pg_socket_fd();
					j["backends"][i]["conn"]["pgsql"]["protocol_version"] = _myconn->get_pg_protocol_version();
					j["backends"][i]["conn"]["pgsql"]["server_version"] = _myconn->get_pg_server_version_str(buff, sizeof(buff));
					j["backends"][i]["conn"]["pgsql"]["transaction_status"] = _myconn->get_pg_transaction_status_str();
					j["backends"][i]["conn"]["pgsql"]["connection_status"] = _myconn->get_pg_connection_status_str();
					j["backends"][i]["conn"]["pgsql"]["client_encoding"] = _myconn->get_pg_client_encoding();
					j["backends"][i]["conn"]["pgsql"]["is_nonblocking"] = _myconn->get_pg_is_nonblocking() ? "YES" : "NO";
				}
			}
		}
	}
}

bool PgSQL_Session::handler_special_queries(PtrSize_t* pkt, bool* lock_hostgroup) {

	// Earliest gate: if the session is poisoned (backend died mid-tx and we
	// kept the client session alive), classify-and-respond here, BEFORE query
	// rules, digests, routing, mirror, SQLi detection, etc.
	if (tx_poisoned) {
		return handler_poisoned_simple_query(pkt);
	}

	if (pkt->size > (5 + 18) && strncasecmp((char*)"PROXYSQL INTERNAL ", (char*)pkt->ptr + 5, 18) == 0) {
		return_proxysql_internal(pkt);
		return true;
	}
	if (locked_on_hostgroup == -1) {
		if (handler_CommitRollback(pkt) == true) {
			return true;
		}
	} else {
		if (strncasecmp((char*)"SET ", (char*)pkt->ptr + 5, 4) == 0 ||
			strncasecmp((char*)"RESET ", (char*)pkt->ptr + 5, 6) == 0) {
			// this is a circuit breaker, we will send everything to the backend
			//
			// also note that in the current implementation we stop tracking variables:
			// this becomes a problem if pgsql-set_query_lock_on_hostgroup is
			// disabled while a session is already locked
			return false;
		}
	}
	/*
	//handle 2564
	if (pkt->size == SELECT_VERSION_COMMENT_LEN + 5 && *((char*)(pkt->ptr) + 4) == (char)0x03 && strncmp((char*)SELECT_VERSION_COMMENT, (char*)pkt->ptr + 5, pkt->size - 5) == 0) {
		// FIXME: this doesn't return AUTOCOMMIT or IN_TRANS
		PtrSize_t pkt_2;
		if (deprecate_eof_active) {
			pkt_2.size = PROXYSQL_VERSION_COMMENT_WITH_OK_LEN;
			pkt_2.ptr = l_alloc(pkt_2.size);
			memcpy(pkt_2.ptr, PROXYSQL_VERSION_COMMENT_WITH_OK, pkt_2.size);
		}
		else {
			pkt_2.size = PROXYSQL_VERSION_COMMENT_LEN;
			pkt_2.ptr = l_alloc(pkt_2.size);
			memcpy(pkt_2.ptr, PROXYSQL_VERSION_COMMENT, pkt_2.size);
		}
		status = WAITING_CLIENT_DATA;
		client_myds->DSS = STATE_SLEEP;
		client_myds->PSarrayOUT->add(pkt_2.ptr, pkt_2.size);
		if (mirror == false) {
			RequestEnd(NULL);
		}
		l_free(pkt->size, pkt->ptr);
		return true;
	}
	if (pkt->size == strlen((char*)"select USER()") + 5 && strncmp((char*)"select USER()", (char*)pkt->ptr + 5, pkt->size - 5) == 0) {
		// FIXME: this doesn't return AUTOCOMMIT or IN_TRANS
		char* query1 = (char*)"SELECT \"%s\" AS 'USER()'";
		char* query2 = (char*)malloc(strlen(query1) + strlen(client_myds->myconn->userinfo->username) + 10);
		sprintf(query2, query1, client_myds->myconn->userinfo->username);
		char* error;
		int cols;
		int affected_rows;
		SQLite3_result* resultset;
		GloAdmin->admindb->execute_statement(query2, &error, &cols, &affected_rows, &resultset);
		SQLite3_to_MySQL(resultset, error, affected_rows, &client_myds->myprot, false, deprecate_eof_active);
		delete resultset;
		free(query2);
		if (mirror == false) {
			RequestEnd(NULL);
		}
		l_free(pkt->size, pkt->ptr);
		return true;
	}
	// MySQL client check command for dollars quote support, starting at version '8.1.0'. See #4300.
	if ((pkt->size == strlen("SELECT $$") + 5) && strncasecmp("SELECT $$", (char*)pkt->ptr + 5, pkt->size - 5) == 0) {
		pair<int, const char*> err_info{ get_dollar_quote_error(pgsql_thread___server_version) };

		client_myds->DSS = STATE_QUERY_SENT_NET;
		client_myds->myprot.generate_pkt_ERR(true, NULL, NULL, 1, err_info.first, (char*)"HY000", err_info.second, true);
		client_myds->DSS = STATE_SLEEP;
		status = WAITING_CLIENT_DATA;

		if (mirror == false) {
			RequestEnd(NULL);
		}
		l_free(pkt->size, pkt->ptr);

		return true;
	}

	// 'LOAD DATA LOCAL INFILE' is unsupported. We report an specific error to inform clients about this fact. For more context see #833.
	if ((pkt->size >= 22 + 5) && (strncasecmp((char*)"LOAD DATA LOCAL INFILE", (char*)pkt->ptr + 5, 22) == 0)) {
		if (pgsql_thread___enable_load_data_local_infile == false) {
			client_myds->DSS = STATE_QUERY_SENT_NET;
			client_myds->myprot.generate_error_packet(true, true, "Unsupported 'LOAD DATA LOCAL INFILE' command", 
				PGSQL_ERROR_CODES::ERRCODE_FEATURE_NOT_SUPPORTED, false, true, NULL, txn_state_for_local_error());
			if (mirror == false) {
				RequestEnd(NULL, true);
			}
			else {
				client_myds->DSS = STATE_SLEEP;
				status = WAITING_CLIENT_DATA;
			}
			l_free(pkt->size, pkt->ptr);
			return true;
		}
		else {
			if (pgsql_thread___verbose_query_error) {
				proxy_warning(
					"Command '%.*s' refers to file in ProxySQL instance, NOT on client side!\n",
					static_cast<int>(pkt->size - sizeof(mysql_hdr) - 1),
					static_cast<char*>(pkt->ptr) + 5
				);
			}
			else {
				proxy_warning(
					"Command 'LOAD DATA LOCAL INFILE' refers to file in ProxySQL instance, NOT on client side!\n"
				);
			}
		}
	}*/

	return false;
}

int PgSQL_Session::handler_again___status_PINGING_SERVER() {
	assert(mybe->server_myds->myconn);
	PgSQL_Data_Stream* myds = mybe->server_myds;
	PgSQL_Connection* myconn = myds->myconn;
	int rc = myconn->async_ping(myds->revents);
	if (rc == 0) {
		myconn->async_state_machine = ASYNC_IDLE;
		myconn->compute_unknown_transaction_status();
		//if (pgsql_thread___multiplexing && (myconn->reusable==true) && myds->myconn->IsActiveTransaction()==false && myds->myconn->MultiplexDisabled()==false) {
		// due to issue #2096 we disable the global check on pgsql_thread___multiplexing
		if ((myconn->reusable == true) && myds->myconn->IsActiveTransaction() == false && myds->myconn->MultiplexDisabled() == false &&
			myds->myconn->is_pipeline_active() == false) {
			myds->return_MySQL_Connection_To_Pool();
		} else {
			myds->destroy_MySQL_Connection_From_Pool(true);
		}
		if (mybe->server_myds) {
			delete mybe->server_myds;
			mybe->server_myds = NULL;
		}
		set_status(session_status___NONE);
		return -1;
	}
	else {
		if (rc == -1 || rc == -2) {
			if (rc == -2) {
				unsigned long long us = pgsql_thread___ping_timeout_server * 1000;
				us += thread->curtime;
				us -= myds->wait_until;
				proxy_error("Ping timeout during ping on %s:%d after %lluus (timeout %dms)\n", myconn->parent->address, myconn->parent->port, us, pgsql_thread___ping_timeout_server);
				PgHGM->p_update_pgsql_error_counter(p_pgsql_error_type::proxysql, myconn->parent->myhgc->hid, myconn->parent->address, myconn->parent->port, ER_PROXYSQL_PING_TIMEOUT);
			}
			else { // rc==-1
				detected_broken_connection(__FILE__, __LINE__, __func__, "during ping", myconn,  true);
				PgHGM->p_update_pgsql_error_counter(p_pgsql_error_type::pgsql, myconn->parent->myhgc->hid, myconn->parent->address, myconn->parent->port, myconn->get_counter_error_code_str());
			}
			myds->destroy_MySQL_Connection_From_Pool(false);
			myds->fd = 0;
			if (mybe->server_myds) {
				delete mybe->server_myds;
				mybe->server_myds = NULL;
			}
			return -1;
		}
		else {
			// rc==1 , nothing to do for now
			if (myds->mypolls == NULL) {
				thread->mypolls.add(POLLIN | POLLOUT, myds->fd, myds, thread->curtime);
			}
		}
	}
	return 0;
}

int PgSQL_Session::handler_again___status_RESETTING_CONNECTION() {
	assert(mybe->server_myds->myconn);
	PgSQL_Data_Stream* myds = mybe->server_myds;
	PgSQL_Connection* myconn = myds->myconn;
	if (myds->mypolls == NULL) {
		thread->mypolls.add(POLLIN | POLLOUT, myds->fd, myds, thread->curtime);
	}
	myds->DSS = STATE_MARIADB_QUERY;
	
	int rc = myconn->async_reset_session(myds->revents);
	if (rc == 0) {
		__sync_fetch_and_add(&PgHGM->status.backend_reset_connection, 1);
		myds->myconn->reset();
		PgHGM->increase_reset_counter();
		myds->DSS = STATE_MARIADB_GENERIC;
		myconn->async_state_machine = ASYNC_IDLE;
		myds->return_MySQL_Connection_To_Pool();
		if (mybe->server_myds) {
			delete mybe->server_myds;
			mybe->server_myds = NULL;
		}
		set_status(session_status___NONE);
		return -1;
	} else {
		if (rc == -1 || rc == -2) {
			if (rc == -2) {
				proxy_error("Resetting Connection timeout during Reset Session on %s , %d\n", myconn->parent->address, myconn->parent->port);
				PgHGM->p_update_pgsql_error_counter(p_pgsql_error_type::pgsql, myconn->parent->myhgc->hid, myconn->parent->address, myconn->parent->port, ER_PROXYSQL_CHANGE_USER_TIMEOUT);
			} else { // rc==-1
				const bool error_present = myconn->is_error_present();
				PgHGM->p_update_pgsql_error_counter(
					p_pgsql_error_type::pgsql,
					myconn->parent->myhgc->hid,
					myconn->parent->address,
					myconn->parent->port,
					error_present ? std::string(myconn->get_counter_error_code_str()) : std::to_string(ER_PROXYSQL_OFFLINE_SRV)
				);
				if (error_present) {
					proxy_error("Detected an error during Reset Session on (%d,%s,%d) , FD (Conn:%d , MyDS:%d) : %s\n", myconn->parent->myhgc->hid, myconn->parent->address, myconn->parent->port, myds->fd, myds->myconn->fd, myconn->get_error_code_with_message().c_str());
				} else {
					proxy_error(
						"Detected an error during Reset Session on (%d,%s,%d) , FD (Conn:%d , MyDS:%d) : %d, %s\n",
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
			myds->fd = 0;
			RequestEnd(myds, true); //fix bug #682
			return -1;
		} else {
			// rc==1 , nothing to do for now
			if (myds->mypolls == NULL) {
				thread->mypolls.add(POLLIN | POLLOUT, myds->fd, myds, thread->curtime);
			}
		}
	}
	return 0;
}

int PgSQL_Session::handler_again___status_RESYNCHRONIZING_CONNECTION() {
	assert(mybe->server_myds->myconn);
	PgSQL_Data_Stream* myds = mybe->server_myds;
	PgSQL_Connection* myconn = myds->myconn;
	if (myds->mypolls == NULL) {
		thread->mypolls.add(POLLIN | POLLOUT, myds->fd, myds, thread->curtime);
	}
	myds->DSS = STATE_MARIADB_QUERY;
	int rc = myconn->async_perform_resync(myds->revents);
	if (rc == 0) {
		const bool relay = myconn->resync_relay;
		myconn->resync_relay = false;
		myconn->async_state_machine = ASYNC_IDLE;
		myds->DSS = STATE_MARIADB_GENERIC;
		if (relay) {
			// The client's own Sync: its ReadyForQuery, or first the error of a commit that failed,
			// is the client's reply. A failed commit is a query error, and the connection stays.
			const bool failed = myconn->is_error_present();
			PgSQL_Result_to_PgSQL_wire(myconn, myds);
			if (failed) {
				PgHGM->p_update_pgsql_error_counter(p_pgsql_error_type::pgsql, myconn->parent->myhgc->hid,
					myconn->parent->address, myconn->parent->port, myconn->get_counter_error_code_str());
				handler_minus1_LogErrorDuringQuery(myconn);
				RequestEnd(myds, true);
				handler_minus1_HandleBackendConnection(myds);
				extq_group_end();
				return 0;
			}
			sync_txn_tracker_with_backend(myconn, false);
			report_settings_at_ready(myconn);
			// The client's Sync is answered: its group is over.
			extq_group_end();
		}
		RequestEnd(myds, false); // we close the session gracefully
		finishQuery(myds, myds->myconn, false);
		if (extq_flush_segment) {
			// The Sync ended a segment the client ended with Flush that only parsed or described.
			extq_segment_done();
		}
		return 0;
	} else {
		if (rc == -1) {
			const char* code = PgSQL_Error_Helper::get_error_code(PGSQL_ERROR_CODES::ERRCODE_RAISE_EXCEPTION);
			const char* msg = "Failed to synchronize connection";

			if (myconn->is_error_present() == true) {
				code = myconn->get_error_code_str();
				msg = myconn->get_error_message().c_str();
			}
			proxy_error("Detected an error during Resynchronization on (%d,%s,%d) , FD (Conn:%d , MyDS:%d) : %s , %s\n", 
				myconn->parent->myhgc->hid, myconn->parent->address, myconn->parent->port, myds->fd, myds->myconn->fd, code, msg);

			PgHGM->p_update_pgsql_error_counter(p_pgsql_error_type::pgsql, myconn->parent->myhgc->hid, myconn->parent->address, myconn->parent->port, myconn->get_counter_error_code_str());

			myds->destroy_MySQL_Connection_From_Pool(false);
			myds->fd = 0;
			RequestEnd(myds, true);
			return -1;
		} 
			
		// rc==1 , nothing to do for now
		if (myds->mypolls == NULL) {
			thread->mypolls.add(POLLIN | POLLOUT, myds->fd, myds, thread->curtime);
		}
	}
	return 0;
}

void PgSQL_Session::handler_again___new_thread_to_cancel_query() {
	PgSQL_Data_Stream* myds = mybe->server_myds;
	if (myds->myconn) {
		if (myds->killed_at == 0) {
			myds->wait_until = 0;
			myds->cancel_query = false; // reset the flag
			myds->killed_at = thread->curtime;

			const PgSQL_Connection_userinfo* ui = client_myds->myconn->userinfo;
			std::unique_ptr<PgSQL_Backend_Kill_Args> backend_kill_args = std::make_unique<PgSQL_Backend_Kill_Args>(
				(PGconn*)myds->myconn->get_pg_connection(), ui, myds->myconn->parent->address,
				myds->myconn->parent->port, myds->myconn->parent->myhgc->hid, myds->myconn->parent->use_ssl,
				PgSQL_Backend_Kill_Args::TYPE::CANCEL_QUERY, thread,
				myds->myconn->native_mode ? myds->myconn->get_pg_socket_fd() : -1
			);
			// Native connections have no libpq handle; the constructor's
			// PQgetCancel/PQbackendPID(NULL) yield nothing usable. Supply the
			// pid/secret captured from the backend's BackendKeyData so the kill
			// thread can send a raw CancelRequest instead of calling PQcancel.
			if (myds->myconn->native_mode) {
				backend_kill_args->native_mode = true;
				backend_kill_args->backend_pid = myds->myconn->native_backend_pid;
				backend_kill_args->native_secret_key = myds->myconn->native_backend_secret;
			}

			pthread_attr_t attr;
			pthread_attr_init(&attr);
			pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
			pthread_attr_setstacksize(&attr, 256 * 1024);
			pthread_t pt;
			if (pthread_create(&pt, &attr, &PgSQL_backend_kill_thread, backend_kill_args.release()) != 0) {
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

bool PgSQL_Session::handler_again___verify_init_connect() {
	// v3.0 has no SETTING_INIT_CONNECT handler, and sending init_connect would stall the session,
	// so v3.0 ignores it. It warns when a non-empty value is loaded to runtime instead.
#ifdef PROXYSQL31
	if (mybe->server_myds->myconn->options.init_connect_sent == false) {
		// we needs to set it to true
		mybe->server_myds->myconn->options.init_connect_sent = true;
		const char* tmp_init_connect = pgsql_thread___init_connect;
		// This thread's copy: a concurrent reload replaces the hostgroup's own.
		const HostgroupStrings* hg_strings =
			thread->hostgroup_strings_for(mybe->server_myds->myconn->parent->myhgc->hid);
		if (hg_strings != nullptr && !hg_strings->init_connect.empty()) {
			// pgsql_hostgroup_attributes takes priority
			tmp_init_connect = hg_strings->init_connect.c_str();
		}
		// Tracked parameters (search_path, TimeZone, ...) set here are not recorded in this
		// connection's variable state, so the client's value may or may not be re-applied.
		if (tmp_init_connect) {
			// we send init connect queries only if set
			mybe->server_myds->myconn->options.init_connect = strdup(tmp_init_connect);
			// Sets the previous status of the PgSQL session according to the current status.
			set_previous_status_mode3();
			NEXT_IMMEDIATE_NEW(SETTING_INIT_CONNECT);
		}
	}
#endif // PROXYSQL31
	return false;
}

bool PgSQL_Session::handler_again___verify_backend_user_db() {
	PgSQL_Data_Stream* myds = mybe->server_myds;
	proxy_debug(PROXY_DEBUG_MYSQL_CONNECTION, 5, "Session %p , client: %s , backend: %s\n", this, client_myds->myconn->userinfo->username, mybe->server_myds->myconn->userinfo->username);
	proxy_debug(PROXY_DEBUG_MYSQL_CONNECTION, 5, "Session %p , client: %s , backend: %s\n", this, client_myds->myconn->userinfo->dbname, mybe->server_myds->myconn->userinfo->dbname);
	if (client_myds->myconn->userinfo->hash != mybe->server_myds->myconn->userinfo->hash) {
		assert(strcmp(client_myds->myconn->userinfo->username, myds->myconn->userinfo->username) == 0);
		assert(strcmp(client_myds->myconn->userinfo->dbname, myds->myconn->userinfo->dbname) == 0);
	}
	// if we reach here, the username is the same
	if (myds->myconn->requires_RESETTING_CONNECTION(client_myds->myconn)) {
		// The batch that only carries a Sync to a held connection sends no statement: an unset or a reset there
		// would run inside the group's transaction. The next statement does it, as it does the critical sync.
		if (status == PROCESSING_EXTQ_BATCH && extq_entries.empty()) return false;
		// A non-critical setting the backend has and the client does not is unset with
		// 'SET x TO DEFAULT' (update_server_variable()). That is exact: non-critical settings are
		// never startup options, so DEFAULT is the value the client should have. Resetting the
		// connection instead would roll back the client's open transaction.
		// Walks the backend's non-critical settings only. A copy: server_reset_value() rebuilds
		// dynamic_variables_idx in place, which would invalidate an iterator over it.
		const std::vector<uint32_t> backend_dynamic = myds->myconn->dynamic_variables_idx;
		for (const uint32_t u : backend_dynamic) {
			const int idx = (int)u;
			if (myds->myconn->var_hash[idx] == 0 || client_myds->myconn->var_hash[idx] != 0) continue;
			if (myds->myconn->var_absent[idx]) {
				// The backend has no such setting (its SET failed with 42704): nothing to unset.
				pgsql_variables.server_reset_value(this, idx, true);
				continue;
			}
			if (extq_held_unsynced()) {
				// No SET can go to a backend holding unsynced extended-query work: it would run inside the
				// client's frame. Refused, as the variable sync refuses a difference inside a frame (D2).
				// This ends the request: handler_again then finds WAITING_CLIENT_DATA.
				extq_refuse_query_variable_sync(myds);
				return true;
			}
			changing_variable_idx = (enum pgsql_variable_name)idx;
			previous_status.push(status);
			NEXT_IMMEDIATE_NEW(pgsql_tracked_variables[idx].status);
		}
		if (myds->myconn->requires_RESETTING_CONNECTION(client_myds->myconn) == false) {
			return false;
		}
		// if we reach here, even if the username is the same,
		// the backend connection has some session variable set
		// that the client never asked for, and the loop above cannot unset it
		// (a critical one): we will reset the connection
		// 
		// Sets the previous status of the PgSQL session according to the current status.
		set_previous_status_mode3();
		mybe->server_myds->wait_until = thread->curtime + pgsql_thread___connect_timeout_server * 1000;   // max_timeout
		NEXT_IMMEDIATE_NEW(RESETTING_CONNECTION_V2);
	}
	return false;
}

#ifdef PROXYSQL31
bool PgSQL_Session::handler_again___status_SETTING_INIT_CONNECT(int* _rc) {
	bool ret = false;
	assert(mybe->server_myds->myconn);
	PgSQL_Data_Stream* myds = mybe->server_myds;
	PgSQL_Connection* myconn = myds->myconn;
	myds->DSS = STATE_MARIADB_QUERY;
	enum session_status st = status;
	if (myds->mypolls == NULL) {
		thread->mypolls.add(POLLIN | POLLOUT, mybe->server_myds->fd, mybe->server_myds, thread->curtime);
	}
	int rc = myconn->async_send_simple_command(myds->revents, myconn->options.init_connect, strlen(myconn->options.init_connect));
	if (rc == 0) {
		myds->revents |= POLLOUT;	// we also set again POLLOUT to send a query immediately!
		//myds->free_mysql_real_query();
		myds->DSS = STATE_MARIADB_GENERIC;
		st = previous_status.top();
		previous_status.pop();
		NEXT_IMMEDIATE_NEW(st);
	}
	else {
		if (rc == -1 || rc == -2) {
			// the command failed
			const bool error_present = myconn->is_error_present();
			PgHGM->p_update_pgsql_error_counter(
				p_pgsql_error_type::pgsql,
				myconn->parent->myhgc->hid,
				myconn->parent->address,
				myconn->parent->port,
				myconn->get_simple_command_error_code_str(rc)
			);
			// A backend can send class 08 or P0001 itself. Only transport failures without
			// a backend ErrorResponse are retryable, regardless of their SQLSTATE.
			const bool backend_error = myconn->has_backend_error();
			// rc == -2 is PMC-10003: init_connect returned rows. Retrying only repeats the
			// same reply, so the session is terminated.
			if (rc == -2 || error_present == false ||
				(myconn->is_connection_in_reusable_state() == false && backend_error == false)) {
				bool retry_conn = false;
				// client error, serious
				detected_broken_connection(__FILE__, __LINE__, __func__, "while setting INIT CONNECT", myconn);
				if (rc != -2) {
					// init_connect runs before any client statement on this connection, so only a
					// known transaction blocks the retry. IsActiveTransaction() also counts the
					// unknown state a broken libpq connection always reports, and would never retry.
					if ((myds->myconn->reusable == true) && myds->myconn->IsKnownActiveTransaction() == false && myds->myconn->MultiplexDisabled() == false &&
						myds->myconn->is_pipeline_active() == false) {
						retry_conn = true;
					}
				}
				myds->destroy_MySQL_Connection_From_Pool(false);
				myds->fd = 0;
				if (retry_conn) {
					myds->DSS = STATE_NOT_INITIALIZED;
					NEXT_IMMEDIATE_NEW(CONNECTING_SERVER);
				}
				*_rc = -1;	// an error happened, we should destroy the Session
				return ret;
			}
			else {
				// The backend rejected init_connect (the connection may be gone too, e.g. after a FATAL):
				// a new connection would fail the same way, so report the error instead.
				proxy_warning("Error while setting INIT CONNECT on %s:%d hg %d: %s\n", myconn->parent->address, myconn->parent->port, current_hostgroup, myconn->get_error_code_with_message().c_str());
				// we won't go back to PROCESSING_QUERY
				previous_status.pop();
				const std::string errmsg = myconn->get_error_message();
				const std::string errcode = myconn->get_error_code_str();
				// Drop the connection first: no client statement ran on it, so a transaction it holds
				// (an init_connect such as "BEGIN; ...") is ProxySQL's. Left in place, the client's
				// transaction state below would count it and poison a client that never opened one.
				// Initialization already failed: close directly. Graceful destruction would
				// treat ASYNC_QUERY_END as in-flight work and open a termination connection.
				myds->destroy_MySQL_Connection_From_Pool(false);
				myds->fd = 0;
				client_myds->myprot.generate_error_packet(true, true, errmsg.c_str(), errcode.c_str(), false,
					false, NULL, txn_state_for_local_error(true));
				// The rest of an extended-query unit goes too: left queued, it would run ahead of
				// the client's next unit and fail it (as give_up_waiting() does).
				reset_extended_query_frame();
				RequestEnd(myds, true);
				ret = true;
			}
		}
		else if (rc == 2) {
			// One statement of a multi-statement init_connect is done (libpq only: native
			// collects every result through ReadyForQuery). Discard its result, as
			// async_send_simple_command() does at the end; the next one needs a fresh one.
			if (myconn->query_result) {
				if (myconn->query_result_reuse) {
					delete myconn->query_result_reuse;
				}
				myconn->query_result->clear();
				myconn->query_result_reuse = myconn->query_result;
				myconn->query_result = NULL;
			}
			NEXT_IMMEDIATE_NEW(SETTING_INIT_CONNECT);
		}
		else {
			// rc==1 or rc==3 , nothing to do for now
		}
	}
	return ret;
}
#endif // PROXYSQL31

bool PgSQL_Session::handler_again___status_SETTING_GENERIC_VARIABLE(int* _rc, const char* var_name, const char* var_value, 
	bool no_quote, bool set_transaction) {
	bool ret = false;
	assert(mybe->server_myds->myconn);
	PgSQL_Data_Stream* myds = mybe->server_myds;
	PgSQL_Connection* myconn = myds->myconn;
	myds->DSS = STATE_MARIADB_QUERY;
	enum session_status st = status;
	if (myds->mypolls == NULL) {
		thread->mypolls.add(POLLIN | POLLOUT, mybe->server_myds->fd, mybe->server_myds, thread->curtime);
	}
	char* query = NULL;
	unsigned long query_length = 0;
	if (myconn->async_state_machine == ASYNC_IDLE) {
		char* q = NULL;
		if (set_transaction == false) {
			if (no_quote) {
				q = (char*)"SET %s TO %s";
				// An empty list (search_path from '-c search_path=') would send a SET with no value,
				// a syntax error that fails the client's query. '' is PostgreSQL's empty list.
				if (var_value[strspn(var_value, " \t\r\n")] == '\0') {
					q = (char*)"SET %s TO ''"; // the unused value argument is ignored by sprintf
				}
			}
			else {
				q = (char*)"SET %s TO '%s'"; // default
				if (var_value[0] && var_value[0] == '@') {
					q = (char*)"SET %s TO %s";
				}
				if (strncasecmp(var_value, (char*)"CONCAT", 6) == 0)
					q = (char*)"SET %s TO %s";
				if (strncasecmp(var_value, (char*)"IFNULL", 6) == 0)
					q = (char*)"SET %s TO %s";
				if (strncasecmp(var_value, (char*)"REPLACE", 7) == 0)
					q = (char*)"SET %s TO %s";
				if (var_value[0] && var_value[0] == '(') { // the value is a subquery
					q = (char*)"SET %s TO %s";
				}
			}
		}
		else {
			// NOTE: for now, only SET SESSION is supported
			// the calling function is already passing "SESSION TRANSACTION"
			q = (char*)"SET %s %s";
		}
		query = (char*)malloc(strlen(q) + strlen(var_name) + strlen(var_value));
		sprintf(query, q, var_name, var_value);
		query_length = strlen(query);
	}
	int rc = myconn->async_send_simple_command(myds->revents, query, query_length);
	if (query) {
		free(query);
		query = NULL;
	}
	if (rc == 0) {
		if (strcasecmp(var_name, "client_encoding") == 0) {
			__sync_fetch_and_add(&PgHGM->status.backend_set_client_encoding, 1);
		}
		myds->revents |= POLLOUT;	// we also set again POLLOUT to send a query immediately!
		myds->DSS = STATE_MARIADB_GENERIC;
		st = previous_status.top();
		previous_status.pop();

		/*if (strcasecmp("transaction isolation level", var_name) == 0) {
			pgsql_variables.server_reset_value(this, SQL_NEXT_ISOLATION_LEVEL);
			pgsql_variables.client_reset_value(this, SQL_NEXT_ISOLATION_LEVEL);
		} else if (strcasecmp("transaction read", var_name) == 0) {
			pgsql_variables.server_reset_value(this, SQL_NEXT_TRANSACTION_READ);
			pgsql_variables.client_reset_value(this, SQL_NEXT_TRANSACTION_READ);
		}*/

		NEXT_IMMEDIATE_NEW(st);
	} else {
		if (rc == -1 || rc == -2) {
			// the command failed
			bool error_present = myconn->is_error_present();
			PgHGM->p_update_pgsql_error_counter(
				p_pgsql_error_type::pgsql,
				myconn->parent->myhgc->hid,
				myconn->parent->address,
				myconn->parent->port,
				myconn->get_simple_command_error_code_str(rc)
			);
			if (error_present == false || (error_present == true && myconn->is_connection_in_reusable_state() == false)) {
				bool retry_conn = false;
				// client error, serious
				detected_broken_connection(__FILE__, __LINE__, __func__, "while setting ", myconn);
				// rc == -2: the backend answered a simple command with a RESULTSET.
				// Nothing is wrong with the connection, so retrying only repeats
				// the same reply. Worse, async_send_simple_command() returns
				// -2 WITHOUT clearing query_result, so a caller that neither fails
				// nor retries re-enters, re-detects the same resultset and re-logs:
				// one client query produced 785k log lines before this was handled.
				// Terminate the session instead, exactly as
				// handler_again___status_SETTING_INIT_CONNECT() already does.
				if (rc != -2) {
					if ((myds->myconn->reusable == true) && myds->myconn->IsActiveTransaction() == false && myds->myconn->MultiplexDisabled() == false &&
						myds->myconn->is_pipeline_active() == false) {
						retry_conn = true;
					}
				}
				myds->destroy_MySQL_Connection_From_Pool(false);
				myds->fd = 0;
				if (retry_conn) {
					myds->DSS = STATE_NOT_INITIALIZED;
					NEXT_IMMEDIATE_NEW(CONNECTING_SERVER);
				}
				*_rc = -1;
				return false;
			} else {
				proxy_warning("Error while setting %s to \"%s\" on %s:%d hg %d: %s\n", var_name, var_value, myconn->parent->address, myconn->parent->port, current_hostgroup, myconn->get_error_code_with_message().c_str());

				if (myconn->get_error_code() == PGSQL_ERROR_CODES::ERRCODE_UNDEFINED_OBJECT) {
					
					int idx = PGSQL_NAME_LAST_HIGH_WM;
					for (int i = PGSQL_NAME_LAST_LOW_WM + 1; i < PGSQL_NAME_LAST_HIGH_WM; i++) {
						if (variable_name_exists(pgsql_tracked_variables[i], var_name) == true) {
							idx = i;
							break;
						}
					}
					if (idx != PGSQL_NAME_LAST_HIGH_WM) {
						myconn->var_absent[idx] = true;

						myds->myconn->async_free_result();
						myconn->compute_unknown_transaction_status();

						myds->revents |= POLLOUT;	// we also set again POLLOUT to send a query immediately!
						myds->DSS = STATE_MARIADB_GENERIC;
						st = previous_status.top();
						previous_status.pop();
						NEXT_IMMEDIATE_NEW(st);
					}
				}

				// we won't go back to PROCESSING_QUERY
				st = previous_status.top();
				previous_status.pop();
				// The connection is dropped below, and any transaction with it.
				client_myds->myprot.generate_error_packet(true, true, myconn->get_error_message().c_str(), myconn->get_error_code(), false,
					false, NULL, txn_state_for_local_error(true));
				myds->destroy_MySQL_Connection_From_Pool(true);
				myds->fd = 0;
				RequestEnd(myds, true); //fix bug #682
				ret = true;
			}
		} else {
			// rc==1 , nothing to do for now
		}
	}
	return ret;
}

bool PgSQL_Session::handler_again___status_CONNECTING_SERVER(int* _rc) {
	//fprintf(stderr,"CONNECTING_SERVER\n");
	unsigned long long curtime = monotonic_time();
	thread->atomic_curtime = curtime;
	if (mirror) {
		mybe->server_myds->connect_retries_on_failure = 0; // no try for mirror
		mybe->server_myds->wait_until = thread->curtime + pgsql_thread___connect_timeout_server * 1000;
		pause_until = 0;
	}
	// The error that ends the wait. In a part ended with Flush generate_error_packet() leaves out the
	// ReadyForQuery: the client's Sync gets it.
	auto send_wait_error = [this](const char* msg, PGSQL_ERROR_CODES code, char txn_state) {
#if PROXYSQL_PGSQL_TRANSACTION_POOLING
		if (relay_checkout_is_extended()) {
			// The rest of the batch may not have arrived yet. Skip to its Sync, which gets the ReadyForQuery.
			client_myds->myprot.generate_error_packet(true, false, msg, code, false, true, NULL, txn_state);
			extq_enter_discard(txn_state);
			return;
		}
#endif
		client_myds->myprot.generate_error_packet(true, true, msg, code, false, true, NULL, txn_state);
	};
	// Connect errors that end the wait go to stats_pgsql_errors, as MySQL records 9001/9002.
	// Without it, timeouts and backend login failures never show there. A server's own error names
	// that server; ProxySQL's own messages name none ('', 0), as MySQL does.
	auto record_wait_error = [this](const char* sqlstate, const char* msg, const char* host = "", int port = 0) {
		PgHGM->add_pgsql_errors(current_hostgroup, host, port, client_myds->myconn->userinfo->username,
			(client_myds->addr.addr ? client_myds->addr.addr : "unknown"), client_myds->myconn->userinfo->dbname,
			sqlstate, msg);
	};
	// Gives up the wait with an error for the client. The rest of an extended-query unit goes too:
	// left queued, it would run ahead of the client's next unit and fail it.
	auto give_up_waiting = [this, &send_wait_error](const char* msg, PGSQL_ERROR_CODES code) {
		send_wait_error(msg, code, txn_state_for_local_error());
		reset_extended_query_frame();
		RequestEnd(mybe->server_myds, true);
#if PROXYSQL_PGSQL_TRANSACTION_POOLING
		if (session_fast_forward == SESSION_FORWARD_TYPE_TRANSACTION_RELAY) abandon_relay_checkout();
#endif
		while (previous_status.size()) {
			previous_status.pop();
		}
		if (mybe->server_myds->myconn) {
			// NOTE-3404: Created connection never reached 'connect_cont' phase, due to that internal
			// structures of 'pgsql->net' are not fully initialized.  This induces a leak of the 'fd'
			// associated with the socket opened by the library. To prevent this, we need to call
			// `mysql_real_connect_cont` through `connect_cont`. This way we ensure a proper cleanup of
			// all the resources when 'mysql_close' is later called. For more context see issue #3404.
			mybe->server_myds->myconn->connect_cont(PG_EVENT_NONE);
			mybe->server_myds->destroy_MySQL_Connection_From_Pool(false);
		}
		mybe->server_myds->max_connect_time = 0;
	};
	if (session_type == PROXYSQL_SESSION_PGSQL && client_myds &&
		!pooling_mode_matches_hostgroup(mybe->hostgroup_id)) {
		give_up_waiting("Hostgroup pooling mode differs from the session pooling mode",
			PGSQL_ERROR_CODES::ERRCODE_FEATURE_NOT_SUPPORTED);
		NEXT_IMMEDIATE_NEW(WAITING_CLIENT_DATA);
	}
	// A cancel for a statement still waiting here ends the wait: nothing has reached the backend, so
	// the statement never runs. Left for later, it only stopped a statement slow enough to still be
	// running, and a native batch built after the wait dropped it.
	bool permanent_ff = session_fast_forward != SESSION_FORWARD_TYPE_NONE; // not a relay between two pool checkouts
#if PROXYSQL_PGSQL_TRANSACTION_POOLING
	if (session_fast_forward == SESSION_FORWARD_TYPE_TRANSACTION_RELAY) permanent_ff = false;
#endif
	if (mybe->server_myds->cancel_query && permanent_ff == false && mirror == false) {
		proxy_info("Query cancelled while waiting for a backend connection [Session ID=%u]\n", thread_session_id);
		mybe->server_myds->cancel_query = false;
		give_up_waiting("canceling statement due to user request", PGSQL_ERROR_CODES::ERRCODE_QUERY_CANCELED);
		NEXT_IMMEDIATE_NEW(WAITING_CLIENT_DATA);
	}
	if (mybe->server_myds->max_connect_time ) {
		if (thread->curtime >= mybe->server_myds->max_connect_time) {
			if (mirror) {
				PROXY_TRACE();
			}

			string errmsg{};
			const string session_info{ permanent_ff ? "for 'fast_forward' session " : "" };
			const uint64_t query_time = (thread->curtime - CurrentQuery.start_time) / 1000;

			string_format(
				"Max connect timeout reached while reaching hostgroup %d %safter %llums",
				errmsg, current_hostgroup, session_info.c_str(), query_time
			);

			if (thread) {
				thread->status_variables.stvar[st_var_max_connect_timeout_err]++;
			}
			string hg_status{};
			generate_status_one_hostgroup(current_hostgroup, hg_status);
			record_wait_error(PGSQL_GET_ERROR_CODE_STR(ERRCODE_SQLCLIENT_UNABLE_TO_ESTABLISH_SQLCONNECTION), errmsg.c_str());
			give_up_waiting(errmsg.c_str(), PGSQL_ERROR_CODES::ERRCODE_SQLCLIENT_UNABLE_TO_ESTABLISH_SQLCONNECTION);
			proxy_error("%s . HG status: %s\n", errmsg.c_str(), hg_status.c_str());
			NEXT_IMMEDIATE_NEW(WAITING_CLIENT_DATA);
		}
	}
	if (mybe->server_myds->myconn == NULL) {
		handler___client_DSS_QUERY_SENT___server_DSS_NOT_INITIALIZED__get_connection();
	}
	if (mybe->server_myds->myconn == NULL) {
		if (mirror) {
			PROXY_TRACE();
			NEXT_IMMEDIATE_NEW(WAITING_CLIENT_DATA);
		}
	}

	// NOTE-connect_retries_delay: This check alone is not enough for imposing
	// 'pgsql_thread___connect_retries_delay'. In case of 'async_connect' failing, 'pause_until' should also
	// be set to 'pgsql_thread___connect_retries_delay'. Complementary NOTE below.
	if (mybe->server_myds->myconn == NULL) {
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
			pause_until = thread->curtime + pgsql_thread___connect_retries_delay * 1000;
		*_rc = 1;
		return false;
	}
	else {
		PgSQL_Data_Stream* myds = mybe->server_myds;
		PgSQL_Connection* myconn = myds->myconn;
		int rc;
		if (default_hostgroup < 0) {
			// we are connected to a Admin module backend
			// we pretend to set a user variable to disable multiplexing
			myconn->set_status(true, STATUS_PGSQL_CONNECTION_USER_VARIABLE);
		}
		enum session_status st = status;
		if (mybe->server_myds->myconn->async_state_machine == ASYNC_IDLE) {
			// A connection adopted from the pool arrives here already connected. It keeps
			// the backend protocol it was opened with, so it can still be a libpq
			// connection while the native protocol is enabled. LISTEN cannot work on one:
			// libpq never surfaces a NotificationResponse, so the subscription would be
			// accepted and then deliver nothing. Refuse through the error exit below
			// rather than let the client believe it is subscribed.
			if (listen_pending && myconn->native_mode == false) {
				listen_pending = false;
				client_myds->myprot.generate_error_packet(true, true,
					"LISTEN is not supported on this connection: it uses the libpq backend protocol",
					PGSQL_ERROR_CODES::ERRCODE_FEATURE_NOT_SUPPORTED, false, true);
				if (session_fast_forward == SESSION_FORWARD_TYPE_NONE) {
					RequestEnd(myds, true);
				}
				while (previous_status.size()) {
					st = previous_status.top();
					previous_status.pop();
				}
				myds->destroy_MySQL_Connection_From_Pool(true);
				myds->max_connect_time = 0;
				NEXT_IMMEDIATE_NEW(WAITING_CLIENT_DATA);
			}
			st = previous_status.top();
			previous_status.pop();
			NEXT_IMMEDIATE_NEW(st);
		}
		assert(st == status);
		unsigned long long curtime = monotonic_time();

		assert(myconn->async_state_machine != ASYNC_IDLE);
		if (mirror) {
			PROXY_TRACE();
		}
		rc = myconn->async_connect(myds->revents);
		if (myds->mypolls == NULL) {
			// connection yet not in mypolls
			myds->assign_fd_from_pgsql_conn();
			thread->mypolls.add(POLLIN | POLLOUT, myds->fd, myds, curtime);
			if (mirror) {
				PROXY_TRACE();
			}
		} else {
			// See Issue#4919 (https://github.com/sysown/proxysql/issues/4919)
			// File descriptor was already set previously. Let's verify if it has changed
			if (myds->fd != myconn->fd)
			{
				// PQconnectPoll has changed the file descriptor (FD) during the connection process.
				// We need to update the new FD in mypolls, replacing the old one,
				// Note: previous FD is closed by PQconnectPoll
				myds->assign_fd_from_pgsql_conn();
				thread->mypolls.update_fd_at_index(myds->poll_fds_idx, myds->fd);
			}
		}
		switch (rc) {
		case 0:
			myds->myds_type = MYDS_BACKEND;
			// The thread loop flags the stream when a poll entry that asked for POLLOUT
			// comes back with POLLERR/POLLHUP. While connecting, that is a socket the
			// connect has already left: a refused address before the next one is tried
			// (native and libpq alike), or a failed attempt before a connect retry on
			// this same stream. The connection is now up on its own socket. A stale flag
			// would keep write_to_net_poll() from ever writing, so a fast_forward session
			// would never forward the client's bytes.
			myds->net_failure = false;
			myds->DSS = STATE_MARIADB_GENERIC;
			status = WAITING_CLIENT_DATA;
			st = previous_status.top();
			previous_status.pop();
			myds->wait_until = 0;
			if (session_fast_forward) {
				// we have a successful connection and session_fast_forward enabled
				// set DSS=STATE_SLEEP or it will believe it have to use MARIADB client library
				myds->DSS = STATE_SLEEP;
				myds->myconn->send_quit = false;
#if PROXYSQL_PGSQL_TRANSACTION_POOLING
				if (session_fast_forward != SESSION_FORWARD_TYPE_TRANSACTION_RELAY)
#endif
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
				client_myds->myconn->set_status(false, STATUS_PGSQL_CONNECTION_COMPRESSION);
			}
			NEXT_IMMEDIATE_NEW(st);
			break;
		case -1:
		case -2:
			// The connection's failure or timeout state already counted the error.
			if (myds->connect_retries_on_failure > 0) {
				myds->connect_retries_on_failure--;

				if (myconn->is_error_present() && 
					myconn->get_error_code() == PGSQL_ERROR_CODES::ERRCODE_TOO_MANY_CONNECTIONS) {
					goto __exit_handler_again___status_CONNECTING_SERVER_with_err;
				}
				if (mirror) {
					PROXY_TRACE();
				}
				myds->destroy_MySQL_Connection_From_Pool(false);
				// NOTE-connect_retries_delay: In case of failure to connect, if
				// 'pgsql_thread___connect_retries_delay' is set, we impose a delay in the session
				// processing via 'pause_until'. Complementary NOTE above.
				if (pgsql_thread___connect_retries_delay) {
					pause_until = thread->curtime + pgsql_thread___connect_retries_delay * 1000;
					set_status(CONNECTING_SERVER);
					return false;
				}
				NEXT_IMMEDIATE_NEW(CONNECTING_SERVER);
			}
			else {
__exit_handler_again___status_CONNECTING_SERVER_with_err:
				bool is_error_present = myconn->is_error_present();
				// as in give_up_waiting(): an open transaction is failed, so COMMIT cannot save it, and
				// the rest of the unit must not run ahead of the next one
				const char txn_state = txn_state_for_local_error();
				if (is_error_present) {
					send_wait_error(myconn->error_info.message.c_str(), myconn->error_info.code, txn_state);
					// labelled as the connection's error counter (PgSQL_Connection::handler()) labels it: a
					// libpq failure without a SQLSTATE (refused port, DNS, TLS) is 08006, not the P0001 the client gets
					record_wait_error(myconn->get_connect_error_code_str(), myconn->error_info.message.c_str(),
						myconn->parent->address, myconn->parent->port);
				} else {
					char buf[256];
					snprintf(buf, sizeof(buf), "Max connect failure while reaching hostgroup %d", current_hostgroup);
					send_wait_error(buf, PGSQL_ERROR_CODES::ERRCODE_SQLCLIENT_UNABLE_TO_ESTABLISH_SQLCONNECTION, txn_state);
					record_wait_error(myconn->get_connect_error_code_str(), buf);
					if (thread) {
						thread->status_variables.stvar[st_var_max_connect_timeout_err]++;
					}
				}
				reset_extended_query_frame();
				if (session_fast_forward == SESSION_FORWARD_TYPE_NONE) {
					// see bug #979
					RequestEnd(myds, true);
				}
#if PROXYSQL_PGSQL_TRANSACTION_POOLING
				else if (session_fast_forward == SESSION_FORWARD_TYPE_TRANSACTION_RELAY) {
					RequestEnd(myds, true);
					abandon_relay_checkout();
				}
#endif
				while (previous_status.size()) {
					st = previous_status.top();
					previous_status.pop();
				}
				if (mirror) {
					PROXY_TRACE();
				}
				myds->destroy_MySQL_Connection_From_Pool(is_error_present);
				myds->max_connect_time = 0;
				NEXT_IMMEDIATE_NEW(WAITING_CLIENT_DATA);
			}
			break;
		case 1: // continue on next loop
		default:
			break;
		}
	}
	return false;
}

bool PgSQL_Session::handler_again___status_RESETTING_CONNECTION(int* _rc) {
	assert(mybe->server_myds->myconn);
	PgSQL_Data_Stream* myds = mybe->server_myds;
	PgSQL_Connection* myconn = myds->myconn;
	myds->DSS = STATE_MARIADB_QUERY;
	enum session_status st = status;
	if (myds->mypolls == NULL) {
		thread->mypolls.add(POLLIN | POLLOUT, mybe->server_myds->fd, mybe->server_myds, thread->curtime);
	}
	
	if (pgsql_thread___connect_timeout_server_max) {
		if (mybe->server_myds->max_connect_time == 0) {
			mybe->server_myds->max_connect_time = thread->curtime + pgsql_thread___connect_timeout_server_max * 1000;
		}
	}
	int rc = myconn->async_reset_session(myds->revents);
	if (rc == 0) {
		if (myconn->reset_session_rollback_only) {
			// The transaction is over and the connection is otherwise as the client left it:
			// keep its flags, variables and statements.
			myconn->reset_session_rollback_only = false;
		} else {
			__sync_fetch_and_add(&PgHGM->status.backend_reset_connection, 1);
			//myds->myconn->userinfo->set(client_myds->myconn->userinfo);
			myds->myconn->reset();
		}
		myds->DSS = STATE_MARIADB_GENERIC;
		st = previous_status.top();
		previous_status.pop();
		NEXT_IMMEDIATE_NEW(st);
	} else if (myconn->reset_session_rollback_only && (rc == -1 || rc == -2)) {
		// No client is waiting for this rollback, so there is nobody to send an error to. The backend
		// and the session state it held are gone: end the session, as for a backend that died.
		proxy_error("Rollback of a poisoned transaction failed on %s:%d: %s\n", myconn->parent->address,
			myconn->parent->port, rc == -2 ? "timeout" :
			(myconn->is_error_present() ? myconn->get_error_code_with_message().c_str() : "server offline"));
		myds->destroy_MySQL_Connection_From_Pool(false);
		myds->fd = 0;
		*_rc = -1;
		return false;
	} else {
		if (rc == -1) {
			// the command failed
			const bool error_present = myconn->is_error_present();
			PgHGM->p_update_pgsql_error_counter(
				p_pgsql_error_type::pgsql,
				myconn->parent->myhgc->hid,
				myconn->parent->address,
				myconn->parent->port,
				error_present ? std::string(myconn->get_counter_error_code_str()) : std::to_string(ER_PROXYSQL_OFFLINE_SRV)
			);
			if (error_present == false || (error_present == true && myconn->is_connection_in_reusable_state() == false)) {
				bool retry_conn = false;
				// client error, serious
				detected_broken_connection(__FILE__, __LINE__, __func__, "during Resetting Connection", myconn);
				if ((myds->myconn->reusable == true) && myds->myconn->IsActiveTransaction() == false && myds->myconn->MultiplexDisabled() == false &&
					myds->myconn->is_pipeline_active() == false) {
					retry_conn = true;
				}
				myds->destroy_MySQL_Connection_From_Pool(false);
				myds->fd = 0;
				if (retry_conn) {
					myds->DSS = STATE_NOT_INITIALIZED;
					NEXT_IMMEDIATE_NEW(CONNECTING_SERVER);
				}
				*_rc = -1;
				return false;
			} else {
				proxy_warning("Error during Resetting Connection: %s\n", myconn->get_error_code_with_message().c_str());
				// we won't go back to PROCESSING_QUERY
				st = previous_status.top();
				previous_status.pop();
				// The connection is dropped below, and any transaction with it.
				client_myds->myprot.generate_error_packet(true, true, myconn->get_error_message().c_str(), myconn->get_error_code(), false,
					false, NULL, txn_state_for_local_error(true));
				myds->destroy_MySQL_Connection_From_Pool(true);
				myds->fd = 0;
				RequestEnd(myds, true); //fix bug #682
			}
		} else {
			if (rc == -2) {
				bool retry_conn = false;
				proxy_error("Timeout during Resetting Connection on %s , %d\n", myconn->parent->address, myconn->parent->port);
				PgHGM->p_update_pgsql_error_counter(p_pgsql_error_type::pgsql, myconn->parent->myhgc->hid, myconn->parent->address, myconn->parent->port, ER_PROXYSQL_CHANGE_USER_TIMEOUT);
				if ((myds->myconn->reusable == true) && myds->myconn->IsActiveTransaction() == false && myds->myconn->MultiplexDisabled() == false &&
					myds->myconn->is_pipeline_active() == false) {
					retry_conn = true;
				}
				myds->destroy_MySQL_Connection_From_Pool(false);
				myds->fd = 0;
				if (retry_conn) {
					myds->DSS = STATE_NOT_INITIALIZED;
					NEXT_IMMEDIATE_NEW(CONNECTING_SERVER);
				}
				*_rc = -1;
				return false;
			} else {
				// rc==1 , nothing to do for now
			}
		}
	}
	return false;
}

// this function was inline inside PgSQL_Session::get_pkts_from_client
// where:
// status = WAITING_CLIENT_DATA
// client_myds->DSS = STATE_SLEEP
// enum_mysql_command = _MYSQL_COM_QUERY
// it processes the session not MYSQL_SESSION
// Make sure that handler_function() doesn't free the packet
void PgSQL_Session::handler___status_WAITING_CLIENT_DATA___STATE_SLEEP___MYSQL_COM_QUERY___not_mysql(PtrSize_t& pkt) {
	switch (session_type) {
	case PROXYSQL_SESSION_ADMIN:
	case PROXYSQL_SESSION_STATS:
		// this is processed by the admin module
		handler_function(this, (void*)GloAdmin, &pkt);
		l_free(pkt.size, pkt.ptr);
		break;
	case PROXYSQL_SESSION_SQLITE:
		handler_function(this, (void*)GloSQLite3Server, &pkt);
		l_free(pkt.size, pkt.ptr);
		break;
	case PROXYSQL_SESSION_DUCKDB:
		handler_function(this, nullptr, &pkt);
		l_free(pkt.size, pkt.ptr);
		break;
#ifdef PROXYSQLCLICKHOUSE
	case PROXYSQL_SESSION_CLICKHOUSE:
		handler_function(this, (void*)GloClickHouseServer, &pkt);
		l_free(pkt.size, pkt.ptr);
		break;
#endif /* PROXYSQLCLICKHOUSE */
	default:
		// LCOV_EXCL_START
		assert(0);
		// LCOV_EXCL_STOP
	}
}


// this function was inline inside PgSQL_Session::get_pkts_from_client
// where:
// status = WAITING_CLIENT_DATA
// client_myds->DSS = STATE_SLEEP
// enum_mysql_command = _MYSQL_COM_QUERY
// it searches for SQL injection
// it returns true if it detected an SQL injection
bool PgSQL_Session::handler___status_WAITING_CLIENT_DATA___STATE_SLEEP___MYSQL_COM_QUERY_detect_SQLi() {
	if (client_myds->com_field_list == false) {
		if (qpo->firewall_whitelist_mode != WUS_OFF) {
			struct libinjection_sqli_state state;
			int issqli;
			const char* input = (char*)CurrentQuery.QueryPointer;
			size_t slen = CurrentQuery.QueryLength;
			libinjection_sqli_init(&state, input, slen, FLAG_SQL_MYSQL);
			issqli = libinjection_is_sqli(&state);
			if (issqli) {
				bool allow_sqli = false;
				allow_sqli = GloPgQPro->whitelisted_sqli_fingerprint(state.fingerprint);
				if (allow_sqli) {
					thread->status_variables.stvar[st_var_mysql_whitelisted_sqli_fingerprint]++;
				}
				else {
					thread->status_variables.stvar[st_var_automatic_detected_sqli]++;
					char* username = client_myds->myconn->userinfo->username;
					char* client_address = client_myds->addr.addr;
					proxy_error("SQLinjection detected with fingerprint of '%s' from client %s@%s . Query listed below:\n", state.fingerprint, username, client_address);
					fwrite(CurrentQuery.QueryPointer, CurrentQuery.QueryLength, 1, stderr);
					fprintf(stderr, "\n");
					RequestEnd(NULL, true);
					return true;
				}
			}
		}
	}
	return false;
}

// this function was inline inside PgSQL_Session::get_pkts_from_client
// where:
// status = NONE or default
//
// this is triggered when proxysql receives a packet when doesn't expect any
// for example while it is supposed to be sending resultset to client
void PgSQL_Session::handler___status_NONE_or_default(PtrSize_t& pkt) {
	char buf[INET6_ADDRSTRLEN];

	switch (client_myds->client_addr->sa_family) {
	case AF_INET: {
		struct sockaddr_in* ipv4 = (struct sockaddr_in*)client_myds->client_addr;
		inet_ntop(client_myds->client_addr->sa_family, &ipv4->sin_addr, buf, INET_ADDRSTRLEN);
		break;
	}
	case AF_INET6: {
		struct sockaddr_in6* ipv6 = (struct sockaddr_in6*)client_myds->client_addr;
		inet_ntop(client_myds->client_addr->sa_family, &ipv6->sin6_addr, buf, INET6_ADDRSTRLEN);
		break;
	}
	default:
		snprintf(buf, sizeof(buf), "localhost");
		break;
	}

	const char cmd = (pkt.ptr && pkt.size > 0) ? *((unsigned char*)pkt.ptr) : '?'; // unknown command
	proxy_error("Unexpected packet '%c' from client %s. Session_status: %d . Disconnecting it\n",
		cmd, buf, status);

	if (pkt.size == 5 && cmd == 'X') {
		if (GloPgSQL_Logger) {
			GloPgSQL_Logger->log_audit_entry(PGSQL_LOG_EVENT_TYPE::AUTH_QUIT, this, NULL);
		}
		proxy_debug(PROXY_DEBUG_MYSQL_COM, 5, "Got QUIT packet\n");
		if (thread) {
			thread->status_variables.stvar[st_var_unexpected_com_quit]++;
		}
	} else {
		if (thread) {
			thread->status_variables.stvar[st_var_unexpected_packet]++;
		}
	}

	l_free(pkt.size, pkt.ptr);
}

// this function was inline inside PgSQL_Session::get_pkts_from_client
// where:
// status = WAITING_CLIENT_DATA
void PgSQL_Session::handler___status_WAITING_CLIENT_DATA___default() {
	proxy_debug(PROXY_DEBUG_MYSQL_CONNECTION, 5, "Statuses: WAITING_CLIENT_DATA - STATE_UNKNOWN\n");
	if (mirror == false) {
		char buf[INET6_ADDRSTRLEN];
		switch (client_myds->client_addr->sa_family) {
		case AF_INET: {
			struct sockaddr_in* ipv4 = (struct sockaddr_in*)client_myds->client_addr;
			inet_ntop(client_myds->client_addr->sa_family, &ipv4->sin_addr, buf, INET_ADDRSTRLEN);
			break;
		}
		case AF_INET6: {
			struct sockaddr_in6* ipv6 = (struct sockaddr_in6*)client_myds->client_addr;
			inet_ntop(client_myds->client_addr->sa_family, &ipv6->sin6_addr, buf, INET6_ADDRSTRLEN);
			break;
		}
		default:
			snprintf(buf, sizeof(buf), "localhost");
			break;
		}
		// PMC-10001: A unexpected packet has been received from client. This error has two potential causes:
		//  * Bug: ProxySQL state machine wasn't in the correct state when a legitimate client packet was received.
		//  * Client error: The client incorrectly sent a packet breaking PgSQL protocol.
		proxy_error2(10001, "Unexpected packet from client %s . Session_status: %d . Disconnecting it\n", buf, status);
	}
}

int PgSQL_Session::get_pkts_from_client(bool& wrong_pass, PtrSize_t& pkt) {
	int handler_ret = 0;
	unsigned char c;


	// implement a more complex logic to run even in case of mirror
	// if client_myds , this is a regular client
	// if client_myds == NULL , it is a mirror
	//     process mirror only status==WAITING_CLIENT_DATA
	for (unsigned int j = 0; j < (client_myds->PSarrayIN ? client_myds->PSarrayIN->len : 0) || (mirror == true && status == WAITING_CLIENT_DATA);) {

#if PROXYSQL_PGSQL_TRANSACTION_POOLING
		// The request waits for a backend, and the packets behind it wait with it.
		if (session_fast_forward == SESSION_FORWARD_TYPE_TRANSACTION_RELAY &&
			relay_checkout_pending) break;
		// The client quits during a relay: close its backend with it. Forwarded, the Terminate would
		// make the backend exit after its reply, when it can already be back in the pool.
		if (session_fast_forward == SESSION_FORWARD_TYPE_TRANSACTION_RELAY && client_myds->PSarrayIN->index(0)->size &&
			*static_cast<const char*>(client_myds->PSarrayIN->index(0)->ptr) == 'X') {
			if (GloPgSQL_Logger) GloPgSQL_Logger->log_audit_entry(PGSQL_LOG_EVENT_TYPE::AUTH_QUIT, this, NULL);
			handler_ret = -1;
			return handler_ret;
		}
#endif
		// A poisoned transaction just ended on a backend that is still to be rolled back: the packets
		// behind it (a client may pipeline them) wait in PSarrayIN until handler() has done that, or
		// they would run inside the transaction the client was told is over, and the rollback would
		// then discard their work.
		if (poison_rollback_pending && status == WAITING_CLIENT_DATA) {
			break;
		}

		// A simple-query COPY takes CopyData, CopyDone and CopyFail from the client, and PostgreSQL ignores a
		// Flush during it. None of them gets a reply of its own once the COPY is over, so they are relayed.
		// Anything else waits here like a query pipelined behind any other: its reply would come after the
		// COPY's ReadyForQuery, which ends fast forward and can give the backend to the pool. That includes a
		// Sync, which PostgreSQL ignores during a COPY FROM but answers once the COPY is over. Sent before
		// CopyDone, a held message holds the COPY data behind it too, so that COPY ends only when the client
		// leaves (a Query there is a protocol error, which PostgreSQL refuses). The fast forward read limit
		// counts only what is queued for the backend: data held here is buffered without it, as messages
		// pipelined behind a query are in normal mode.
		// Only a well-formed Flush (no body, 5 bytes) is relayed. One with a body, sent after CopyDone,
		// reaches a backend that has ended the COPY: it refuses it and then ignores everything until a Sync,
		// with no ReadyForQuery, on a backend that may already be back in the pool. Held, normal mode
		// takes it as a Flush and the backend never sees it.
		bool copy_hold = false;
		if (session_fast_forward == SESSION_FORWARD_TYPE_COPY_FROM_STDIN_STDOUT) {
			const PtrSize_t* nxt = client_myds->PSarrayIN->index(0);
			const char t = *static_cast<const char*>(nxt->ptr);
			copy_hold = t != 'd' && t != 'c' && t != 'f' && (t != 'H' || nxt->size != 5);
		}

		if (session_fast_forward == SESSION_FORWARD_TYPE_NONE || copy_hold) {
			// If the client sends a new packet while a query is still executing,
			// we no longer treat this as an error. Previously, such packets were
			// considered unexpected and the session was terminated.
			// This often occurs with pgJDBC, which may pipeline commands
			// (e.g., sending "BEGIN" immediately followed by another statement).
			// Now the new packet is kept in the queue (FIFO) and processed only
			// after the current query finishes and its response is sent.
			// This preserves correct ordering and ensures only one query is
			// active at a time, with no client-side changes required.
			switch (status) {
			case WAITING_CLIENT_DATA:
				if (extended_query_frame.empty() == false) {
					// peeking message type of the next packet
					if (const PtrSize_t* nxt_pkt = client_myds->PSarrayIN->index(0); nxt_pkt->size > 0) {
						char msg_type = *static_cast<char*>(nxt_pkt->ptr);

						// PostgreSQL runs a simple Query that follows extended messages with no Sync in their
						// transaction, and ends it; after an error among them it ignores the Query until Sync.
						// The queued messages run first, as a part ended by a Flush ProxySQL adds: their
						// replies go out with no ReadyForQuery and their connection is kept. The Query stays
						// queued and runs on that connection once they are done, or is dropped with the rest
						// of the group when one of them failed.
						if (msg_type == 'Q') {
							PG_pkt pgpkt(5);
							pgpkt.put_char('H');
							pgpkt.put_uint32(4);
							auto [ptr, size] = pgpkt.detach();
							pkt.ptr = ptr;
							pkt.size = size;
							goto __implicit_flush;
						}
					}
				}
				break; // allowed states
			case CONNECTING_CLIENT:
				break; // allowed states
			default:
				proxy_debug(PROXY_DEBUG_MYSQL_CONNECTION, 5,
					"Session=%p , client_myds=%p . Deferring packet from client while session is in status %d\n",
					this, client_myds, status);
				handler_ret = 0;
				return handler_ret;
			}
		}

		if (mirror == false) {
			client_myds->PSarrayIN->remove_index(0, &pkt);
		}

__implicit_flush:

		switch (status) {

		case CONNECTING_CLIENT:
			switch (client_myds->DSS) {
			case STATE_SSL_INIT:
			case STATE_SERVER_HANDSHAKE:
				handler___status_CONNECTING_CLIENT___STATE_SERVER_HANDSHAKE(&pkt, &wrong_pass);
				break;
			default:
				proxy_error("Detected not valid state client state: %d\n", client_myds->DSS);
				handler_ret = -1; //close connection
				return handler_ret;
				break;
			}
			break;

		case WAITING_CLIENT_DATA:
/*			// this is handled only for real traffic, not mirror
			if (pkt.size == (0xFFFFFF + sizeof(mysql_hdr))) {
				// we are handling a multi-packet
				switch (client_myds->DSS) { // real traffic only
				case STATE_SLEEP:
					client_myds->DSS = STATE_SLEEP_MULTI_PACKET;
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
*/
			switch (client_myds->DSS) {
/*			case STATE_SLEEP_MULTI_PACKET:
				if (handler___status_WAITING_CLIENT_DATA___STATE_SLEEP_MULTI_PACKET(pkt)) {
					// if handler___status_WAITING_CLIENT_DATA___STATE_SLEEP_MULTI_PACKET
					// returns true it meansa we need to reiterate
					goto __get_pkts_from_client;
				}
				// Note: the above function can change DSS to STATE_SLEEP
				// in that case we don't break from the witch but continue
				if (client_myds->DSS != STATE_SLEEP) // if DSS==STATE_SLEEP , we continue
					break;
*/
			case STATE_SLEEP:	// only this section can be executed ALSO by mirror
#if PROXYSQL_PGSQL_TRANSACTION_POOLING
				if (!transaction_pooling() || session_type != PROXYSQL_SESSION_PGSQL || mirror) {
#endif
				command_counters->incr(thread->curtime / 1000000);
#if PROXYSQL_PGSQL_TRANSACTION_POOLING
				}
#endif
				if (transaction_persistent_hostgroup == -1) {
					if (pgsql_thread___set_query_lock_on_hostgroup == 0) { // behavior before 2.0.6
						current_hostgroup = default_hostgroup;
					} else {
						if (locked_on_hostgroup == -1) {
							current_hostgroup = default_hostgroup;
						} else {
							current_hostgroup = locked_on_hostgroup;
						}
					}
				}
				proxy_debug(PROXY_DEBUG_MYSQL_CONNECTION, 5, "Session=%p , client_myds=%p . Statuses: WAITING_CLIENT_DATA - STATE_SLEEP\n", this, client_myds);
#if PROXYSQL_PGSQL_TRANSACTION_POOLING
				if (session_fast_forward == SESSION_FORWARD_TYPE_NONE &&
					session_type == PROXYSQL_SESSION_PGSQL && !mirror && relay_needs_backend(pkt) && can_start_relay()) {
					qpo->init();
					relay_checkout_pending = true;
					session_fast_forward = SESSION_FORWARD_TYPE_TRANSACTION_RELAY;
				}
#endif
				if (session_fast_forward) { // if it is fast forward
					// If this is a 'fast_forward' session that hasn't yet received a backend connection, we don't
					// forward 'QUIT' packets, since this will make the act of obtaining a connection pointless.
					// Instead, we intercept the 'QUIT' packet and end the 'PgSQL_Session'.
					unsigned char command = *(static_cast<unsigned char*>(pkt.ptr));
					if (command == 'X') {
						proxy_debug(PROXY_DEBUG_MYSQL_COM, 5, "Got QUIT packet\n");
						if (GloPgSQL_Logger) { GloPgSQL_Logger->log_audit_entry(PGSQL_LOG_EVENT_TYPE::AUTH_QUIT, this, NULL); }
						l_free(pkt.size, pkt.ptr);
						handler_ret = -1;
						return handler_ret;
					}
					mybe = find_or_create_backend(current_hostgroup); // set a backend
					mybe->server_myds->reinit_queues();             // reinitialize the queues in the myds . By default, they are not active
#ifdef PROXYSQLFFTO
					observe_ffto_client_packet(pkt);
#endif
#if PROXYSQL_PGSQL_TRANSACTION_POOLING
					// The cached backend matches this session: the rest of the batch can follow at once.
					// Left in the queue, it would wait for the client to send something else.
					if (session_fast_forward == SESSION_FORWARD_TYPE_TRANSACTION_RELAY && attach_relay_local_backend()) {
						relay_client_packet(pkt);
						continue;
					}
#endif
					mybe->server_myds->PSarrayOUT->add(pkt.ptr, pkt.size); // move the first packet
					previous_status.push(FAST_FORWARD); // next status will be FAST_FORWARD . Now we need a connection

					// If this is a 'fast_forward' session, we impose the 'connect_timeout' prior to actually getting the
					// connection from the 'connection_pool'. This is used to ensure that we kill the session if
					// 'CONNECTING_SERVER' isn't completed before this timeout expiring. For example, if 'max_connections'
					// is reached for the target hostgroup.
					if (mybe->server_myds->max_connect_time == 0) {
						uint64_t connect_timeout =
							pgsql_thread___connect_timeout_server < pgsql_thread___connect_timeout_server_max ?
							pgsql_thread___connect_timeout_server_max : pgsql_thread___connect_timeout_server;
						mybe->server_myds->max_connect_time = thread->curtime + connect_timeout * 1000;
					}
					// Impose the same connection retrying policy as done for regular connections during
					// 'MYSQL_CON_QUERY'.
					mybe->server_myds->connect_retries_on_failure = pgsql_thread___connect_retries_on_failure;
					// 'CurrentQuery' isn't used for 'FAST_FORWARD' but we update it for using it as a session
					// startup time for when a fast_forward session has attempted to obtain a connection.
					CurrentQuery.start_time = thread->curtime;

					{
						//NEXT_IMMEDIATE(CONNECTING_SERVER);  // we create a connection . next status will be FAST_FORWARD
						// we can't use NEXT_IMMEDIATE() inside get_pkts_from_client()
						// instead we set status to CONNECTING_SERVER and return 0
						// when we exit from get_pkts_from_client() we expect the label "handler_again"
						set_status(CONNECTING_SERVER);
						return 0;
					}
				}
				c = *((unsigned char*)pkt.ptr);
				if (client_myds != NULL) {
					// Local listeners dispatch to their handler without a backend.
					if (session_type == PROXYSQL_SESSION_ADMIN || session_type == PROXYSQL_SESSION_STATS ||
						session_type == PROXYSQL_SESSION_SQLITE || session_type == PROXYSQL_SESSION_DUCKDB) {
						c = *((unsigned char*)pkt.ptr);
						if (session_type == PROXYSQL_SESSION_DUCKDB &&
						    embedded::handle_pgsql_prepared(*this, pkt)) continue;
#ifdef PROXYSQL40
						if ((session_type == PROXYSQL_SESSION_ADMIN ||
						     session_type == PROXYSQL_SESSION_STATS) &&
						    !admin_extq_rejected && (c != 'Q' || admin_prepared_registered) &&
						    embedded::handle_admin_pgsql_prepared(
						        *this, pkt, admin_extq_rejected, admin_prepared_registered)) {
							continue;
						}
#endif
						// Recovery discards every message, including simple Query,
						// until Sync. Terminate must still close the connection.
						if (admin_extq_rejected && c != 'S' && c != 'X') {
							l_free(pkt.size, pkt.ptr);
							continue;
						}
						if (c == 'Q') {
							handler___status_WAITING_CLIENT_DATA___STATE_SLEEP___MYSQL_COM_QUERY___not_mysql(pkt);
						} else if (c == 'X') {
							//proxy_debug(PROXY_DEBUG_MYSQL_COM, 5, "Got COM_QUIT packet\n");
							//if (GloPgSQL_Logger) { GloPgSQL_Logger->log_audit_entry(PGSQL_LOG_EVENT_TYPE::AUTH_QUIT, this, NULL); }
							l_free(pkt.size, pkt.ptr);
							handler_ret = -1;
							return handler_ret;
						} else if (c == 'P' || c == 'B' || c == 'C' || c == 'D' || c == 'E' || c == 'H' || c == 'S') {
							if (session_type == PROXYSQL_SESSION_SQLITE || session_type == PROXYSQL_SESSION_DUCKDB) {
								// Plugin-backed sessions get the message so the plugin can
								// return its protocol-specific error and transaction state.
								handler___status_WAITING_CLIENT_DATA___STATE_SLEEP___MYSQL_COM_QUERY___not_mysql(pkt);
							} else {
								// ADMIN/STATS do not implement the extended-query protocol.
								// Reject it the way PostgreSQL reports an error inside an
								// extended-query batch (issue #6345):
								//  - one ErrorResponse, sent with the first unsupported
								//    message so a client waiting after Flush is not stuck;
								//  - every further message up to Sync is discarded;
								//  - Sync is answered with a single ReadyForQuery.
								// Answering each message with ErrorResponse+ReadyForQuery
								// desynchronises libpq, which expects one ReadyForQuery
								// per Sync.
								if (c == 'S') {
									admin_extq_rejected = false;
									client_myds->myprot.generate_ready_for_query_packet(true, 'I');
								} else if (c != 'H' && admin_extq_rejected == false) {
									PtrSize_t err_pkt {};
									client_myds->myprot.generate_error_packet(false, false,
										"PostgreSQL extended-query protocol is not supported on the admin interface",
										PGSQL_ERROR_CODES::ERRCODE_FEATURE_NOT_SUPPORTED, false, true, &err_pkt);
									client_myds->PSarrayOUT->add(err_pkt.ptr, err_pkt.size);
									admin_extq_rejected = true;
								}
								l_free(pkt.size, pkt.ptr);
								continue;
							}
						} else {
							proxy_error("Not implemented yet. Message type:'0x%02X'\n", c);
							client_myds->setDSS_STATE_QUERY_SENT_NET();
							client_myds->myprot.generate_error_packet(true, true, "Feature not supported", PGSQL_ERROR_CODES::ERRCODE_FEATURE_NOT_SUPPORTED,
								false, true);
							l_free(pkt.size, pkt.ptr);
							client_myds->DSS = STATE_SLEEP;
							//handler_ret = -1;
							return handler_ret;
						}
					} else {
						char command = c = *((unsigned char*)pkt.ptr);
						// After an error in a group the client has not ended, PostgreSQL ignores every
						// message up to its Sync, a simple Query too, and answers that Sync with one
						// ReadyForQuery. Ahead of the poisoned gate: that gate would answer them.
						if (extq_discard_until_sync && command != 'X') {
							l_free(pkt.size, pkt.ptr);
							pkt = { 0, nullptr };
							if (command == 'S') {
								client_myds->myprot.generate_ready_for_query_packet(true, extq_discard_status);
								extq_discard_until_sync = false;
								extq_group_end();
							}
							continue;
						}
						// Poisoned-session gate for Extended Query messages.
						// Simple Query ('Q') falls through to handler_special_queries,
						// which dispatches to handler_poisoned_simple_query. QUIT ('X')
						// is always honored. Extended Query (P/B/D/C/E) is queued as
						// usual and classified as it arrives: a frame that only runs a
						// plain ROLLBACK / COMMIT / ABORT / END ends the transaction at
						// Sync, the way the simple-query ROLLBACK does -- pgjdbc and other
						// extended-only drivers send rollback() that way. Anything else
						// refuses the frame: it is thrown away, the rest of it is
						// swallowed, and its Sync gets ErrorResponse(25P02) +
						// ReadyForQuery('E').
						if (tx_poisoned && command != 'Q' && command != 'X') {
							if (command == 'P' || command == 'B' || command == 'D' ||
							    command == 'C' || command == 'E') {
								if (poisoned_extq.refused) {
									// Rest of a refused frame: no client-visible
									// response. The whole logical ext-query gets
									// accounted for once, at Sync.
									l_free(pkt.size, pkt.ptr);
									continue;
								}
								// Queued by the switch below, then classified.
							}
							if (command == 'S') {
								const bool ends_txn = poisoned_extq.refused == false && poisoned_extq.executes;
								if (ends_txn == false && poisoned_extq.refused == false && extq_group_open &&
									extended_query_frame.empty()) {
									// The group's messages were answered at a Flush (poisoned_flush()) and none
									// ended the transaction: as in PostgreSQL the Sync gets only its ReadyForQuery.
									poisoned_extq.reset();
									client_myds->myprot.generate_ready_for_query_packet(true, 'E');
									extq_group_end();
									l_free(pkt.size, pkt.ptr);
									continue;
								}
								poisoned_extq.reset();
								if (ends_txn) {
									// The transaction is rolled back now; the switch
									// below runs the frame, whose Executes are answered
									// locally (handle_post_sync_execute_message()).
									end_poisoned_transaction();
								} else {
									// One "rejected statement" per logical extended
									// query (== per Sync), matching the simple-query
									// path where a single 'Q' packet bumps the counter
									// exactly once.
									thread->status_variables.tx_poisoned_rejected_statements_total++;
									// A part ended with Flush leaves the ReadyForQuery to
									// the client's Sync.
									const bool send_ready = extq_flush_segment == false;
									reset_extended_query_frame();
									PG_pkt pgpkt{};
									pgpkt.set_multi_pkt_mode(true);
									write_tx_poisoned_error(pgpkt);
									if (send_ready) pgpkt.write_ReadyForQuery('E');
									pgpkt.set_multi_pkt_mode(false);
									auto buff = pgpkt.detach();
									client_myds->PSarrayOUT->add((void*)buff.first, buff.second);
									client_myds->DSS = STATE_SLEEP;
									l_free(pkt.size, pkt.ptr);
									if (mirror == false) RequestEnd(NULL, false);
									continue;
								}
							}
						}
						// A simple Query while a connection holds the group's work: one ProxySQL answers or
						// refuses itself is handled once the switch is done.
						const unsigned int q_out_before = client_myds->PSarrayOUT->len;
						const bool q_in_group = (command == 'Q' && extq_group_holds_work);
						switch (command) {
						case 'Q':
						{
							if (extq_group_open && extq_group_holds_work == false) {
								// Every part of the group was answered here: nothing to join, the Query runs as
								// after a Sync.
								extq_group_end();
							}
							extended_query_phase = EXTQ_PHASE_IDLE;
							extq_backend_used = false;
							// A simple Query destroys the unnamed portal, suspended or not.
							named_portals.erase("");
							__sync_add_and_fetch(&thread->status_variables.stvar[st_var_queries], 1);
							if (session_type == PROXYSQL_SESSION_PGSQL) {
								bool rc_break = false;
								bool lock_hostgroup = false;

								if (pkt.size < 6) {
									proxy_error("Malformed query packet received: size %u < 6\n", pkt.size);
									l_free(pkt.size, pkt.ptr);
									handler_ret = -1;
									return handler_ret;
								}

								unsigned int query_len = pkt.size - 5; // excluding header
								char* query_ptr = (char*)pkt.ptr + 5;

								if (query_ptr[query_len - 1] != '\0') {
									proxy_error("Malformed query packet received: missing null terminator\n");
									l_free(pkt.size, pkt.ptr);
									handler_ret = -1;
									return handler_ret;
								}

								if (session_fast_forward == SESSION_FORWARD_TYPE_NONE) {
									// Note: CurrentQuery sees the query as sent by the client.
									// shortly after, the packets it used to contain the query will be deallocated
									CurrentQuery.begin((unsigned char*)pkt.ptr, pkt.size, true);
								}
								rc_break = handler_special_queries(&pkt,&lock_hostgroup);
								if (rc_break == true) {
									if (mirror == false) {
										// track also special queries
										//RequestEnd(NULL);
										// we moved this inside handler_special_queries()
										// because a pointer was becoming invalid
										break;
									}
									else {
										handler_ret = -1;
										return handler_ret;
									}
								}
								timespec begint;
								timespec endt;
								if (thread->variables.stats_time_query_processor) {
									clock_gettime(CLOCK_THREAD_CPUTIME_ID, &begint);
								}

								qpo = GloPgQPro->process_query(this, query_ptr, query_len, &CurrentQuery);
								if (thread->variables.stats_time_query_processor) {
									clock_gettime(CLOCK_THREAD_CPUTIME_ID, &endt);
									thread->status_variables.stvar[st_var_query_processor_time] = thread->status_variables.stvar[st_var_query_processor_time] +
										(endt.tv_sec * 1000000000 + endt.tv_nsec) -
										(begint.tv_sec * 1000000000 + begint.tv_nsec);
								}
								// TODO(plugin-query-hook): inject pre-execution
								// hook dispatch here for the PgSQL COM_QUERY
								// codepath, after CurrentQuery is populated.
								// Use proxysql_dispatch_configured_plugin_
								// query_hook with ProxySQL_PluginProtocol::pgsql.
								// See ProxySQL_Plugin.h "STATUS (chassis ABI 2 —
								// initial baseline)" — the dispatch ABI is
								// already in place; this is the data-plane
								// integration that needs to land.
								assert(qpo);	// GloPgQPro->process_mysql_query() should always return a qpo
								// ===================================================
								// Refused here rather than in handler_special_queries(), which runs
								// before the query is parsed and would have to recognise every
								// spelling of LISTEN in the raw bytes. The digest exists now.
								// Recomputed per statement: left set, it would refuse an unrelated
								// query that later lands on a libpq connection.
								// Every statement of the digest is checked, as a Simple Query can
								// carry several and `SELECT 1; LISTEN ch` subscribes too (issue
								// #6438). Without a digest, or with one that may have been cut at
								// query_digests_max_query_length before a trailing statement, a query
								// holding the word is digested in full for this check. Leading
								// comments are skipped: the digest keeps them with
								// query_digests_keep_comment.
								const char* digest = CurrentQuery.get_digest_text();
								CurrentQuery.scan_found = session_query_scan(this, digest, query_ptr, simple_query_scan_targets(digest));
								listen_pending = (CurrentQuery.scan_found & PGSQL_SCAN_LISTEN) != 0;
								if (listen_pending && listen_can_be_supported() == false) {
									listen_pending = false;
									handler_refuse_listen(&pkt);
									if (mirror == false) {
										break;
									}
									handler_ret = -1;
									return handler_ret;
								}
								if (qpo->max_lag_ms >= 0) {
									thread->status_variables.stvar[st_var_queries_with_max_lag_ms]++;
								}
								rc_break = handler___status_WAITING_CLIENT_DATA___STATE_SLEEP___PGSQL_QUERY_qpo(&pkt, &lock_hostgroup) != PgSQL_Local_Reply::NONE;
								if (mirror == false && rc_break == false) {
									if (pgsql_thread___automatic_detect_sqli) {
										if (handler___status_WAITING_CLIENT_DATA___STATE_SLEEP___MYSQL_COM_QUERY_detect_SQLi()) {
											handler_ret = -1;
											return handler_ret;
										}
									}
									// Plugin pre-execution query hook (Step 2 ABI extension).
									// Gated on PROXYSQL40 — see the matching block in
									// MySQL_Session.cpp for the rationale; without the
									// guard, v3.0/v3.1 dbg builds fail to compile.
#ifdef PROXYSQL40
									// Lock-free fast path: skip the dispatch entirely when no
									// plugin has registered a hook for the PgSQL protocol.
									if (proxysql_has_configured_plugin_query_hook(ProxySQL_PluginProtocol::pgsql)) {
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
												ProxySQL_PluginProtocol::pgsql, hook_payload, hook_result) &&
											hook_result.action == ProxySQL_PluginQueryHookAction::deny) {
											const char* msg = hook_result.message.empty() ?
												"Query blocked by plugin" : hook_result.message.c_str();
											client_myds->DSS = STATE_QUERY_SENT_NET;
											client_myds->myprot.generate_error_packet(true, true, msg,
												PGSQL_ERROR_CODES::ERRCODE_INSUFFICIENT_PRIVILEGE, false, true);
											if (mirror == false) RequestEnd(NULL, true);
											handler_ret = -1;
											return handler_ret;
										}
									}
#endif /* PROXYSQL40 */
								}
								if (rc_break == true) {
									if (mirror == false) {
										break;
									}
									else {
										handler_ret = -1;
										return handler_ret;
									}
								}
								if (mirror == false) {
									if (qpo->mirror_hostgroup >= 0 || qpo->mirror_flagOUT >= 0) {
										const char* query_text = CurrentQuery.get_digest_text();
										proxy_warning("ProxySQL does not currently support query mirroring for PostgreSQL. "
											"The mirror flag(s) will be ignored, but other query rule conditions will still apply. "
											"(mirror_hostgroup=%d, mirror_flagOUT=%d, query='%s')\n",
											qpo->mirror_hostgroup, qpo->mirror_flagOUT, query_text ? query_text : "");
									}
								}

								if (pgsql_thread___set_query_lock_on_hostgroup == 1) { // algorithm introduced in 2.0.6
									if (locked_on_hostgroup < 0) {
										if (lock_hostgroup) {
											// we are locking on hostgroup now
											if (qpo->destination_hostgroup >= 0) {
												// A Query in a held group stays on the held connection (see the
												// query rules step): the lock is taken there.
												if (transaction_persistent_hostgroup == -1 && extq_group_holds_work == false) {
													current_hostgroup = qpo->destination_hostgroup;
												}
											}
											locked_on_hostgroup = current_hostgroup;
											thread->status_variables.stvar[st_var_hostgroup_locked]++;
											thread->status_variables.stvar[st_var_hostgroup_locked_set_cmds]++;
										}
									}
									if (locked_on_hostgroup >= 0) {
										if (current_hostgroup != locked_on_hostgroup) {
											client_myds->DSS = STATE_QUERY_SENT_NET;
											int l = CurrentQuery.QueryLength;
											char* end = (char*)"";
											if (l > 256) {
												l = 253;
												end = (char*)"...";
											}
											string nqn = string((char*)CurrentQuery.QueryPointer, l);
											const char* err_msg = "Session trying to reach HG %d while locked on HG %d . Rejecting query: %s%s";
											char* buf = (char*)malloc(strlen(err_msg) + strlen(nqn.c_str()) + strlen(end) + 64);
											snprintf(buf, strlen(err_msg) + strlen(nqn.c_str()) + strlen(end) + 64, err_msg, current_hostgroup, locked_on_hostgroup, nqn.c_str(), end);
											client_myds->myprot.generate_error_packet(true, true, buf, PGSQL_ERROR_CODES::ERRCODE_RAISE_EXCEPTION,
												false, true, NULL, txn_state_for_local_error());
											thread->status_variables.stvar[st_var_hostgroup_locked_queries]++;
											RequestEnd(NULL, true);
											free(buf);
											l_free(pkt.size, pkt.ptr);
											break;
										}
									}
								}
								mybe = find_or_create_backend(current_hostgroup);
								if (extq_group_holds_work && mybe->server_myds->myconn) {
									if (mybe->server_myds->myconn->leave_pipeline_mode() == false) {
										// The connection cannot take the Query: it and the group's work are lost,
										// as when the backend goes away.
										const char txn_state = txn_state_for_local_error(true);
										proxy_error("extq: cannot leave pipeline mode for a simple Query: %s\n",
											mybe->server_myds->myconn->get_error_code_with_message().c_str());
										mybe->server_myds->destroy_MySQL_Connection_From_Pool(false);
										client_myds->DSS = STATE_QUERY_SENT_NET;
										client_myds->myprot.generate_error_packet(true, true, "Lost connection to PostgreSQL server during query",
											PGSQL_ERROR_CODES::ERRCODE_CONNECTION_FAILURE, false, true, NULL, txn_state);
										RequestEnd(NULL, true);
										extq_group_end();
										l_free(pkt.size, pkt.ptr);
										break;
									}
									extq_query_ends_group = true;
								}
								status = PROCESSING_QUERY;
								// set query retries
								mybe->server_myds->query_retries_on_failure = pgsql_thread___query_retries_on_failure;
								// if a number of retries is set in mysql_query_rules, that takes priority
								if (qpo) {
									if (qpo->retries >= 0) {
										mybe->server_myds->query_retries_on_failure = qpo->retries;
									}
								}
								mybe->server_myds->connect_retries_on_failure = pgsql_thread___connect_retries_on_failure;
								mybe->server_myds->wait_until = 0;
								mybe->server_myds->cancel_query = false;
								pause_until = 0;
								if (pgsql_thread___default_query_delay) {
									pause_until = thread->curtime + pgsql_thread___default_query_delay * 1000;
								}
								if (qpo) {
									if (qpo->delay > 0) {
										if (pause_until == 0)
											pause_until = thread->curtime;
										pause_until += qpo->delay * 1000;
									}
								}

								proxy_debug(PROXY_DEBUG_MYSQL_COM, 5, "Received query to be processed...\n");
								mybe->server_myds->killed_at = 0;
								mybe->server_myds->kill_type = 0;
								mybe->server_myds->pgsql_real_query.init(&pkt);
								mybe->server_myds->statuses.questions++;
								client_myds->setDSS_STATE_QUERY_SENT_NET();
							}
						}
						break;
						case 'X':
							proxy_debug(PROXY_DEBUG_MYSQL_COM, 5, "Got QUIT packet\n");
							if (GloPgSQL_Logger) { GloPgSQL_Logger->log_audit_entry(PGSQL_LOG_EVENT_TYPE::AUTH_QUIT, this, NULL); }
							l_free(pkt.size, pkt.ptr);
							handler_ret = -1;
							return handler_ret;
							break;
						// Extended Query Handling
						case 'P':
							extended_query_phase = EXTQ_PHASE_BUILDING;
							if (handler___status_WAITING_CLIENT_DATA___STATE_SLEEP___PGSQL_PARSE(pkt) == false) {
								handler_ret = -1;
								return handler_ret;
							}
							if (tx_poisoned) classify_poisoned_extq_message();
							break;
						case 'D':
							extended_query_phase = EXTQ_PHASE_BUILDING;
							if (handler___status_WAITING_CLIENT_DATA___STATE_SLEEP___PGSQL_DESCRIBE(pkt) == false) {
								handler_ret = -1;
								return handler_ret;
							}
							if (tx_poisoned) classify_poisoned_extq_message();
							break;
						case 'C':
							extended_query_phase = EXTQ_PHASE_BUILDING;
							if (handler___status_WAITING_CLIENT_DATA___STATE_SLEEP___PGSQL_CLOSE(pkt) == false) {
								handler_ret = -1;
								return handler_ret;
							}
							if (tx_poisoned) classify_poisoned_extq_message();
							break;
						case 'B':
							extended_query_phase = EXTQ_PHASE_BUILDING;
							if (handler___status_WAITING_CLIENT_DATA___STATE_SLEEP___PGSQL_BIND(pkt) == false) {
								handler_ret = -1;
								return handler_ret;
							}
							if (tx_poisoned) classify_poisoned_extq_message();
							break;
						case 'E':
							extended_query_phase = EXTQ_PHASE_BUILDING;
							if (handler___status_WAITING_CLIENT_DATA___STATE_SLEEP___PGSQL_EXECUTE(pkt) == false) {
								handler_ret = -1;
								return handler_ret;
							}
							if (tx_poisoned) classify_poisoned_extq_message();
							break;
						// A Flush runs what is queued as a Sync would, except that the backend gets a Flush
						// and the client no ReadyForQuery: the group stays open until the client's Sync.
						case 'H':
						case 'S':
						{
							const bool flush = (command == 'H');
							// we do not need sync packet anymore
							l_free(pkt.size, pkt.ptr);
							pkt = { 0, nullptr };
							if (flush && tx_poisoned && poisoned_flush()) {
								break;
							}
							if (flush && extended_query_frame.empty()) {
								// Nothing queued: no reply of its own. Replies already queued go out at the
								// end of this pass.
								break;
							}
							extended_query_phase = EXTQ_PHASE_EXECUTING_SYNC_CLIENT;
#ifdef DEBUG
							// The check that one connection serves the group holds only while the session keeps that
							// connection. A new group, or a part after one that gave it back, may run on any.
							bool dbg_conn_kept = false;
							for (unsigned int i = 0; dbg_extended_query_backend_conn && i < mybes->len; i++) {
								const PgSQL_Backend* be = (PgSQL_Backend*)mybes->index(i);
								dbg_conn_kept = dbg_conn_kept || (be->server_myds && be->server_myds->myconn == dbg_extended_query_backend_conn);
							}
							if (extq_group_open == false || dbg_conn_kept == false) {
								dbg_extended_query_backend_conn = nullptr;
							}
#endif
							if (extq_group_open == false) {
								// A new group: what the previous one left goes, and its first message is routed.
								bind_waiting_for_execute.reset(nullptr);
								extended_query_exec_qp = true;
							}
#ifdef PROXYSQL31
							// A group with a Flush in it is never answered from the extended query cache:
							// the stage stays past every eligible shape until the group's Sync resets it.
							extended_cache_frame_eligible = !flush && extq_group_open == false &&
								extended_cache_frame_stage == 3 && extended_query_phase == EXTQ_PHASE_EXECUTING_SYNC_CLIENT;
							extended_cache_frame_stage = flush ? 255 : 0;
#endif
							extq_flush_segment = flush;
							extq_segment_effects = false;

						__run_sync_again:
							int rc = handler___status_WAITING_CLIENT_DATA___STATE_SLEEP___PGSQL_SYNC();

							if (rc == -1) {
								handler_ret = -1;
								return handler_ret;
							}

							// if the previous message succeeded (it was not queried on backend server)
							// and there are more messages in the queue, sync needs to be executed again
							if (rc == 0 && extended_query_frame.empty() == false) {
								goto __run_sync_again;
							}
							if (rc == 0 && extq_flush_segment) {
								// Every message of this segment was answered locally.
								extq_segment_done();
							} else if (rc == 0 && extq_held_unsynced()) {
								// Every message was answered locally, without a ReadyForQuery, because a held
								// backend has work no Sync concluded: the Sync goes there and its reply ends the frame.
								set_status(extq_sync_step(true));
							} else if (rc == 0) {
								extq_group_end();
							}
						}
							break;
						// Handle PostgreSQL COPY protocol frontend messages that may arrive
						// after an error during COPY FROM STDIN caused a switch back to normal mode.
						//
						// Race condition scenario:
						// 1. COPY FROM STDIN starts -> session switches to fast_forward mode
						// 2. Backend returns error during COPY -> session switches back to normal mode
						// 3. Client has already pipelined CopyData('d')/CopyDone('c')/CopyFail('f') messages
						// 4. These messages are now in the queue but session is no longer in fast_forward
						//
						// These messages are meant for fast_forward mode. Simply ignore them.
						case 'd':
						case 'c':
						case 'f':
							proxy_debug(PROXY_DEBUG_NET, 5, "Ignoring late COPY protocol message '%c' from client - COPY operation already terminated, session no longer in fast_forward mode\n", c);
							l_free(pkt.size, pkt.ptr);
							pkt = { 0, nullptr };
							break;
						default:
							// Before the frame reset, which can drop a mid-batch backend.
							const char txn_state = txn_state_for_local_error();
							// Also before it: with a unit being built the client still owes its Sync, and that
							// Sync gets the ReadyForQuery.
							const bool send_ready_packet = is_extended_query_ready_for_query();
							reset_extended_query_frame();
							proxy_error("Not implemented yet. Message type:'0x%02X'\n", c);
							client_myds->setDSS_STATE_QUERY_SENT_NET();

							client_myds->myprot.generate_error_packet(true, send_ready_packet, "Feature not supported", PGSQL_ERROR_CODES::ERRCODE_FEATURE_NOT_SUPPORTED,
								false, true, NULL, txn_state);
							l_free(pkt.size, pkt.ptr);
							client_myds->DSS = STATE_SLEEP;
							return handler_ret;
						}
						if (q_in_group && extq_query_ends_group == false && extq_group_holds_work) {
							extq_end_group_after_local_query(q_out_before);
						}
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
			case FAST_FORWARD:
#ifdef PROXYSQLFFTO
				observe_ffto_client_packet(pkt);
#endif
#if PROXYSQL_PGSQL_TRANSACTION_POOLING
				if (session_fast_forward == SESSION_FORWARD_TYPE_TRANSACTION_RELAY) {
					relay_client_packet(pkt);
					break;
				}
#endif
				mybe->server_myds->PSarrayOUT->add(pkt.ptr, pkt.size);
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
	}
	return handler_ret;
}
// end of PgSQL_Session::get_pkts_from_client()


// this function returns:
// 0 : no action
// -1 : the calling function will return
// 1 : call to NEXT_IMMEDIATE
int PgSQL_Session::handler_ProcessingQueryError_CheckBackendConnectionStatus(PgSQL_Data_Stream* myds) {
	PgSQL_Connection* myconn = myds->myconn;
	// the query failed
	if (myconn->IsServerOffline()) {
		// Set maximum connect time if connect timeout is configured
		if (pgsql_thread___connect_timeout_server_max) {
			myds->max_connect_time = thread->curtime + pgsql_thread___connect_timeout_server_max * 1000;
		}

		// Variables to track retry and error conditions
		bool retry_conn = false;
		if (myconn->server_status == MYSQL_SERVER_STATUS_SHUNNED_REPLICATION_LAG) {
			thread->status_variables.stvar[st_var_backend_lagging_during_query]++;
			proxy_error("Detected a lagging server during query: %s, %d\n", myconn->parent->address, myconn->parent->port);
			PgHGM->p_update_pgsql_error_counter(p_pgsql_error_type::proxysql, myconn->parent->myhgc->hid, myconn->parent->address, myconn->parent->port, ER_PROXYSQL_LAGGING_SRV);
		} else {
			thread->status_variables.stvar[st_var_backend_offline_during_query]++;
			proxy_error("Detected an offline server during query: %s, %d\n", myconn->parent->address, myconn->parent->port);
			PgHGM->p_update_pgsql_error_counter(p_pgsql_error_type::proxysql, myconn->parent->myhgc->hid, myconn->parent->address, myconn->parent->port, ER_PROXYSQL_OFFLINE_SRV);
		}

		// Retry the query if retries are allowed and conditions permit
		if (myds->query_retries_on_failure > 0) {
			myds->query_retries_on_failure--;
			retry_conn = query_retry_allowed(myds);
			if (retry_conn) proxy_warning("Retrying query.\n");
		}
		if (!retry_conn) {
			const std::string message = "Backend server went offline during query (hostgroup " +
				std::to_string(myconn->parent->myhgc->hid) + ", " + myconn->parent->address +
				":" + std::to_string(myconn->parent->port) + "); query cannot be retried";
			// Administrative removal terminates the session, including any open
			// transaction. Do not advertise a recoverable ReadyForQuery afterward.
			client_myds->myprot.generate_error_packet(true, false, message.c_str(),
				PGSQL_ERROR_CODES::ERRCODE_ADMIN_SHUTDOWN, true);
			offline_fatal_pending = true;
		}
		if (transaction_state_manager) {
			// The frame's implicit transaction dies with the connection, and its SETs with it.
			transaction_state_manager->resolve_implicit(true);
			transaction_state_manager->reset_state();
		}
		// Not retried, the frame ends here: its resets no longer filter the next frame's ParameterStatus.
		if (!retry_conn) frame_reset_mask = 0;
		myds->destroy_MySQL_Connection_From_Pool(false);
		myds->fd = 0;
		if (retry_conn) {
			myds->DSS = STATE_NOT_INITIALIZED;
			// Sets the previous status of the PgSQL session according to the current status.
			set_previous_status_mode3();
			return 1;
		}
		return -1;
	}
	return 0;
}

void PgSQL_Session::SetQueryTimeout() {
	mybe->server_myds->wait_until = 0;
	if (qpo) {
		if (qpo->timeout > 0) {
			unsigned long long qr_timeout = qpo->timeout;
			mybe->server_myds->wait_until = thread->curtime;
			mybe->server_myds->wait_until += qr_timeout * 1000;
		}
	}
	// Per-hostgroup override from pgsql_hostgroup_attributes.hostgroup_settings.default_query_timeout.
	// Beats pgsql-default_query_timeout but loses to a query rule timeout set above. Single load
	// so the value tested is the value applied; admin reload may write the field concurrently.
	// The chain is guarded defensively even though SetQueryTimeout's call site keeps it populated.
	PgSQL_Connection* const myconn = mybe->server_myds->myconn;
	const int32_t hg_default_query_timeout_ms =
		(myconn && myconn->parent && myconn->parent->myhgc)
			? myconn->parent->myhgc->attributes.default_query_timeout
			: -1;
	if (mybe->server_myds->wait_until == 0 && hg_default_query_timeout_ms > 0) {
		mybe->server_myds->wait_until =
			thread->curtime + static_cast<unsigned long long>(hg_default_query_timeout_ms) * 1000;
	}
	if (pgsql_thread___default_query_timeout) {
		if (mybe->server_myds->wait_until == 0) {
			mybe->server_myds->wait_until = thread->curtime;
			unsigned long long def_query_timeout = pgsql_thread___default_query_timeout;
			mybe->server_myds->wait_until += def_query_timeout * 1000;
		}
	}
}

// Synthesize an aborted-transaction ErrorResponse + NoticeResponse +
// ReadyForQuery('E') to the client so the application can react with ROLLBACK
// without having to reconnect. Called only from handler_minus1_ClientLibraryError
// when we are certain: (a) admin variable is on, (b) the session was in an
// explicit transaction, (c) the result-set transfer has not already started to
// the client (synthesizing 25P02 mid-stream would corrupt the protocol),
// (d) the client data stream is valid, (e) nothing the backend left
// unanswered could have committed the transaction, and (f) the connection held
// no session-level state that dies with it.
//
// On success: the three messages are queued on client_myds->PSarrayOUT,
// tx_poisoned is set to true, and the pgsql_tx_poisoned_total counter is
// incremented. Returns true. The backend connection is NOT destroyed here —
// that stays the caller's job.
//
// On failure (preflight not satisfied): returns false, no side effects.
bool PgSQL_Session::handler_minus1_PoisonTransaction(PgSQL_Data_Stream* myds) {
	if (pgsql_thread___preserve_client_on_broken_backend_in_tx == false) return false;
	PgSQL_Connection* myconn = myds ? myds->myconn : nullptr;
	if (myconn == nullptr) return false;
	// Gate on the explicit-tx tracker (BEGIN/COMMIT/ROLLBACK state), NOT on
	// IsActiveTransaction(). The latter reports true whenever the disconnect
	// heuristic (compute_unknown_transaction_status) has marked the connection
	// as "transaction status unknown" — which happens for ANY failed query on a
	// severed connection, not just ones inside an explicit transaction. Using
	// IsActiveTransaction() here would make us synthesize a misleading
	// "current transaction is aborted" error for plain autocommit statements
	// whose backend died mid-query. is_in_transaction() only returns true when
	// the client has actually issued BEGIN.
	if (is_in_transaction() == false) return false;
	if (myconn->query_result && myconn->query_result->is_transfer_started()) {
		// streaming-result fallback: too late to cleanly synthesize 25P02.
		return false;
	}
	if (client_myds == nullptr || client_myds->PSarrayOUT == nullptr) return false;
	// A COMMIT that got no reply may still have committed: the backend can die after the commit
	// is durable (pg_terminate_backend while it waits for a synchronous standby). 25P02 would say
	// the work was lost and the client may run it again. Unpoisoned, the client is disconnected.
	if (commit_unanswered()) return false;
	// A session advisory lock, a temp table, a SQL PREPARE and the like die with the backend.
	// Poisoned, the client would go on as if they still existed, and another session can take
	// its lock. Unpoisoned, it is disconnected and knows its session is gone.
	if (myconn->holds_session_state()) return false;

	// Sanitize + cap the backend message before embedding into a NoticeResponse.
	// See sanitize_backend_err_msg() comment for NUL / length rationale.
	const std::string backend_err_msg = sanitize_backend_err_msg(myconn->get_error_message());

	PG_pkt pgpkt{};
	pgpkt.set_multi_pkt_mode(true);
	// ErrorResponse severity=ERROR SQLSTATE=25P02. Not FATAL — libpq treats
	// FATAL as connection-loss and drops the socket.
	write_tx_poisoned_error(pgpkt);
	// NoticeResponse carries the backend's original message text as context at
	// SQLSTATE 01000 (ERRCODE_WARNING). Per design, the backend's original
	// SQLSTATE (e.g. 57P01 terminating connection due to administrator command)
	// is NOT propagated — the only SQLSTATE surfaced to the client is the
	// synthesized 25P02 on the ErrorResponse above.
	if (!backend_err_msg.empty()) {
		write_tx_poisoned_warning_notice(pgpkt, PGSQL_ERROR_CODES::ERRCODE_WARNING, backend_err_msg.c_str());
	}
	// ReadyForQuery with txn_state='E' signals the client it is in an aborted
	// transaction — libpq will report PQTRANS_INERROR and accept only
	// ROLLBACK/COMMIT/ABORT.
	// In a part the client ended with Flush the ReadyForQuery waits for its Sync.
	if (extq_flush_segment) {
		extq_enter_discard('E');
	} else {
		pgpkt.write_ReadyForQuery('E');
	}
	pgpkt.set_multi_pkt_mode(false);
	auto buff = pgpkt.detach();
	client_myds->PSarrayOUT->add((void*)buff.first, buff.second);
	client_myds->DSS = STATE_SLEEP;

	tx_poisoned = true;
	thread->status_variables.tx_poisoned_total++;
	// Rich log context for production debugging: hostgroup, backend addr:port,
	// backend PID, client addr, frontend user, dbname, digest text, original
	// backend error code+message. Mirrors handler_minus1_LogErrorDuringQuery so
	// operators can correlate poison events with the query that triggered them.
	const char* client_addr = (client_myds && client_myds->addr.addr) ? client_myds->addr.addr : "unknown";
	const char* fe_user = (client_myds && client_myds->myconn && client_myds->myconn->userinfo)
		? client_myds->myconn->userinfo->username : "?";
	const char* fe_db = (client_myds && client_myds->myconn && client_myds->myconn->userinfo)
		? client_myds->myconn->userinfo->dbname : "?";
	const char* digest = CurrentQuery.QueryParserArgs.digest_text ? CurrentQuery.QueryParserArgs.digest_text : "";
	proxy_warning("Backend broken mid-transaction; poisoning client session on "
		"(hg=%d,%s:%d,backend_pid=%d) for user=\"%s@%s\" db=\"%s\" digest=\"%s\" backend_err=\"%s\". "
		"Client must issue ROLLBACK to recover.\n",
		myconn->parent->myhgc->hid, myconn->parent->address, myconn->parent->port,
		myconn->get_backend_pid(), fe_user, client_addr, fe_db, digest,
		myconn->get_error_code_with_message().c_str());
	return true;
}

bool PgSQL_Session::commit_unanswered() {
	switch (status) {
	case PROCESSING_QUERY:
		return PgSQL_ExplicitTxnStateMgr::commit_in_query((const char*)CurrentQuery.QueryPointer);
	case PROCESSING_STMT_EXECUTE:
		return CurrentQuery.extended_query_info.stmt_info &&
			PgSQL_ExplicitTxnStateMgr::commit_in_query(CurrentQuery.extended_query_info.stmt_info->query);
	case PROCESSING_EXTQ_BATCH:
		// Every Execute of the batch, answered or not: the batch's replies are held here until it
		// ends, so a COMMIT the backend confirmed has not reached the client, and the poison would
		// drop that reply and answer the COMMIT with 25P02.
		for (const PgSQL_Extq_Entry& e : extq_entries) {
			if (e.type == 'E' && e.stmt &&
				PgSQL_ExplicitTxnStateMgr::commit_in_query(e.stmt->query)) {
				return true;
			}
		}
		return false;
	default:
		return false;
	}
}

// Whether the statement whose backend connection just failed may be run again on a
// fresh one. Shared by every path that offers a retry so they cannot drift apart.
//
// Must be called before transaction_state_manager->reset_state(): that reset is what
// would make is_in_transaction() below report false for a session that is in one.
bool PgSQL_Session::query_retry_allowed(PgSQL_Data_Stream* myds) {
	// The group's earlier work died with the connection. Run alone on a new one, the statement would
	// report success while that work is gone. libpq left pipeline mode for a simple Query, so only
	// the session still knows.
	if (extq_group_holds_work) return false;
	PgSQL_Connection* myconn = (myds ? myds->myconn : NULL);
	if (myconn == NULL || myconn->reusable == false ||
		myconn->MultiplexDisabled()) {
		return false;
	}
	// Native unsynced work includes the current unanswered operation. It is
	// retryable only when no earlier step was already in progress. CurrentQuery
	// retains that operation and the remaining frame stays queued in the session.
	// Keep the stricter libpq pipeline guard and all pooling guards unchanged.
	if (myconn->native_mode ? myconn->native_query_started_unsynced
		: myconn->is_pipeline_active()) return false;
	// While the connection is alive the driver knows whether a transaction is open.
	// Once it is dead libpq has forgotten: it reports "unknown", and believing that
	// means refusing every retry, while ignoring it means replaying statements out
	// of the transaction they belonged to. So ask what survives the connection --
	// the native protocol's status byte and our own BEGIN/COMMIT tracking.
	//
	// That tracking is skipped entirely while the session is pinned to a hostgroup
	// (handle_transaction_state() only runs when locked_on_hostgroup is -1), so a
	// BEGIN issued after the lock is never recorded. Treat pinned as "cannot say"
	// rather than "no transaction", or a pinned session would be replayed into.
	const bool in_txn = myconn->is_connected()
		? myconn->IsActiveTransaction()
		: (myconn->IsKnownActiveTransaction() || is_in_transaction() || locked_on_hostgroup != -1);
	if (in_txn) return false;
	// CommandComplete proves the backend executed the command even if its small
	// reply is still buffered and ReadyForQuery has not arrived. Replaying it can
	// duplicate a committed write. This guard applies to both drivers and all
	// retry paths (offline, socket failure, and backend shutdown errors).
	// An unanswered operation still follows the configured retry policy: absence
	// of a reply cannot establish whether the backend committed before disconnect.
	if (myconn->query_result &&
		(myconn->query_result->get_result_packet_type() & PGSQL_QUERY_RESULT_COMMAND)) {
		return false;
	}
	// Part of the answer already reached the client; running the statement again
	// would send it the rest of a different execution.
	if (myconn->query_result && myconn->query_result->is_transfer_started()) {
		return false;
	}
	// Statements earlier in the batch already ran and their results already went to
	// the client. Re-sending the batch runs them a second time.
	if (myconn->processing_multi_statement == true) {
		proxy_warning("Disabling query retry because we were in middle of processing results\n");
		return false;
	}
	return true;
}

// this function used to be inline.
// now it returns:
// true: NEXT_IMMEDIATE(CONNECTING_SERVER) needs to be called
// false: continue (caller must additionally check tx_poisoned — if set, the
//        session is to stay open for the client to issue ROLLBACK; otherwise
//        the caller should terminate the session with handler_ret=-1)
bool PgSQL_Session::handler_minus1_ClientLibraryError(PgSQL_Data_Stream* myds) {
	PgSQL_Connection* myconn = myds->myconn;
	bool retry_conn = false;
	// client error, serious
	detected_broken_connection(__FILE__, __LINE__, __func__, "running query", myconn, true);
	if (myds->query_retries_on_failure > 0) {
		myds->query_retries_on_failure--;
		retry_conn = query_retry_allowed(myds);
		if (retry_conn) proxy_warning("Retrying query.\n");
	}
	// If we're in an explicit transaction and retry was refused (per the
	// unknown_transaction_status guard), try to poison the client session
	// instead of terminating it. On success, tx_poisoned is set and the
	// caller will see return=false + tx_poisoned=true and keep the session
	// open for the client to issue ROLLBACK.
	if (retry_conn == false) {
		(void)handler_minus1_PoisonTransaction(myds);
	}
	// The transaction dies with the connection, and its SETs with it: both copies go back to the values
	// of BEGIN (of the frame's implicit snapshot outside one), which a poisoned session's ROLLBACK reports.
	rollback_tracked_txn_state();
	// Not retried, the frame ends here: its resets no longer filter the next frame's ParameterStatus.
	if (!retry_conn) frame_reset_mask = 0;
	myds->destroy_MySQL_Connection_From_Pool(false);
	myds->fd = 0;
	if (retry_conn) {
		myds->DSS = STATE_NOT_INITIALIZED;
		// Sets the previous status of the PgSQL session according to the current status.
		set_previous_status_mode3();
		return true;
	}
	return false;
}


// this function was inline
void PgSQL_Session::handler_minus1_LogErrorDuringQuery(PgSQL_Connection* myconn) {
	if (pgsql_thread___verbose_query_error) {
		proxy_warning("Error during query on (%d,%s,%d,%d) , user \"%s@%s\" , dbname \"%s\" , %s . digest_text = \"%s\"\n", myconn->parent->myhgc->hid, myconn->parent->address, myconn->parent->port, myconn->get_backend_pid(), client_myds->myconn->userinfo->username, (client_myds->addr.addr ? client_myds->addr.addr : (char*)"unknown"), client_myds->myconn->userinfo->dbname, myconn->get_error_code_with_message().c_str(), CurrentQuery.QueryParserArgs.digest_text ? CurrentQuery.QueryParserArgs.digest_text : "");
	} else {
		proxy_warning("Error during query on (%d,%s,%d,%d): %s\n", myconn->parent->myhgc->hid, myconn->parent->address, myconn->parent->port, myconn->get_backend_pid(), myconn->get_error_code_with_message().c_str());
	}
	PgHGM->add_pgsql_errors(myconn->parent->myhgc->hid, myconn->parent->address, myconn->parent->port, client_myds->myconn->userinfo->username, 
		(client_myds->addr.addr ? client_myds->addr.addr : "unknown"), client_myds->myconn->userinfo->dbname, 
		myconn->get_error_code_str(), myconn->get_error_message().c_str());
}


// this function used to be inline.
// now it returns:
// true:
//		if handler_ret == -1 : return
//		if handler_ret == 0 : NEXT_IMMEDIATE(CONNECTING_SERVER) needs to be called
// false: continue
bool PgSQL_Session::handler_minus1_HandleErrorCodes(PgSQL_Data_Stream* myds, int& handler_ret) {
	bool retry_conn = false;
	PgSQL_Connection* myconn = myds->myconn;
	handler_ret = 0; // default
	switch (myconn->get_error_code()) {
	case PGSQL_ERROR_CODES::ERRCODE_QUERY_CANCELED:  // Query execution was interrupted
		if (killed == true) { // this session is being killed
			handler_ret = -1;
			return true;
		}
		if (myds->killed_at) {
			// we intentionally killed the query
			break;
		}
		break;
	case PGSQL_ERROR_CODES::ERRCODE_ADMIN_SHUTDOWN: // Server shutdown in progress. Requested by Admin
	case PGSQL_ERROR_CODES::ERRCODE_CRASH_SHUTDOWN: // Server shutdown in progress
	case PGSQL_ERROR_CODES::ERRCODE_CANNOT_CONNECT_NOW: // Server in initialization mode and not ready to handle new connections
		myconn->parent->connect_error(myconn->get_error_code());
		if (myds->query_retries_on_failure > 0) {
			myds->query_retries_on_failure--;
			retry_conn = query_retry_allowed(myds);
			if (retry_conn) proxy_warning("Retrying query.\n");
		}
		// The 57P01/57P02/57P03 family is how a backend signals it is about to
		// go away (pg_terminate_backend, graceful shutdown, crash shutdown).
		// This is the most common real-world mid-transaction backend-death
		// scenario. Before falling through to session teardown, offer the
		// poison path: if the client is in an explicit transaction, synthesize
		// ERROR 25P02 + ReadyForQuery('E') and keep the session alive so the
		// client can issue ROLLBACK. Gated internally on is_in_transaction()
		// and the preserve_client_on_broken_backend_in_tx admin variable.
		if (retry_conn == false) {
			handler_minus1_PoisonTransaction(myds);
		}
		// The transaction dies with the connection, and its SETs with it: both copies go back to the values
		// of BEGIN (of the frame's implicit snapshot outside one), which a poisoned session's ROLLBACK reports.
		rollback_tracked_txn_state();
		// Not retried, the frame ends here: its resets no longer filter the next frame's ParameterStatus.
		if (!retry_conn) frame_reset_mask = 0;
		myds->destroy_MySQL_Connection_From_Pool(false);
		myconn = myds->myconn;
		myds->fd = 0;
		if (retry_conn) {
			myds->DSS = STATE_NOT_INITIALIZED;
			set_previous_status_mode3(false);
			return true; // it will call NEXT_IMMEDIATE(CONNECTING_SERVER);
		}
		//handler_ret = -1;
		//return handler_ret;
		break;
	case PGSQL_ERROR_CODES::ERRCODE_OUT_OF_MEMORY:
		proxy_warning("Error OUT_OF_MEMORY during query on (%d,%s,%d,%d): %s\n", myconn->parent->myhgc->hid, myconn->parent->address, myconn->parent->port, myconn->get_backend_pid(), myconn->get_error_code_with_message().c_str());
		break;
	default:

		break; // continue normally
	}
	return false;
}

// this function used to be inline.
void PgSQL_Session::handler_minus1_GenerateErrorMessage(PgSQL_Data_Stream* myds) {
	PgSQL_Connection* myconn = myds->myconn;

	if (myconn == NULL) {
		client_myds->myprot.generate_error_packet(true, true, "Lost connection to PostgreSQL server during query",
			PGSQL_ERROR_CODES::ERRCODE_CONNECTION_FAILURE, false);
		return;
	}

	switch (status) {
	// A failed implicit prepare is the failure of the Execute, Describe or Bind it ran for: the client
	// gets the error like any other and keeps its session. RequestEnd() drops the status it saved.
	case PROCESSING_STMT_PREPARE:
	case PROCESSING_STMT_DESCRIBE:
	case PROCESSING_STMT_EXECUTE:
	case PROCESSING_STMT_BIND:
	case PROCESSING_STMT_CLOSE:
	case PROCESSING_EXTQ_BATCH:
	case PROCESSING_QUERY:
		PgSQL_Result_to_PgSQL_wire(myconn, myds);
		break;
	default:
		// LCOV_EXCL_START
		assert(0);
		break;
		// LCOV_EXCL_STOP
	}
}

// this function was inline
void PgSQL_Session::handler_minus1_HandleBackendConnection(PgSQL_Data_Stream* myds) {
	PgSQL_Connection* myconn = myds->myconn;
	if (myconn) {
		myconn->reduce_auto_increment_delay_token();
		if (pgsql_thread___multiplexing && (myconn->reusable == true) && myconn->IsActiveTransaction() == false && 
			myconn->MultiplexDisabled() == false) {
			myds->DSS = STATE_NOT_INITIALIZED;
			// Reset transaction state before returning connection to pool. A failed COMMIT left the
			// backend idle and its transaction rolled back: the tracker follows it, as when kept,
			// or the pooled connection would carry SET values it no longer has.
			sync_txn_tracker_with_backend(myconn, false, true);
			if (transaction_state_manager) {
				// The error rolled back the frame's implicit transaction, and its SETs with it: both
				// copies go back, or the pooled connection would carry a value it no longer has.
				transaction_state_manager->resolve_implicit(true);
				transaction_state_manager->reset_state();
			}
			report_settings_at_ready(myconn);
			if (myconn->is_pipeline_active() == true) {
				create_new_session_and_reset_connection(myds);
			} else {
				myds->return_MySQL_Connection_To_Pool();
			}
		} else {
			// Kept attached. A failed statement never reaches the tracker, so a COMMIT
			// that fails (deferred constraint, serialization failure) ends the
			// transaction on the backend and leaves the tracker saying BEGIN (#6417).
			sync_txn_tracker_with_backend(myconn, false, true);
			// Still there when the backend's status could not be read (mid-batch): the error
			// rolled the frame's implicit transaction back all the same.
			if (transaction_state_manager) transaction_state_manager->resolve_implicit(true);
			report_settings_at_ready(myconn);
			myconn->async_state_machine = ASYNC_IDLE;
			myds->DSS = STATE_MARIADB_GENERIC;
		}
	}
}

inline void build_backend_stmt_name(char* buf, unsigned int stmt_backend_id) {
	char* p = buf;
	const char* prefix = PROXYSQL_PS_PREFIX;
	while (*prefix) *p++ = *prefix++;
	p = fast_uint32toa(stmt_backend_id, p);
}

// this function was inline
int PgSQL_Session::RunQuery(PgSQL_Data_Stream* myds, PgSQL_Connection* myconn) {
	PROXY_TRACE2();
	int rc = 0;
	switch (status) {
	case PROCESSING_QUERY:
		rc = myconn->async_query(myds->revents, myds->pgsql_real_query.QueryPtr, myds->pgsql_real_query.QuerySize);
		break;
	case PROCESSING_STMT_PREPARE:
		{
			if (CurrentQuery.extended_query_info.stmt_backend_id == 0) {
				uint32_t backend_stmt_id = myconn->local_stmts->generate_new_backend_stmt_id();
				CurrentQuery.extended_query_info.stmt_backend_id = backend_stmt_id;
				proxy_debug(PROXY_DEBUG_MYSQL_COM, 5, "Session %p myconn %p pgsql_conn %p Processing STMT_PREPARE with new backend_stmt_id=%u\n", 
					this, myconn, myconn->pgsql_conn, backend_stmt_id);
			}
			 // this is used to generate the name of the prepared statement in the backend
			char backend_stmt_name[32];
			build_backend_stmt_name(backend_stmt_name, CurrentQuery.extended_query_info.stmt_backend_id);
			rc = myconn->async_query(myds->revents, (char*)CurrentQuery.QueryPointer, CurrentQuery.QueryLength, 
				backend_stmt_name, PGSQL_EXTENDED_QUERY_TYPE_PARSE, &CurrentQuery.extended_query_info);
		}	
		break;
	case PROCESSING_STMT_DESCRIBE:
	case PROCESSING_STMT_EXECUTE:
		assert(CurrentQuery.extended_query_info.stmt_backend_id);
		{
			PgSQL_Extended_Query_Type type = 
				(status == PROCESSING_STMT_DESCRIBE) ? PGSQL_EXTENDED_QUERY_TYPE_DESCRIBE : PGSQL_EXTENDED_QUERY_TYPE_EXECUTE;

			char backend_stmt_name[32];
			build_backend_stmt_name(backend_stmt_name, CurrentQuery.extended_query_info.stmt_backend_id);
			rc = myconn->async_query(myds->revents, nullptr, 0, backend_stmt_name, type, &CurrentQuery.extended_query_info);
		}
		break;
	case PROCESSING_STMT_BIND:
		// Named-portal Bind (Task P1): the backend statement name is built the same way
		// as DESCRIBE/EXECUTE; the native drive emits a Bind on the client's named portal.
		assert(CurrentQuery.extended_query_info.stmt_backend_id);
		{
			char backend_stmt_name[32];
			build_backend_stmt_name(backend_stmt_name, CurrentQuery.extended_query_info.stmt_backend_id);
			rc = myconn->async_query(myds->revents, nullptr, 0, backend_stmt_name,
				PGSQL_EXTENDED_QUERY_TYPE_BIND, &CurrentQuery.extended_query_info);
		}
		break;
	case PROCESSING_STMT_CLOSE:
		// Named-portal Close (Task P2): the native drive emits Close('P', portal) by
		// PORTAL name only — it needs no backend statement id (unlike BIND/DESCRIBE/
		// EXECUTE) and is deliberately NOT routed through the implicit-Parse pre-check.
		// Pass an empty backend_stmt_name; the CLOSE_P drive ignores it.
		rc = myconn->async_query(myds->revents, nullptr, 0, "",
			PGSQL_EXTENDED_QUERY_TYPE_CLOSE, &CurrentQuery.extended_query_info);
		break;
	case PROCESSING_EXTQ_BATCH:
		rc = myconn->async_query(myds->revents, nullptr, 0, "",
			PGSQL_EXTENDED_QUERY_TYPE_BATCH, &extq_eqi);
		break;
/*	case PROCESSING_STMT_EXECUTE:
		assert(CurrentQuery.stmt_backend_id);
		{
			const std::string& backend_stmt_name = std::string(PROXYSQL_PS_PREFIX) + std::to_string(CurrentQuery.stmt_backend_id);
			const PgSQL_Extended_Query_Info extended_query_info = {
				backend_stmt_name.c_str(), // Name of the prepared statement in the backend
				CurrentQuery.stmt_portal_name, // Name of the portal on the backend
				CurrentQuery.bind_msg,
				PGSQL_EXTENDED_QUERY_TYPE_EXECUTE, // Type of extended query message
				CurrentQuery.stmt_msg_type
			};
			rc = myconn->async_query(myds->revents, (char*)CurrentQuery.QueryPointer, CurrentQuery.QueryLength, &extended_query_info);
		}
		break;
*/
	default:
		// LCOV_EXCL_START
		assert(0);
		break;
		// LCOV_EXCL_STOP
	}
	return rc;
}

// this function was inline
bool PgSQL_Session::pooling_mode_matches_hostgroup(unsigned int hid) const {
	const auto* attributes = thread->hostgroup_strings_for(hid);
	return pooling_mode == (attributes ? attributes->pgsql_pooling : PgSQL_Pooling_Mode::Normal);
}

void PgSQL_Session::resolve_pooling_mode() {
	pooling_config_version = thread->hostgroup_strings_version;
	pooling_mode = PgSQL_Pooling_Mode::Normal;
#if PROXYSQL_PGSQL_TRANSACTION_POOLING
	if (session_type == PROXYSQL_SESSION_PGSQL && default_hostgroup >= 0) {
		if (const auto* attributes = thread->hostgroup_strings_for(default_hostgroup))
			pooling_mode = attributes->pgsql_pooling;
	}
#endif
}

void PgSQL_Session::handler___status_WAITING_CLIENT_DATA() {
	// NOTE: Maintenance of 'multiplex_delayed' has been moved to 'housekeeping_before_pkts'. The previous impl
	// is left below as an example of how to perform a more passive maintenance over session connections.
}

static bool is_extended_query_status(enum session_status st) {
	return st == PROCESSING_STMT_PREPARE || st == PROCESSING_STMT_EXECUTE || st == PROCESSING_STMT_DESCRIBE ||
		st == PROCESSING_STMT_BIND || st == PROCESSING_STMT_CLOSE || st == PROCESSING_EXTQ_BATCH;
}

// While an extended-query message is in progress, the replies queued for the client can wait and go out
// together with the backend's answer in one write. Not once they pass 4x threshold_resultset_size: then
// they must be flushed before reading more from the backend, or a large reply deadlocks.
static bool can_hold_client_output(bool extended_query, PgSQL_Data_Stream* client_myds, bool mirror) {
	return extended_query && client_myds && mirror == false &&
		client_myds->PSarrayOUT->len * PGSQL_RESULTSET_BUFLEN <= overflow_safe_multiply<4, unsigned int>(pgsql_thread___threshold_resultset_size);
}

#ifdef PROXYSQL31
PgSQL_Session_Run_Result PgSQL_Session::run_step(PgSQL_Pool_Acquire_Mode mode, bool io_only) {
#if PROXYSQL_WORKER_EPOLL
	if (!io_only && !waiter_frontend_alive(*this)) return PgSQL_Session_Run_Result::Close;
#endif
	pool_acquire_mode = mode;
	established_checkout_unavailable = false;
	scheduler_managed = true;
	yield_after_release = false;
	to_process = 1;
	const int rc = handler(io_only);
	scheduler_managed = false;
	pool_acquire_mode = PgSQL_Pool_Acquire_Mode::Normal;
	if (rc == -1 || !healthy || killed) {
		healthy = false;
		to_process = 0;
		return PgSQL_Session_Run_Result::Close;
	}
	if (rc == 1) {
		to_process = 0;
		return PgSQL_Session_Run_Result::Runnable;
	}
	if (established_checkout_unavailable) {
		// Normal scheduling can retry later in this pass without undoing a
		// speculative admission to the waiter list or an artificial pause.
		to_process = 1;
		return PgSQL_Session_Run_Result::EstablishedUnavailable;
	}
	to_process = 0;
	return waiter_node.session ? PgSQL_Session_Run_Result::WaitBackend : PgSQL_Session_Run_Result::WaitIO;
}
void PgSQL_Session::note_backend_release(unsigned int hostgroup) {
	if (scheduler_managed && thread && thread->waiter_lists.head(hostgroup))
		yield_after_release = true;
}
#endif

// Data this backend stream has queued or started sending: its queue and send buffer, the rest of the
// message being copied into that buffer, and TLS records not written yet.
static bool backend_data_unsent(PgSQL_Data_Stream* ds) {
	return proxysql_stream_output_pending(*ds);
}

#if PROXYSQL_PGSQL_TRANSACTION_POOLING
bool PgSQL_Session::can_start_relay() {
	// A client that gave ProxySQL startup options it does not know keeps a backend opened with them.
	if (!transaction_pooling() || !untracked_option_parameters.empty() ||
		transaction_persistent_hostgroup != -1 || locked_on_hostgroup != -1 || tx_poisoned || poison_rollback_pending ||
		!extended_query_frame.empty() || extq_group_open || extq_discard_until_sync || multi_query.active)
		return false;
	auto* backend = find_backend(current_hostgroup);
	return !backend || !backend->server_myds->myconn;
}

bool PgSQL_Session::relay_backend_idle() const {
	return status == FAST_FORWARD && relay.idle() && !relay_checkout_pending && !relay_release_pending &&
		mybe && mybe->server_myds && mybe->server_myds->myconn &&
		mybe->server_myds->myconn->last_ready_for_query_status() == 'I' && !backend_data_unsent(mybe->server_myds);
}

bool PgSQL_Session::can_reset_relay_backend() const {
	return session_fast_forward == SESSION_FORWARD_TYPE_TRANSACTION_RELAY && relay_backend_idle() &&
		!mybe->server_myds->killed_at; // see release_relay_backend()
}

bool PgSQL_Session::attach_relay_local_backend() {
	auto *bmds = mybe->server_myds;
	if (!bmds || bmds->myconn) return false;
	auto *mc = thread->get_MyConn_local(mybe->hostgroup_id, this, nullptr, 0, -1);
	if (!mc) return false;
	if (!mc->native_mode || !mc->options.init_connect_sent) { // relay_sync_backend() looks at these
		thread->push_MyConn_local(mc);
		return false;
	}
	bmds->attach_connection(mc);
	bmds->assign_fd_from_pgsql_conn();
	bmds->myds_type = MYDS_BACKEND;
	bmds->DSS = STATE_READY;
	bmds->wait_until = 0;
	bmds->max_connect_time = 0;
	bmds->cancel_query = false;
	bmds->killed_at = 0;
	bmds->kill_type = 0;
	mc->multiplex_delayed = false;
	thread->status_variables.stvar[st_var_ConnPool_get_conn_immediate]++;
	thread->status_variables.stvar[st_var_ConnPool_get_conn_success]++;
	relay_checkout_pending = false;
	begin_relay_transaction();
	status = FAST_FORWARD;
	return true;
}

// Accounts for messages of the client. Returns what to send to the backend instead of them, or null.
const std::string* PgSQL_Session::relay_client_messages(const char* data, unsigned int size) {
	static thread_local std::string rewritten;
	if (!active_transactions) begin_relay_transaction(); // the backend was held, idle
	const PgSQL_Relay::Parse_Changes parse = [this](const char* query) { return relay_parse_changes(query); };
	relay.parse_settings = 0;
	for (int idx = 0; idx < PGSQL_NAME_LAST_LOW_WM; ++idx) // not of the client: after a RESET they can differ
		relay.parse_settings = relay.parse_settings * 0x9E3779B97F4A7C15ULL + mybe->server_myds->myconn->var_hash[idx];
	relay.parse_settings ^= relay_unknown_settings;
	return relay.client_messages(data, size, mybe->server_myds->myconn->relay_stmts,
		GloPTH->variables.max_stmts_per_connection, parse, rewritten) ? &rewritten : nullptr;
}

void PgSQL_Session::relay_client_packet(PtrSize_t& pkt) {
	if (const std::string* rewritten = relay_client_messages(static_cast<const char*>(pkt.ptr), pkt.size)) {
		l_free(pkt.size, pkt.ptr);
		pkt.size = rewritten->size();
		pkt.ptr = l_alloc(pkt.size);
		memcpy(pkt.ptr, rewritten->data(), pkt.size);
	}
	mybe->server_myds->PSarrayOUT->add(pkt.ptr, pkt.size);
}

// The settings of the client that the backend does not have, as one query. Empty when there are none.
std::string PgSQL_Session::relay_settings_query() {
	const auto* client = client_myds->myconn;
	const auto* server = mybe->server_myds->myconn;
	std::string query;
	for (int i = 0; i < PGSQL_NAME_LAST_HIGH_WM; i++) {
		if (i == PGSQL_NAME_LAST_LOW_WM || client->var_hash[i] == server->var_hash[i] || server->var_absent[i]) continue;
		const auto& variable = pgsql_tracked_variables[i];
		const char* value = client->var_hash[i] ? client->variables[i].value : "DEFAULT";
		const bool quote = client->var_hash[i] && (IS_PGTRACKED_VAR_OPTION_SET_QUOTE(variable) ||
			value[strspn(value, " \t\r\n")] == '\0'); // '' is an empty list, for search_path
		query += std::string("SET ") + variable.set_variable_name + " TO " + (quote ? "'" : "") + value + (quote ? "'" : "") + ";";
	}
	if (client->application_name != server->application_name)
		query += "SET application_name TO " + application_name_literal() + ";";
	return query;
}

void PgSQL_Session::relay_settings_applied() {
	auto* client = client_myds->myconn;
	auto* server = mybe->server_myds->myconn;
	for (int i = 0; i < PGSQL_NAME_LAST_HIGH_WM; i++) {
		if (i == PGSQL_NAME_LAST_LOW_WM || client->var_hash[i] == server->var_hash[i] || server->var_absent[i]) continue;
		if (client->var_hash[i]) pgsql_variables.server_set_value(this, i, client->variables[i].value, false);
		else pgsql_variables.server_reset_value(this, i, false);
	}
	server->reorder_dynamic_variables_idx();
	server->set_application_name(client->application_name.c_str());
}

static int reported_setting_idx(const char* name);

// Runs what a backend needs before it serves this client: init_connect on a new connection, and the settings
// that differ. The client sees none of it. The request waits for the result, or it would run with the settings
// of another client if a SET failed.
PgSQL_Session::Relay_Sync PgSQL_Session::relay_sync_backend() {
	auto* server = mybe->server_myds;
	auto* conn = server->myconn;
	if (relay_sync == RELAY_SYNC_NONE) {
		if (!conn->native_mode) {
			relay_sync_failed("Transaction pooling needs a TCP connection to the server", PGSQL_ERROR_CODES::ERRCODE_FEATURE_NOT_SUPPORTED);
			return Relay_Sync::FAILED;
		}
	} else {
		bool ready = false;
		PtrSizeArray* in = server->PSarrayIN;
		for (unsigned int i = 0; i < in->len; i++) {
			const unsigned char* b = static_cast<const unsigned char*>(in->pdata[i].ptr);
			for (unsigned int off = 0; off + 5 <= in->pdata[i].size;) {
				uint32_t len;
				memcpy(&len, b + off + 1, sizeof(len));
				len = ntohl(len);
				if (len < 4 || len >= in->pdata[i].size - off) break;
				const unsigned char* body = b + off + 5;
				if (b[off] == 'Z') {
					ready = true;
				} else if (b[off] == 'E' && relay_sync_error.empty()) {
					std::string message, sqlstate;
					for (unsigned int f = 0; f + 1 < len - 4 && body[f];) {
						const char* value = reinterpret_cast<const char*>(body + f + 1);
						const size_t n = strnlen(value, len - 4 - f - 1);
						if (body[f] == 'M') message.assign(value, n);
						if (body[f] == 'C') sqlstate.assign(value, n);
						f += n + 2;
					}
					PgSQL_ErrorInfo info;
					PgSQL_Error_Helper::fill_error_info(info, sqlstate.c_str(), message.c_str(), "ERROR");
					relay_sync_error_code = info.code;
					relay_sync_error = message.empty() ? "cannot apply the session settings" : message;
				} else if (b[off] == 'S') {
					conn->native_track_parameter_status(body, len - 4);
					// After a RESET the client was told the value of the backend, not its own.
					const std::string payload(reinterpret_cast<const char*>(body), len - 4);
					const char* name = payload.c_str();
					const int idx = reported_setting_idx(name);
					const size_t name_len = strlen(name);
					if (idx >= 0 && name_len < payload.size()) {
						const char* value = name + name_len + 1;
						if (relay_sync == RELAY_SYNC_INIT_CONNECT) {
							pgsql_variables.server_set_value(this, idx, value, false);
						} else if (reported_hash[idx] != SpookyHash::Hash32(value, strlen(value), 10)) {
							note_reported_setting(name, value);
							void* copy = l_alloc(len + 1);
							memcpy(copy, b + off, len + 1);
							client_myds->PSarrayOUT->add(copy, len + 1);
						}
					}
				}
				off += len + 1;
			}
			l_free(in->pdata[i].size, in->pdata[i].ptr);
		}
		in->remove_index_range(0, in->len);
		if (!ready) return Relay_Sync::WAIT;
		if (!relay_sync_error.empty()) {
			proxy_error("Cannot prepare a connection to %s:%d for a client: %s\n", conn->parent->address,
				conn->parent->port, relay_sync_error.c_str());
			relay_sync_failed(relay_sync_error, relay_sync_error_code);
			return Relay_Sync::FAILED;
		}
		if (relay_sync == RELAY_SYNC_SETTINGS) relay_settings_applied();
		relay_sync = RELAY_SYNC_NONE;
	}

	std::string query;
#ifdef PROXYSQL31
	if (!conn->options.init_connect_sent) {
		conn->options.init_connect_sent = true;
		const HostgroupStrings* strings = thread->hostgroup_strings_for(conn->parent->myhgc->hid);
		if (strings && !strings->init_connect.empty()) query = strings->init_connect;
		else if (pgsql_thread___init_connect) query = pgsql_thread___init_connect;
		if (!query.empty()) relay_sync = RELAY_SYNC_INIT_CONNECT;
	}
#endif
	if (query.empty()) {
		query = relay_settings_query();
		if (query.empty()) return Relay_Sync::DONE;
		relay_sync = RELAY_SYNC_SETTINGS;
	}
	const uint32_t len = htonl(query.size() + 5);
	char* message = static_cast<char*>(l_alloc(query.size() + 6));
	message[0] = 'Q';
	memcpy(message + 1, &len, sizeof(len));
	memcpy(message + 5, query.c_str(), query.size() + 1);
	server->PSarrayOUT->add(message, query.size() + 6);
	return Relay_Sync::WAIT;
}

// The backend cannot serve this client: the request gets the error, and the backend is closed.
void PgSQL_Session::relay_sync_failed(const std::string& message, PGSQL_ERROR_CODES code) {
	auto* in = client_myds->PSarrayIN;
	const char type = in->len && in->pdata[0].size ? *static_cast<const char*>(in->pdata[0].ptr) : 'Q';
	const bool extended = type != 'Q' && type != 'F';
	client_myds->setDSS_STATE_QUERY_SENT_NET();
	client_myds->myprot.generate_error_packet(true, !extended, message.c_str(), code, false, true, NULL, 'I');
	if (extended) {
		extq_enter_discard('I'); // up to the Sync, which gets the ReadyForQuery
	} else if (in->len) {
		PtrSize_t request;
		in->remove_index(0, &request);
		l_free(request.size, request.ptr);
	}
	abandon_relay_checkout();
	mybe->server_myds->destroy_MySQL_Connection_From_Pool(false);
	mybe->server_myds->fd = 0;
}

void PgSQL_Session::relay_track_parameter_status(const unsigned char* payload, uint32_t len) {
	if (!transaction_pooling() || len < 3) return;
	const char* name = reinterpret_cast<const char*>(payload);
	const size_t name_len = strnlen(name, len);
	if (name_len + 1 >= len) return;
	const char* value = name + name_len + 1;
	const size_t value_len = len - name_len - 1;
	if (strnlen(value, value_len) != value_len - 1) return;
	mybe->server_myds->myconn->native_track_parameter_status(payload, len);
	if (strcasecmp(name, "application_name") == 0) {
		client_myds->myconn->set_application_name(value);
		return;
	}
	for (int idx = 0; idx < PGSQL_NAME_LAST_LOW_WM; ++idx) {
		if (!IS_PGTRACKED_VAR_OPTION_SET_PARAM_STATUS(pgsql_tracked_variables[idx]) ||
			strcasecmp(name, pgsql_tracked_variables[idx].set_variable_name) != 0)
			continue;
		const uint32_t hash = SpookyHash::Hash32(value, value_len - 1, 10);
		reported_hash[idx] = hash;
		mybe->server_myds->myconn->relay_stmts.settings_changed();
		pgsql_variables.client_set_hash_and_value(this, idx, value, hash);
		pgsql_variables.server_set_hash_and_value(this, idx, value, hash);
		break;
	}
}

// The name can hold any printable character.
std::string PgSQL_Session::application_name_literal() const {
	std::string literal = "E'";
	for (const char c : client_myds->myconn->application_name) {
		if (c == '\'' || c == '\\') literal += c;
		literal += c;
	}
	return literal + "'";
}

// For a client that cannot be relayed, see can_start_relay(). application_name is not one of
// pgsql_tracked_variables[], as normal pooling does not track it. Like update_server_variable(), the copy
// changes before the SET runs: a SET that fails drops the connection.
bool PgSQL_Session::sync_application_name(int& _rc) {
	mybe->server_myds->myconn->set_application_name(client_myds->myconn->application_name.c_str());
	return handler_again___status_SETTING_GENERIC_VARIABLE(&_rc, "application_name", application_name_literal().c_str(), true, false);
}

void PgSQL_Session::finish_relay_ready(char ready) {
	auto *server = mybe->server_myds;
	if (server->myconn) server->myconn->set_ready_for_query_status(ready);
	relay_release_pending = false;
	if (ready != 'I') return;
	transaction_started_at = thread->curtime; // whatever follows is another transaction
	if (!relay.idle()) return;
	if (!pgsql_thread___multiplexing || (server->myconn && server->myconn->MultiplexDisabled())) {
		// The client keeps the backend, but it has no transaction open.
		active_transactions = 0;
		transaction_started_at = 0;
		return;
	}
	if (backend_data_unsent(server)) relay_release_pending = true;
	else switch_fast_forward_to_normal_mode();
}

static const char* skip_lead(const char* p) { return pgsql_stmt_skip_lead(p, nullptr); }

static bool may_change_settings(const char* p, bool track_set) {
	if (!p) return false;
	switch (*p) {
	case 'S': case 's': return track_set && pgsql_stmt_first_keyword_is(p, "SET");
	case 'R': case 'r': return pgsql_stmt_first_keyword_is(p, "RESET");
	case 'D': case 'd': return pgsql_stmt_first_keyword_is(p, "DISCARD");
	default: return false;
	}
}

// Only the first word of each statement is looked at, unless it is SET, RESET or DISCARD. A setting changed in
// any other way (set_config(), a function) is not seen. SET is not tracked in 'transaction', but a reset also takes
// away what ProxySQL applied to the backend, which then is not what it is known to have.
PgSQL_Relay_Changes_Ptr PgSQL_Session::relay_parse_changes(const char* query) {
	const bool track_set = !untracked_transaction_pooling();
	bool found = may_change_settings(skip_lead(query), track_set);
	for (const char* p = query; !found && (p = strchr(p, ';')) != nullptr;)
		found = may_change_settings(skip_lead(++p), track_set);
	if (!found) return nullptr;

	auto changes = std::make_shared<PgSQL_Relay_Changes>();
	bool transaction_control = false;
	const char* scs = pgsql_variables.client_get_value(this, PGSQL_STANDARD_CONFORMING_STRINGS);
	// Without certainty of where each statement ends, there can be a SET that is not seen.
	bool uncertain = is_ambiguous_client_text(query, strlen(query)) ||
		(!relay.idle() && strchr(query, '\\')); // standard_conforming_strings can change before the backend reads it
	bool atomic_body = false;
	for (const std::string_view part : pgsql_split_statements(query, strlen(query), scs && strcmp(scs, "off") == 0, &atomic_body)) {
		const std::string statement(part);
		const char* p = statement.c_str();
		for (const char* word : { "BEGIN", "START", "COMMIT", "END", "ROLLBACK", "ABORT", "SAVEPOINT", "RELEASE", "PREPARE" })
			transaction_control = transaction_control || pgsql_stmt_first_keyword_is(p, word);
		if (!may_change_settings(p, track_set)) continue;

		if (pgsql_stmt_first_keyword_is(p, "DISCARD")) {
			p = skip_lead(p + 7);
			if (p && pgsql_stmt_first_keyword_is(p, "ALL")) {
				// Nothing before it is left. Behind another statement it fails: a role set before it can stay.
				const bool identity = changes->untracked_identity;
				*changes = PgSQL_Relay_Changes();
				changes->reset_all = changes->reset_identity = true;
				changes->untracked_identity = identity;
			}
			continue;
		}
		bool all = false;
		int idx = PGSQL_NAME_LAST_HIGH_WM;
		if (pgsql_classify_reset_form(p, all, idx)) {
			if (all) {
				changes->settings.clear();
				changes->untracked = false;
				changes->reset_all = true;
			} else if (idx != PGSQL_NAME_LAST_HIGH_WM) {
				changes->settings.push_back({ idx, true, "" });
			} else if (strcasestr(p, "application_name")) {
				changes->reset_application_name = true;
			}
			if (all || changes->reset_application_name) changes->set_application_name = false;
			continue;
		}
		if (pgsql_stmt_first_keyword_is(p, "RESET")) continue; // ROLE, SESSION AUTHORIZATION: the backend stays held

		const char* what = skip_lead(p + 3);
		if (!what || PgSQL_Variables::is_set_transaction_stmt(p) || pgsql_stmt_first_keyword_is(what, "LOCAL") ||
			pgsql_stmt_first_keyword_is(what, "CONSTRAINTS")) continue; // gone with the transaction
		const char* session = pgsql_stmt_first_keyword_is(what, "SESSION") ? skip_lead(what + 7) : nullptr;
		if (pgsql_stmt_first_keyword_is(what, "ROLE") || (session && (pgsql_stmt_first_keyword_is(session, "ROLE") ||
			pgsql_stmt_first_keyword_is(session, "AUTHORIZATION")))) {
			changes->untracked_identity = true;
			continue;
		}

		std::string text(p);
		RE2::GlobalReplace(&text, re_inline_comment, "");
		text.erase(text.find_last_not_of(" \t\r\n") + 1);
		std::map<std::string, std::vector<std::string>> set;
		if (pgsql_thread___set_parser_algorithm == 3 || pgsql_thread___query_processor_parser == 1) {
			set = parsersql_parse_set_pgsql(text);
		} else {
			thread->thr_SetParser->set_query(text);
			set = thread->thr_SetParser->parse1v2();
		}
		if (set.empty()) changes->untracked = changes->untracked_identity = changes->uncertain = true; // it can be any setting
		for (const auto& [name, values] : set) {
			std::string plain = name;
			PgSQL_Set_Stmt_Parser::unquote_if_quoted(plain);
			if (strcasecmp(plain.c_str(), "role") == 0 || strcasecmp(plain.c_str(), "session_authorization") == 0) {
				changes->untracked_identity = true; // RESET ALL does not reset these
				continue;
			}
			if (strcasecmp(name.c_str(), "application_name") == 0) { // the backend reports it
				changes->set_application_name = true;
				continue;
			}
			for (idx = 0; idx < PGSQL_NAME_LAST_HIGH_WM; idx++) {
				if (idx != PGSQL_NAME_LAST_LOW_WM && variable_name_exists(pgsql_tracked_variables[idx], name.c_str())) break;
			}
			if (idx == PGSQL_NAME_LAST_HIGH_WM || values.empty()) {
				changes->untracked = true;
				continue;
			}
			if (idx < PGSQL_NAME_LAST_LOW_WM && idx != PGSQL_SEARCH_PATH) { // the backend reports the value
				changes->settings.push_back({ idx, false, "" });
				continue;
			}
			std::string value = values.front();
			for (size_t i = 1; i < values.size(); ++i) value += ", " + values[i];
			if (!IS_PGTRACKED_VAR_OPTION_SET_NO_STRIP_VALUE(pgsql_tracked_variables[idx])) {
				PgSQL_Set_Stmt_Parser::unquote_if_quoted(value);
			}
			if (check_tracked_value(idx, value) == PgSQL_Apply_Result::APPLIED) {
				changes->settings.push_back({ idx, false, value });
			} else {
				changes->untracked = true;
			}
		}
	}
	// Which of the changes stay depends on how each transaction in the query ends.
	if (transaction_control && track_set) changes->untracked = changes->uncertain = true;
	uncertain = uncertain || atomic_body; // see classify_multi_stmts()
	if (uncertain && track_set) changes->untracked = changes->untracked_identity = changes->uncertain = true;
	if (!track_set && !changes->reset_all && !changes->reset_application_name && changes->settings.empty()) return nullptr;
	return changes;
}

// 'uncertain': the tracked settings can be others than those that ProxySQL has for this backend.
void PgSQL_Session::relay_hold_backend(bool identity, bool uncertain) {
	mybe->server_myds->myconn->set_status(true, STATUS_PGSQL_CONNECTION_USER_VARIABLE);
	relay_identity_changed = relay_identity_changed || identity;
	if (uncertain) relay_unknown_settings = PgSQL_Relay::unknown_settings();
	relay_unhold_at_commit = false;
}

// PostgreSQL 18 reports search_path. ProxySQL then already has the value, as the backend writes it.
bool PgSQL_Session::relay_setting_is_reported(int idx) const {
	return idx < PGSQL_NAME_LAST_LOW_WM &&
		(idx != PGSQL_SEARCH_PATH || mybe->server_myds->myconn->get_pg_parameter_status("search_path"));
}

void PgSQL_Session::relay_client_takes_reported(int idx) {
	const auto* server = mybe->server_myds->myconn;
	if (server->var_hash[idx]) pgsql_variables.client_set_hash_and_value(this, idx, server->variables[idx].value, server->var_hash[idx]);
}

// Applies the settings that the client changed, now that the backend has answered.
void PgSQL_Session::relay_apply_cycles() {
	if (relay.cycles.empty()) return;
	for (const auto& cycle : relay.cycles) {
		const bool in_transaction = cycle.status != 'I';
		// A COMMIT that fails ends the transaction with an error only.
		const bool rollback = cycle.rollback || (cycle.error && !in_transaction && !cycle.commit);
		if (rollback && !relay_saved_settings.empty()) {
			if (in_transaction || cycle.commit || (cycle.rollback && !cycle.changes.empty())) {
				// To a savepoint, or of another transaction: which of the changes were undone is not known.
				relay_hold_backend(false, true);
			} else {
				for (const auto& [idx, saved] : relay_saved_settings) {
					if (relay_setting_is_reported(idx)) {
						relay_client_takes_reported(idx);
						continue;
					}
					if (saved.client_set) pgsql_variables.client_set_value(this, idx, saved.client, false);
					else pgsql_variables.client_reset_value(this, idx, false);
					if (saved.server_set) pgsql_variables.server_set_value(this, idx, saved.server.c_str(), false);
					else pgsql_variables.server_reset_value(this, idx, false);
				}
			}
		}
		if (!cycle.error) {
			for (const auto& changes : cycle.changes) relay_apply_changes(*changes, in_transaction);
		}
		// Whether they were made before or after it is not known. In a transaction that failed, a SAVEPOINT behind
		// them can bring them back.
		if (cycle.rollback || (cycle.error && (cycle.commit || (in_transaction && cycle.several)))) {
			for (const auto& changes : cycle.changes) relay_hold_backend(changes->untracked_identity, true);
		}
		if (!in_transaction) {
			if (relay_unhold_at_commit && !rollback)
				mybe->server_myds->myconn->set_status(false, STATUS_PGSQL_CONNECTION_USER_VARIABLE);
			relay_unhold_at_commit = false;
			relay_saved_settings.clear();
		}
	}
	relay.cycles.clear();
	relay.report_cycles = !relay_saved_settings.empty();
	client_myds->myconn->reorder_dynamic_variables_idx();
	mybe->server_myds->myconn->reorder_dynamic_variables_idx();
}

void PgSQL_Session::relay_apply_changes(const PgSQL_Relay_Changes& changes, bool in_transaction) {
	auto* client = client_myds->myconn;
	if (changes.reset_all) {
		for (int i = 0; i < PGSQL_NAME_LAST_HIGH_WM; i++) {
			if (i != PGSQL_NAME_LAST_LOW_WM) relay_change_setting(i, true, "", in_transaction);
		}
		if (changes.reset_identity) relay_identity_changed = false;
		if (!relay_identity_changed) relay_unhold_at_commit = true; // in a transaction it can still be undone
	}
	const bool name_set = changes.set_application_name || (untracked_transaction_pooling() &&
		mybe->server_myds->myconn->application_name != PGSQL_BACKEND_APPLICATION_NAME);
	if ((changes.reset_all || changes.reset_application_name) && !name_set) {
		const char* name = client->conn_params.get_value(PG_APPLICATION_NAME);
		client->set_application_name(name ? name : PGSQL_BACKEND_APPLICATION_NAME);
	} else if (changes.set_application_name) { // not reported if a reset before it and the SET cancel out
		client->set_application_name(mybe->server_myds->myconn->application_name.c_str());
	}
	for (const auto& s : changes.settings) relay_change_setting(s.idx, s.reset, s.value, in_transaction);
	if (changes.untracked) relay_hold_backend(false, changes.uncertain);
	if (changes.untracked_identity) relay_hold_backend(true, false);
}

// A reset takes the backend to the values it was opened with, and the client expects the ones it gave at login.
void PgSQL_Session::relay_change_setting(int idx, bool reset, const std::string& value, bool in_transaction) {
	auto* client = client_myds->myconn;
	auto* server = mybe->server_myds->myconn;
	if (in_transaction && (reset || !relay_setting_is_reported(idx))) {
		const auto text = [](const PgSQL_Connection* c, int i) { return std::string(c->var_hash[i] ? c->variables[i].value : ""); };
		relay_saved_settings.emplace(idx, Relay_Saved_Setting { client->var_hash[idx] != 0, server->var_hash[idx] != 0,
			text(client, idx), text(server, idx) });
	}
	const bool reported = relay_setting_is_reported(idx);
	if (!reset) {
		if (reported) {
			relay_client_takes_reported(idx); // a reset before it gave the client another value
			return;
		}
		pgsql_variables.client_set_value(this, idx, value, false);
		pgsql_variables.server_set_value(this, idx, value.c_str(), false);
		return;
	}
	const auto name = static_cast<enum pgsql_variable_name>(idx);
	const auto [server_value, server_hash] = server->get_startup_parameter_and_hash(name);
	// Without tracking, only the report tells that there was a SET behind the reset.
	if (reported && untracked_transaction_pooling() && server->var_hash[idx] != server_hash) return;
	const auto [client_value, client_hash] = client->get_startup_parameter_and_hash(name);
	if (client_hash) pgsql_variables.client_set_hash_and_value(this, idx, client_value, client_hash);
	else pgsql_variables.client_reset_value(this, idx, false);
	if (reported) return;
	if (server_hash && idx < PGSQL_NAME_LAST_LOW_WM) pgsql_variables.server_set_hash_and_value(this, idx, server_value, server_hash);
	else pgsql_variables.server_reset_value(this, idx, false);
}

bool PgSQL_Session::relay_checkout_is_extended() const {
	if (session_fast_forward != SESSION_FORWARD_TYPE_TRANSACTION_RELAY || !mybe || !mybe->server_myds) return false;
	const auto* out = mybe->server_myds->PSarrayOUT;
	if (!out || !out->len) return false;
	const char type = *static_cast<const char*>(out->pdata[0].ptr);
	return type != 'Q' && type != 'F';
}

void PgSQL_Session::reset_relay() {
	relay.reset();
	relay_checkout_pending = false;
	relay_release_pending = false;
	relay_sync = RELAY_SYNC_NONE;
	relay_sync_error.clear();
	relay_saved_settings.clear();
	relay_identity_changed = false;
	relay_unknown_settings = 0;
	relay_unhold_at_commit = false;
}

void PgSQL_Session::abandon_relay_checkout() {
	auto* out = mybe->server_myds->PSarrayOUT;
	while (out && out->len) {
		PtrSize_t packet;
		out->remove_index_fast(0, &packet);
		l_free(packet.size, packet.ptr);
	}
	session_fast_forward = SESSION_FORWARD_TYPE_NONE;
	end_relay_request();
}
#endif

#if defined(PROXYSQL31) && PROXYSQL_PGSQL_DIRECT_RELAY
// A single readable socket, with no older work on either stream. Defer framing
// until after the read so a complete batch can go straight into the send ring.
bool PgSQL_Session::try_direct_relay() {
	if (status != FAST_FORWARD) {
#if PROXYSQL_PGSQL_TRANSACTION_POOLING
		if (status != WAITING_CLIENT_DATA || session_fast_forward != SESSION_FORWARD_TYPE_NONE ||
			!thread->has_local_connections() || !thread->waiter_lists.empty() || thread->pool_has_waiters())
			return false;
#else
		return false;
#endif
	}
	if (!client_myds || !mybe || !mybes || mybes->len != 1 || !mybe->server_myds ||
		session_type != PROXYSQL_SESSION_PGSQL || mirror || !healthy || killed ||
		offline_fatal_pending || copy_end_pending || poison_rollback_pending || tx_poisoned ||
#if PROXYSQL_PGSQL_TRANSACTION_POOLING
		relay_release_pending || relay_checkout_pending ||
		// An idle backend is held: handler() looks at a change of the pooling mode.
		pooling_config_version != thread->hostgroup_strings_version ||
#endif
		!hgs_expired_conns.empty() || waiter_node.session || pause_until > thread->curtime ||
		client_myds->pause_until > thread->curtime || pgsql_thread___throttle_max_bytes_per_second_to_client ||
		GloVars.global.data_packets_history_size) return false;
#ifdef PROXYSQLFFTO
	if (pgsql_thread___ffto_enabled) return false;
#endif
	auto *server = mybe->server_myds;
	const bool from_client = client_myds->pending_poll_revents != 0;
	auto *src = from_client ? client_myds : server;
	auto *dst = from_client ? server : client_myds;
	if (src->pending_poll_revents != POLLIN || dst->pending_poll_revents || src->encrypted ||
		(src->DSS >= STATE_MARIADB_BEGIN && src->DSS <= STATE_MARIADB_END) ||
		!src->active || !dst->active || src->net_failure || dst->net_failure || server->cancel_query ||
		src->queueIN.head || src->queueIN.pkt.size || dst->queueIN.head || dst->queueIN.pkt.size ||
		src->PSarrayIN->len || dst->PSarrayIN->len || proxysql_stream_output_pending(*src) ||
		proxysql_stream_output_pending(*dst) || !dst->queueOUT.storage ||
		dst->queueOUT.buffer != dst->queueOUT.storage) return false;

	const bool checkout = status == WAITING_CLIENT_DATA;
	if (checkout) {
#if PROXYSQL_PGSQL_TRANSACTION_POOLING
		if (!can_start_relay()) return false;
		// Only the common, unlocked route to an already initialized backend.
		if (!from_client || server->myconn || server->mypolls || !server->queueIN.storage ||
			client_myds->DSS != STATE_SLEEP || !extended_query_frame.empty() ||
			transaction_persistent_hostgroup != -1 || locked_on_hostgroup != -1 ||
			current_hostgroup != default_hostgroup || mybe->hostgroup_id != current_hostgroup) return false;
#else
		return false;
#endif
	} else if (!session_fast_forward || !server->myconn || !server->mypolls) {
		return false;
	}

	thread->consume_data_stream_readiness(src, true);
	if (!healthy) return true;
	// Readiness has already been consumed. On a miss, frame the same bytes
	// exactly once and let handler() continue with its usual packet queues.
	if (src->queueIN.head && relay_complete_batch(src, dst)) return true;
	src->read_pkts();
	if (!src->active) set_unhealthy();
	return false;
}

bool PgSQL_Session::relay_complete_batch(PgSQL_Data_Stream *src, PgSQL_Data_Stream *dst) {
	unsigned size = src->queueIN.head;
	if (size > dst->queueOUT.capacity) return false;
	auto *buf = static_cast<unsigned char*>(src->queueIN.buffer);
	const bool from_client = src == client_myds;
	unsigned messages = 0;
#if PROXYSQL_PGSQL_TRANSACTION_POOLING
	const bool checkout = status == WAITING_CLIENT_DATA;
	const bool pooling = checkout || session_fast_forward == SESSION_FORWARD_TYPE_TRANSACTION_RELAY;
	char ready = 0;
	bool relay_concerned = false;
	if (checkout && !strchr("QPBDECF", buf[0])) return false; // see relay_needs_backend()
#endif
	// Validate the entire span before changing ownership or query counts.
	for (unsigned off = 0; off < size; ++messages) {
		if (size - off < 5 || !buf[off]) return false;
		uint32_t len;
		memcpy(&len, buf + off + 1, sizeof(len));
		len = ntohl(len);
		if (len < 4 || len >= size - off) return false;
		const char type = buf[off];
		if (session_fast_forward == SESSION_FORWARD_TYPE_COPY_FROM_STDIN_STDOUT) {
			// COPY completion and pipelined commands need the usual ordering.
			if ((from_client && type != 'd') || (!from_client && type == 'Z')) return false;
		}
#if PROXYSQL_PGSQL_TRANSACTION_POOLING
		if (pooling) {
			if (from_client) {
				if (type == 'X') return false;
			} else if (type == 'S') {
				return false; // the framed path handles ParameterStatus
			} else if (type == 'Z') {
				if (len != 5 || off + 6 != size) return false;
				ready = buf[off + 5];
				if (ready != 'I' && ready != 'T' && ready != 'E') return false;
			}
			if (!from_client) {
				relay_concerned = relay_concerned || relay.concerns(reinterpret_cast<const char*>(buf + off), size - off);
			}
		}
#endif
		off += len + 1;
	}

#if PROXYSQL_PGSQL_TRANSACTION_POOLING
	if (checkout) {
		session_fast_forward = SESSION_FORWARD_TYPE_TRANSACTION_RELAY;
		if (!attach_relay_local_backend()) {
			session_fast_forward = SESSION_FORWARD_TYPE_NONE;
			return false;
		}
		if (!healthy) return true;
		thread->mypolls.add(POLLIN | POLLOUT, dst->fd, dst, thread->curtime);
	}
	const std::string* rewritten = nullptr;
	if (pooling && from_client) {
		rewritten = relay_client_messages(reinterpret_cast<const char*>(buf), size);
		if (rewritten && rewritten->size() > dst->queueOUT.capacity) {
			void* copy = l_alloc(rewritten->size());
			memcpy(copy, rewritten->data(), rewritten->size());
			dst->PSarrayOUT->add(copy, rewritten->size());
			src->queueIN.head = src->queueIN.tail = 0;
			src->pkts_recv += messages;
			return false; // handler() sends it
		}
		if (rewritten) size = rewritten->size();
	} else if (pooling) {
		auto& stmts = src->myconn->relay_stmts;
		if (relay_concerned) relay.backend_messages(reinterpret_cast<char*>(buf), size, stmts);
		else if (ready) relay.cycle_ended(ready, stmts);
		relay_apply_cycles();
	}
	const void* bytes = rewritten ? static_cast<const void*>(rewritten->data()) : buf;
#else
	const void* bytes = buf;
#endif
	// The destination owns all bytes before a backend can be detached.
	// write_to_net_poll keeps the suffix on a short write and arms POLLOUT.
	memcpy(dst->queueOUT.storage, bytes, size);
	dst->queueOUT.head = size;
	src->queueIN.head = src->queueIN.tail = 0;
	src->pkts_recv += messages;
#if PROXYSQL_PGSQL_TRANSACTION_POOLING
	// The relay packet queue counts a coalesced batch as one send.
	dst->pkts_sent += pooling && !checkout ? 1 : messages;
	if (ready) finish_relay_ready(ready);
#else
	dst->pkts_sent += messages;
#endif
	if (size) dst->write_to_net_poll();
	return true;
}
#endif

#ifdef PROXYSQL31
int PgSQL_Session::handler(bool io_only) try {
#else
int PgSQL_Session::handler() try {
#endif
#if ENABLE_TIMER
	Timer timer(thread->Timers.Sessions_Handlers);
#endif // ENABLE_TIMER
	int handler_ret = 0;
	bool wrong_pass = false;
	bool in_pending_state = false;
	if (to_process == 0) return 0; // this should be redundant if the called does the same check
#ifdef PROXYSQL31
#if PROXYSQL_PGSQL_DIRECT_RELAY
	if (!io_only && try_direct_relay()) return healthy ? 0 : -1;
#endif
	// Preserve idle-backend error/notification handling before a frontend
	// request can change the session state. Include pinned non-current backends.
	if (mybes) {
		for (unsigned i = 0; i < mybes->len; ++i) {
			auto *backend = static_cast<PgSQL_Backend*>(mybes->index(i));
			if (backend->server_myds && backend->server_myds->pending_poll_revents)
				thread->consume_data_stream_readiness(backend->server_myds);
			if (!healthy) return -1;
		}
	}
	if (client_myds && client_myds->pending_poll_revents)
		thread->consume_data_stream_readiness(client_myds);
	if (!healthy) return -1;
	if (io_only) return 0;
#endif
	if (pooling_config_version != thread->hostgroup_strings_version &&
		session_type == PROXYSQL_SESSION_PGSQL && client_myds && status != CONNECTING_CLIENT &&
		default_hostgroup >= 0) {
		if (pooling_mode_matches_hostgroup(default_hostgroup)) {
			pooling_config_version = thread->hostgroup_strings_version;
		} else if ((status == WAITING_CLIENT_DATA
#if PROXYSQL_PGSQL_TRANSACTION_POOLING
			|| (session_fast_forward == SESSION_FORWARD_TYPE_TRANSACTION_RELAY && relay_backend_idle())
#endif
			) && !mirror && !offline_fatal_pending &&
			!NumActiveTransactions() && !extq_held_unsynced()) {
			// The session state was kept under the rules of the old mode. End the session, but
			// let an open transaction finish first. A backend kept only for its session state (a
			// temporary table, LISTEN) goes with the session.
			client_myds->setDSS_STATE_QUERY_SENT_NET();
			client_myds->myprot.generate_error_packet(true, false,
				"terminating connection because the pooling mode of its hostgroup changed",
				PGSQL_ERROR_CODES::ERRCODE_ADMIN_SHUTDOWN, true);
			offline_fatal_pending = true;
		}
	}
	if (offline_fatal_pending) {
		writeout();
		// Include encrypted bytes retained after a short write. The normal poll
		// loop resumes draining on POLLOUT; do not process more client commands.
		if (client_myds->net_failure) return -1;
		return proxysql_stream_output_pending(*client_myds) ? 0 : -1;
	}
	proxy_debug(PROXY_DEBUG_NET, 1, "Thread=%p, Session=%p -- Processing session %p\n", this->thread, this, this);
	//unsigned int j;
	//unsigned char c;

//	FIXME: Sessions without frontend are an ugly hack
	if (session_fast_forward == SESSION_FORWARD_TYPE_NONE) {
		if (client_myds == NULL) {
			// if we are here, probably we are trying to ping backends
			proxy_debug(PROXY_DEBUG_MYSQL_CONNECTION, 5, "Processing session %p without client_myds\n", this);
			assert(mybe);
			assert(mybe->server_myds);
			goto handler_again;
		}
		else {
			if (mirror == true) {
				if (status == WAITING_CLIENT_DATA) {
					// we are being called a second time with WAITING_CLIENT_DATA
					handler_ret = 0;
					return handler_ret;
				}
			}
		}
	}
	if (!hgs_expired_conns.empty())
		housekeeping_before_pkts();

	// Also before the next packet is read: it must not reach a backend that is still in the
	// transaction a poisoned session ended.
	if (status == WAITING_CLIENT_DATA && poison_rollback_pending && start_poison_rollback()) {
		goto handler_again;
	}

__handler_again_get_pkts_from_client:
	handler_ret = get_pkts_from_client(wrong_pass, pkt);
	if (handler_ret != 0) {
		return handler_ret;
	}

handler_again:

	switch (status) {
	case RESYNCHRONIZING_CONNECTION:
	{
		int rc = handler_again___status_RESYNCHRONIZING_CONNECTION();
		if (rc == -1) { // if the sync fails, we destroy the session
			handler_ret = -1;
			return handler_ret;
		}
	}
		break;
	case PROCESSING_EXTENDED_QUERY_SYNC:
	{
		int rc = handler___status_PROCESSING_EXTENDED_QUERY_SYNC();
		if (rc == -1) {
			handler_ret = -1;
			return handler_ret;
		}

		// Extended query synchronization complete; clean up and prepare for next command
		if (rc == 0) {
			if (extended_query_frame.empty() == false) {
				NEXT_IMMEDIATE(PROCESSING_EXTENDED_QUERY_SYNC);
			}

			if (extq_flush_segment) {
				// The segment the client ended with Flush is done; its last message was answered
				// locally. The connection keeps the group's work until the client's Sync, unless the
				// segment only parsed or described: then that work ends with a Sync now.
				if (PgSQL_Backend* _mybe = find_backend(current_hostgroup)) {
					if (_mybe->server_myds && _mybe->server_myds->myconn) {
						PgSQL_Connection* c = _mybe->server_myds->myconn;
						if (c->is_pipeline_active() && extq_segment_releasable()) {
							NEXT_IMMEDIATE(extq_sync_step(false));
						}
						finishQuery(_mybe->server_myds, c, c->is_pipeline_active());
					}
				}
				extq_segment_done();
				goto handler_again;
			}
			proxy_debug(PROXY_DEBUG_MYSQL_COM, 5, "Extended query sync completed for session %p\n", this);
			// we are done with extended query sync
			extq_group_end();

			if (PgSQL_Backend* _mybe = find_backend(current_hostgroup)) {
				if (PgSQL_Data_Stream* myds = _mybe->server_myds) {
					if (myds->myconn) {
#ifdef DEBUG
						assert(dbg_extended_query_backend_conn == myds->myconn);
#endif
						// The frame ended in a message answered locally, with no ReadyForQuery because
						// the backend has not concluded the work before it. The Sync goes there now and
						// its reply goes to the client, so a commit that fails is reported, not hidden.
						if (myds->myconn->is_pipeline_active() == true) {
							NEXT_IMMEDIATE(extq_sync_step(true));
						}

						// Return to pool if connection is reusable
						finishQuery(myds, myds->myconn, false);
					}
				}
			}
		}

		goto handler_again;
	}
		break;
	case WAITING_CLIENT_DATA:
		// housekeeping
		handler___status_WAITING_CLIENT_DATA();
		break;
	case FAST_FORWARD:
	{
#if PROXYSQL_PGSQL_TRANSACTION_POOLING
		if (relay_checkout_pending) {
			auto* server = mybe->server_myds;
			if (server->mypolls == NULL) {
				thread->mypolls.add(POLLIN | POLLOUT, server->fd, server, thread->curtime);
			}
			if (relay_sync == RELAY_SYNC_NONE && server->PSarrayOUT->len) {
				// Put the unsent request back before any pipelined input: it is sent once the backend is ready.
				assert(server->PSarrayOUT->len == 1);
				PtrSize_t pending;
				server->PSarrayOUT->remove_index(0, &pending);
				auto* in = client_myds->PSarrayIN;
				in->add(pending.ptr, pending.size);
				memmove(in->pdata + 1, in->pdata, (in->len - 1) * sizeof(PtrSize_t));
				in->pdata[0] = pending;
			}
			const Relay_Sync ready = relay_sync_backend();
			if (ready == Relay_Sync::WAIT) break;
			if (ready == Relay_Sync::DONE) {
				relay_checkout_pending = false;
				mybe->server_myds->killed_at = 0;
				begin_relay_transaction();
			}
			goto __handler_again_get_pkts_from_client;
		}
#endif
			// Every cancel goes to the backend, which ignores it when idle. No query start
			// resets killed_at here, so reset it or only the first cancel would be sent.
			if (mybe->server_myds->cancel_query) {
				mybe->server_myds->killed_at = 0;
				handler_again___new_thread_to_cancel_query();
			}
			if (mybe->server_myds->mypolls == NULL) {
				// register the PgSQL_Data_Stream
				thread->mypolls.add(POLLIN | POLLOUT, mybe->server_myds->fd, mybe->server_myds, thread->curtime);
			}

		constexpr unsigned char ready_packet[] = { 0x5A, 0x00, 0x00, 0x00, 0x05 };
		bool is_copy_ready_packet = false;
		char copy_ready_status = 'I';
#if PROXYSQL_PGSQL_TRANSACTION_POOLING
		bool relay_ready_found = false;
		char relay_ready_status = 'I';
		if (session_fast_forward == SESSION_FORWARD_TYPE_TRANSACTION_RELAY) {
			PtrSizeArray* in = mybe->server_myds->PSarrayIN;
			for (unsigned int i = 0; i < in->len;) {
				PtrSize_t& data = in->pdata[i];
				unsigned char* b = static_cast<unsigned char*>(data.ptr);
				unsigned int start = 0, kept = 0;
				const auto relay_up_to = [&](unsigned int end) {
					unsigned int size = end - start;
					relay.backend_messages(reinterpret_cast<char*>(b + start), size, mybe->server_myds->myconn->relay_stmts);
					if (kept != start) memmove(b + kept, b + start, size);
					kept += size;
					start = end;
				};
				for (unsigned int off = 0; off + 5 <= data.size;) {
					const unsigned char type = b[off];
					uint32_t len;
					memcpy(&len, b + off + 1, sizeof(len));
					len = ntohl(len);
					if (type == 0 || len < 4 || len >= data.size - off) break;
					if (type == 'S') relay_track_parameter_status(b + off + 5, len - 4);
					if (type == 'Z' && len == 5) {
						relay_ready_found = true;
						relay_ready_status = static_cast<char>(b[off + 5]);
						// What this cycle reset comes before what the next one reports.
						relay_up_to(off + len + 1);
						relay_apply_cycles();
					}
					off += len + 1;
				}
				relay_up_to(data.size);
				data.size = kept;
				if (data.size) {
					++i;
				} else {
					l_free(0, data.ptr);
					in->remove_index_range(i, 1);
				}
			}
		}
#endif
		// if session_fast_forward type is COPY STDIN, we need to check if it is ready packet
		if (session_fast_forward == SESSION_FORWARD_TYPE_COPY_FROM_STDIN_STDOUT) {
			for (unsigned int i = mybe->server_myds->PSarrayIN->len; i-- > 0 && is_copy_ready_packet == false;) {
				const PtrSize_t& data = mybe->server_myds->PSarrayIN->pdata[i];
				if (data.size == 6 && memcmp(data.ptr, ready_packet, sizeof(ready_packet)) == 0) {
					is_copy_ready_packet = true;
					copy_ready_status = static_cast<const char*>(data.ptr)[5];
				}
			}
		}
		if (is_copy_ready_packet) {
			// The backend has ended the COPY, so it ignores any client COPY message or Flush still
			// queued for it, such as a CopyDone that arrived with its error. Sent after the TLS is
			// given back, that message goes out unencrypted and the backend drops the connection.
			// Discard them, as normal mode discards the ones that arrive later.
			PtrSizeArray* out = mybe->server_myds->PSarrayOUT;
			unsigned int n = 0;
			for (; n < out->len; n++) {
				const char type = *(const char*)out->index(n)->ptr;
				if (type != 'd' && type != 'c' && type != 'f' && type != 'H') break;
				l_free(out->index(n)->size, out->index(n)->ptr);
			}
			out->remove_index_range(0, n);
			// A message it has started to receive must still be completed, or it reads what follows as
			// the rest of it: an early end (an error, a cancel) can leave one half sent. Its reply waits
			// here until then, so the client sends nothing new. See the check after writeout().
			copy_end_pending = backend_data_unsent(mybe->server_myds);
			if (copy_end_pending) {
				proxy_debug(PROXY_DEBUG_MYSQL_CONNECTION, 5, "Session=%p -- COPY ended with client data still unsent; holding the reply\n", this);
				break;
			}
		}
#ifdef PROXYSQLFFTO
			if (pgsql_thread___ffto_enabled && !ffto_bypassed && m_ffto) {
				for (unsigned int i = 0; i < mybe->server_myds->PSarrayIN->len; i++) {
					PtrSize_t pkt_s;
					pkt_s.ptr = mybe->server_myds->PSarrayIN->pdata[i].ptr;
					pkt_s.size = mybe->server_myds->PSarrayIN->pdata[i].size;
					observe_ffto_server_packet(pkt_s);
					if (ffto_bypassed) break;
				}
			}
#endif
			client_myds->PSarrayOUT->copy_add(mybe->server_myds->PSarrayIN, 0, mybe->server_myds->PSarrayIN->len);
			mybe->server_myds->PSarrayIN->remove_index_range(0, mybe->server_myds->PSarrayIN->len);

		// if ready packet is found, we need to switch back to normal mode
		if (is_copy_ready_packet) {
			// Relayed as is, the ReadyForQuery never reached the native connection's own state: it must
			// still learn the backend concluded, or work held before the COPY reads as unsynced for good.
			PgSQL_Connection* c = mybe->server_myds->myconn;
			if (c && c->native_mode) {
				c->set_ready_for_query_status(copy_ready_status);
			}
			switch_fast_forward_to_normal_mode();
		}
#if PROXYSQL_PGSQL_TRANSACTION_POOLING
		else if (relay_ready_found) finish_relay_ready(relay_ready_status);
#endif
	}
		break;
	case CONNECTING_CLIENT:
		//fprintf(stderr,"CONNECTING_CLIENT\n");
		// FIXME: to implement
		break;
	case PINGING_SERVER:
	{
		int rc = handler_again___status_PINGING_SERVER();
		if (rc == -1) { // if the ping fails, we destroy the session
			handler_ret = -1;
			return handler_ret;
		}
	}
	break;

	case RESETTING_CONNECTION:
	{
		int rc = handler_again___status_RESETTING_CONNECTION();
		if (rc == -1) { // we always destroy the session
			handler_ret = -1;
			return handler_ret;
		}
	}
	break;

	case PROCESSING_STMT_PREPARE:
	case PROCESSING_STMT_EXECUTE:
	case PROCESSING_STMT_DESCRIBE:
	case PROCESSING_STMT_BIND:
	case PROCESSING_STMT_CLOSE:
	case PROCESSING_EXTQ_BATCH:
	case PROCESSING_QUERY: {
		//fprintf(stderr,"PROCESSING_QUERY\n");
		if (pause_until > thread->curtime) {
			handler_ret = 0;
			return handler_ret;
		}
		if (pgsql_thread___connect_timeout_server_max) {
			if (mybe->server_myds->max_connect_time == 0)
				mybe->server_myds->max_connect_time = thread->curtime + (long long)pgsql_thread___connect_timeout_server_max * 1000;
		}
		else {
			mybe->server_myds->max_connect_time = 0;
		}

		bool conn_active = (mybe->server_myds->myconn != NULL) && (mybe->server_myds->myconn->async_state_machine != ASYNC_IDLE);
		bool query_timed_out = conn_active && mybe->server_myds->wait_until && (thread->curtime >= mybe->server_myds->wait_until);
		bool query_cancelled = conn_active && mybe->server_myds->cancel_query;

		if (query_timed_out || killed || query_cancelled) {
			// we only log in case on timing out here. Logging for 'killed' is done in the places that hold that contextual information.
			if (killed == false) {
				std::string query{};

				if (status == PROCESSING_EXTQ_BATCH) {
					// the first statement of the batch whose reply has not settled
					for (const PgSQL_Extq_Entry& e : extq_entries) {
						if (e.type && e.logged == false) {
							query = std::string{ e.stmt->query, e.stmt->query_length };
							break;
						}
					}
				} else if (CurrentQuery.extended_query_info.stmt_info == NULL) { // text protocol
					query = std::string{ mybe->server_myds->myconn->query.ptr, mybe->server_myds->myconn->query.length };
				} else { // prepared statement
					query = std::string{ CurrentQuery.extended_query_info.stmt_info->query, CurrentQuery.extended_query_info.stmt_info->query_length };
				}

				std::string client_addr{ "" };
				int client_port = 0;

				if (client_myds) {
					client_addr = client_myds->addr.addr ? client_myds->addr.addr : "";
					client_port = client_myds->addr.port;
				}

				const char* reason = mybe->server_myds->cancel_query ? "canceled by user" : "timed out";

				proxy_warning(
					"Terminating running query '%s' on connection %s:%d from client %s:%d because it was %s.\n",
					query.c_str(),
					mybe->server_myds->myconn->parent->address,
					mybe->server_myds->myconn->parent->port,
					client_addr.c_str(),
					client_port,
					reason
				);
			}
			// it calls handler_again___new_thread_to_cancel_query() to initiate the killing of the connection
			// associated with the session that timed out.
			handler_again___new_thread_to_cancel_query();
		}
		if (mybe->server_myds->DSS == STATE_NOT_INITIALIZED) {
			// we don't have a backend yet
			// It saves the current processing status of the session (status) onto the previous_status stack
			// Sets the previous status of the PgSQL session according to the current status.
			set_previous_status_mode3();
			// It transitions the session to the CONNECTING_SERVER state immediately.
			NEXT_IMMEDIATE(CONNECTING_SERVER);
		} else {
			PgSQL_Data_Stream* myds = mybe->server_myds;
			PgSQL_Connection* myconn = myds->myconn;
			bool processing_extended_query = is_extended_query_status(status);
			mybe->server_myds->max_connect_time = 0;
			// we insert it in mypolls only if not already there
			if (myds->mypolls == NULL) {
				thread->mypolls.add(POLLIN | POLLOUT, mybe->server_myds->fd, mybe->server_myds, thread->curtime);
			}
			if (default_hostgroup >= 0) {
				if (handler_again___verify_backend_user_db()) {
					goto handler_again;
				}
				if (mirror == false) { // do not care about autocommit and charset if mirror
					proxy_debug(PROXY_DEBUG_MYSQL_CONNECTION, 5, "Session %p , default_HG=%d server_myds DSS=%d , locked_on_HG=%d\n", this, default_hostgroup, mybe->server_myds->DSS, locked_on_hostgroup);
					if (mybe->server_myds->DSS == STATE_READY || mybe->server_myds->DSS == STATE_MARIADB_GENERIC) {
						if (handler_again___verify_init_connect()) {
							goto handler_again;
						}
						// The batch that only carries a Sync to a held connection sends no statement: a SET
						// there would run inside the group's transaction and end it. The next statement syncs.
						const bool sync_only_batch = status == PROCESSING_EXTQ_BATCH && extq_entries.empty();
						if ((locked_on_hostgroup == -1 || locked_on_hostgroup_and_all_variables_set == false) && sync_only_batch == false) {
							// Inside a frame (the connection holds work no Sync concluded, or the client's Flush left
							// the group open) the backend cannot take a sync: a difference there comes from a reset
							// that left the backend at its start value. Only another reset form, a Close or the Sync
							// may follow it; anything else is refused (D2's strict rule). Classified once, and only
							// when a setting differs.
							int may_follow = -1;
							auto stale_in_frame = [&]() -> int {
								if (extq_query_ends_group) return 1;   // ProxySQL answers a simple SET itself
								// Not extq_group_open: a segment answered here, or released after it only parsed
								// or described, leaves the group open on no connection, and the next message's
								// sync is an ordinary one.
								if (extq_held_unsynced() == false && extq_group_holds_work == false) return 0;
								if (may_follow < 0) may_follow = extq_may_follow_reset();
								return may_follow ? 2 : 1;
							};
							for (auto i = 0; i < PGSQL_NAME_LAST_LOW_WM; i++) {
								auto client_hash = client_myds->myconn->var_hash[i];
#ifdef DEBUG
								if (GloVars.global.gdbg) {
									proxy_debug(PROXY_DEBUG_MYSQL_CONNECTION, 7, "Session %p , variable %s has value %s\n", this, pgsql_tracked_variables[i].set_variable_name, client_myds->myconn->variables[i].value);
								}
#endif // DEBUG
								if (client_hash && client_hash != myconn->var_hash[i] && !myconn->var_absent[i]) {
									const int in_frame = stale_in_frame();
									if (in_frame == 1) {
										extq_refuse_query_variable_sync(myds);
										goto __exit_DSS__STATE_NOT_INITIALIZED;
									}
									if (in_frame == 0 && pgsql_variables.verify_variable(this, i)) {
										goto handler_again;
									}
								}
							}
							PgSQL_Connection* c_con = client_myds->myconn;
							vector<uint32_t>::const_iterator it_c = c_con->dynamic_variables_idx.begin();  // client connection iterator
							for (; it_c != c_con->dynamic_variables_idx.end(); it_c++) {
								auto i = *it_c;
								if (c_con->var_hash[i] != myconn->var_hash[i] && !myconn->var_absent[i]) {
									const int in_frame = stale_in_frame();
									if (in_frame == 1) {
										extq_refuse_query_variable_sync(myds);
										goto __exit_DSS__STATE_NOT_INITIALIZED;
									}
									if (in_frame == 0 && pgsql_variables.verify_variable(this, i)) {
										goto handler_again;
									}
								}
							}

#if PROXYSQL_PGSQL_TRANSACTION_POOLING
							if (!myconn->has_same_application_name(c_con) && stale_in_frame() == 0) {
								changing_variable_idx = PGSQL_NAME_LAST_HIGH_WM; // see sync_application_name()
								previous_status.push(status);
								NEXT_IMMEDIATE(SETTING_VARIABLE);
							}
#endif

							if (locked_on_hostgroup != -1) {
								locked_on_hostgroup_and_all_variables_set = true;
							}
						}
					}
					// The first message of a unit that may be buffered, now that it has a connection: from
					// here on the unit goes out in one batch. A libpq connection cannot carry one (a
					// Unix-socket server, or a connection pooled before the native protocol was turned on):
					// a pooled one is swapped for a native one, otherwise the unit runs one message at a time.
					if (extq_allowed && extq_buffering == false && (status == PROCESSING_STMT_PREPARE ||
						status == PROCESSING_STMT_DESCRIBE || status == PROCESSING_STMT_EXECUTE ||
						status == PROCESSING_STMT_BIND || status == PROCESSING_STMT_CLOSE)) {
						if (myconn->native_mode) {
							extq_buffering = true;
							extq_buffer_message();
							if (extended_query_frame.empty()) {
								// Its only message: the unit ends with the client's Sync, or with its Flush,
								// unless it only parsed or described.
								extq_finish(extq_flush_segment == false || extq_segment_releasable());
								NEXT_IMMEDIATE(PROCESSING_EXTQ_BATCH);
							}
							NEXT_IMMEDIATE(PROCESSING_EXTENDED_QUERY_SYNC);
						}
						const char* address = myconn->parent->address;
						if (pgsql_thread___use_native_backend_protocol && address && address[0] != '/' && address[0] != '@') {
							myds->destroy_MySQL_Connection_From_Pool(false);
							NEXT_IMMEDIATE(status);
						}
						extq_allowed = false;
					}
					if (status == PROCESSING_STMT_DESCRIBE || status == PROCESSING_STMT_EXECUTE ||
						status == PROCESSING_STMT_BIND) {
						uint32_t backend_stmt_id = myconn->local_stmts->find_backend_stmt_id_from_global_id(CurrentQuery.extended_query_info.stmt_global_id);
						// Backend statement ids are local to a backend connection. Always take the id
						// from 'myconn', including 0: a stale id left by a previous backend connection
						// (e.g. after a query retry) must not be reused by the implicit prepare below,
						// or 'proxysql_ps_<id>' can collide with a statement that already exists on
						// this connection (42P05). See issue #6197.
						CurrentQuery.extended_query_info.stmt_backend_id = backend_stmt_id;
						if (backend_stmt_id == 0) {
							// the connection doesn't have the prepared statements prepared
							// we try to create it now
							if (CurrentQuery.extended_query_info.stmt_info == NULL) {
								// this should never happen
								proxy_error("Session %p, status %d, CurrentQuery.stmt_info is NULL\n", this, status);
								assert(0);
							}
							// DESCRIBE and BIND carry no query text of their own; the implicit
							// Parse needs it copied from the resolved global statement (EXECUTE
							// already set QueryPointer/QueryLength in its post-sync handler).
							if (status == PROCESSING_STMT_DESCRIBE || status == PROCESSING_STMT_BIND) {
								CurrentQuery.QueryLength = CurrentQuery.extended_query_info.stmt_info->query_length;
								CurrentQuery.QueryPointer = (unsigned char*)CurrentQuery.extended_query_info.stmt_info->query;
								// NOTE: Update 'first_comment' with the 'first_comment' from the retrieved
								// 'stmt_info' from the found prepared statement. 'CurrentQuery' requires its
								// own copy of 'first_comment' because it will later be free by 'QueryInfo::end'.
								if (CurrentQuery.extended_query_info.stmt_info->first_comment) {
									CurrentQuery.QueryParserArgs.first_comment = strdup(CurrentQuery.extended_query_info.stmt_info->first_comment);
								}
							}
							if (CurrentQuery.extended_query_info.stmt_info->parse_param_types.empty() == false) {
								CurrentQuery.extended_query_info.parse_param_types = CurrentQuery.extended_query_info.stmt_info->parse_param_types;
							}
							if (CurrentQuery.extended_query_info.stmt_global_id != CurrentQuery.extended_query_info.stmt_info->statement_id) {
								PROXY_TRACE();
								assert(0);
							}
							CurrentQuery.extended_query_info.flags |= PGSQL_EXTENDED_QUERY_FLAG_IMPLICIT_PREPARE;
							previous_status.push(status);
							NEXT_IMMEDIATE(PROCESSING_STMT_PREPARE);
						}
					}
				}
			}
			if (status == PROCESSING_QUERY || status == PROCESSING_STMT_PREPARE) {
				// Switch to fast forward mode if the query matches copy ... stdin command
				re2::StringPiece matched;
				const char* digest_text = CurrentQuery.get_digest_text();
				// The handler passes here again each time the backend sends part of the reply. The text was
				// already checked before the query was sent (a statement only starts from ASYNC_IDLE, as the
				// timeout below also assumes), so only that first pass looks for COPY.
				bool run_match = (myconn->async_state_machine == ASYNC_IDLE);
				const char* query_to_match;
				if (digest_text) {
					if (run_match && strcasestr(digest_text, "COPY ") == NULL)
						run_match = false;
					query_to_match = digest_text;
				} else {
					query_to_match = (char*)CurrentQuery.QueryPointer;
					// Without a digest, retain the regex for any possible COPY.
					// Searching only the keyword is conservative across raw SQL
					// whitespace, comments, and multiple statements.
					if (run_match && strcasestr(query_to_match, "COPY") == NULL)
						run_match = false;
				}
				if (run_match && copy_cmd_matcher->match(query_to_match, &matched)) {

					if (status == PROCESSING_STMT_PREPARE) {
						// Before the frame reset, which can drop a mid-batch backend.
						const char txn_state = txn_state_for_local_error();
						// A part ended with Flush leaves the ReadyForQuery to the client's Sync.
						const bool send_ready_packet = extq_flush_segment == false;
						reset_extended_query_frame();
						proxy_error("'%s' command is not supported in Extended Query protocol mode. Use Simple Query mode to run this command\n",
							query_to_match ? query_to_match : "");
						client_myds->setDSS_STATE_QUERY_SENT_NET();
						client_myds->myprot.generate_error_packet(true, send_ready_packet, "Feature not supported", PGSQL_ERROR_CODES::ERRCODE_FEATURE_NOT_SUPPORTED,
							false, true, NULL, txn_state);
						RequestEnd(myds, true);
						finishQuery(myds, myconn, false);
						goto __exit_DSS__STATE_NOT_INITIALIZED;
					}

					// D8: in fast forward the ReadyForQuery is not read here and RequestEnd() drops multi_query, so
					// nothing of the query can be applied (the matcher also takes `SELECT 1 AS copy FROM t AS stdin`):
					// the backend is authoritative from now on. Locked only once the switch succeeds: a refused switch
					// sends nothing. Warned here: the switch ends CurrentQuery, which the warning prints.
					const bool lock_batch = multi_query.active && locked_on_hostgroup == -1;
					if (lock_batch) warn_multi_statement_lock("a COPY .. FROM .. STDIN|STDOUT match (fast forward)");
					if (!switch_normal_to_fast_forward_mode(pkt, std::string_view(matched.data(), matched.size()), SESSION_FORWARD_TYPE_COPY_FROM_STDIN_STDOUT)) {
						// Failed to switch to fast forward mode due to pending packets
						client_myds->setDSS_STATE_QUERY_SENT_NET();
						client_myds->myprot.generate_error_packet(true, true, "Unexpected packet sequence during COPY command",
							PGSQL_ERROR_CODES::ERRCODE_PROTOCOL_VIOLATION, false, true, NULL, txn_state_for_local_error());
						RequestEnd(myds, true);
						finishQuery(myds, myconn, false);
						goto __exit_DSS__STATE_NOT_INITIALIZED;
					}
					if (lock_batch) lock_multi_stmts(myconn, nullptr);
					break;
				}
			}

			const bool batch = (status == PROCESSING_EXTQ_BATCH);
			if (myconn->async_state_machine == ASYNC_IDLE) {
				const bool libpq_retry = batch && myconn->native_mode == false;
				if (batch && (libpq_retry || extq_render(myconn) == false)) {
					// Nothing was sent, and the batch cannot be: a retry landed on a libpq connection (a
					// Unix-socket server), which cannot carry it, or a message cannot be encoded for the
					// backend. The unit fails, as when no connection can be had.
					if (libpq_retry) {
						client_myds->myprot.generate_error_packet(true, true, "Lost connection to PostgreSQL server during query",
							PGSQL_ERROR_CODES::ERRCODE_CONNECTION_FAILURE, false);
					} else {
						client_myds->myprot.generate_error_packet(true, true, "invalid Bind message",
							PGSQL_ERROR_CODES::ERRCODE_PROTOCOL_VIOLATION, false);
					}
					RequestEnd(myds, true);
					finishQuery(myds, myconn, false);
					reset_extended_query_frame(true);
					extq_clear();
					goto __exit_DSS__STATE_NOT_INITIALIZED;
				}
				// D8, now that the backend is known and synced. A lock taken after the query was classified
				// (DISCARD and DEALLOCATE lock a multi-statement query) leaves the backend authoritative.
				if (multi_query.active && status == PROCESSING_QUERY) {
#ifdef DEBUG
					assert(multi_query.stmts.empty() == false);   // active in step with stmts
#endif
					if (locked_on_hostgroup != -1) {
						multi_query = {};   // clears active too
					} else if (multi_stmts_refused(myconn)) {
						// Nothing is sent. Inside a transaction the session is poisoned, as for any local error.
						client_myds->setDSS_STATE_QUERY_SENT_NET();
						client_myds->myprot.generate_error_packet(true, true, "Tracked variables out of sync inside a multi-statement query",
							PGSQL_ERROR_CODES::ERRCODE_FEATURE_NOT_SUPPORTED, false, true, NULL, txn_state_for_local_error());
						RequestEnd(myds, true);
						finishQuery(myds, myconn, false);
						goto __exit_DSS__STATE_NOT_INITIALIZED;
					} else {
						multi_query.done = 0;
						// The backend's ParameterStatus for a setting a reset covers carries its start value:
						// dropped, and the client copy reported at the ReadyForQuery (D2).
						for (const PgSQL_Multi_Stmt& m : multi_query.stmts) {
							if (m.kind != PgSQL_Multi_Stmt::RESET && m.datestyle_default == false) continue;
							frame_reset_mask |= m.all ? ~0ULL : (1ULL << m.idx);
							settings_report_pending = true;
						}
					}
				}
				if (batch) {
					extq_arm_timeout();
				} else {
					SetQueryTimeout();
				}
			}
			int rc;
			timespec begint;
			if (thread->variables.stats_time_backend_query) {
				clock_gettime(CLOCK_THREAD_CPUTIME_ID, &begint);
			}
			rc = RunQuery(myds, myconn);
			timespec endt;
			if (thread->variables.stats_time_backend_query) {
				clock_gettime(CLOCK_THREAD_CPUTIME_ID, &endt);
				thread->status_variables.stvar[st_var_backend_query_time] = thread->status_variables.stvar[st_var_backend_query_time] +
					(endt.tv_sec * 1000000000 + endt.tv_nsec) -
					(begint.tv_sec * 1000000000 + begint.tv_nsec);
			}

			if (batch) {
				// Over when the registry has matched every reply; an error the backend sent inside the
				// batch was already relayed in its place.
				if (rc == 0 || (rc == -1 && extq_registry.complete() && myconn->is_connection_in_reusable_state())) {
					const int r = extq_unit_done(myds);
					if (r == -1) {
						handler_ret = -1;
						return handler_ret;
					}
					if (r == 1) {
						NEXT_IMMEDIATE(PROCESSING_EXTENDED_QUERY_SYNC);
					}
					goto __exit_DSS__STATE_NOT_INITIALIZED;
				}
				if (rc == 1) {
					// Statements are logged as their replies arrive. An Execute's reply means the next
					// statement has started: its deadline starts now.
					if (extq_settle(myds)) {
						extq_arm_timeout();
					}
				} else {
					extq_unit_failed(myds);   // then the generic error path, as for one statement
				}
			}

			if (rc == 0) {

				// A connection holding work no Sync concluded is inside a transaction, whatever its last
				// ReadyForQuery said: the idle limit must still apply to it.
				if (active_transactions != 0 && myconn->is_pipeline_active() == false) {  // run this only if currently we think there is a transaction
					if (myconn->IsKnownActiveTransaction() == false) { // there is no transaction on the backend connection
						active_transactions = NumActiveTransactions(); // we check all the hostgroups/backends
						if (active_transactions == 0)
							transaction_started_at = 0; // reset it
					}
				}

				// if we are locked on hostgroup, the value of autocommit is copied from the backend connection
				// see bug #3549
				if (locked_on_hostgroup >= 0) {
					assert(myconn != NULL);
					// In libpq mode the backend PGconn is authoritative and must be
					// live here; in native mode pgsql_conn is PERMANENTLY NULL (the
					// wire is driven by myconn->bp, txn-state lives in
					// native_txn_status), so the libpq-only assert must not run —
					// it would abort on every native op under a hostgroup lock
					// (bug #3549 follow-up). The autocommit copy itself is
					// intentionally omitted for PostgreSQL in BOTH modes: PG has no
					// server-tracked SERVER_STATUS_AUTOCOMMIT flag (autocommit is a
					// client-side notion; backend txn state is the ReadyForQuery
					// 'I'/'T'/'E' byte, surfaced via get_pg_transaction_status()).
					// The copy line has been commented out for libpq since the
					// #3549 PG port (b01792cae9), so it is dead code regardless of
					// mode; only the mode-appropriate liveness assert remains.
					if (!myconn->native_mode) {
						assert(myconn->pgsql_conn != NULL);
					}
					//autocommit = myconn->pgsql->server_status & SERVER_STATUS_AUTOCOMMIT;
				}

				switch (status) {
				case PROCESSING_STMT_PREPARE:
				{
					enum session_status st;
					if (handler___rc0_PROCESSING_STMT_PREPARE(st, myds)) {
						// No need to send response to the client, prepared statement was created implicitly, 
						// original query will be executed next
						if (myconn->query_result) {
							assert(!myconn->query_result_reuse);
							myconn->query_result->clear();
							myconn->query_result_reuse = myconn->query_result;
							myconn->query_result = NULL;
						}
						NEXT_IMMEDIATE(st);
					}
				}
				// fall through
				case PROCESSING_STMT_DESCRIBE:
				case PROCESSING_STMT_EXECUTE:
				case PROCESSING_QUERY:
					PgSQL_Result_to_PgSQL_wire(myconn, myconn->myds);
					if (extq_pending_var.idx >= 0) {
						extq_apply_pending_var();
					}

					handle_transaction_state();
					break;
				case PROCESSING_STMT_BIND:
					// Named-portal Bind succeeded on the backend (rc==0 => no ErrorResponse):
					// stream the real BindComplete (+ 'Z' if Sync-terminated) to the client,
					// then commit the in-flight bind into named_portals (replacing any prior
					// entry only now, on success — a rejected Bind takes the rc==-1 path and
					// leaves the registry untouched).
					PgSQL_Result_to_PgSQL_wire(myconn, myconn->myds);
					commit_pending_named_bind();
					handle_transaction_state();
					break;
				case PROCESSING_STMT_CLOSE:
					// Named-portal Close succeeded on the backend (rc==0 => CloseComplete,
					// never an error — Close is idempotent even for a non-existent portal):
					// stream the real CloseComplete '3' (+ 'Z' if Sync-terminated) to the
					// client, then evict the registry entry. Eviction of an already-absent
					// name is a harmless no-op (matches the backend's idempotent behavior).
					PgSQL_Result_to_PgSQL_wire(myconn, myconn->myds);
					// The empty name is the unnamed portal, kept after its Execute.
					named_portals.erase(closing_portal_name);
					closing_portal_name.clear();
					handle_transaction_state();
					break;
				// Handled above
				//case PROCESSING_STMT_DESCRIBE:
				//	handler___rc0_PROCESSING_STMT_DESCRIBE_PREPARE(myds);
				//	break;
				//case PROCESSING_STMT_EXECUTE:
				//	PgSQL_Result_to_PgSQL_wire(myconn, myconn->myds);
				//	break;
				default:
					// LCOV_EXCL_START
					assert(0);
					break;
					// LCOV_EXCL_STOP
				}

				// if we are in extended query mode, we need to check if we have a pending extended query messages
				bool has_pending_messages = false;
				if (processing_extended_query) {
					has_pending_messages = (extended_query_frame.empty() == false);

					proxy_debug(PROXY_DEBUG_MYSQL_CONNECTION, 5, "Session=%p client_myds=%p server_myds=%p myconn=%p Remaining extended query messages '%lu'."
						"Sticky Backend='%s'\n",
						this, client_myds, myds, myconn, extended_query_frame.size(), (has_pending_messages ? "yes" : "no"));
#ifdef DEBUG
					if (dbg_extended_query_backend_conn)
						assert(dbg_extended_query_backend_conn == myconn);

					if (has_pending_messages) {
						dbg_extended_query_backend_conn = myconn;
					}
#endif
				}

				enum session_status old_status = status;

				// --- Named-portal suspend/resume marking (Task P2) ---
				// A named-portal Execute that ended on PortalSuspended ('s') keeps the
				// portal open for a resume Execute (marked suspended); one that ran to
				// completion ('C'/'I') clears the flag but keeps the portal — PostgreSQL
				// retains completed portals until Close or the Sync/txn boundary, and the
				// backend stays authoritative for any re-Execute-after-complete error
				// (we pass its responses through). Applied BEFORE the txn-'I' clear below:
				// if the transaction ended the portal is destroyed regardless (clear wins).
				// stmt_client_portal_name points at the stable named_portals key set by the
				// Execute handler, so the lookup is safe here (pre-RequestEnd).
				// The unnamed portal, kept under the empty name after its Execute, suspended or not: as in
				// PostgreSQL it stays open until the next unnamed Bind, a simple Query, a Close or the end
				// of the transaction, and a finished one still answers a Describe and an Execute.
				if (old_status == PROCESSING_STMT_EXECUTE) {
					const char* pn = CurrentQuery.extended_query_info.stmt_client_portal_name;
					if (pn && pn[0] != '\0') {
						auto it = named_portals.find(pn);
						if (it != named_portals.end()) {
							it->second.suspended = myconn->native_last_execute_suspended;
						}
					} else if (myconn->native_mode && (bind_waiting_for_execute || named_portals.count("") != 0)) {
						PgSQL_Portal_Entry& p = named_portals[""];
						if (bind_waiting_for_execute) {
							// The Execute that carried the Bind: the portal is the backend's now.
							p.stmt_info = extq_find_stmt(bind_waiting_for_execute->data().stmt_name);
							p.bind_msg = std::move(bind_waiting_for_execute);
							p.bound_on_backend = true;
							p.bound_conn = myconn;
						}
						p.suspended = myconn->native_last_execute_suspended;
					}
				}

				// --- Named-portal lifetime + pinning (Task P1; simple-query fix P3) ---
				// At a true cycle boundary (frame fully drained), if the drained
				// ReadyForQuery reported txn-state 'I' the backend destroyed all
				// portals (transaction end, or the implicit txn of an autocommit
				// Sync) — drop the registry to match. Mid-frame (has_pending_messages)
				// the 'Z' has not arrived, so native_txn_status is stale: skip.
				// NOT gated on processing_extended_query: a SIMPLE-query COMMIT /
				// ROLLBACK ends the transaction and destroys every portal server-side
				// too; the old extended-only gate left stale registry entries whose
				// sticky pin (below) kept the backend conn attached to the session
				// forever (found by pgsql-native_differential-t (portals)'s pin-release check).
				// libpq-safe: named_portals can only be non-empty in native mode
				// (named Bind is native-only) and clear_named_portals() is a no-op
				// when empty, so a libpq conn's unmaintained native_txn_status is
				// never acted upon.
				//
				// IMPORTANT (ASAN finding A1 — heap-use-after-free): the actual
				// clear_named_portals() call is DEFERRED until after RequestEnd() below,
				// instead of running here. For a named-portal Execute/Describe,
				// CurrentQuery.extended_query_info.stmt_client_name points INTO the raw
				// Bind packet owned by the named_portals entry (set at ~6958/7168/7428).
				// RequestEnd() -> LogQuery() -> PgSQL_Event::write_query_format_2_json
				// (PgSQL_Logger.cpp:~702) reads that pointer to log client_stmt_name, and
				// only RequestEnd()'s tail call to CurrentQuery.end() nulls it out
				// afterwards. Freeing the registry entry (and therefore the packet) here,
				// before RequestEnd()/LogQuery() runs, was a use-after-free feeding the
				// event log. We still decide HERE whether this cycle will clear the
				// registry (clear_portals_at_boundary), so sticky_backend_connection below
				// is computed exactly as before (as if the clear had already happened);
				// only the destructive free is moved past the logging read.
				// The last message of a segment the client ended with Flush: the group goes on. The
				// backend sent no ReadyForQuery, so its last status says nothing about now.
				const bool group_continues = processing_extended_query && !has_pending_messages && extq_flush_segment;
				bool clear_portals_at_boundary = (!has_pending_messages && !group_continues &&
					myconn->last_ready_for_query_status() == 'I');
				// The transaction keyword tracker only reads the first word of each
				// statement, so 'BEGIN; ...; COMMIT' in one query, a COMMIT skipped
				// under a hostgroup lock or a ROLLBACK answered locally all leave it
				// saying BEGIN, and 'SELECT 1; BEGIN' or COMMIT AND CHAIN leave it saying
				// nothing. The status the backend just reported is the truth: bring the
				// tracker in line with it, so neither DISCARD ALL nor the savepoint pin
				// acts on a stale state and the next batch starts from the real one
				// (#6417). Only at a true cycle boundary: mid-batch the status predates
				// the batch.
				sync_txn_tracker_with_backend(myconn, has_pending_messages || group_continues);
				if (has_pending_messages == false && group_continues == false) {
					report_settings_at_ready(myconn);
				}
				// Pin the backend while named portals are open (same intent as the
				// active-transaction sticky pin) so a later Execute/Describe/Close of a
				// named portal routes to the connection that holds it. Kept SEPARATE from
				// has_pending_messages: the latter still gates the frame-drain
				// NEXT_IMMEDIATE(PROCESSING_EXTENDED_QUERY_SYNC) below, which must not fire
				// on an empty frame just because a portal is open.
				bool sticky_backend_connection = has_pending_messages || (group_continues && myconn->is_pipeline_active()) ||
					(!clear_portals_at_boundary && named_portals.empty() == false);

				RequestEnd(myds, false);
				if (clear_portals_at_boundary) {
					clear_named_portals();
				}
				finishQuery(myds, myconn, sticky_backend_connection);

				if (group_continues) {
					// After an Execute its Bind is spent; otherwise it waits for the next segment's Execute.
					if (old_status == PROCESSING_STMT_EXECUTE) {
						bind_waiting_for_execute.reset(nullptr);
					}
					extq_segment_done();
				} else if (processing_extended_query) {
					if (!has_pending_messages) {
						proxy_debug(PROXY_DEBUG_MYSQL_COM, 5, "Extended query sync completed for session %p\n", this);
						bind_waiting_for_execute.reset(nullptr);
					} else if (old_status == PROCESSING_STMT_EXECUTE) {
						// Handle edge case: After Execute, the Bind message is no longer valid on the backend. 
						// We must reset bind_waiting_for_execute, in case the client sends a sequence like
						// Bind/Describe/Execute/Describe/Sync, so that a subsequent Describe Portal
						// does not incorrectly assume a pending Bind.
						bind_waiting_for_execute.reset(nullptr);
					}
					if (has_pending_messages) {
						// check if there are messages remaining in extended_query_frame,
						// if yes, process pending messages
						NEXT_IMMEDIATE(PROCESSING_EXTENDED_QUERY_SYNC);
					}
					extq_group_end();
				}
			} else {
				if (rc == -1) {
					// the query failed
					//bool is_error_present = myconn->is_error_present(); // false means failure is due to server being in OFFLINE state
					//CurrentQuery.mysql_stmt = NULL; // immediately reset mysql_stmt
					int rc1 = handler_ProcessingQueryError_CheckBackendConnectionStatus(myds);
					if (rc1 == -1) {
						// Re-enter only the output-draining branch, then close.
						return handler();
					}
					else {
						if (rc1 == 1)
							NEXT_IMMEDIATE(CONNECTING_SERVER);
					}
					// The backend failed the query. An offline server returned above, already counted as
					// ER_PROXYSQL_OFFLINE_SRV: async_query() then fails before clearing the connection's
					// error, so its SQLSTATE would be a previous query's.
					PgHGM->p_update_pgsql_error_counter(p_pgsql_error_type::pgsql, myconn->parent->myhgc->hid, myconn->parent->address, myconn->parent->port, myconn->get_counter_error_code_str());
					if (myconn->is_connection_in_reusable_state() == false) {
						if (handler_minus1_ClientLibraryError(myds)) {
							NEXT_IMMEDIATE(CONNECTING_SERVER);
						} else if (tx_poisoned) {
							// Backend died mid-transaction and preserve_client_on_broken_backend_in_tx
							// is on: the client already received the synthesized ERROR 25P02 +
							// ReadyForQuery('E'). Keep the session open so the client can issue
							// ROLLBACK; wrap up this query and fall through to the end of the
							// processing loop.
							RequestEnd(myds, true);
						} else {
							handler_ret = -1;
							return handler_ret;
						}
					} else {
						if ((status == PROCESSING_STMT_DESCRIBE || status == PROCESSING_STMT_EXECUTE ||
							status == PROCESSING_STMT_BIND) &&
							backend_stmt_is_stale(myconn, client_myds->myconn, CurrentQuery.extended_query_info.stmt_info)) {
							// The client gets the error; the next use prepares the statement again.
							myconn->local_stmts->backend_erase(CurrentQuery.extended_query_info.stmt_global_id,
								myconn->is_stale_stmt_error());
						}
						handler_minus1_LogErrorDuringQuery(myconn);
						if (handler_minus1_HandleErrorCodes(myds, handler_ret)) {
							if (handler_ret == 0)
								NEXT_IMMEDIATE(CONNECTING_SERVER);
							return handler_ret;
						}
						if (tx_poisoned) {
							// HandleErrorCodes destroyed the backend and already
							// synthesized ERROR 25P02 + ReadyForQuery('E') onto
							// the client OUT queue via handler_minus1_PoisonTransaction.
							// Skip the default GenerateErrorMessage (we don't want
							// to forward the backend's 57P01 error) and skip
							// HandleBackendConnection (backend already destroyed).
							RequestEnd(myds, true);
						} else {
							handler_minus1_GenerateErrorMessage(myds);
							// Before RequestEnd() drops the statement: a COMMIT or PREPARE TRANSACTION
							// that failed and left the backend idle rolled the transaction back, and
							// only the statement tells it from 'COMMIT; SELECT 1/0'.
							sync_txn_tracker_with_backend(myconn, false, true);
							RequestEnd(myds, true);
							handler_minus1_HandleBackendConnection(myds);
						}
					}
				} else {
					switch (rc) {
						// rc==1 , query is still running
						// start sending to frontend if pgsql_thread___threshold_resultset_size is reached
					case 1:
						if (myconn->query_result && myconn->query_result->get_resultset_size() > (unsigned int)pgsql_thread___threshold_resultset_size) {
							myconn->query_result->get_resultset(client_myds->PSarrayOUT);
						} else {

							if (can_hold_client_output(processing_extended_query, client_myds, mirror)) {
								in_pending_state = true;
							}
						}
						break;
						// rc==2 : a multi-resultset (or multi statement) was detected, and the current statement is completed
					case 2:
						PgSQL_Result_to_PgSQL_wire(myconn, myconn->myds);
						if (myconn->query_result) { // we also need to clear query_result, so that the next statement will recreate it if needed
							if (myconn->query_result_reuse) {
								delete myconn->query_result_reuse;
							}
							myconn->query_result_reuse = myconn->query_result;
							myconn->query_result = NULL;
						}
						NEXT_IMMEDIATE(PROCESSING_QUERY);
						break;
						// rc==3 , a multi statement query is still running
						// start sending to frontend if pgsql_thread___threshold_resultset_size is reached
					case 3:
						if (myconn->query_result && myconn->query_result->get_resultset_size() > (unsigned int)pgsql_thread___threshold_resultset_size) {
							myconn->query_result->get_resultset(client_myds->PSarrayOUT);
						}
						break;
					default:
						break;
					}
				}

				// query has failed
				if (processing_extended_query && // we are processing extended query message
					rc != 1) { // rc == 1 means query is still running, we don't reset the extended_query_frame
					// we discard all pending messages. The BACKEND produced this error, so it knows its
					// batch is poisoned and finishing it rolls back -- the connection is worth keeping.
					reset_extended_query_frame(true);
					// status remains unchanged
				}
				if (batch && rc != 1) {
					extq_clear();
				}
				// --- Named-portal lifetime on the ERROR epilogue (Task P2) ---
				// An ErrorResponse aborts the (implicit) transaction; once the backend is
				// back at ReadyForQuery 'I' the server has destroyed all portals, so drop
				// the registry to match (mirrors the rc0 clear). An explicit txn stays 'E'
				// (aborted-until-ROLLBACK) and keeps its portals — they are cleared only
				// when the txn finally ends ('I'), matching PostgreSQL. Guarded on the
				// backend still being the reusable connection; if it was torn down the
				// portals are gone with it and the session either ends (destructor clears
				// via reset()) or reconnects fresh.
				if (processing_extended_query && rc == -1 && myds->myconn &&
					myds->myconn->last_ready_for_query_status() == 'I' &&
					myds->myconn->is_connection_in_reusable_state()) {
					clear_named_portals();
				}
			}
			goto __exit_DSS__STATE_NOT_INITIALIZED;
		}
	}
		break;

	case SETTING_VARIABLE:
	{
		int rc = 0;
#if PROXYSQL_PGSQL_TRANSACTION_POOLING
		if (changing_variable_idx == PGSQL_NAME_LAST_HIGH_WM ? sync_application_name(rc) :
			pgsql_variables.update_variable(this, status, rc)) {
#else
		if (pgsql_variables.update_variable(this, status, rc)) {
#endif
			goto handler_again;
		}
		if (rc == -1) {
			handler_ret = -1;
			return handler_ret;
		}
	}
	break;
	case CONNECTING_SERVER:
	{
		int rc = 0;
		if (handler_again___status_CONNECTING_SERVER(&rc))
			goto handler_again;	// we changed status
		if (rc == 1) { //handler_again___status_CONNECTING_SERVER returns 1
			// Still waiting for a backend connection. Keep the replies answered locally (ParseComplete,
			// BindComplete) until the backend answers, as while the query runs. Sending them now splits
			// every reply in two whenever the pool is exhausted, costing a write and a client wakeup.
			if (!previous_status.empty() &&
				can_hold_client_output(is_extended_query_status(previous_status.top()), client_myds, mirror)) {
				in_pending_state = true;
			}
			goto __exit_DSS__STATE_NOT_INITIALIZED;
		}
	}
	break;
	case session_status___NONE:
		fprintf(stderr, "NONE\n");
	default:
	{
		int rc = 0;
		if (handler_again___multiple_statuses(&rc)) // a sort of catch all
			goto handler_again;	// we changed status
		if (rc == -1) { // we have an error we can't handle
			handler_ret = -1;
			return handler_ret;
		}
	}
	break;
	}


__exit_DSS__STATE_NOT_INITIALIZED:

	if (mybe && mybe->server_myds) {
		if (mybe->server_myds->DSS > STATE_MARIADB_BEGIN && mybe->server_myds->DSS < STATE_MARIADB_END) {
#ifdef DEBUG
			PgSQL_Data_Stream* myds = mybe->server_myds;
			PgSQL_Connection* myconn = mybe->server_myds->myconn;
#endif /* DEBUG */
			proxy_debug(PROXY_DEBUG_MYSQL_CONNECTION, 5, "Sess=%p, status=%d, server_myds->DSS==%d , revents==%d , async_state_machine=%d\n", this, status, mybe->server_myds->DSS, myds->revents, myconn->async_state_machine);
		}
	}

	if (!in_pending_state)
		writeout();

	if (wrong_pass == true) {
		client_myds->array2buffer_full();
		client_myds->write_to_net();
		handler_ret = -1;
		return handler_ret;
	}

	// A COPY reply held in FAST_FORWARD (copy_end_pending): if the last of what the backend was being
	// sent went out in writeout(), no later event calls us again, so relay the reply now.
	if (copy_end_pending && status == FAST_FORWARD && backend_data_unsent(mybe->server_myds) == false) {
		proxy_debug(PROXY_DEBUG_MYSQL_CONNECTION, 5, "Session=%p -- unsent COPY data sent; relaying the reply\n", this);
		copy_end_pending = false;
		goto handler_again;
	}

#if PROXYSQL_PGSQL_TRANSACTION_POOLING
	// Same for a relayed cycle whose replies are complete.
	if (relay_release_pending && status == FAST_FORWARD && backend_data_unsent(mybe->server_myds) == false) {
		relay_release_pending = false;
		if (relay.idle()) switch_fast_forward_to_normal_mode();
	}
#endif

	// A poisoned transaction ended on a backend that holds session state: roll it back now, before
	// the client's next packet. Packets that arrive meanwhile wait in PSarrayIN.
	if (status == WAITING_CLIENT_DATA && poison_rollback_pending && start_poison_rollback()) {
		goto handler_again;
	}

	// Current-request cleanup and its nonblocking output attempt are complete.
	// Short writes retain their bytes for POLLOUT; they do not split completion
	// into a separate handler invocation. Only the next buffered command yields.
	if (status == WAITING_CLIENT_DATA) {
		if (client_myds->PSarrayIN && client_myds->PSarrayIN->len) {
#ifdef PROXYSQL31
			if (scheduler_managed && yield_after_release) {
				// Let the worker dispatch released capacity to an older waiter
				// before this client starts another request. Runnable preserves
				// that buffered work even when no further POLLIN arrives.
				return 1;
			}
#endif
			proxy_debug(PROXY_DEBUG_MYSQL_CONNECTION, 5, "Session %p client_myds %p . Client PSarrayIN has '%d' deferred packets, redirecting to get_pkts_from_client()\n",
				client_myds, this, client_myds->PSarrayIN->len);
			goto __handler_again_get_pkts_from_client;
		}
	}

	handler_ret = 0;
	return handler_ret;
} catch (const PgSQL_Query_Result::AllocationError&) {
	// A partial backend response cannot be retried or pooled. Teardown must
	// destroy attached connections even if their last transaction status is idle.
	healthy = false;
	for (unsigned int i = 0; mybes && i < mybes->len; ++i) {
		auto* backend = static_cast<PgSQL_Backend*>(mybes->index(i));
		if (backend->server_myds && backend->server_myds->myconn)
			backend->server_myds->myconn->healthy = false;
	}
	// Do not allocate an error packet while handling allocation failure.
	proxy_error("Unable to allocate PostgreSQL result buffer; closing session %p\n", this);
	return -1;
}
// end ::handler()


bool PgSQL_Session::handler_again___multiple_statuses(int* rc) {
	bool ret = false;
	switch (status) {
	case RESETTING_CONNECTION_V2:
		ret = handler_again___status_RESETTING_CONNECTION(rc);
		break;
#ifdef PROXYSQL31
	case SETTING_INIT_CONNECT:
		ret = handler_again___status_SETTING_INIT_CONNECT(rc);
		break;
#endif // PROXYSQL31
	default:
		break;
	}
	return ret;
}

void PgSQL_Session::handler___status_CONNECTING_CLIENT___STATE_SERVER_HANDSHAKE(PtrSize_t* pkt, bool* wrong_pass) {
	bool is_encrypted = client_myds->encrypted;
	bool handshake_response_return = false;
	bool ssl_request = false;
	
	if (client_myds->auth_received_startup == false) {
		if (client_myds->myprot.process_startup_packet((unsigned char*)pkt->ptr, pkt->size, ssl_request) == true ) {
			if (ssl_request) {
				if (is_encrypted == false && client_myds->encrypted == true) {
					// switch to SSL...
				} else {
					// if sslmode is prefer, same connection will be used for plain text
					l_free(pkt->size, pkt->ptr);
					return;
				}
			} else if (client_myds->myprot.generate_pkt_initial_handshake(true, NULL, NULL, &thread_session_id, true) == true) {
				client_myds->auth_received_startup = true;
				l_free(pkt->size, pkt->ptr);
				return;
			} else {
				*wrong_pass = true;
				client_myds->setDSS_STATE_QUERY_SENT_NET();
				l_free(pkt->size, pkt->ptr);
				return;
			}
		} else {
			*wrong_pass = true; //to forcefully close the connection. Is there a better way to do it?
			client_myds->setDSS_STATE_QUERY_SENT_NET();
			l_free(pkt->size, pkt->ptr);
			return;
		}
	} 
	
	bool handshake_err = true;

	proxy_debug(PROXY_DEBUG_MYSQL_CONNECTION, 8, "Session=%p , DS=%p , handshake_response=%d , switching_auth_stage=%d , is_encrypted=%d , client_encrypted=%d\n", this, client_myds, handshake_response_return, client_myds->switching_auth_stage, is_encrypted, client_myds->encrypted);
	
	if (client_myds->auth_received_startup) {
		EXECUTION_STATE state = client_myds->myprot.process_handshake_response_packet((unsigned char*)pkt->ptr, pkt->size);

		if (state == EXECUTION_STATE::PENDING) {
			l_free(pkt->size, pkt->ptr);
			return;
		}
		
		handshake_response_return = (state == EXECUTION_STATE::SUCCESSFUL) ? true : false;
	}
	
	if (
		(handshake_response_return == false) && (client_myds->switching_auth_stage == 1)
		) {
		l_free(pkt->size, pkt->ptr);
		proxy_debug(PROXY_DEBUG_MYSQL_CONNECTION, 8, "Session=%p , DS=%p . Returning\n", this, client_myds);
		return;
	}

	if (
		(is_encrypted == false) && // the connection was encrypted
		(handshake_response_return == false) && // the authentication didn't complete
		(client_myds->encrypted == true) // client is asking for encryption
		) {
			// use SSL
			proxy_debug(PROXY_DEBUG_MYSQL_CONNECTION, 8, "Session=%p , DS=%p . SSL_INIT\n", this, client_myds);
#ifdef PROXYSQL31
			if (!client_myds->start_client_tls()) {
				*wrong_pass = true; // forcefully close the connection
				client_myds->setDSS_STATE_QUERY_SENT_NET();
			}
#else
			client_myds->DSS = STATE_SSL_INIT;
			client_myds->rbio_ssl = BIO_new(BIO_s_mem());
			client_myds->wbio_ssl = BIO_new(BIO_s_mem());
			client_myds->ssl = GloVars.get_SSL_new();
			// Keep records within libpq's guaranteed read window. See PGSQL_TLS_MAX_SEND_FRAGMENT.
			SSL_set_max_send_fragment(client_myds->ssl, PGSQL_TLS_MAX_SEND_FRAGMENT);
			SSL_set_fd(client_myds->ssl, client_myds->fd);
			SSL_set_accept_state(client_myds->ssl);
			SSL_set_bio(client_myds->ssl, client_myds->rbio_ssl, client_myds->wbio_ssl);
#endif
			l_free(pkt->size, pkt->ptr);
#ifndef PROXYSQL31
			proxysql_keylog_attach_callback(GloVars.get_SSL_ctx());
#endif
			return;
	}

	if (
		//(client_myds->myprot.process_pkt_handshake_response((unsigned char *)pkt->ptr,pkt->size)==true)
		(handshake_response_return == true)
		&&
		(
#if defined(TEST_AURORA) || defined(TEST_GALERA) || defined(TEST_GROUPREP)
			(default_hostgroup < 0 && (session_type == PROXYSQL_SESSION_ADMIN || session_type == PROXYSQL_SESSION_STATS || session_type == PROXYSQL_SESSION_SQLITE))
#else
			(default_hostgroup < 0 && (session_type == PROXYSQL_SESSION_ADMIN || session_type == PROXYSQL_SESSION_STATS))
#endif // TEST_AURORA || TEST_GALERA || TEST_GROUPREP
			||
			(default_hostgroup == 0 && session_type == PROXYSQL_SESSION_CLICKHOUSE)
			||
			//(default_hostgroup>=0 && session_type == PROXYSQL_SESSION_PGSQL)
			(default_hostgroup >= 0 && (session_type == PROXYSQL_SESSION_PGSQL || session_type == PROXYSQL_SESSION_SQLITE || session_type == PROXYSQL_SESSION_DUCKDB))
			||
			(
				session_type != PROXYSQL_SESSION_DUCKDB
				&&
				client_myds->encrypted == false
				&&
				strncmp(client_myds->myconn->userinfo->username, pgsql_thread___monitor_username, strlen(pgsql_thread___monitor_username)) == 0
				)
			) // Do not delete this line. See bug #492
		) {
		if (session_type == PROXYSQL_SESSION_ADMIN) {
			if ((default_hostgroup < 0) || (strncmp(client_myds->myconn->userinfo->username, pgsql_thread___monitor_username, strlen(pgsql_thread___monitor_username)) == 0)) {
				if (default_hostgroup == STATS_HOSTGROUP) {
					session_type = PROXYSQL_SESSION_STATS;
				}
			}
		}
		l_free(pkt->size, pkt->ptr);
		//if (client_myds->encrypted==false) {
		assert(client_myds->myconn->userinfo->dbname);

		int free_users = 0;
		int used_users = 0;
		if (
			(max_connections_reached == false)
			&&
			(session_type == PROXYSQL_SESSION_PGSQL || session_type == PROXYSQL_SESSION_CLICKHOUSE || session_type == PROXYSQL_SESSION_SQLITE || session_type == PROXYSQL_SESSION_DUCKDB)
			) {
			//if (session_type == PROXYSQL_SESSION_PGSQL || session_type == PROXYSQL_SESSION_CLICKHOUSE) {
			client_authenticated = true;
			switch (session_type) {
			case PROXYSQL_SESSION_SQLITE:
			case PROXYSQL_SESSION_DUCKDB:
				//#if defined(TEST_AURORA) || defined(TEST_GALERA) || defined(TEST_GROUPREP)
				free_users = 1;
				break;
				//#endif // TEST_AURORA || TEST_GALERA || TEST_GROUPREP
			case PROXYSQL_SESSION_PGSQL:
				proxy_debug(PROXY_DEBUG_MYSQL_CONNECTION, 8, "Session=%p , DS=%p , session_type=PROXYSQL_SESSION_PGSQL\n", this, client_myds);
				if (use_ldap_auth == false) {
					free_users = GloPgAuth->increase_frontend_user_connections(client_myds->myconn->userinfo->username, &used_users);
				}
				else {
					free_users = GloMyLdapAuth->increase_frontend_user_connections(client_myds->myconn->userinfo->fe_username, &used_users);
				}
				break;
#ifdef PROXYSQLCLICKHOUSE
			case PROXYSQL_SESSION_CLICKHOUSE:
				free_users = GloClickHouseAuth->increase_frontend_user_connections(client_myds->myconn->userinfo->username, &used_users);
				break;
#endif /* PROXYSQLCLICKHOUSE */
			default:
				// LCOV_EXCL_START
				assert(0);
				break;
				// LCOV_EXCL_STOP
			}
		}
		else {
			free_users = 1;
		}
		if (max_connections_reached == true || free_users <= 0) {
			proxy_debug(PROXY_DEBUG_MYSQL_CONNECTION, 8, "Session=%p , DS=%p , max_connections_reached=%d , free_users=%d\n", this, client_myds, max_connections_reached, free_users);
			client_authenticated = false;
			*wrong_pass = true;
			client_myds->setDSS_STATE_QUERY_SENT_NET();
			uint8_t _pid = 2;
			if (client_myds->switching_auth_stage) _pid += 2;
			if (max_connections_reached == true) {
				proxy_debug(PROXY_DEBUG_MYSQL_CONNECTION, 5, "Session=%p , DS=%p , Too many connections\n", this, client_myds);
				client_myds->myprot.generate_error_packet(true, false, "Too many connections", PGSQL_ERROR_CODES::ERRCODE_TOO_MANY_CONNECTIONS,
					true, true);
				proxy_warning("pgsql-max_connections reached. Returning 'Too many connections'\n");
				GloPgSQL_Logger->log_audit_entry(PGSQL_LOG_EVENT_TYPE::AUTH_ERR, this, NULL, (char*)"pgsql-max_connections reached");
				__sync_fetch_and_add(&PgHGM->status.access_denied_max_connections, 1);
			}
			else { // see issue #794
				__sync_fetch_and_add(&PgHGM->status.access_denied_max_user_connections, 1);
				proxy_debug(PROXY_DEBUG_MYSQL_CONNECTION, 5, "Session=%p , DS=%p . User '%s' has exceeded the 'max_user_connections' resource (current value: %d)\n", this, client_myds, client_myds->myconn->userinfo->username, used_users);
				char* a = (char*)"User '%s' has exceeded the 'max_user_connections' resource (current value: %d)";
				char* b = (char*)malloc(strlen(a) + strlen(client_myds->myconn->userinfo->username) + 16);
				snprintf(b, strlen(a) + strlen(client_myds->myconn->userinfo->username) + 16, a, client_myds->myconn->userinfo->username, used_users);
				GloPgSQL_Logger->log_audit_entry(PGSQL_LOG_EVENT_TYPE::AUTH_ERR, this, NULL, b);
				client_myds->myprot.generate_error_packet(true, false, b, PGSQL_ERROR_CODES::ERRCODE_TOO_MANY_CONNECTIONS,
					true, true);
				proxy_warning("User '%s' has exceeded the 'max_user_connections' resource (current value: %d)\n", client_myds->myconn->userinfo->username, used_users);
				free(b);
			}
			__sync_add_and_fetch(&PgHGM->status.client_connections_aborted, 1);
			client_myds->DSS = STATE_SLEEP;
		}
		else {
			if (
				(default_hostgroup == ADMIN_HOSTGROUP && strcmp(client_myds->myconn->userinfo->username, (char*)"admin") == 0)
				||
				(default_hostgroup == STATS_HOSTGROUP && strcmp(client_myds->myconn->userinfo->username, (char*)"stats") == 0)
				||
				(default_hostgroup < 0 && strcmp(client_myds->myconn->userinfo->username, (char*)"monitor") == 0)
				) {
				char* client_addr = NULL;
				union {
					struct sockaddr_in in;
					struct sockaddr_in6 in6;
				} custom_sockaddr;
				struct sockaddr* addr = (struct sockaddr*)malloc(sizeof(custom_sockaddr));
				socklen_t addrlen = sizeof(custom_sockaddr);
				memset(addr, 0, sizeof(custom_sockaddr));
				int rc = 0;
				rc = getpeername(client_myds->fd, addr, &addrlen);
				if (rc == 0) {
					char buf[512];
					switch (addr->sa_family) {
					case AF_INET: {
						struct sockaddr_in* ipv4 = (struct sockaddr_in*)addr;
						inet_ntop(addr->sa_family, &ipv4->sin_addr, buf, INET_ADDRSTRLEN);
						client_addr = strdup(buf);
						break;
					}
					case AF_INET6: {
						struct sockaddr_in6* ipv6 = (struct sockaddr_in6*)addr;
						inet_ntop(addr->sa_family, &ipv6->sin6_addr, buf, INET6_ADDRSTRLEN);
						client_addr = strdup(buf);
						break;
					}
					default:
						client_addr = strdup((char*)"localhost");
						break;
					}
				}
				else {
					client_addr = strdup((char*)"");
				}
				uint8_t _pid = 2;
				if (client_myds->switching_auth_stage) _pid += 2;
				if (is_encrypted) _pid++;
				if (
					(strcmp(client_addr, (char*)"127.0.0.1") == 0)
					||
					(strcmp(client_addr, (char*)"localhost") == 0)
					||
					(strcmp(client_addr, (char*)"::1") == 0)
					) {
					// we are good!
					if (client_myds->myprot.welcome_client()) {
						handshake_err = false;
						GloPgSQL_Logger->log_audit_entry(PGSQL_LOG_EVENT_TYPE::AUTH_OK, this, NULL);
						status = WAITING_CLIENT_DATA;
						client_myds->DSS = STATE_CLIENT_AUTH_OK;
					} else {
						*wrong_pass = true;
						GloPgSQL_Logger->log_audit_entry(PGSQL_LOG_EVENT_TYPE::AUTH_ERR, this, NULL);
						client_myds->setDSS_STATE_QUERY_SENT_NET();
					}
				}
				else {
					char* a = (char*)"User '%s' can only connect locally";
					char* b = (char*)malloc(strlen(a) + strlen(client_myds->myconn->userinfo->username));
					snprintf(b, strlen(a) + strlen(client_myds->myconn->userinfo->username), a, client_myds->myconn->userinfo->username);
					GloPgSQL_Logger->log_audit_entry(PGSQL_LOG_EVENT_TYPE::AUTH_ERR, this, NULL, b);
					client_myds->myprot.generate_error_packet(true, false, b, PGSQL_ERROR_CODES::ERRCODE_SQLSERVER_REJECTED_ESTABLISHMENT_OF_SQLCONNECTION,
						true, true);
					free(b);
				}
				free(addr);
				free(client_addr);
			} else {
				if (use_ssl == true && is_encrypted == false) {
					*wrong_pass = true;
					GloPgSQL_Logger->log_audit_entry(PGSQL_LOG_EVENT_TYPE::AUTH_ERR, this, NULL);

					char* _a = (char*)"ProxySQL Error: Access denied for user '%s' (using password: %s). SSL is required";
					char* _s = (char*)malloc(strlen(_a) + strlen(client_myds->myconn->userinfo->username) + 32);
					snprintf(_s, strlen(_a) + strlen(client_myds->myconn->userinfo->username) + 32, _a, client_myds->myconn->userinfo->username, (client_myds->myconn->userinfo->password ? "YES" : "NO"));
					client_myds->myprot.generate_error_packet(true, false, _s, PGSQL_ERROR_CODES::ERRCODE_INVALID_AUTHORIZATION_SPECIFICATION,
							true, true);
					proxy_error("ProxySQL Error: Access denied for user '%s' (using password: %s). SSL is required\n", client_myds->myconn->userinfo->username, (client_myds->myconn->userinfo->password ? "YES" : "NO"));
					proxy_debug(PROXY_DEBUG_MYSQL_CONNECTION, 8, "Session=%p , DS=%p . Access denied for user '%s' (using password: %s). SSL is required\n", this, client_myds, client_myds->myconn->userinfo->username, (client_myds->myconn->userinfo->password ? "YES" : "NO"));
					__sync_add_and_fetch(&PgHGM->status.client_connections_aborted, 1);
					free(_s);
					__sync_fetch_and_add(&PgHGM->status.access_denied_wrong_password, 1);
				} else {
					// we are good!
					//client_myds->myprot.generate_pkt_OK(true,NULL,NULL, (is_encrypted ? 3 : 2), 0,0,0,0,NULL,false);
					proxy_debug(PROXY_DEBUG_MYSQL_CONNECTION, 8, "Session=%p , DS=%p . STATE_CLIENT_AUTH_OK\n", this, client_myds);
					if (client_myds->myprot.welcome_client()) {
						handshake_err = false;
						GloPgSQL_Logger->log_audit_entry(PGSQL_LOG_EVENT_TYPE::AUTH_OK, this, NULL);
						status = WAITING_CLIENT_DATA;
						client_myds->DSS = STATE_CLIENT_AUTH_OK;
					} else {
						*wrong_pass = true;
						GloPgSQL_Logger->log_audit_entry(PGSQL_LOG_EVENT_TYPE::AUTH_ERR, this, NULL);
						client_myds->setDSS_STATE_QUERY_SENT_NET();
					}
				}
			}
		}
	}
	else {
		l_free(pkt->size, pkt->ptr);
		proxy_debug(PROXY_DEBUG_MYSQL_CONNECTION, 5, "Session=%p , DS=%p . Wrong credentials for frontend: disconnecting\n", this, client_myds);
		*wrong_pass = true;
		// FIXME: this should become close connection
		client_myds->setDSS_STATE_QUERY_SENT_NET();
		char* client_addr = NULL;
		if (client_myds->client_addr && client_myds->myconn->userinfo->username) {
			char buf[512];
			switch (client_myds->client_addr->sa_family) {
			case AF_INET: {
				struct sockaddr_in* ipv4 = (struct sockaddr_in*)client_myds->client_addr;
				if (ipv4->sin_port) {
					inet_ntop(client_myds->client_addr->sa_family, &ipv4->sin_addr, buf, INET_ADDRSTRLEN);
					client_addr = strdup(buf);
				}
				else {
					client_addr = strdup((char*)"localhost");
				}
				break;
			}
			case AF_INET6: {
				struct sockaddr_in6* ipv6 = (struct sockaddr_in6*)client_myds->client_addr;
				inet_ntop(client_myds->client_addr->sa_family, &ipv6->sin6_addr, buf, INET6_ADDRSTRLEN);
				client_addr = strdup(buf);
				break;
			}
			default:
				client_addr = strdup((char*)"localhost");
				break;
			}
		}
		else {
			client_addr = strdup((char*)"");
		}
		if (client_myds->myconn->userinfo->username && client_myds->myconn->userinfo->username[0] != '\0') {
			char* _s = (char*)malloc(strlen(client_myds->myconn->userinfo->username) + 100 + strlen(client_addr));
			uint8_t _pid = 2;
			if (client_myds->switching_auth_stage) _pid += 2;
			if (is_encrypted) _pid++;
#ifdef DEBUG
			if (client_myds->myconn->userinfo->password) {
				char* tmp_pass = strdup(client_myds->myconn->userinfo->password);
				int lpass = strlen(tmp_pass);
				for (int i = 2; i < lpass - 1; i++) {
					tmp_pass[i] = '*';
				}
				proxy_debug(PROXY_DEBUG_MYSQL_CONNECTION, 5, "Session=%p , DS=%p . Error: Access denied for user '%s'@'%s' , Password='%s'. Disconnecting\n", this, client_myds, client_myds->myconn->userinfo->username, client_addr, tmp_pass);
				free(tmp_pass);
			}
			else {
				proxy_debug(PROXY_DEBUG_MYSQL_CONNECTION, 5, "Session=%p , DS=%p . Error: Access denied for user '%s'@'%s' . No password. Disconnecting\n", this, client_myds, client_myds->myconn->userinfo->username, client_addr);
			}
#endif // DEBUG
			snprintf(_s, strlen(client_myds->myconn->userinfo->username) + 100 + strlen(client_addr), "ProxySQL Error: Access denied for user '%s'@'%s' (using password: %s)", client_myds->myconn->userinfo->username, client_addr, (client_myds->myconn->userinfo->password ? "YES" : "NO"));
			client_myds->myprot.generate_error_packet(true, false, _s, PGSQL_ERROR_CODES::ERRCODE_INVALID_PASSWORD, true, true);
			proxy_error("%s\n", _s);
			free(_s);
			__sync_fetch_and_add(&PgHGM->status.access_denied_wrong_password, 1);
		}
		if (client_addr) {
			free(client_addr);
		}
		GloPgSQL_Logger->log_audit_entry(PGSQL_LOG_EVENT_TYPE::AUTH_ERR, this, NULL);
		__sync_add_and_fetch(&PgHGM->status.client_connections_aborted, 1);
		client_myds->DSS = STATE_SLEEP;
	}

	if (pgsql_thread___client_host_cache_size) {
		GloPTH->update_client_host_cache(client_myds->client_addr, handshake_err);
	}
}

// this function as inline in handler___status_WAITING_CLIENT_DATA___STATE_SLEEP___PGSQL_QUERY_qpo
void PgSQL_Session::handler_WCD_SS_MCQ_qpo_QueryRewrite(PtrSize_t* pkt) {
	if (pkt->size == 0)
		return; // nothing to rewrite

	const char msg_type = *((char*)pkt->ptr);
	bool stats_enabled = thread->variables.stats_time_query_processor;

	auto start_timer = [&]() -> timespec {
		timespec t{};
		if (stats_enabled)
			clock_gettime(CLOCK_THREAD_CPUTIME_ID, &t);
		return t;
		};

	auto stop_timer = [&](const timespec& begin) {
		if (!stats_enabled) return;
		timespec end{};
		clock_gettime(CLOCK_THREAD_CPUTIME_ID, &end);
		thread->status_variables.stvar[st_var_query_processor_time] +=
			(end.tv_sec * 1000000000 + end.tv_nsec) -
			(begin.tv_sec * 1000000000 + begin.tv_nsec);
		};

	if (msg_type == 'Q') {
		// Free old packet before building new one
		l_free(pkt->size, pkt->ptr);

		timespec begint = start_timer();

		PG_pkt pgpkt(1 + 4 + qpo->new_query->length() + 1);
		pgpkt.put_char('Q');
		pgpkt.put_uint32(4 + qpo->new_query->length() + 1);
		pgpkt.put_bytes(qpo->new_query->data(), qpo->new_query->length());
		pgpkt.put_char('\0');

		auto buff = pgpkt.detach();
		pkt->ptr = buff.first;
		pkt->size = buff.second;

		CurrentQuery.query_parser_free();
		CurrentQuery.begin(reinterpret_cast<unsigned char*>(pkt->ptr), pkt->size, true);
		// begin() clears the scan: without it a rewritten set_config() goes untracked.
		const char* digest = CurrentQuery.get_digest_text();
		CurrentQuery.scan_found = session_query_scan(this, digest,
			reinterpret_cast<const char*>(CurrentQuery.QueryPointer), simple_query_scan_targets(digest));

		delete qpo->new_query;
		stop_timer(begint);
		return;
	}

	if (msg_type == 'P') {
		timespec begint = start_timer();

		// Parse the original packet before rewriting
		PgSQL_Parse_Message orig_parse_msg;
		if (!orig_parse_msg.parse(*pkt)) {
			assert(0); // should never happen
		}
		const auto& orig_data = orig_parse_msg.data();

		unsigned int new_query_size = qpo->new_query->length();
		unsigned int old_query_size = strlen(orig_data.query_string);
		unsigned int new_pkt_size = orig_parse_msg.get_raw_pkt().size + (new_query_size - old_query_size);

		PG_pkt pgpkt(new_pkt_size);
		pgpkt.put_char('P');
		pgpkt.put_uint32(new_pkt_size - 1);
		pgpkt.put_string(orig_data.stmt_name);
		pgpkt.put_string(qpo->new_query->c_str());
		pgpkt.put_uint16(orig_data.num_param_types);
		if (orig_data.num_param_types) {
			pgpkt.put_bytes(orig_data.param_types_start_ptr,
				orig_data.num_param_types * sizeof(uint32_t));
		}

		auto buff = pgpkt.detach();
		pkt->ptr = buff.first;
		pkt->size = buff.second;

		delete qpo->new_query;

		// Parse the new rewritten packet
		PgSQL_Parse_Message new_parse_msg;
		if (!new_parse_msg.parse(*pkt)) {
			assert(0); // should never happen
		}
		const auto& new_data = new_parse_msg.data();

		CurrentQuery.query_parser_free();
		CurrentQuery.begin((unsigned char*)new_data.query_string,
			strlen(new_data.query_string) + 1, false);
		// As for a Simple Query: the statement keeps the scan of its rewritten text.
		CurrentQuery.scan_found = session_query_scan(this, CurrentQuery.get_digest_text(), new_data.query_string);
		CurrentQuery.extended_query_info.stmt_client_name = new_data.stmt_name;

		if (new_data.num_param_types > 0) {
			Parse_Param_Types parse_param_type(new_data.num_param_types);
			auto param_type_reader = new_parse_msg.get_param_types_reader();
			for (uint16_t i = 0; i < new_data.num_param_types; ++i) {
				if (!param_type_reader.next(&parse_param_type[i])) {
					proxy_error("Failed to read result format at index %u\n", i);
					assert(0);
				}
			}
			CurrentQuery.extended_query_info.parse_param_types = std::move(parse_param_type);
		}

		// parse() takes ownership of the packet, so pkt is replaced here
		*pkt = new_parse_msg.detach();

		stop_timer(begint);
		return;
	}

	// Should never happen
	assert(0);
}

// this function as inline in handler___status_WAITING_CLIENT_DATA___STATE_SLEEP___PGSQL_QUERY_qpo
void PgSQL_Session::handler_WCD_SS_MCQ_qpo_OK_msg(PtrSize_t* pkt) {
	
	client_myds->DSS = STATE_QUERY_SENT_NET;
	unsigned int nTrx = NumActiveTransactions();
	const char txn_state = (nTrx ? 'T' : 'I');
	client_myds->myprot.generate_ok_packet(true, local_reply_gets_ready(), qpo->OK_msg, 0, nullptr, txn_state);
	RequestEnd(NULL, false);
	l_free(pkt->size, pkt->ptr);
}

// LISTEN needs the native backend protocol. On the libpq path a NotificationResponse
// never surfaces to ProxySQL at all, so the subscription would be accepted and then
// deliver nothing, which is the one outcome worth avoiding.
// A connection already attached to this session settles the question; otherwise a new one
// will be opened with the setting in force now.
bool PgSQL_Session::listen_can_be_supported() {
	if (pgsql_thread___use_native_backend_protocol == false) return false;
	if (mybe && mybe->server_myds && mybe->server_myds->myconn) {
		return mybe->server_myds->myconn->native_mode;
	}
	return true;
}

// LISTEN is refused because ProxySQL cannot deliver the notifications it would produce:
// the subscription belongs to the backend connection, which is handed to other clients.
// Runs after the query processor so it can read the digest rather than the raw bytes.
void PgSQL_Session::handler_refuse_listen(PtrSize_t* pkt) {
	client_myds->DSS = STATE_QUERY_SENT_NET;
	proxy_warning("LISTEN command is not supported\n");
	client_myds->myprot.generate_error_packet(true, true, "LISTEN is not supported",
		PGSQL_ERROR_CODES::ERRCODE_FEATURE_NOT_SUPPORTED, false, true, NULL, txn_state_for_local_error());
	if (mirror == false) {
		RequestEnd(NULL, true);
	} else {
		client_myds->DSS = STATE_SLEEP;
		status = WAITING_CLIENT_DATA;
	}
	l_free(pkt->size, pkt->ptr);
}

// this function as inline in handler___status_WAITING_CLIENT_DATA___STATE_SLEEP___PGSQL_QUERY_qpo
void PgSQL_Session::handler_WCD_SS_MCQ_qpo_error_msg(PtrSize_t* pkt) {
	client_myds->DSS = STATE_QUERY_SENT_NET;
	client_myds->myprot.generate_error_packet(true, true, qpo->error_msg, 
		PGSQL_ERROR_CODES::ERRCODE_INSUFFICIENT_PRIVILEGE, false, false, NULL, txn_state_for_local_error());
	RequestEnd(NULL, true);
	l_free(pkt->size, pkt->ptr);
}

// this function as inline in handler___status_WAITING_CLIENT_DATA___STATE_SLEEP___PGSQL_QUERY_qpo
void PgSQL_Session::handler_WCD_SS_MCQ_qpo_LargePacket(PtrSize_t* pkt) {
	// ER_NET_PACKET_TOO_LARGE
	client_myds->DSS = STATE_QUERY_SENT_NET;
	client_myds->myprot.generate_error_packet(true, true, "Got a packet bigger than 'max_allowed_packet' bytes",
		PGSQL_ERROR_CODES::ERRCODE_PROGRAM_LIMIT_EXCEEDED, false, false, NULL, txn_state_for_local_error());
	RequestEnd(NULL, true);
	l_free(pkt->size, pkt->ptr);
}

// A ';' before the digest's last character: the query holds another statement.
static inline bool digest_holds_more_stmts(const char* dig) {
	if (dig == nullptr) return false;
	const char* semi = index(dig, ';');
	return semi && semi != dig + strlen(dig) - 1;
}

bool PgSQL_Session::is_multi_statement_command(const char* cmd) {
	const char* dig = CurrentQuery.QueryParserArgs.digest_text;
#ifdef DEBUG
	{
		std::string nqn = std::string((char*)CurrentQuery.QueryPointer, CurrentQuery.QueryLength);
		proxy_debug(PROXY_DEBUG_MYSQL_QUERY_PROCESSOR, 5, "Parsing %s command = %s\n", cmd, nqn.c_str());
	}
#endif
	if (digest_holds_more_stmts(dig)) {
		warn_multi_statement_lock((std::string(cmd) + " statement").c_str());
		return true;
	}

	return false;
}

void PgSQL_Session::warn_multi_statement_lock(const char* what) {
	std::string nqn;
	if (pgsql_thread___parse_failure_logs_digest && CurrentQuery.get_digest_text())
		nqn = std::string(CurrentQuery.get_digest_text());
	else
		nqn = std::string((char*)CurrentQuery.QueryPointer, CurrentQuery.QueryLength);
	proxy_warning(
		"Unable to parse multi-statements command with %s from client"
		" %s:%d: setting lock hostgroup. Command: %s\n", what, client_myds->addr.addr,
		client_myds->addr.port, nqn.c_str()
	);
}

PgSQL_Apply_Result PgSQL_Session::check_tracked_value(int idx, std::string& value) {
	// An INTERVAL time zone cannot be applied again on another backend connection, so the statement
	// goes to the backend as written and the client keeps that connection.
	if (idx == PGSQL_TIMEZONE && strncasecmp(value.c_str(), "INTERVAL", 8) == 0 &&
	    (value.size() == 8 || (!isalnum((unsigned char)value[8]) && value[8] != '_'))) {
		return PgSQL_Apply_Result::LOCK;
	}

	char* transformed_value = nullptr;
	if (pgsql_tracked_variables[idx].validator && pgsql_tracked_variables[idx].validator->validate &&
		(
			*pgsql_tracked_variables[idx].validator->validate)(
				value.c_str(), &pgsql_tracked_variables[idx].validator->params, this, &transformed_value) == false
		) {
		return PgSQL_Apply_Result::FAILED;
	}

	if (transformed_value) {
		value = transformed_value;
		free(transformed_value);
	}

	// PostgreSQL keeps the DateStyle it has. Recorded, '' would leave no current style, and the
	// next DateStyle SET fails the validator's assert.
	if (idx == PGSQL_DATESTYLE && value.empty()) {
		return PgSQL_Apply_Result::UNCHANGED;
	}
	return PgSQL_Apply_Result::APPLIED;
}

PgSQL_Apply_Result PgSQL_Session::apply_tracked_variable(int idx, std::string value,
	std::vector<std::pair<std::string, std::string>>& param_status, bool pending) {
	const char* name = pgsql_tracked_variables[idx].set_variable_name;
	// Before the transform, which turns DEFAULT into the client's login DateStyle.
	const bool datestyle_default = pending && idx == PGSQL_DATESTYLE && PgSQL_DateStyle_Util::holds_default(value);
	// On FAILED the value is as written: the transform runs only on a value the validator accepts.
	const PgSQL_Apply_Result checked = check_tracked_value(idx, value);
	if (checked == PgSQL_Apply_Result::LOCK || checked == PgSQL_Apply_Result::UNCHANGED) {
		return checked;
	}
	if (checked == PgSQL_Apply_Result::FAILED) {
		char* m = NULL;
		char* errmsg = NULL;
		proxy_error("invalid value for parameter \"%s\": \"%s\"\n", name, value.c_str());
		m = (char*)"invalid value for parameter \"%s\": \"%s\"";
		errmsg = (char*)malloc(value.length() + strlen(name) + strlen(m));
		snprintf(errmsg, value.length() + strlen(name) + strlen(m), m, name, value.c_str());

		client_myds->DSS = STATE_QUERY_SENT_NET;

		const char txn_state = txn_state_for_local_error();
		const bool send_ready_packet = extq_flush_segment == false;
		client_myds->myprot.generate_error_packet(true, send_ready_packet, errmsg,
			PGSQL_ERROR_CODES::ERRCODE_INVALID_PARAMETER_VALUE, false, true, NULL, txn_state);
		free(errmsg);
		return PgSQL_Apply_Result::ERROR_SENT;
	}

	// Counts the client's SET client_encoding / SET NAMES / set_config(), like MySQL's
	// Frontend_set_names; startup parameters and ROLLBACK restores do not come through here.
	if (idx == PGSQL_CLIENT_ENCODING) {
		__sync_fetch_and_add(&PgHGM->status.frontend_set_client_encoding, 1);
	}

	if (pending) {
		extq_record_pending_set(idx, value.c_str(), datestyle_default);
		return PgSQL_Apply_Result::APPLIED;
	}

	uint32_t var_hash_int = SpookyHash::Hash32(value.c_str(), value.length(), 10);
	if (pgsql_variables.client_get_hash(this, idx) != var_hash_int) {
		proxy_debug(PROXY_DEBUG_MYSQL_COM, 8, "Changing connection %s to %s\n", name, value.c_str());
		if (!pgsql_variables.client_set_value(this, idx, value.c_str(), true)) {
			return PgSQL_Apply_Result::FAILED;
		}
		if (idx == PGSQL_DATESTYLE) {
			// always set current_datestyle
			current_datestyle = PgSQL_DateStyle_Util::parse_datestyle(value);
		}
		// Only for the settings PostgreSQL reports, and with the stored value: a DateStyle such
		// as 'DMY' is stored completed ('ISO, DMY'), as PostgreSQL reports it.
		if (IS_PGTRACKED_VAR_OPTION_SET_PARAM_STATUS(pgsql_tracked_variables[idx])) {
			param_status.emplace_back(name, value);
		}
	}
	return PgSQL_Apply_Result::APPLIED;
}

PgSQL_Local_Reply PgSQL_Session::handler___status_WAITING_CLIENT_DATA___STATE_SLEEP___handle_SET_command(const char* dig, bool* lock_hostgroup) {
	// this code is executed only if locked_on_hostgroup is not set yet
	// if locked_on_hostgroup is set, we do not try to parse the SET statement
	std::string nq = std::string((char*)CurrentQuery.QueryPointer, CurrentQuery.QueryLength);
	RE2::GlobalReplace(&nq, re_versioned_set_comment, "SET\\1");
	RE2::GlobalReplace(&nq, re_inline_comment, "");
	// remove trailing space and semicolon if present. See issue#4380
	nq.erase(nq.find_last_not_of(" ;") + 1);
	if (
		(match_regexes && match_regexes[1]->match(dig))
		)
	{
		proxy_debug(PROXY_DEBUG_MYSQL_COM, 5, "Parsing SET command %s\n", nq.c_str());
		proxy_debug(PROXY_DEBUG_MYSQL_QUERY_PROCESSOR, 5, "Parsing SET command = %s\n", nq.c_str());
		// An INTERVAL time zone cannot be applied again on another backend connection, so it
		// goes to the backend as written and the client keeps that connection. Checked before
		// parsing: some forms do not parse, and would otherwise go out without the lock.
		if (RE2::PartialMatch(nq, re_set_time_zone_interval)) {
			unable_to_parse_set_statement(lock_hostgroup, true);
			return PgSQL_Local_Reply::NONE;
		}
		PgSQL_Set_Stmt_Parser parser(nq);
		std::map<std::string, std::vector<std::string>> set = {};
		std::vector<std::pair<std::string, std::string>> param_status = {};

		if (pgsql_thread___set_parser_algorithm == 3
			|| pgsql_thread___query_processor_parser == 1) {
			// Walker takes the query as-is. Note this diverges from
			// algorithms 0/1/2 (PgSQL_Set_Stmt_Parser::set_query() runs
			// remove_spaces() to collapse all whitespace to single spaces,
			// even inside string literals -- a destructive behaviour that
			// silently mutates user-visible SET values like `SET app.note =
			// 'a   b'` to `'a b'`). The walker preserves the original input
			// and is the more correct behaviour; the regex-parser quirk is
			// preserved on the algo 0/1/2 path for backward compatibility.
			// pgsql-set_parameter_validation_test-t case #150 is aware of
			// this divergence and asserts the appropriate expected value
			// per algorithm.
			set = parsersql_parse_set_pgsql(nq);
		} else {
			thread->thr_SetParser->set_query(nq); // replace the query
			set = thread->thr_SetParser->parse1v2(); // use algorithm v2
		}

		// Set when the parser returned nothing usable for a tracked variable.
		bool failed_to_parse_var = set.empty();
		// Set when the parser returned a name we neither track nor ignore.
		bool unknown_var = false;
		for (auto it = std::begin(set); it != std::end(set); ++it) {
			std::string var = it->first;
			proxy_debug(PROXY_DEBUG_MYSQL_COM, 5, "Processing SET variable %s\n", var.c_str());
			if (it->second.size() < 1) {
				// error not enough arguments
				string query_str = string((char*)CurrentQuery.QueryPointer, CurrentQuery.QueryLength);
				const char* _digest_text = CurrentQuery.get_digest_text();
				string digest_str = _digest_text ? string(_digest_text) : query_str;
				string nqn;
				if (pgsql_thread___parse_failure_logs_digest && _digest_text)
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
				return PgSQL_Local_Reply::NONE;
			}

			// PostgreSQL allows multi-value lists for some variables, notably
			// search_path and datestyle (e.g. `SET search_path TO "$user", public`).
			// ParserSQL v1.0.3 captures every value as a separate sibling; here
			// we collapse them into the comma-separated form PG itself uses for
			// these parameters before handing to the per-variable validator and
			// tracker. Single-value SETs hit this loop with size()==1 and take
			// just it->second.front() (unchanged behaviour).
			std::string value1 = it->second.front();
			for (size_t vi = 1; vi < it->second.size(); ++vi) {
				value1 += ", ";
				value1 += it->second[vi];
			}
			if (std::find(pgsql_critical_variables.begin(), pgsql_critical_variables.end(), var) != pgsql_critical_variables.end() ||
				pgsql_other_variables.find(var) != pgsql_other_variables.end()) {

				int idx = PGSQL_NAME_LAST_HIGH_WM;
				for (int i = 0; i < PGSQL_NAME_LAST_HIGH_WM; i++) {
					// skip low water mark
					if (i == PGSQL_NAME_LAST_LOW_WM) continue;

					if (variable_name_exists(pgsql_tracked_variables[i], var.c_str()) == true) {
						idx = i;
						break;
					}
				}
				if (idx != PGSQL_NAME_LAST_HIGH_WM) {
					// Report the variable under the name PostgreSQL uses, not the lowercased
					// spelling the client typed. Clients match these names byte for byte, so a
					// "datestyle" message leaves their cached "DateStyle" untouched and stale.
					var = pgsql_tracked_variables[idx].set_variable_name;

					// Only the bare keyword DEFAULT resets. Checked before unquoting: PostgreSQL reads a
					// quoted 'DEFAULT' as a value, refused for TimeZone, a schema name for search_path.
					const bool default_keyword = strcasecmp(value1.c_str(), "DEFAULT") == 0;

					if (IS_PGTRACKED_VAR_OPTION_SET_NO_STRIP_VALUE(pgsql_tracked_variables[idx]) == 0) {
						PgSQL_Set_Stmt_Parser::unquote_if_quoted(value1);
					}

					// SET TIME ZONE LOCAL means SET TIME ZONE DEFAULT. Sent to the backend it would reset to the
					// default of whichever client opened that pooled connection. Any other LOCAL value is
					// refused by the TimeZone check, as PostgreSQL does.
					const bool time_zone_local = idx == PGSQL_TIMEZONE && RE2::PartialMatch(nq, re_set_time_zone_local);

					uint32_t current_hash = pgsql_variables.client_get_hash(this, idx);
					if ((time_zone_local || default_keyword) && extended_query_phase != EXTQ_PHASE_IDLE) {
						// A reset form, forwarded as written (handle_special_commands() catches the usual spellings).
						// Still a SET: counted as apply_tracked_variable() counts one.
						if (idx == PGSQL_CLIENT_ENCODING) {
							__sync_fetch_and_add(&PgHGM->status.frontend_set_client_encoding, 1);
						}
						extq_record_pending_reset(false, idx);
						continue;
					}
					if (time_zone_local || default_keyword) {
						auto [value, hash] = client_myds->myconn->get_startup_parameter_and_hash((enum pgsql_variable_name)idx);
						if (hash == 0) {
							if (current_hash != 0) {
								proxy_debug(PROXY_DEBUG_MYSQL_COM, 8, "Resetting connection variable %s to DEFAULT\n", var.c_str());
								pgsql_variables.client_reset_value(this, idx, true);
							}
							client_myds->DSS = STATE_QUERY_SENT_NET;
							unsigned int nTrx = NumActiveTransactions();
							const char trx_state = (nTrx ? 'T' : 'I');
							client_myds->myprot.generate_ok_packet(true, true, NULL, 0, dig, trx_state, NULL, param_status);
							RequestEnd(NULL, false);
							return PgSQL_Local_Reply::SENT;
						}
						value1 = value;
					}

					switch (apply_tracked_variable(idx, value1, param_status, extended_query_phase != EXTQ_PHASE_IDLE)) {
						case PgSQL_Apply_Result::LOCK:
							unable_to_parse_set_statement(lock_hostgroup, true);
							return PgSQL_Local_Reply::NONE;
						case PgSQL_Apply_Result::ERROR_SENT:
							// Returning SENT_ERROR has the caller end the unit. Discarding the frame here would drop
							// the backend still holding this statement, and a transaction open on it with it.
							RequestEnd(NULL, true);
							return PgSQL_Local_Reply::SENT_ERROR;
						case PgSQL_Apply_Result::FAILED:
							return PgSQL_Local_Reply::NONE;
						case PgSQL_Apply_Result::UNCHANGED:
							// In pipeline mode, don't short-circuit - fall through to backend execution
							if (extended_query_phase == EXTQ_PHASE_IDLE) {
								client_myds->DSS = STATE_QUERY_SENT_NET;
								unsigned int nTrx = NumActiveTransactions();
								const char txn_state = (nTrx ? 'T' : 'I');
								client_myds->myprot.generate_ok_packet(true, true, NULL, 0, dig, txn_state, NULL, param_status);
								RequestEnd(NULL, false);
								return PgSQL_Local_Reply::SENT;
							}
							break;
						case PgSQL_Apply_Result::APPLIED:
							break;
					}
				}
			} else if (std::find(pgsql_variables.ignore_vars.begin(), pgsql_variables.ignore_vars.end(), var) != pgsql_variables.ignore_vars.end()) {
				// this is a variable we parse but ignore
				// see MySQL_Variables::MySQL_Variables() for a list of ignored variables
#ifdef DEBUG
				proxy_debug(PROXY_DEBUG_MYSQL_COM, 5, "Processing SET %s value %s\n", var.c_str(), value1.c_str());
#endif // DEBUG
			} else {
				// At this point the variable is unknown to us. We don't fail
				// immediately so we can anyway keep track of the other variables
				// supplied within the 'SET' statement being parsed.
				unknown_var = true;
			}

		}

		if (unknown_var) {
			// The backend gets a setting we cannot track or restore, so the
			// connection must not go back to the pool for another client:
			// lock the hostgroup, as for any SET that match_regexes[1] rejects.
			unable_to_parse_set_statement(lock_hostgroup);
			return PgSQL_Local_Reply::NONE;
		}

		if (failed_to_parse_var) {
			// Reached here means match_regexes[1] matched (the outer `if`
			// above) so the SET targets a variable proxysql tracks
			// (search_path, datestyle, etc.), but the SET parser couldn't
			// build a usable map (malformed value, unclosed delimiter,
			// trailing comma, etc.). Forward to the backend without locking
			// the hostgroup: PG itself will reject the bad SET (or for
			// silently-accepted edge cases like a 64-char delimited ident,
			// the subsequent tracked-variable SETs need to still flow
			// through proxysql's validator -- locking here would short-circuit
			// every later SET on this connection past PgSQL_Session's
			// handle_SET_command and let invalid SETs slip through to PG
			// uncriticized. See pgsql-set_parameter_validation_test-t
			// case #184 cascade for the concrete failure mode.
			string query_str = string((char*)CurrentQuery.QueryPointer, CurrentQuery.QueryLength);
			proxy_warning("Unable to parse SET query for tracked variable; forwarding to backend without hostgroup lock: %s\n",
				query_str.c_str());
			return PgSQL_Local_Reply::NONE;
		}

		client_myds->DSS = STATE_QUERY_SENT_NET;

		if (extended_query_phase != EXTQ_PHASE_IDLE) {
			// The SET goes to the backend as the only SET: the value is pending until its Execute
			// succeeds (extq_apply_pending_var()), so the variable sync sends nothing for it. The
			// ParameterStatus is the backend's own in native mode; libpq swallows it, so ProxySQL
			// writes it before the frame's ReadyForQuery (report_settings_at_ready()).
			return PgSQL_Local_Reply::NONE;
		}

		bool send_ready_packet = local_reply_gets_ready();
		unsigned int nTrx = NumActiveTransactions();
		const char txn_state = (nTrx ? 'T' : 'I');
		client_myds->myprot.generate_ok_packet(true, send_ready_packet, NULL, 0, dig, txn_state, NULL, param_status);
		RequestEnd(NULL, false);
		return PgSQL_Local_Reply::SENT;
	} else if (PgSQL_Variables::is_set_transaction(dig,
			std::string((char*)CurrentQuery.QueryPointer, CurrentQuery.QueryLength).c_str())) {
		// SET [LOCAL|SESSION] TRANSACTION ... only changes the transaction already open,
		// and the session took its backend at BEGIN; outside a transaction PostgreSQL
		// ignores it with a WARNING. Nothing outlives the transaction, so forward it
		// through normal routing without tracking it or locking the hostgroup. The query
		// text is checked too: ParserSQL 1.1.0 digests the session-wide
		// 'SET SESSION CHARACTERISTICS AS TRANSACTION ...' as 'SET TRANSACTION ...'. It is
		// the text as sent, not 'nq': stripping comments with a non-nesting regex can put
		// a word that PostgreSQL reads as comment text next to SET.
		proxy_debug(PROXY_DEBUG_MYSQL_QUERY_PROCESSOR, 5, "Forwarding SET TRANSACTION without hostgroup lock: %s\n", nq.c_str());
		return PgSQL_Local_Reply::NONE;
	} else {
		unable_to_parse_set_statement(lock_hostgroup);
		return PgSQL_Local_Reply::NONE;
	}
	return PgSQL_Local_Reply::NONE;
}

PgSQL_Local_Reply PgSQL_Session::handler___status_WAITING_CLIENT_DATA___STATE_SLEEP___handle_RESET_command(const char* dig, bool* lock_hostgroup,
	bool reset_all, int reset_idx) {
	std::string nq;
	if (reset_all == false && reset_idx == PGSQL_NAME_LAST_HIGH_WM) {
		nq = std::string((char*)CurrentQuery.QueryPointer, CurrentQuery.QueryLength);
		RE2::GlobalReplace(&nq, re_inline_comment, "");
		RE2::GlobalReplace(&nq, re_reset_keyword, "");
		RE2::GlobalReplace(&nq, re_non_word_chars, "");
		reset_all = strncasecmp(nq.c_str(), "ALL", 3) == 0;
	}

	proxy_debug(PROXY_DEBUG_MYSQL_COM, 5, "Parsing RESET command %s\n", nq.c_str());
	proxy_debug(PROXY_DEBUG_MYSQL_QUERY_PROCESSOR, 5, "Parsing RESET command = %s\n", nq.c_str());

	std::vector<std::pair<std::string, std::string>> param_status = {};

	if (reset_all) {

		// Extended: forwarded as written (handle_special_commands() catches the usual spellings).
		if (extended_query_phase != EXTQ_PHASE_IDLE) {
			extq_record_pending_reset(true, PGSQL_NAME_LAST_HIGH_WM);
			return PgSQL_Local_Reply::NONE;
		}

		// When hostgroup is locked, check if any startup parameter values differ between client and backend
		for (int idx = 0; idx < PGSQL_NAME_LAST_LOW_WM; idx++) {

			const char* name = pgsql_tracked_variables[idx].set_variable_name;
			auto [value, hash] = client_myds->myconn->get_startup_parameter_and_hash((enum pgsql_variable_name)idx);
			// hash can never be 0 for critical variables
			uint32_t current_hash = pgsql_variables.client_get_hash(this, idx);
			if (current_hash != hash) {
				proxy_debug(PROXY_DEBUG_MYSQL_COM, 8, "Changing connection %s to %s\n", name, value);
				if (!pgsql_variables.client_set_value(this, idx, value, false)) {
					return PgSQL_Local_Reply::NONE;
				}
				if (IS_PGTRACKED_VAR_OPTION_SET_PARAM_STATUS(pgsql_tracked_variables[idx])) {
					param_status.emplace_back(name, value);
				}
				if (idx == PGSQL_DATESTYLE) {
					current_datestyle = PgSQL_DateStyle_Util::parse_datestyle(value);
				}
			}
		}

		for (int idx : client_myds->myconn->dynamic_variables_idx) {
			const char* name = pgsql_tracked_variables[idx].set_variable_name;
			auto [value, hash] = client_myds->myconn->get_startup_parameter_and_hash((enum pgsql_variable_name)idx);
			uint32_t current_hash = pgsql_variables.client_get_hash(this, idx);
			if (hash == 0 && current_hash != 0) {
				proxy_debug(PROXY_DEBUG_MYSQL_COM, 8, "Resetting connection variable %s to DEFAULT\n", name);
				pgsql_variables.client_reset_value(this, idx, false);
			} else if (hash != 0 && current_hash != hash) {
				proxy_debug(PROXY_DEBUG_MYSQL_COM, 8, "Changing connection %s to %s\n", name, value);
				if (!pgsql_variables.client_set_value(this, idx, value, false)) {
					return PgSQL_Local_Reply::NONE;
				}
			}
		}
		client_myds->myconn->reorder_dynamic_variables_idx();

	} else if (reset_idx == PGSQL_NAME_LAST_HIGH_WM &&
		std::find(pgsql_variables.ignore_vars.begin(), pgsql_variables.ignore_vars.end(), nq) != pgsql_variables.ignore_vars.end()) {
		// this is a variable we parse but ignore
#ifdef DEBUG
		proxy_debug(PROXY_DEBUG_MYSQL_COM, 5, "Processing RESET %s\n", nq.c_str());
#endif // DEBUG
	} else {
		int idx = reset_idx;
		for (int i = 0; idx == PGSQL_NAME_LAST_HIGH_WM && i < PGSQL_NAME_LAST_HIGH_WM; i++) {
			if (i == PGSQL_NAME_LAST_LOW_WM)
				continue;

			if (variable_name_exists(pgsql_tracked_variables[i], nq.c_str()) == true) {
				idx = i;
				break;
			}
		}
		if (idx != PGSQL_NAME_LAST_HIGH_WM && extended_query_phase != EXTQ_PHASE_IDLE) {
			extq_record_pending_reset(false, idx);
			return PgSQL_Local_Reply::NONE;
		}
		if (idx != PGSQL_NAME_LAST_HIGH_WM) {
			const char* name = pgsql_tracked_variables[idx].set_variable_name;
			auto [client_value, client_hash] = client_myds->myconn->get_startup_parameter_and_hash((enum pgsql_variable_name)idx);
			uint32_t current_hash = pgsql_variables.client_get_hash(this, idx);

			// Reset to default if client_hash is zero, means startup parameter is not set
			if (client_hash == 0 && current_hash != 0) {
				proxy_debug(PROXY_DEBUG_MYSQL_COM, 8, "Resetting connection variable %s to DEFAULT\n", name);
				pgsql_variables.client_reset_value(this, idx, true);
			} else if (client_hash != 0 && current_hash != client_hash) {
				proxy_debug(PROXY_DEBUG_MYSQL_COM, 8, "Changing connection %s to %s\n", name, client_value);
				if (!pgsql_variables.client_set_value(this, idx, client_value, true)) {
					return PgSQL_Local_Reply::NONE;
				}
				if (IS_PGTRACKED_VAR_OPTION_SET_PARAM_STATUS(pgsql_tracked_variables[idx])) {
					param_status.emplace_back(name, client_value);
				}
				if (idx == PGSQL_DATESTYLE) {
					current_datestyle = PgSQL_DateStyle_Util::parse_datestyle(client_value);
				}
			}
		} else {
			unable_to_parse_set_statement(lock_hostgroup);
			return PgSQL_Local_Reply::NONE;
		}
	}
	client_myds->DSS = STATE_QUERY_SENT_NET;

	if (extended_query_phase != EXTQ_PHASE_IDLE) {
		return PgSQL_Local_Reply::NONE;
	}
	bool send_ready_packet = local_reply_gets_ready();
	unsigned int nTrx = NumActiveTransactions();
	const char txn_state = (nTrx ? 'T' : 'I');
	client_myds->myprot.generate_ok_packet(true, send_ready_packet, NULL, 0, dig, txn_state, NULL, param_status);

	if (mirror == false) {
		RequestEnd(NULL, false);
	} else {
		client_myds->DSS = STATE_SLEEP;
		status = WAITING_CLIENT_DATA;
	}

	return PgSQL_Local_Reply::SENT;
}

PgSQL_Local_Reply PgSQL_Session::handler___status_WAITING_CLIENT_DATA___STATE_SLEEP___handle_DISCARD_command(const char* dig) {

	std::string nq = string((char*)CurrentQuery.QueryPointer, CurrentQuery.QueryLength);

	RE2::GlobalReplace(&nq, re_inline_comment, "");
	RE2::GlobalReplace(&nq, re_discard_keyword, "");
	RE2::GlobalReplace(&nq, re_non_word_chars, "");

	proxy_debug(PROXY_DEBUG_MYSQL_COM, 5, "Parsing DISCARD command %s\n", nq.c_str());
	proxy_debug(PROXY_DEBUG_MYSQL_QUERY_PROCESSOR, 5, "Parsing DISCARD command = %s\n", nq.c_str());
	bool handled = false;
	const char* discard_value = nq.c_str();
	// Reported GUCs this command puts back, for the ParameterStatus messages owed to the
	// client. Filled after reset(), which is what actually reverts them.
	std::vector<std::pair<std::string, std::string>> param_status = {};
	// Recorded before the DISCARD ALL branch below: reset() clears extended_query_phase,
	// and a client that asked to Describe the portal is still owed its NoData reply.
	const bool owes_no_data = (extended_query_phase != EXTQ_PHASE_IDLE) &&
		(CurrentQuery.extended_query_info.flags & PGSQL_EXTENDED_QUERY_FLAG_DESCRIBE_PORTAL) != 0;
	if (strncasecmp(discard_value, "ALL", 3) == 0) {
		// PostgreSQL refuses DISCARD ALL inside a transaction block, and a batch of
		// pipelined statements is one even without an explicit BEGIN. Handling it here
		// instead would tear down the backend mid-batch, rolling back work the client
		// has already been told succeeded.
		//
		// Before any statement of this batch has run, whether the client is inside one
		// is asked of the backend, not of the keyword tracker: the tracker reads only
		// first words and can still say BEGIN long after the backend reported 'I' (or say
		// nothing for a 'T' it never saw), and refusing then kills a healthy idle backend
		// and poisons the session (#6417). A real transaction always pins its backend, so
		// no backend means no transaction.
		//
		// Once a statement of this batch has run, the last ReadyForQuery predates it and
		// can no longer see a BEGIN, nor a COMMIT or ROLLBACK, run earlier in the batch:
		// [COMMIT, DISCARD ALL, Sync] after a 'T' is the batch's implicit block, not an
		// explicit one. Only the tracker followed those statements, and it started the
		// batch in agreement with the backend (sync_txn_tracker_with_backend()), so mid-
		// batch it alone decides. Under a hostgroup lock the tracker is not fed and is
		// not opened from a 'T' either, so there a mid-batch DISCARD ALL always gets the
		// pipelined refusal with 'I', as it did before #6417.
		const bool explicit_txn = extq_backend_used ? is_in_transaction() : (NumActiveTransactions() > 0);
		// A group holding work is inside the transaction its extended messages opened.
		const bool in_txn_block = explicit_txn || extq_backend_used || extq_group_holds_work;
		// Inside an explicit transaction the backend refuses DISCARD ALL itself. It aborts the
		// transaction on its own and keeps the session, as it does for any error it raises, so the
		// statement goes to the backend and nothing is dropped here.
		if (explicit_txn) {
			// On a libpq connection the Describe folded into this Execute is not sent on, so the NoData
			// it is owed is sent here, as when the refusal is local; a native batch carries it. Decided
			// by the connection, not the global setting: a pooled connection keeps the protocol it was
			// opened with.
			PgSQL_Connection* held = (mybe && mybe->server_myds) ? mybe->server_myds->myconn : nullptr;
			const bool attached_native = held ? held->native_mode : pgsql_thread___use_native_backend_protocol;
			if (owes_no_data && !attached_native) {
				client_myds->myprot.generate_no_data_packet(true);
			}
			return PgSQL_Local_Reply::NONE;
		}
		// Anything still queued behind this command in the same unsynced batch would be
		// processed against the session state reset()/init() below is about to replace.
		const bool more_queued = (extended_query_phase != EXTQ_PHASE_IDLE) &&
			!is_extended_query_ready_for_query();
		// Outside a transaction, in an extended unit on a native connection, the refusal is failed on
		// the backend itself (extq_fail_on_backend(), reached because SENT_ERROR is returned as 2): the
		// backend fails the unit and keeps its session. Dropping the backend here first would leave
		// nothing to fail, and take the session state with it.
		if ((in_txn_block || more_queued) && extended_query_phase != EXTQ_PHASE_IDLE &&
			pgsql_thread___use_native_backend_protocol && extq_error_holder() != nullptr) {
			client_myds->setDSS_STATE_QUERY_SENT_NET();
			if (owes_no_data) {
				client_myds->myprot.generate_no_data_packet(true);
			}
			if (in_txn_block) {
				const char* errmsg = "DISCARD ALL cannot be executed within a pipeline";
				proxy_error("%s\n", errmsg);
				client_myds->myprot.generate_error_packet(true, false, errmsg,
					PGSQL_ERROR_CODES::ERRCODE_ACTIVE_SQL_TRANSACTION, false, true);
			} else {
				proxy_error("DISCARD ALL is not supported when pipelined with further statements before Sync. Send it as the only statement before Sync, or use Simple Query mode\n");
				client_myds->myprot.generate_error_packet(true, false, "DISCARD ALL is not supported in pipeline mode",
					PGSQL_ERROR_CODES::ERRCODE_FEATURE_NOT_SUPPORTED, false, true);
			}
			return PgSQL_Local_Reply::SENT_ERROR;
		}
		if (in_txn_block || more_queued) {
			// Asked before the frame reset below can drop a mid-batch backend. Only the
			// pipelined refusal uses it: an explicit transaction returned above.
			const char queued_txn_state = in_txn_block ? 'I' : txn_state_for_local_error();
			// A part ended with Flush leaves the ReadyForQuery to the client's Sync.
			const bool queued_ready = extq_flush_segment == false;
			// Throws the frame away, and with it the backend connection when the backend
			// is mid-batch: it never saw this error and concluding the batch would commit
			// the work the client is about to be told failed.
			reset_extended_query_frame();
			client_myds->DSS = STATE_QUERY_SENT_NET;
			// The Describe folded into this Execute is answered before the Execute
			// fails, exactly as PostgreSQL answers it: the Describe itself succeeded.
			if (owes_no_data) {
				client_myds->myprot.generate_no_data_packet(true);
			}
			if (in_txn_block) {
				// Drop the backend so the transaction the client is being told failed
				// cannot still be committed by a later COMMIT: PostgreSQL turns COMMIT
				// into a rollback once a transaction is aborted, and the only way to get
				// that here is to have nothing left to commit.
				if (mybe && mybe->server_myds && mybe->server_myds->myconn) {
					mybe->server_myds->destroy_MySQL_Connection_From_Pool(false);
				}
				// The discarded backend's transaction is gone. Poisoned-session
				// recovery uses tx_poisoned, not the old BEGIN/savepoint snapshots.
				if (transaction_state_manager) transaction_state_manager->reset_state();
				const char* errmsg = "DISCARD ALL cannot be executed within a pipeline";
				proxy_error("%s\n", errmsg);
				// An explicit transaction is left aborted, so the client knows it still
				// owes a ROLLBACK; the block a pipelined batch opens ends with the batch,
				// leaving the client idle.
				client_myds->myprot.generate_error_packet(true, true, errmsg,
					PGSQL_ERROR_CODES::ERRCODE_ACTIVE_SQL_TRANSACTION, false, true, NULL,
					'I');
			} else {
				proxy_error("DISCARD ALL is not supported when pipelined with further statements before Sync. Send it as the only statement before Sync, or use Simple Query mode\n");
				client_myds->myprot.generate_error_packet(true, queued_ready,
					"DISCARD ALL is not supported in pipeline mode",
					PGSQL_ERROR_CODES::ERRCODE_FEATURE_NOT_SUPPORTED, false, true, NULL, queued_txn_state);
			}
			RequestEnd(NULL, true);
			return PgSQL_Local_Reply::SENT_ERROR; // Handled (with error)
		}

		// Backup the current relevant session values
		int default_hostgroup = this->default_hostgroup;
		bool transaction_persistent = this->transaction_persistent;

		// Re-initialize the session
		reset();
		init();
		// reset() put every tracked variable back to the value the client started the connection with.
		// PostgreSQL reports, with this reply, each reported setting whose value is not the one the client
		// was last told. reset() dropped the backends, so none is asked which settings it reports.
		param_status = changed_settings(nullptr, ~0ULL);

		// Recover the relevant session values
		this->default_hostgroup = default_hostgroup;
		this->transaction_persistent = transaction_persistent;
		handled = true;
	} else if (strncasecmp(discard_value, "PLANS", 5) == 0) {
		// ignore
		handled = true;
	}

	if (handled) {
		client_myds->DSS = STATE_QUERY_SENT_NET;
		if (owes_no_data) {
			client_myds->myprot.generate_no_data_packet(true);
		}
		bool send_ready_packet = local_reply_gets_ready();
		unsigned int nTrx = NumActiveTransactions();
		const char txn_state = (nTrx ? 'T' : 'I');
		client_myds->myprot.generate_ok_packet(true, send_ready_packet, NULL, 0, dig, txn_state, NULL, param_status);

		if (mirror == false) {
			RequestEnd(NULL, false);
		} else {
			client_myds->DSS = STATE_SLEEP;
			status = WAITING_CLIENT_DATA;
		}
		return PgSQL_Local_Reply::SENT;
	}
	// send other DISCARD variants to Backend
	return PgSQL_Local_Reply::NONE;
}

PgSQL_Local_Reply PgSQL_Session::handler___status_WAITING_CLIENT_DATA___STATE_SLEEP___handle_DEALLOCATE_command(const char* dig) {

	std::string nq = string((char*)CurrentQuery.QueryPointer, CurrentQuery.QueryLength);

	RE2::GlobalReplace(&nq, re_inline_comment, "");
	RE2::GlobalReplace(&nq, re_deallocate_keyword, "");
	RE2::GlobalReplace(&nq, re_non_word_chars, "");

	proxy_debug(PROXY_DEBUG_MYSQL_COM, 5, "Parsing DEALLOCATE command %s\n", nq.c_str());
	proxy_debug(PROXY_DEBUG_MYSQL_QUERY_PROCESSOR, 5, "Parsing DEALLOCATE command = %s\n", nq.c_str());

	const char* dealloc_value = nq.c_str();
	if (strcasecmp(dealloc_value, "ALL") == 0) {
		// Forward DEALLOCATE ALL to the backend so SQL-level PREPARE statements are
		// actually freed there -- but only when the connection is pinned to a backend
		// (locked or multiplex-disabled), so the forward reaches the connection that
		// holds them. A mirror replay never forwards.
		PgSQL_Connection* be = (mybe && mybe->server_myds) ? mybe->server_myds->myconn : nullptr;
		const bool forward = (!mirror && be && (locked_on_hostgroup >= 0 || be->MultiplexDisabled()));
		// In an aborted transaction the backend rejects DEALLOCATE ALL and every
		// statement survives, so forward for the real error but keep our tracking
		// intact -- clearing it here would desync us (client stmts wrongly reported
		// gone, backend proxysql_ps_* orphaned) from a statement that still exists.
		const bool aborted = forward && be->get_pg_transaction_status() == PQTRANS_INERROR;
		if (!aborted) {
			// Drop client-side tracking (SQL-level PREPARE names are not in this map;
			// only binary/extended-query prepares are).
			client_myds->myconn->local_stmts->client_close_all();
		}
		if (forward) {
			// DEALLOCATE ALL also drops the backend's renamed proxysql_ps_* statements,
			// so release our backend-side tracking (backend_close_all) before forwarding
			// -- the same release the connection does on teardown -- keeping the server
			// refcounts and maps consistent.
			if (!aborted && be->local_stmts) be->local_stmts->backend_close_all();
			return PgSQL_Local_Reply::NONE;
		}
	} else {
		if (client_myds->myconn->local_stmts->client_close(dealloc_value) == false) {
			if (mirror) {
				// A mirror replay never forwards DEALLOCATE: same as the ALL
				// branch above and the tracked-statement path below.
				client_myds->DSS = STATE_SLEEP;
				status = WAITING_CLIENT_DATA;
				return PgSQL_Local_Reply::SENT;
			}
			// Untracked name: a SQL-level PREPARE (local_stmts holds only binary
			// prepares) or a typo. A SQL PREPARE disables multiplexing, so its
			// backend connection is still attached to this session -- forward the
			// DEALLOCATE there. But if the connection is neither locked nor
			// multiplex-disabled, no SQL PREPARE happened here and the statement
			// cannot exist: answer locally rather than acquiring a backend
			// connection only to fail (or hitting an unrelated statement left on a
			// pooled connection).
			PgSQL_Connection* be = (mybe && mybe->server_myds) ? mybe->server_myds->myconn : nullptr;
			if (locked_on_hostgroup >= 0 || (be && be->MultiplexDisabled())) {
				return PgSQL_Local_Reply::NONE;
			}
			client_myds->DSS = STATE_QUERY_SENT_NET;
			const std::string& errmsg = "prepared statement \"" + std::string(dealloc_value) + "\" does not exist";
			client_myds->myprot.generate_error_packet(true, true, errmsg.c_str(),
				PGSQL_ERROR_CODES::ERRCODE_INVALID_SQL_STATEMENT_NAME, false, true, NULL, txn_state_for_local_error());
			RequestEnd(NULL, true);
			return PgSQL_Local_Reply::SENT_ERROR;
		}
	}

	client_myds->DSS = STATE_QUERY_SENT_NET;
	if (extended_query_phase != EXTQ_PHASE_IDLE &&
		(CurrentQuery.extended_query_info.flags & PGSQL_EXTENDED_QUERY_FLAG_DESCRIBE_PORTAL) != 0) {
		client_myds->myprot.generate_no_data_packet(true);
	}
	bool send_ready_packet = local_reply_gets_ready();
	unsigned int nTrx = NumActiveTransactions();
	const char txn_state = (nTrx ? 'T' : 'I');
	client_myds->myprot.generate_ok_packet(true, send_ready_packet, NULL, 0, dig, txn_state, NULL, {});

	if (mirror == false) {
		RequestEnd(NULL, false);
	} else {
		client_myds->DSS = STATE_SLEEP;
		status = WAITING_CLIENT_DATA;
	}
	return PgSQL_Local_Reply::SENT;
}

// The transaction failed on the backend: its last ReadyForQuery said 'E'. PostgreSQL then refuses every
// statement but the ones that end the transaction, so ProxySQL must not answer any itself.
// A COMMIT, ROLLBACK or ROLLBACK TO earlier in the frame may have ended it since, with no ReadyForQuery
// yet: the tracker left the aborted state when the backend ran it. Under a hostgroup lock the tracker is
// not fed, and the ReadyForQuery alone decides.
bool PgSQL_Session::txn_failed_on_backend() {
	for (unsigned int i = 0; i < mybes->len; i++) {
		const PgSQL_Backend* be = (PgSQL_Backend*)mybes->index(i);
		PgSQL_Connection* c = (be && be->server_myds) ? be->server_myds->myconn : nullptr;
		if (c && c->get_transaction_status_char() == 'E') {
			return locked_on_hostgroup >= 0 || transaction_state_manager == nullptr || transaction_state_manager->is_aborted();
		}
	}
	return false;
}


PgSQL_Local_Reply PgSQL_Session::handle_set_config(const char* dig, bool* lock_hostgroup) {
	if (untracked_transaction_pooling() || !set_config_tracking_on()) return PgSQL_Local_Reply::NONE;
	// At Execute the bits come from the statement being executed. The session's copy is the last
	// Parse's, possibly another statement's: a portal run in a later round trip went untracked.
	const PgSQL_STMT_Global_info* exec_stmt = CurrentQuery.extended_query_info.stmt_info;
	const uint32_t scan_found = ((extended_query_phase & EXTQ_PHASE_PROCESSING_EXECUTE) && exec_stmt) ?
		exec_stmt->scan_found : CurrentQuery.scan_found;
	const char* query = (const char*)CurrentQuery.QueryPointer;
	const size_t query_len = CurrentQuery.QueryLength;
	if (query == nullptr || query_len == 0) return PgSQL_Local_Reply::NONE;
	const uint32_t targets = PGSQL_SCAN_SET_CONFIG | PGSQL_SCAN_PG_SETTINGS;

	// With standard_conforming_strings off PostgreSQL reads '\' in plain strings as an escape,
	// and neither the digest nor ParserSQL does. That is the setting's only effect, so only a
	// query holding a '\' is read from its text: any mention locks. Stored as exactly "off".
	const char* scs = pgsql_variables.client_get_value(this, PGSQL_STANDARD_CONFORMING_STRINGS);
	if (scs != nullptr && strcmp(scs, "off") == 0 && memchr(query, '\\', query_len) != nullptr) {
		if (pgsql_text_find_words(query, query_len, targets) || (scan_found & (targets | PGSQL_SCAN_DO))) {
			unable_to_parse_set_statement(lock_hostgroup, true);
		}
		return PgSQL_Local_Reply::NONE;
	}
	if ((scan_found & (targets | PGSQL_SCAN_DO)) == 0) return PgSQL_Local_Reply::NONE;
	// A DO body is a literal, '?' in the digest: only one that mentions set_config or pg_settings
	// in its text is looked at.
	if ((scan_found & targets) == 0 && pgsql_text_find_words(query, query_len, targets) == 0) {
		return PgSQL_Local_Reply::NONE;
	}

	const PgSetConfigCall call = parsersql_classify_set_config_pgsql(query, query_len, true);
	if (!call.qualified &&
		(call.verdict == PgSetConfigVerdict::TRACK || call.verdict == PgSetConfigVerdict::LOCAL_ERROR) &&
		((scan_found & PGSQL_SCAN_SET_CONFIG_SHADOWABLE) || set_config_search_path_ambiguous(this))) {
		unable_to_parse_set_statement(lock_hostgroup, true);
		return PgSQL_Local_Reply::NONE;
	}
	switch (call.verdict) {
		case PgSetConfigVerdict::NOT_SET_CONFIG:
			return PgSQL_Local_Reply::NONE;
		case PgSetConfigVerdict::LOCK:
			unable_to_parse_set_statement(lock_hostgroup, true);
			return PgSQL_Local_Reply::NONE;
		case PgSetConfigVerdict::LOCAL_ERROR: {
			// Over the extended protocol PostgreSQL raises these at Parse, which it has already seen.
			if (extended_query_phase != EXTQ_PHASE_IDLE && (call.error == PgSetConfigError::UNDEFINED_FUNCTION ||
				call.error == PgSetConfigError::INVALID_BOOLEAN)) {
				return PgSQL_Local_Reply::NONE;
			}
			PGSQL_ERROR_CODES code = PGSQL_ERROR_CODES::ERRCODE_UNDEFINED_FUNCTION;
			switch (call.error) {
				case PgSetConfigError::INVALID_BOOLEAN: code = PGSQL_ERROR_CODES::ERRCODE_INVALID_TEXT_REPRESENTATION; break;
				case PgSetConfigError::NULL_NAME: code = PGSQL_ERROR_CODES::ERRCODE_NULL_VALUE_NOT_ALLOWED; break;
				case PgSetConfigError::EMPTY_NAME: code = PGSQL_ERROR_CODES::ERRCODE_UNDEFINED_OBJECT; break;
				default: break;
			}
			client_myds->DSS = STATE_QUERY_SENT_NET;
			client_myds->myprot.generate_error_packet(true, extq_flush_segment == false, call.message.c_str(), code,
				false, true, NULL, txn_state_for_local_error());
			RequestEnd(NULL, true);
			return PgSQL_Local_Reply::SENT_ERROR;
		}
		case PgSetConfigVerdict::TRACK:
			break;
	}

	// PostgreSQL's names only: 'names' and 'TIME ZONE' are SET syntax, unknown to set_config().
	int idx = PGSQL_NAME_LAST_HIGH_WM;
	for (int i = 0; i < PGSQL_NAME_LAST_HIGH_WM; i++) {
		if (i != PGSQL_NAME_LAST_LOW_WM && strcasecmp(pgsql_tracked_variables[i].set_variable_name, call.name.c_str()) == 0) {
			idx = i;
			break;
		}
	}
	if (idx == PGSQL_NAME_LAST_HIGH_WM) {
		for (const auto& ignored : pgsql_variables.ignore_vars) {
			if (strcasecmp(ignored.c_str(), call.name.c_str()) == 0) return PgSQL_Local_Reply::NONE;
		}
		unable_to_parse_set_statement(lock_hostgroup, true);
		return PgSQL_Local_Reply::NONE;
	}

	std::string value = call.value;
	if (call.value_null) {
		// Over the extended protocol a NULL value is not tracked: PostgreSQL resets the backend
		// to its own default, which ProxySQL cannot reconcile here. Refuse it as unsupported.
		if (extended_query_phase != EXTQ_PHASE_IDLE) {
			client_myds->DSS = STATE_QUERY_SENT_NET;
			client_myds->myprot.generate_error_packet(true, extq_flush_segment == false,
				"set_config with a NULL value is not supported over the extended protocol",
				PGSQL_ERROR_CODES::ERRCODE_FEATURE_NOT_SUPPORTED, false, true, NULL, txn_state_for_local_error());
			RequestEnd(NULL, true);
			return PgSQL_Local_Reply::SENT_ERROR;
		}
		// Back to the default, as SET ... TO DEFAULT: the client's connect-time value. Without
		// one PostgreSQL resets to the default of whichever client opened this backend.
		auto [startup_value, startup_hash] = client_myds->myconn->get_startup_parameter_and_hash((enum pgsql_variable_name)idx);
		if (startup_hash == 0) {
			unable_to_parse_set_statement(lock_hostgroup, true);
			return PgSQL_Local_Reply::NONE;
		}

		value = startup_value;
	} else if (idx == PGSQL_SEARCH_PATH) {
		std::string list;
		switch (PgSQL_Set_Stmt_Parser::guc_list_to_set_list(value, &list)) {
			case PgSQL_Set_Stmt_Parser::GucListResult::UNSUPPORTED:
				unable_to_parse_set_statement(lock_hostgroup, true);
				return PgSQL_Local_Reply::NONE;
			case PgSQL_Set_Stmt_Parser::GucListResult::INVALID: {
				const std::string msg = "invalid value for parameter \"search_path\": \"" + value + "\"";
				client_myds->DSS = STATE_QUERY_SENT_NET;
				client_myds->myprot.generate_error_packet(true, extq_flush_segment == false, msg.c_str(),
					PGSQL_ERROR_CODES::ERRCODE_INVALID_PARAMETER_VALUE, false, true, NULL, txn_state_for_local_error());
				RequestEnd(NULL, true);
				return PgSQL_Local_Reply::SENT_ERROR;
			}
			case PgSQL_Set_Stmt_Parser::GucListResult::OK:
				value = list;
				break;
		}
	}

	// A TimeZone set_config() cannot be recorded safely: ProxySQL cannot prove a zone name
	// exists, and an invalid one would otherwise poison a pooled backend connection. Forward
	// the statement and pin the session on its hostgroup, as for an untracked call.
	if (idx == PGSQL_TIMEZONE && !call.value_null) {
		unable_to_parse_set_statement(lock_hostgroup, true);
		return PgSQL_Local_Reply::NONE;
	}

	std::vector<std::pair<std::string, std::string>> param_status;
	switch (apply_tracked_variable(idx, value, param_status, extended_query_phase != EXTQ_PHASE_IDLE)) {
		case PgSQL_Apply_Result::LOCK:
			unable_to_parse_set_statement(lock_hostgroup, true);
			return PgSQL_Local_Reply::NONE;
		case PgSQL_Apply_Result::ERROR_SENT:
			RequestEnd(NULL, true);
			return PgSQL_Local_Reply::SENT_ERROR;
		case PgSQL_Apply_Result::FAILED:
			return PgSQL_Local_Reply::NONE;
		case PgSQL_Apply_Result::APPLIED:
		case PgSQL_Apply_Result::UNCHANGED:
			break;
	}

	if (extended_query_phase != EXTQ_PHASE_IDLE) {
		// As extended SET: forwarded, PostgreSQL builds the row, and the value is pending until the
		// backend accepts it (extq_apply_pending_var()). The ParameterStatus is SET's too.
		return PgSQL_Local_Reply::NONE;
	}

	// The row PostgreSQL would send: the setting's value after the call, here the stored one.
	client_myds->DSS = STATE_QUERY_SENT_NET;
	const char* stored = pgsql_variables.client_get_value(this, idx);
	std::unique_ptr<SQLite3_result> resultset = std::make_unique<SQLite3_result>(1);
	resultset->add_column_definition(SQLITE_TEXT, call.column.c_str());
	char* pta[1] = { (char*)(stored ? stored : "") };
	resultset->add_row(pta);
	const char txn_state = NumActiveTransactions() ? 'T' : 'I';
	SQLite3_to_Postgres(client_myds->PSarrayOUT, resultset.get(), nullptr, 0, "SELECT", false, txn_state);
	// ParameterStatus, then ReadyForQuery, as PostgreSQL orders them.
	const bool send_ready_packet = local_reply_gets_ready();
	if (send_ready_packet || param_status.empty() == false) {
		client_myds->myprot.generate_ok_packet(true, send_ready_packet, NULL, 0, NULL, txn_state, NULL, param_status);
	}
	if (mirror == false) {
		RequestEnd(NULL, false);
	} else {
		client_myds->DSS = STATE_SLEEP;
		status = WAITING_CLIENT_DATA;
	}
	return PgSQL_Local_Reply::SENT;
}

PgSQL_Local_Reply PgSQL_Session::handler___status_WAITING_CLIENT_DATA___STATE_SLEEP___handle_special_commands(const char* dig, bool* lock_hostgroup) {
	if (!dig) return PgSQL_Local_Reply::NONE;

	// A simple Query that ends a group whose reset left the backend stale is refused, a SET or a RESET
	// too: it goes on to the variable check, which refuses it, instead of being answered here.
	if (frame_reset_mask && extended_query_phase == EXTQ_PHASE_IDLE && extq_group_holds_work && extq_held_backend_stale()) {
		return PgSQL_Local_Reply::NONE;
	}

	// In pipline mode, when hostgroup is locked, check for RESET commands that could set wrong values
	// due to pooled connection having different startup parameters than current client
	if (extended_query_phase != EXTQ_PHASE_IDLE && locked_on_hostgroup >= 0 && strncasecmp(dig, "RESET ", 6) == 0) {
		// Check if startup parameter values differ between client and backend
		if (mybe && mybe->server_myds && mybe->server_myds->myconn) {
			// Quick check: see if ANY critical variable has different startup hash
			bool startup_mismatch = false;
			for (int idx = 0; idx < PGSQL_NAME_LAST_LOW_WM; idx++) {
				auto [client_value, client_hash] = client_myds->myconn->get_startup_parameter_and_hash((enum pgsql_variable_name)idx);
				auto [backend_value, backend_hash] = mybe->server_myds->myconn->get_startup_parameter_and_hash((enum pgsql_variable_name)idx);
				if (client_hash != backend_hash) {
					startup_mismatch = true;
					break;  // Found a mismatch, no need to check further
				}
			}

			if (startup_mismatch) {
				// Only do expensive parsing if we're going to block the command
				std::string nq = std::string(dig);
				RE2::GlobalReplace(&nq, re_inline_comment, "");
				RE2::GlobalReplace(&nq, re_reset_keyword, "");
				RE2::GlobalReplace(&nq, re_non_word_chars, "");

				bool is_reset_all = (strncasecmp(nq.c_str(), "ALL", 3) == 0);

				std::string mismatch_details;
				if (is_reset_all) {
					for (int idx = 0; idx < PGSQL_NAME_LAST_LOW_WM; idx++) {
						auto [client_value, client_hash] = client_myds->myconn->get_startup_parameter_and_hash((enum pgsql_variable_name)idx);
						auto [backend_value, backend_hash] = mybe->server_myds->myconn->get_startup_parameter_and_hash((enum pgsql_variable_name)idx);
						if (client_hash != backend_hash) {
							mismatch_details += std::string(pgsql_tracked_variables[idx].set_variable_name) + " ";
						}
					}
				}

				const char txn_state = txn_state_for_local_error();
				client_myds->DSS = STATE_QUERY_SENT_NET;
				// Returning SENT_ERROR has the caller end the unit. Discarding the frame here would drop
				// the backend still holding this statement, and a transaction open on it with it.
				const bool send_ready_packet = extq_flush_segment == false;

				if (is_reset_all) {
					proxy_error("RESET ALL is not allowed when hostgroup is locked and startup parameter values differ between client and backend. "
						"Mismatched variables: %s. Use SET to explicitly set the desired values.\n", mismatch_details.c_str());
					client_myds->myprot.generate_error_packet(true, send_ready_packet,
						"RESET ALL is not supported when hostgroup is locked and connection startup values differ. Use SET to explicitly set the desired values.",
						PGSQL_ERROR_CODES::ERRCODE_FEATURE_NOT_SUPPORTED, false, true, NULL, txn_state);
				} else {
					// For single variable RESET, find which variable was requested
					std::string reset_var_name;
					for (int i = 0; i < PGSQL_NAME_LAST_HIGH_WM; i++) {
						if (i == PGSQL_NAME_LAST_LOW_WM)
							continue;
						if (variable_name_exists(pgsql_tracked_variables[i], nq.c_str()) == true) {
							reset_var_name = pgsql_tracked_variables[i].set_variable_name;
							break;
						}
					}
					if (!reset_var_name.empty()) {
						proxy_error("RESET %s is not allowed when hostgroup is locked and startup parameter values differ between client and backend. "
							"Use SET to explicitly set the desired value.\n", reset_var_name.c_str());
					} else {
						proxy_error("RESET is not allowed when hostgroup is locked and startup parameter values differ between client and backend. "
							"Use SET to explicitly set the desired value.\n");
					}
					client_myds->myprot.generate_error_packet(true, send_ready_packet,
						"RESET is not supported when hostgroup is locked and connection startup values differ. Use SET to explicitly set the desired value.",
						PGSQL_ERROR_CODES::ERRCODE_FEATURE_NOT_SUPPORTED, false, true, NULL, txn_state);
				}
				RequestEnd(NULL, true);
				return PgSQL_Local_Reply::SENT_ERROR;
			}
			// If no mismatch, fall through
		}
	}

	if (locked_on_hostgroup == -1) {
		const PgSQL_Local_Reply sc = handle_set_config(dig, lock_hostgroup);
		if (sc != PgSQL_Local_Reply::NONE || *lock_hostgroup) {
			return sc;
		}
		bool reset_all = false;
		int reset_idx = PGSQL_NAME_LAST_HIGH_WM;
		// pgsql-query_digests_keep_comment keeps a leading block comment in the digest: the statement starts after it.
		const char* stmt = (dig[0] == '/' && dig[1] == '*') ? pgsql_stmt_skip_lead(dig, NULL) : dig;
		if (stmt == nullptr) stmt = dig;
		const bool is_set = strncasecmp(stmt, "SET ", 4) == 0;
		const bool is_reset = is_set == false && strncasecmp(stmt, "RESET ", 6) == 0;
		if ((is_set || is_reset) &&
			pgsql_classify_reset_form((const char*)CurrentQuery.QueryPointer, reset_all, reset_idx) &&
			(reset_all || reset_idx != PGSQL_NAME_LAST_HIGH_WM)) {
			// SET client_encoding / SET NAMES TO DEFAULT skips apply_tracked_variable(), which counts the other SETs.
			if (is_set && reset_idx == PGSQL_CLIENT_ENCODING) {
				__sync_fetch_and_add(&PgHGM->status.frontend_set_client_encoding, 1);
			}
			if (extended_query_phase == EXTQ_PHASE_IDLE) {
				// Answered here as RESET is, SET NAMES and SET x TO DEFAULT included.
				return handler___status_WAITING_CLIENT_DATA___STATE_SLEEP___handle_RESET_command(stmt, lock_hostgroup, reset_all, reset_idx);
			}
			// The sync before the next frame would drop the client's half-read unnamed portal (a simple
			// Query does): a reset on a named portal that leaves the copies different is refused then.
			const char* portal = CurrentQuery.extended_query_info.stmt_client_portal_name;
			const auto unnamed = named_portals.find("");
			if (portal && portal[0] != '\0' && unnamed != named_portals.end() && unnamed->second.suspended) {
				for (unsigned int i = 0; mybes && i < mybes->len; i++) {
					PgSQL_Backend* be = (PgSQL_Backend*)mybes->index(i);
					PgSQL_Connection* c = (be && be->server_myds) ? be->server_myds->myconn : nullptr;
					if (c == nullptr || c != unnamed->second.bound_conn) continue;
					if (reset_differs(c, reset_all, reset_idx)) {
						client_myds->setDSS_STATE_QUERY_SENT_NET();
						extq_refuse_query_variable_sync(be->server_myds);
						return PgSQL_Local_Reply::SENT_ERROR;
					}
				}
			}
			extq_record_pending_reset(reset_all, reset_idx);
			return PgSQL_Local_Reply::NONE;
		}
		// Nothing else is answered here after such a reset in the frame (DISCARD, DEALLOCATE, ...): the
		// variable check refuses it.
		if (frame_reset_mask && extended_query_phase != EXTQ_PHASE_IDLE && extq_held_backend_stale()) {
			return PgSQL_Local_Reply::NONE;
		}
		// D8: a simple Query with a SET, a reset form or transaction control after its first statement,
		// or one that starts with SET or RESET and holds more. A SET ProxySQL cannot follow locks the
		// hostgroup; otherwise the query goes to the backend as written, is checked once it has one
		// (multi_stmts_refused()) and its statements are applied after its ReadyForQuery.
		if (((CurrentQuery.scan_found & PGSQL_SCAN_SET_RESET) || ((is_set || is_reset) && digest_holds_more_stmts(dig))) &&
			extended_query_phase == EXTQ_PHASE_IDLE && mirror == false) {
			if (const char* cause = classify_multi_stmts()) {
				warn_multi_statement_lock(cause);
				*lock_hostgroup = true;
				return PgSQL_Local_Reply::NONE;
			}
			if (is_set || is_reset) return PgSQL_Local_Reply::NONE;
		}
		if (is_set) {
			if (is_multi_statement_command("SET") == true) {
				*lock_hostgroup = true;
				return PgSQL_Local_Reply::NONE;
			}
			return handler___status_WAITING_CLIENT_DATA___STATE_SLEEP___handle_SET_command(stmt, lock_hostgroup);
		} else if (is_reset) {
			if (is_multi_statement_command("RESET") == true) {
				*lock_hostgroup = true;
				return PgSQL_Local_Reply::NONE;
			}
			return handler___status_WAITING_CLIENT_DATA___STATE_SLEEP___handle_RESET_command(stmt, lock_hostgroup);
		}
	} 
	if (strncasecmp(dig, "DISCARD ", 8) == 0) {
		if (is_multi_statement_command("DISCARD") == true) {
			*lock_hostgroup = true;
			return PgSQL_Local_Reply::NONE;
		}
		const PgSQL_Local_Reply r = handler___status_WAITING_CLIENT_DATA___STATE_SLEEP___handle_DISCARD_command(dig);
		if (r != PgSQL_Local_Reply::NONE) {
			return r;
		}
	} else if (strncasecmp(dig, "DEALLOCATE ", 11) == 0) {
		if (is_multi_statement_command("DEALLOCATE") == true) {
			*lock_hostgroup = true;
			return PgSQL_Local_Reply::NONE;
		}
		const PgSQL_Local_Reply r = handler___status_WAITING_CLIENT_DATA___STATE_SLEEP___handle_DEALLOCATE_command(dig);
		if (r != PgSQL_Local_Reply::NONE) {
			return r;
		}
	}

	// intercept pg_backend_pid query, only as a statement alone: answering it would drop the statements after it.
	// The digest of a query longer than query_digests_max_query_length is cut and can hide them: that query goes
	// to the backend. A forwarded query gets the backend connection's own PID, not this session's ID.
	if (strncasecmp(dig, "SELECT pg_backend_pid()", 23) == 0 &&
		CurrentQuery.QueryLength <= pgsql_thread___query_digests_max_query_length && digest_holds_more_stmts(dig) == false) {
		// Handle SELECT pg_backend_pid() command internally
		client_myds->DSS = STATE_QUERY_SENT_NET;

		std::unique_ptr<SQLite3_result> resultset = std::make_unique<SQLite3_result>(1);
		resultset->add_column_definition(SQLITE_TEXT, "pg_backend_pid");

		std::string backend_pid = std::to_string(this->thread_session_id);
		char* pta[1];
		pta[0] = (char*)backend_pid.c_str();
		resultset->add_row(pta);
		bool send_ready_packet = local_reply_gets_ready();
		unsigned int nTxn = NumActiveTransactions();
		char txn_state = (nTxn ? 'T' : 'I');
		SQLite3_to_Postgres(client_myds->PSarrayOUT, resultset.get(), nullptr, 0, dig, send_ready_packet, txn_state);

		if (mirror == false) {
			RequestEnd(NULL, false);
		} else {
			client_myds->DSS = STATE_SLEEP;
			status = WAITING_CLIENT_DATA;
		}
		return PgSQL_Local_Reply::SENT;
	}
	// If we reach here, it means the command was not handled
	return PgSQL_Local_Reply::NONE;
}

// Seed for the simple-query cache key: user and database plus every tracked setting.
// Without the settings, a result cached under one search_path or TimeZone is served
// to a client using another. Uses the hashes computed at SET time, not the strings.
static inline uint64_t simple_query_cache_seed(const PgSQL_Connection* c) {
	const uint64_t h = SpookyHash::Hash64(c->var_hash.data(), sizeof(c->var_hash), c->userinfo->hash);
	return SpookyHash::Hash64(c->startup_parameters_hash.data(), sizeof(c->startup_parameters_hash), h);
}

PgSQL_Local_Reply PgSQL_Session::handler___status_WAITING_CLIENT_DATA___STATE_SLEEP___PGSQL_QUERY_qpo(PtrSize_t* pkt, bool* lock_hostgroup, PgSQL_Extended_Query_Type stmt_type) {
	/*
		lock_hostgroup:
			If this variable is set to true, this session will get lock to a
			specific hostgroup, and also have multiplexing disabled.
			It means that parsing the query wasn't completely possible (mostly
			a SET statement) and proxysql won't be able to set the same variable
			in another connection.
	*/

	// Initial query processing
	if (stmt_type == PGSQL_EXTENDED_QUERY_TYPE_NOT_SET ||
		stmt_type == PGSQL_EXTENDED_QUERY_TYPE_PARSE) {

		if (qpo->new_query) {
			handler_WCD_SS_MCQ_qpo_QueryRewrite(pkt);
		}

		if (pkt->size > (unsigned int)pgsql_thread___max_allowed_packet) {
			handler_WCD_SS_MCQ_qpo_LargePacket(pkt);
			return PgSQL_Local_Reply::SENT_ERROR;
		}

		if (qpo->error_msg) {
			handler_WCD_SS_MCQ_qpo_error_msg(pkt);
			return PgSQL_Local_Reply::SENT_ERROR;
		}
	}

	if (stmt_type == PGSQL_EXTENDED_QUERY_TYPE_NOT_SET ||
		stmt_type == PGSQL_EXTENDED_QUERY_TYPE_EXECUTE) {
		// Not in a failed transaction: the backend refuses the statement there, as PostgreSQL does.
		if (qpo->OK_msg && txn_failed_on_backend() == false) {
			handler_WCD_SS_MCQ_qpo_OK_msg(pkt);
			return PgSQL_Local_Reply::SENT;
		}
	}

	// Native mode: a statement prepared before the rule that blocks it existed is stopped where it
	// runs. libpq mode checks error_msg on the Parse only.
	if (stmt_type == PGSQL_EXTENDED_QUERY_TYPE_EXECUTE && qpo->error_msg && pgsql_thread___use_native_backend_protocol) {
		handler_WCD_SS_MCQ_qpo_error_msg(pkt);
		return PgSQL_Local_Reply::SENT_ERROR;
	}

	// Check if the session is not locked on a hostgroup and there are untracked option parameters
	if (locked_on_hostgroup < 0 && untracked_option_parameters.empty() == false) {
		if (client_myds && client_myds->addr.addr) {
			proxy_warning("Unknown connection options from client %s:%d. Setting lock_hostgroup. Please report a bug for future enhancements:%s\n", client_myds->addr.addr, client_myds->addr.port, untracked_option_parameters.c_str());
		}
		else {
			// Log a warning message without client address and port
			proxy_warning("Unknown connection options. Setting lock_hostgroup. Please report a bug for future enhancements:%s\n", untracked_option_parameters.c_str());
		}

		// If there are untracked option parameters, lock the hostgroup
		*lock_hostgroup = true;

		// Always create a new connection to pass untracked options to the server
		qpo->create_new_conn = true;
		return PgSQL_Local_Reply::NONE;
	}

	// Exit early for specific statement types
	switch (stmt_type) {
	case PGSQL_EXTENDED_QUERY_TYPE_NOT_SET:
	case PGSQL_EXTENDED_QUERY_TYPE_EXECUTE:
		break; 
	default:
		goto __exit_set_destination_hostgroup;
	}

	// In a transaction that failed on the backend, PostgreSQL refuses every statement but the ones
	// that end it. Nothing below may answer one with a success and ReadyForQuery 'T': it goes to the
	// backend, which refuses it.
	if (txn_failed_on_backend()) {
		// A simple Query can end that transaction itself and then change a setting ('ROLLBACK; SET ..'). It is
		// still classified as in a healthy one, and neither step answers it: set_config() in a query of more
		// than one statement locks (ParserSQL cannot parse it in full), and D8 applies the statements that ran.
		const char* dig = CurrentQuery.QueryParserArgs.digest_text;
		if (dig && extended_query_phase == EXTQ_PHASE_IDLE && locked_on_hostgroup == -1 && mirror == false &&
			digest_holds_more_stmts(dig)) {
			const PgSQL_Local_Reply sc = handle_set_config(dig, lock_hostgroup);
			if (sc != PgSQL_Local_Reply::NONE) {   // not reached: such a query only ever locks
				l_free(pkt->size, pkt->ptr);
				return sc;
			}
			if (*lock_hostgroup == false && (CurrentQuery.scan_found & PGSQL_SCAN_SET_RESET)) {
				if (const char* cause = classify_multi_stmts()) {
					warn_multi_statement_lock(cause);
					*lock_hostgroup = true;
				}
			}
		}
		goto __exit_set_destination_hostgroup;
	}

	// Handle set_config() tracking even when there is no digest (query digests and commands_stats
	// both off): the classifier works from the query text, not the digest.
	if (!mirror && locked_on_hostgroup == -1 && CurrentQuery.QueryParserArgs.digest_text == nullptr) {
		const PgSQL_Local_Reply sc = handle_set_config(nullptr, lock_hostgroup);
		if (sc != PgSQL_Local_Reply::NONE) {
			l_free(pkt->size, pkt->ptr);
			return sc;
		}
	}

	// Handle special commands
	if (CurrentQuery.QueryParserArgs.digest_text) {
		const char* dig = CurrentQuery.QueryParserArgs.digest_text;
		const PgSQL_Local_Reply r = handler___status_WAITING_CLIENT_DATA___STATE_SLEEP___handle_special_commands(dig, lock_hostgroup);
		if (r != PgSQL_Local_Reply::NONE) {
			l_free(pkt->size, pkt->ptr);
			return r;
		}
	}

	// Mirror session handling
	if (mirror) {
		current_hostgroup = qpo->destination_hostgroup;
		return PgSQL_Local_Reply::NONE;
	}

	// Handle KILL command
	{
		const PgSQL_Local_Reply r = handle_command_query_kill(pkt);
		if (r != PgSQL_Local_Reply::NONE) {
			return r;
		}
	}

	// Query cache handling. A session locked on a hostgroup ran a change ProxySQL could not
	// track (SET SCHEMA, SET LOCAL, a SET inside a multi-statement query, ...), so the key
	// does not describe its settings: a cached entry may not fit it. Same rule as the extended cache.
	// *lock_hostgroup: this query asked for the lock, which the caller takes only after we return.
	// Nor a query whose statements change the tracked settings (D8): served from the cache, they never run.
	if (qpo->cache_ttl > 0 && stmt_type == PGSQL_EXTENDED_QUERY_TYPE_NOT_SET && locked_on_hostgroup < 0 &&
		*lock_hostgroup == false && multi_query.active == false) {
		CurrentQuery.simple_cache_seed = simple_query_cache_seed(client_myds->myconn);
		const std::shared_ptr<PgSQL_QC_entry_t> pgsql_qc_entry = GloPgQC->get(
			CurrentQuery.simple_cache_seed,
			(const unsigned char*)CurrentQuery.QueryPointer,
			CurrentQuery.QueryLength,
			thread->curtime / 1000,
			qpo->cache_ttl
		);

		if (pgsql_qc_entry) {
			unsigned int nTrx = NumActiveTransactions();
			PgSQL_Data_Stream::copy_buffer_to_resultset(client_myds->PSarrayOUT,
				pgsql_qc_entry->value, pgsql_qc_entry->length, (nTrx ? 'T' : 'I'));

			if (transaction_persistent_hostgroup == -1) {
				// not active, we can change it
				current_hostgroup = -1;
			}

			RequestEnd(NULL, false);
			l_free(pkt->size, pkt->ptr);
			return PgSQL_Local_Reply::SENT;
		}
	}

__exit_set_destination_hostgroup:
	// Set query flags and hostgroups
	if (qpo->next_query_flagIN >= 0) {
		next_query_flagIN = qpo->next_query_flagIN;
	}

	if (extq_group_holds_work) {
		// A simple Query inside the group's transaction: the group's first message chose the
		// hostgroup, and the Query runs on the connection holding that work, like a pinned
		// transaction. A rule's destination would drop it or send it elsewhere.
		if (PgSQL_Backend* held = extq_held_backend()) {
			current_hostgroup = held->hostgroup_id;
		}
	} else if (qpo->destination_hostgroup >= 0 && transaction_persistent_hostgroup == -1) {
		current_hostgroup = qpo->destination_hostgroup;
	}

	// Hostgroup locking check
	if (pgsql_thread___set_query_lock_on_hostgroup == 1 && locked_on_hostgroup >= 0) {
		if (current_hostgroup != locked_on_hostgroup) {
			client_myds->DSS = STATE_QUERY_SENT_NET;
			char buf[140];
			snprintf(buf, sizeof(buf), "ProxySQL Error: connection is locked to hostgroup %d but trying to reach hostgroup %d",
				locked_on_hostgroup, current_hostgroup);
			client_myds->myprot.generate_error_packet(true, true, buf,
				PGSQL_ERROR_CODES::ERRCODE_RAISE_EXCEPTION, false, false, NULL, txn_state_for_local_error());
			thread->status_variables.stvar[st_var_hostgroup_locked_queries]++;
			RequestEnd(NULL, true);
			l_free(pkt->size, pkt->ptr);
			return PgSQL_Local_Reply::SENT_ERROR;
		}
	}

	return PgSQL_Local_Reply::NONE;
}

void PgSQL_Session::handler___client_DSS_QUERY_SENT___server_DSS_NOT_INITIALIZED__get_connection() {
	// Get a MySQL Connection

#ifdef PROXYSQL31
	HostgroupPoolStats *queued_stats = nullptr;
	const auto acquire_mode = pool_acquire_mode;
#else
	const auto acquire_mode = PgSQL_Pool_Acquire_Mode::Normal;
#endif
	PgSQL_Connection* mc = NULL;
	char uuid[64];
	uint64_t trxid = 0;
	unsigned long long now_us = 0;
#if PROXYSQL_PGSQL_TRANSACTION_POOLING
	// The transaction relay is a normal pooled checkout: only permanent/protocol
	// fast-forward sessions bypass the pool and own their connection.
	const bool pool_ff = (session_fast_forward && session_fast_forward != SESSION_FORWARD_TYPE_TRANSACTION_RELAY);
#else
	const bool pool_ff = (session_fast_forward != SESSION_FORWARD_TYPE_NONE);
#endif
	if (qpo->max_lag_ms >= 0) {
		if (qpo->max_lag_ms > 360000) { // this is an absolute time, we convert it to relative
			if (now_us == 0) {
				now_us = realtime_time();
			}
			long long now_ms = now_us / 1000;
			qpo->max_lag_ms = now_ms - qpo->max_lag_ms;
			if (qpo->max_lag_ms < 0) {
				qpo->max_lag_ms = -1; // time expired
			}
		}
	}
	if (!pool_ff && qpo->create_new_conn == false) {
#ifndef STRESSTEST_POOL
		mc = thread->get_MyConn_local(mybe->hostgroup_id, this, NULL, 0, (int)qpo->max_lag_ms);
#endif // STRESSTEST_POOL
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
	for (unsigned int loops = 0; loops < NUM_SLOW_LOOPS; loops++) {
#endif // STRESSTEST_POOL

		if (mc == NULL) {
			if (trxid) {
#ifdef PROXYSQL31
				last_pool_ff = (pool_ff || qpo->create_new_conn);
				last_pool_gtid = true;
				last_pool_max_lag_ms = -1;
#endif // PROXYSQL31
				mc = PgHGM->get_MyConn_from_pool(mybe->hostgroup_id, this, (pool_ff || qpo->create_new_conn), uuid, trxid, -1, acquire_mode);
			}
			else {
#ifdef PROXYSQL31
				last_pool_ff = (pool_ff || qpo->create_new_conn);
				last_pool_gtid = false;
				last_pool_max_lag_ms = (int)qpo->max_lag_ms;
				if (acquire_mode == Pool_Acquire_Mode::Normal)
					queued_stats = thread->waiter_lists.ready_queue(mybe->hostgroup_id, this);
				if (!queued_stats)
#endif // PROXYSQL31
					mc = PgHGM->get_MyConn_from_pool(mybe->hostgroup_id, this, (pool_ff || qpo->create_new_conn), NULL, 0, (int)qpo->max_lag_ms, acquire_mode);
			}
#ifdef PROXYSQL31
			if (!mc && acquire_mode == PgSQL_Pool_Acquire_Mode::EstablishedOnly) {
				established_checkout_unavailable = true;
				return;
			}
#endif
			thread->note_pool_attempt(mc == NULL);
#ifdef STRESSTEST_POOL
			if (mc && (loops < NUM_SLOW_LOOPS - 1)) {
				if (mc->pgsql) {
					mybe->server_myds->attach_connection(mc);
					mybe->server_myds->DSS = STATE_NOT_INITIALIZED;
					mybe->server_myds->return_MySQL_Connection_To_Pool();
					mc = NULL;
				}
			}
#endif // STRESSTEST_POOL
		}
		else {
			thread->status_variables.stvar[st_var_ConnPool_get_conn_immediate]++;
		}
#ifdef STRESSTEST_POOL
#ifdef STRESSTESTPOOL_MEASURE
		clock_gettime(PROXYSQL_CLOCK_MONOTONIC, &endt);
		thread->status_variables.query_processor_time = thread->status_variables.query_processor_time +
			(endt.tv_sec * 1000000000 + endt.tv_nsec) -
			(begint.tv_sec * 1000000000 + begint.tv_nsec);
#endif // STRESSTESTPOOL_MEASURE
	}
#endif // STRESSTEST_POOL
#ifdef PROXYSQL31
	const unsigned int pool_stats_hid = mc ? mc->parent->myhgc->hid : mybe->hostgroup_id;
	HostgroupPoolStats *pool_stats = mc
		? &mc->parent->myhgc->pool_stats
		: queued_stats ? queued_stats : hostgroup_pool_wait.active_stats(pool_stats_hid);
	if (!pool_stats) {
		pool_stats = PgHGM->get_hostgroup_pool_stats(pool_stats_hid);
	}
	const bool waits_globally = mc || !vanilla_pool_checkout(last_pool_ff, last_pool_gtid ? "" : nullptr,
		last_pool_max_lag_ms) || !pool_stats || !thread->waiter_lists.local_only(pool_stats_hid);
	hostgroup_pool_wait.observe(pool_stats, thread->curtime, mc != nullptr, pool_stats_hid, waits_globally);
#endif
	if (mc) {
		mybe->server_myds->attach_connection(mc);
		thread->status_variables.stvar[st_var_ConnPool_get_conn_success]++;
#ifdef PROXYSQL31
		pause_until = 0;
		thread->leave_waiter(this);
#endif // PROXYSQL31
	}
	else {
		thread->status_variables.stvar[st_var_ConnPool_get_conn_failure]++;
#ifdef PROXYSQL31
		thread->enter_waiter(this, mybe->hostgroup_id);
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
			long long now_ms = now_us / 1000;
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
	proxy_debug(PROXY_DEBUG_MYSQL_CONNECTION, 5, "Sess=%p -- server_myds=%p -- PgSQL_Connection %p\n", this, mybe->server_myds, mybe->server_myds->myconn);
	if (mybe->server_myds->myconn == NULL) {
		// we couldn't get a connection for whatever reason, ex: no backends, or too busy
		if (thread->mypolls.poll_timeout == 0) { // tune poll timeout
			thread->mypolls.poll_timeout = pgsql_thread___poll_timeout_on_failure * 1000;
			proxy_debug(PROXY_DEBUG_MYSQL_CONNECTION, 7, "Session=%p , DS=%p , poll_timeout=%u\n", mybe->server_myds->sess, mybe->server_myds, thread->mypolls.poll_timeout);
		}
		else {
			if (thread->mypolls.poll_timeout > (unsigned int)pgsql_thread___poll_timeout_on_failure * 1000) {
				thread->mypolls.poll_timeout = pgsql_thread___poll_timeout_on_failure * 1000;
				proxy_debug(PROXY_DEBUG_MYSQL_CONNECTION, 7, "Session=%p , DS=%p , poll_timeout=%u\n", mybe->server_myds->sess, mybe->server_myds, thread->mypolls.poll_timeout);
			}
		}
		return;
	}
	if (mybe->server_myds->myconn->fd == -1) {
		// we didn't get a valid connection, we need to create one
		proxy_debug(PROXY_DEBUG_MYSQL_CONNECTION, 5, "Sess=%p -- PgSQL Connection has no FD\n", this);
		PgSQL_Connection* myconn = mybe->server_myds->myconn;
		myconn->userinfo->set(client_myds->myconn->userinfo);

		myconn->handler(0);
		mybe->server_myds->fd = myconn->fd;
		mybe->server_myds->DSS = STATE_MARIADB_CONNECTING;
		status = CONNECTING_SERVER;
		mybe->server_myds->myconn->reusable = true;
	} else {
		proxy_debug(PROXY_DEBUG_MYSQL_CONNECTION, 5, "Sess=%p -- PgSQL Connection found = %p\n", this, mybe->server_myds->myconn);
		mybe->server_myds->assign_fd_from_pgsql_conn();
		mybe->server_myds->myds_type = MYDS_BACKEND;
		mybe->server_myds->DSS = STATE_READY;

		if (session_fast_forward) {
			status = FAST_FORWARD;
#if PROXYSQL_PGSQL_TRANSACTION_POOLING
			if (session_fast_forward != SESSION_FORWARD_TYPE_TRANSACTION_RELAY)
#endif
			mybe->server_myds->myconn->reusable = false; // the connection cannot be usable anymore
		}
	}
}

void PgSQL_Session::PgSQL_Result_to_PgSQL_wire(PgSQL_Connection* _conn, PgSQL_Data_Stream* _myds) {
	ready_queued_ptr = nullptr;   // set again below when this result carries the client's ReadyForQuery
	if (_conn == NULL) {
		// error
		client_myds->myprot.generate_error_packet(true, true, "Lost connection to PostgreSQL server during query", 
			PGSQL_ERROR_CODES::ERRCODE_CONNECTION_FAILURE, false);
		return;
	}

	PgSQL_Query_Result* query_result = _conn->query_result;

	if (query_result && query_result->get_result_packet_type() != PGSQL_QUERY_RESULT_NO_DATA) {
		bool transfer_started = query_result->is_transfer_started();
		// if there is an error, it will be false so results are not cached
		bool is_tuple = (
			(query_result->get_result_packet_type() == (PGSQL_QUERY_RESULT_TUPLE | PGSQL_QUERY_RESULT_COMMAND | PGSQL_QUERY_RESULT_READY)) ||
			(query_result->get_result_packet_type() == (PGSQL_QUERY_RESULT_NOTICE | PGSQL_QUERY_RESULT_TUPLE | PGSQL_QUERY_RESULT_COMMAND | PGSQL_QUERY_RESULT_READY))
			);
		const uint64_t num_rows  = query_result->get_num_rows();
		// Read before get_resultset(), which resets the counters.
		const bool multi_result = query_result->has_multiple_results();
		const uint64_t resultset_size = query_result->get_resultset_size();
		const auto _affected_rows = query_result->get_affected_rows();
		if (_affected_rows != static_cast<unsigned long long>(-1)) {
			 CurrentQuery.affected_rows = _affected_rows;
			 CurrentQuery.have_affected_rows = true;
		}
		CurrentQuery.rows_sent = num_rows;
#ifdef PROXYSQL31
		const unsigned int result_begin = client_myds->PSarrayOUT->len;
		const auto packet_type = query_result->get_result_packet_type();
		const unsigned int num_fields = query_result->get_num_fields();
		// libpq marks TUPLE for a forwarded RowDescription; the native builder
		// also marks DataRows, including executions without a client Describe.
		const auto extended_packet_type = PGSQL_QUERY_RESULT_COMMAND | PGSQL_QUERY_RESULT_READY |
			(((CurrentQuery.extended_query_info.flags & PGSQL_EXTENDED_QUERY_FLAG_DESCRIBE_PORTAL) ||
				(_conn->native_mode && num_rows > 0)) ?
				PGSQL_QUERY_RESULT_TUPLE : 0);
#endif
		const bool result_ready = (query_result->get_result_packet_type() & PGSQL_QUERY_RESULT_READY) != 0;
		// libpq hands each statement of a multi-statement query over as its own result; native, all in one.
		const bool multi = multi_query.active;
		if (multi) multi_query.done += query_result->get_command_count();
		bool resultset_completed = query_result->get_resultset(client_myds->PSarrayOUT);
		if (ready_may_get_settings(_conn)) note_ready_queued(result_ready);
		if (multi && result_ready) apply_multi_stmts(_conn);
#ifdef PROXYSQL31
		if (status == PROCESSING_STMT_EXECUTE && CurrentQuery.stmt_cache_valid &&
			resultset_completed && !_conn->is_error_present()) {
			// RequestEnd normally classifies new session state after result
			// delivery. Do so before admission too: e.g. an advisory-lock SELECT
			// must not populate an entry that lets another session skip the lock.
			_conn->ProcessQueryAndSetStatusFlags(CurrentQuery.extended_query_info.stmt_info->digest_text,
				transaction_state_manager->get_savepoint_count());
		}
		if (status == PROCESSING_STMT_EXECUTE && CurrentQuery.stmt_cache_valid &&
			!transfer_started && resultset_completed && !_conn->is_error_present() &&
			num_fields > 0 && !_conn->MultiplexDisabled(false) &&
			!_conn->IsActiveTransaction() && !_conn->processing_multi_statement &&
			!(_conn->options.init_connect && _conn->options.init_connect[0]) &&
			packet_type == extended_packet_type &&
			qpo && qpo->cache_ttl > 0 && resultset_size <= UINT32_MAX &&
			(qpo->cache_empty_result == 1 || num_rows ||
				(qpo->cache_empty_result == -1 && thread->variables.query_cache_stores_empty_result))) {
			// Earlier Parse/Bind responses may already be queued. Copy ONLY the
			// buffers appended by this execution, never the entire output queue.
			size_t length = 0;
			for (unsigned int i = result_begin; i < client_myds->PSarrayOUT->len; ++i)
				length += client_myds->PSarrayOUT->index(i)->size;
			if (length == resultset_size && length >= 6) {
				unsigned char* value = (unsigned char*)l_alloc(length);
				size_t offset = 0;
				for (unsigned int i = result_begin; i < client_myds->PSarrayOUT->len; ++i) {
					const auto* packet = client_myds->PSarrayOUT->index(i);
					memcpy(value + offset, packet->ptr, packet->size);
					offset += packet->size;
				}
				GloPgQC->set(client_myds->myconn->userinfo->hash,
					(const unsigned char*)CurrentQuery.stmt_cache_key, sizeof(CurrentQuery.stmt_cache_key),
					value, length, thread->curtime / 1000, thread->curtime / 1000,
					thread->curtime / 1000 + qpo->cache_ttl, num_rows, _affected_rows);
			}
		}
#endif // PROXYSQL31
		// The result should always be complete here. Issue #6410 proved it is not
		// guaranteed: an ErrorResponse that ended the native fetch before its
		// ReadyForQuery reached this point and an assert aborted the whole proxy, every
		// client of every protocol with it. If any route still gets here, fail only
		// this query: finish the client's cycle with an error and a ReadyForQuery, then
		// close the session. That destroys the backend connection, whose reply was not
		// fully read, instead of letting it be reused -- the same way
		// native_result_protocol_violation() disposes of a desynchronised backend.
		if (status == PROCESSING_QUERY && _conn->processing_multi_statement == false &&
			resultset_completed == false) {
			proxy_error("PgSQL result ended without ReadyForQuery on %s:%d (%s); "
				"failing the query and discarding the backend connection\n",
				_conn->parent ? _conn->parent->address : "?", _conn->parent ? _conn->parent->port : 0,
				_conn->native_mode ? "native" : "libpq");
			_conn->set_error(PGSQL_ERROR_CODES::ERRCODE_INTERNAL_ERROR,
				"ProxySQL received an incomplete result from the backend", false);
			query_result->add_error(NULL);
			query_result->add_ready_status(_conn->IsActiveTransaction() ? PQTRANS_INERROR : PQTRANS_IDLE);
			query_result->get_resultset(client_myds->PSarrayOUT);
			_conn->reusable = false;
			_conn->healthy = false;
			set_unhealthy();
			return;
		}
		if (status == PROCESSING_QUERY && transfer_started == false && 
			_conn->processing_multi_statement == false) { // we have all the resultset when PgSQL_Result_to_PgSQL_wire was called
			// A result that carried a NotificationResponse must not be stored: the cache
			// keeps the client-wire bytes as they are, so the notification would be handed
			// to every later client hitting this entry for the whole TTL. Unlike the
			// extended-query cache above, this path does not test MultiplexDisabled(), so
			// being on a LISTEN-pinned connection does not by itself keep it out.
			// The native path has no multi-statement flag; several replies in one result mean one.
			// A session locked on a hostgroup has settings the key cannot see: its result,
			// stored under the plain key, would be served to clients without them.
			if (qpo && qpo->cache_ttl > 0 && is_tuple == true &&
				multi_result == false && locked_on_hostgroup < 0 &&
				_conn->native_result_had_notification == false) { // the resultset should be cached
				
				if (_conn->is_error_present() == false &&
					(/* check warnings count here*/ true ||
						pgsql_thread___query_cache_handle_warnings == 1)) { // no errors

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
						(qpo->cache_empty_result == 1) ||
						(qpo->cache_empty_result == 0 && num_rows) ||
							(
								(qpo->cache_empty_result == -1) &&
								(thread->variables.query_cache_stores_empty_result || num_rows)
							)
						) {
						// Query Cache will have the ownership to buff. No need to free it here
						unsigned char* buff = PgSQL_Data_Stream::copy_array_to_buffer(client_myds->PSarrayOUT, 
							resultset_size, false);
						GloPgQC->set(
							CurrentQuery.simple_cache_seed ? CurrentQuery.simple_cache_seed :
								simple_query_cache_seed(client_myds->myconn),
							CurrentQuery.QueryPointer,
							CurrentQuery.QueryLength,
							buff, 
							resultset_size,
							thread->curtime / 1000,
							thread->curtime / 1000,
							thread->curtime / 1000 + qpo->cache_ttl
						);
					}
				}
			}
		}
	} else { // if query result is empty, means there was an error before query result was generated

		if (_myds && _myds->killed_at) { 
			if (_myds->kill_type == 0) {
				client_myds->myprot.generate_error_packet(true, true, (char*)"Query execution was interrupted, query_timeout exceeded",
					PGSQL_ERROR_CODES::ERRCODE_QUERY_CANCELED, false);
				//PgHGM->p_update_pgsql_error_counter(p_pgsql_error_type::proxysql, _conn->parent->myhgc->hid, _conn->parent->address, _conn->parent->port, 1907);
			} else {
				client_myds->myprot.generate_error_packet(true, true, (char*)"Query execution was interrupted",
					PGSQL_ERROR_CODES::ERRCODE_CONNECTION_FAILURE, false);
				//PgHGM->p_update_pgsql_error_counter(p_pgsql_error_type::proxysql, _conn->parent->myhgc->hid, _conn->parent->address, _conn->parent->port, 1317);
			}
		} else {
			if (!_conn->is_error_present())
				assert(0); // if query result is empty, there should be an error present in connection.

			client_myds->myprot.generate_error_packet(true, true, _conn->get_error_message().c_str(), _conn->get_error_code(), false);
			//PgHGM->p_update_pgsql_error_counter(p_pgsql_error_type::proxysql, _conn->parent->myhgc->hid, _conn->parent->address, _conn->parent->port, 1907);
		}
	}
}

void PgSQL_Session::SQLite3_to_MySQL(SQLite3_result* result, char* error, int affected_rows, MySQL_Protocol* myprot, bool in_transaction, bool deprecate_eof_active) {
	assert(myprot);
	MySQL_Data_Stream* myds = myprot->get_myds();
	myds->DSS = STATE_QUERY_SENT_DS;
	int sid = 1;
	if (result) {
		myprot->generate_pkt_column_count(true, NULL, NULL, sid, result->columns); sid++;
		for (int i = 0; i < result->columns; i++) {
			myprot->generate_pkt_field(true, NULL, NULL, sid, (char*)"", (char*)"", (char*)"", result->column_definition[i]->name, (char*)"", 33, 15, MYSQL_TYPE_VAR_STRING, 1, 0x1f, false, 0, NULL);
			sid++;
		}
		myds->DSS = STATE_COLUMN_DEFINITION;
		unsigned int nTrx = 0;
		uint16_t setStatus = 0;
		if (autocommit) setStatus |= SERVER_STATUS_AUTOCOMMIT;
		if (in_transaction == false) {
			nTrx = NumActiveTransactions();
			setStatus |= (nTrx ? SERVER_STATUS_IN_TRANS : 0);
		}
		else {
			// this is for SQLite3 Server
			if (session_type == PROXYSQL_SESSION_SQLITE) {
				//if (autocommit) setStatus |= SERVER_STATUS_AUTOCOMMIT;
			}
			else {
				// for sessions that are not SQLITE . Admin and Clickhouse .
				// default
				setStatus |= SERVER_STATUS_AUTOCOMMIT;
			}
			setStatus |= SERVER_STATUS_IN_TRANS;
		}
		if (!deprecate_eof_active) {
			myprot->generate_pkt_EOF(true, NULL, NULL, sid, 0, setStatus); sid++;
		}

		char** p = (char**)malloc(sizeof(char*) * result->columns);
		unsigned long* l = (unsigned long*)malloc(sizeof(unsigned long*) * result->columns);

		MySQL_ResultSet query_result{};
		query_result.buffer_init(myprot);

		for (int r = 0; r < result->rows_count; r++) {
			for (int i = 0; i < result->columns; i++) {
				l[i] = result->rows[r]->sizes[i];
				p[i] = result->rows[r]->fields[i];
			}
			sid = myprot->generate_pkt_row3(&query_result, NULL, sid, result->columns, l, p, 0); sid++;
		}

		query_result.buffer_to_PSarrayOut();
		query_result.get_resultset(myds->PSarrayOUT);

		myds->DSS = STATE_ROW;

		if (deprecate_eof_active) {
			myprot->generate_pkt_OK(true, NULL, NULL, sid, 0, 0, setStatus, 0, NULL, true); sid++;
		}
		else {
			myprot->generate_pkt_EOF(true, NULL, NULL, sid, 0, setStatus); sid++;
		}

		myds->DSS = STATE_SLEEP;
		free(l);
		free(p);

	}
	else { // no result set
		if (error) {
			// there was an error
			if (strcmp(error, (char*)"database is locked") == 0) {
				client_myds->myprot.generate_error_packet(true, true, error,
					PGSQL_ERROR_CODES::ERRCODE_T_R_DEADLOCK_DETECTED, false);
			}
			else {
				client_myds->myprot.generate_error_packet(true, true, error,
					PGSQL_ERROR_CODES::ERRCODE_INVALID_AUTHORIZATION_SPECIFICATION, false);
			}
		}
		else {
			// no error, DML succeeded
			unsigned int nTrx = 0;
			uint16_t setStatus = 0;
			if (in_transaction == false) {
				nTrx = NumActiveTransactions();
				setStatus = (nTrx ? SERVER_STATUS_IN_TRANS : 0);
				if (autocommit) setStatus |= SERVER_STATUS_AUTOCOMMIT;
			}
			else {
				// this is for SQLite3 Server
				if (session_type == PROXYSQL_SESSION_SQLITE) {
					//if (autocommit) setStatus |= SERVER_STATUS_AUTOCOMMIT;
				}
				else {
					// for sessions that are not SQLITE . Admin and Clickhouse .
					// default
					setStatus |= SERVER_STATUS_AUTOCOMMIT;
				}
				setStatus |= SERVER_STATUS_IN_TRANS;
			}
			myprot->generate_pkt_OK(true, NULL, NULL, sid, affected_rows, 0, setStatus, 0, NULL);
		}
		myds->DSS = STATE_SLEEP;
	}
}

unsigned long long PgSQL_Session::IdleTime() {
	unsigned long long ret = 0;
	if (client_myds == 0) return 0;
	if (status != WAITING_CLIENT_DATA && status != CONNECTING_CLIENT) {
#if PROXYSQL_PGSQL_TRANSACTION_POOLING
		// Inside a relayed transaction the session stays in FAST_FORWARD between queries.
		if (status != FAST_FORWARD || session_fast_forward != SESSION_FORWARD_TYPE_TRANSACTION_RELAY || relay.pending())
#endif
			return 0;
	}
	int idx = client_myds->poll_fds_idx;

#if PROXYSQL_WORKER_EPOLL
	if (frontend_watch.idle_index >= 0) return thread->curtime > idle_since ? thread->curtime - idle_since : 0;
#endif
	// An off-poll frontend has no poll-based idle timestamp.
	if (idx < 0 || static_cast<unsigned int>(idx) >= thread->mypolls.len ||
		thread->mypolls.myds[idx] != client_myds) return 0;
	unsigned long long last_sent = thread->mypolls.last_sent[idx];
	unsigned long long last_recv = thread->mypolls.last_recv[idx];
	unsigned long long last_time = (last_sent > last_recv ? last_sent : last_recv);
	if (thread->curtime > last_time) {
		ret = thread->curtime - last_time;
	}
	return ret;
}



// this is called either from RequestEnd(), or at the end of executing
// prepared statements
void PgSQL_Session::LogQuery(PgSQL_Data_Stream* myds) {
	// we need to access statistics before calling CurrentQuery.end()
	// so we track the time here
	CurrentQuery.set_end_time(thread->curtime);

	if (qpo) {
		if (qpo->log == 1) {
			GloPgSQL_Logger->log_request(this, myds);	// we send for logging only if logging is enabled for this query
		} else {
			if (qpo->log == -1) {
				if (pgsql_thread___eventslog_default_log == 1) {
					GloPgSQL_Logger->log_request(this, myds);	// we send for logging only if enabled by default
				}
			}
		}
	}
}

std::string_view PgSQL_Session::current_statement_text() const {
	if (status == PROCESSING_STMT_EXECUTE) {
		const auto* info = CurrentQuery.extended_query_info.stmt_info;
		return (info && info->query) ? std::string_view(info->query, info->query_length) : std::string_view();
	}
	return CurrentQuery.QueryPointer ? std::string_view((const char*)CurrentQuery.QueryPointer, CurrentQuery.QueryLength) :
		std::string_view();
}

void PgSQL_Session::handle_transaction_state() {
	if (!transaction_state_manager) return;
	// apply_multi_stmts() gave the tracker every statement of the query.
	if (multi_query.active) return;

	if (locked_on_hostgroup == -1) {
		switch (status) {
		case PROCESSING_STMT_EXECUTE:
		case PROCESSING_QUERY: {
			const char* digest_text = nullptr;
			std::string query_holder;
			std::unique_ptr<char, decltype(&free)> aux_digest(nullptr, &free);
			if (status == PROCESSING_STMT_EXECUTE && CurrentQuery.extended_query_info.stmt_info) {
				digest_text = CurrentQuery.extended_query_info.stmt_info->digest_text;
				if (!digest_text && CurrentQuery.extended_query_info.stmt_info->query) {
					if (PgSQL_TxnCmdParser::may_be_txn_command(current_statement_text()) == false) return;
					query_holder.assign(CurrentQuery.extended_query_info.stmt_info->query,
						CurrentQuery.extended_query_info.stmt_info->query_length);
					aux_digest.reset(pgsql_query_full_digest(query_holder.c_str()));
					digest_text = aux_digest.get();
				}
			} else {
				digest_text = CurrentQuery.get_digest_text();
				if (!digest_text && CurrentQuery.QueryPointer && CurrentQuery.QueryLength > 0) {
					if (PgSQL_TxnCmdParser::may_be_txn_command(current_statement_text()) == false) return;
					query_holder.assign((const char*)CurrentQuery.QueryPointer, CurrentQuery.QueryLength);
					aux_digest.reset(pgsql_query_full_digest(query_holder.c_str()));
					digest_text = aux_digest.get();
				}
			}
			if (!digest_text) return;
			// No statement text passed: the tracker asks for it (current_statement_text()) only for a
			// savepoint command, so other statements do not pay for it.
			transaction_state_manager->handle_transaction(digest_text);
		}
		break;
		default:
			// Skip - internal variable sync commands
			break;
		}
	}
}

void PgSQL_Session::RequestEnd(PgSQL_Data_Stream* myds, bool called_on_failure) {
#ifdef PROXYSQL31
	// A timeout or cancellation can dispatch a buffered command before
	// control returns to the scheduler. Retire this request's turn first.
	if (waiter_node.session) thread->leave_waiter(this);
	hostgroup_pool_wait.finish(thread ? thread->curtime : monotonic_time());
#endif

#if PROXYSQL_PGSQL_TRANSACTION_POOLING
	if (relay_exiting) {
		end_relay_request();
		return;
	}
#endif

	// check if multiplexing needs to be disabled
	const char* query_digest_text = NULL;

	if (session_fast_forward != SESSION_FORWARD_TYPE_NONE) {
		goto __cleanup;
	}

	if (called_on_failure == false && myds && myds->myconn) {
		// if we are here, means query was executed successfully
		switch (status)
		{
		case PROCESSING_QUERY:
			query_digest_text = CurrentQuery.get_digest_text();
			break;
		case PROCESSING_STMT_EXECUTE:
			query_digest_text = CurrentQuery.extended_query_info.stmt_info->digest_text;
			break;
		default:
			break;
		}

		if (query_digest_text) {
			// is savepoint currently present in transaction.
			int savepoint_count = -1; // haven't checked yet

			// we do not maintain the transaction variable state if the session is locked on a hostgroup 
			// or is a Fast Forward session.
			if (locked_on_hostgroup == -1) {
				savepoint_count = transaction_state_manager->get_savepoint_count();
			}

			myds->myconn->ProcessQueryAndSetStatusFlags(query_digest_text, savepoint_count);
		} else if (myds->myconn->get_status(STATUS_PGSQL_CONNECTION_LISTEN)) {
			// pgsql-query_digests off: the LISTEN pin came from the CommandComplete tag, and
			// only the query text can tell an UNLISTEN * that releases it.
			const char* raw = NULL;
			size_t raw_len = 0;
			if (status == PROCESSING_QUERY && CurrentQuery.QueryPointer) {
				raw = (const char*)CurrentQuery.QueryPointer;
				raw_len = CurrentQuery.QueryLength;
			} else if (status == PROCESSING_STMT_EXECUTE && CurrentQuery.extended_query_info.stmt_info) {
				raw = CurrentQuery.extended_query_info.stmt_info->query;
				raw_len = CurrentQuery.extended_query_info.stmt_info->query_length;
			}
			if (raw) {
				const std::string query(raw, strnlen(raw, raw_len));
				myds->myconn->update_listen_status_from_query(query.c_str());
			}
		}
	}

	LogQuery(myds);

__cleanup:

	// Not applied by now: the Execute failed, or never ran.
	if (extq_pending_var.idx >= 0) {
		extq_drop_pending_var();
	}
	// Applied after the query's ReadyForQuery, or the query never ran. Every statement ends here, so the
	// debug build checks here that active stays in step with stmts.
#ifdef DEBUG
	assert(multi_query.active == (multi_query.stmts.empty() == false));
#endif
	if (multi_query.active) {
		multi_query = {};   // clears active too
	}
	GloPgQPro->delete_QP_out(qpo);
	// if there is an associated myds, clean its status
	if (myds) {
		// if there is a pgsql connection, clean its status
		if (myds->myconn) {
			myds->myconn->async_free_result();
			myds->myconn->compute_unknown_transaction_status();
		}
		myds->free_pgsql_real_query();
	}

	if (mybes) {
		for (unsigned int i = 0; i < mybes->len; i++) {
			PgSQL_Backend* be = (PgSQL_Backend*)mybes->index(i);
			if (be->server_myds) {
				be->server_myds->max_connect_time = 0;
			}
		}
	}

	if (session_fast_forward == SESSION_FORWARD_TYPE_NONE) {
		// An implicit prepare still pending here failed: on its own Parse, or on the variable sync of
		// a connection it was retried on. The statuses it saved are over with the request. Left on
		// the stack, the next prepare that succeeds resumes into one of them.
		if (CurrentQuery.extended_query_info.flags & PGSQL_EXTENDED_QUERY_FLAG_IMPLICIT_PREPARE) {
			while (previous_status.empty() == false) previous_status.pop();
		}
		// reset status of the session
		status = WAITING_CLIENT_DATA;
		if (client_myds) {
			// reset status of client data stream
			client_myds->DSS = STATE_SLEEP;
			// finalize the query
			CurrentQuery.end();
		}
	}
	// Portals parked by backend_connection_detached(): LogQuery() above has read the
	// statement name out of the Bind bytes they own, so the bytes can go now. Every
	// pointer aimed at them is dropped first -- CurrentQuery.end() above already does it
	// on the normal path, but it is skipped for a fast-forward session and for one with no
	// client stream, and freeing the bytes under a live pointer is the whole hazard here.
	if (detached_portals.empty() == false) {
		CurrentQuery.extended_query_info.bind_msg = nullptr;
		CurrentQuery.extended_query_info.stmt_client_name = nullptr;
		CurrentQuery.extended_query_info.stmt_client_portal_name = nullptr;
		CurrentQuery.extended_query_info.stmt_info = nullptr;
		detached_portals.clear();
	}
	//started_sending_data_to_client = false;
	previous_hostgroup = current_hostgroup;
	if (extq_query_ends_group) {
		// The simple Query that joined the group's transaction is over, and that transaction with it.
		extq_query_ends_group = false;
		extq_group_end();
	}
}

// this function tries to report all the memory statistics related to the sessions
void PgSQL_Session::Memory_Stats() {
	if (thread == NULL)
		return;
	unsigned int i;
	unsigned long long backend = 0;
	unsigned long long frontend = 0;
	unsigned long long internal = 0;
	internal += sizeof(PgSQL_Session);
	if (qpo)
		internal += sizeof(PgSQL_Query_Processor_Output);
	if (client_myds) {
		internal += sizeof(PgSQL_Data_Stream);
#ifdef PROXYSQL31
		// Rings are fixed at creation: 32 KiB input, 1 KiB output. A packet
		// removed from PSarrayOUT is owned by queueOUT.pkt, whether it is being
		// borrowed as the send span or copied into the ring;
		// PSarrayOUT->total_size() below no longer counts it, so account for any
		// packet still owned here.
		if (client_myds->queueIN.storage)
			frontend += client_myds->queueIN.capacity;
		if (client_myds->queueOUT.storage)
			frontend += client_myds->queueOUT.capacity;
		if (client_myds->queueOUT.pkt.ptr)
			frontend += client_myds->queueOUT.pkt.size;
#else
		if (client_myds->queueIN.buffer)
			frontend += QUEUE_T_DEFAULT_SIZE;
		if (client_myds->queueOUT.buffer)
			frontend += QUEUE_T_DEFAULT_SIZE;
#endif
		if (client_myds->myconn) {
			internal += sizeof(PgSQL_Connection);
		}
		if (client_myds->PSarrayIN) {
			internal += client_myds->PSarrayIN->total_size();
		}
		if (client_myds->PSarrayIN) {
			if (session_fast_forward) {
				internal += client_myds->PSarrayOUT->total_size();
			} else {
				internal += client_myds->PSarrayOUT->total_size(PGSQL_RESULTSET_BUFLEN);
				//internal += client_myds->resultset->total_size(PGSQL_RESULTSET_BUFLEN);
			}
		}
	}
	for (i = 0; i < mybes->len; i++) {
		PgSQL_Backend* _mybe = (PgSQL_Backend*)mybes->index(i);
		internal += sizeof(PgSQL_Backend);
		if (_mybe->server_myds) {
			internal += sizeof(PgSQL_Data_Stream);
#ifdef PROXYSQL31
			// Same accounting as the client stream above: fixed rings plus any
			// output packet that PSarrayOUT no longer references.
			if (_mybe->server_myds->queueIN.storage)
				backend += _mybe->server_myds->queueIN.capacity;
			if (_mybe->server_myds->queueOUT.storage)
				backend += _mybe->server_myds->queueOUT.capacity;
			if (_mybe->server_myds->queueOUT.pkt.ptr)
				backend += _mybe->server_myds->queueOUT.pkt.size;
#else
			if (_mybe->server_myds->queueIN.buffer)
				backend += QUEUE_T_DEFAULT_SIZE;
			if (_mybe->server_myds->queueOUT.buffer)
				backend += QUEUE_T_DEFAULT_SIZE;
#endif
			if (_mybe->server_myds->myconn) {
				PgSQL_Connection* myconn = _mybe->server_myds->myconn;
				internal += sizeof(PgSQL_Connection);
				if (myconn->is_connected()) {
					//backend += sizeof(MYSQL);
					//backend += myconn->pgsql->net.max_packet;
					backend += myconn->get_memory_usage();
					//backend += (4096 * 15); // ASYNC_CONTEXT_DEFAULT_STACK_SIZE
				}
				if (myconn->query_result) {
					backend += myconn->query_result->current_size();
				}
			}
		}
	}
	thread->status_variables.stvar[st_var_mysql_backend_buffers_bytes] += backend;
	thread->status_variables.stvar[st_var_mysql_frontend_buffers_bytes] += frontend;
	thread->status_variables.stvar[st_var_mysql_session_internal_bytes] += internal;
}


void PgSQL_Session::create_new_session_and_reset_connection(PgSQL_Data_Stream* _myds) {
	// A backend still holding an unfinished extended-query batch must not be reset for reuse. The
	// reset sends a Sync (libpq) or DISCARD ALL (native), and either one ENDS that batch, which
	// commits work no client was ever told succeeded. Drop the connection instead; closing it is
	// what makes PostgreSQL roll the batch back.
	if (_myds->myconn && _myds->myconn->is_pipeline_active() == true) {
		// No known route arrives here mid-batch: one that abandons a frame drops the connection
		// first, and one that finished has taken its ReadyForQuery. Logged every time and not
		// suppressed, because a route that does reach it has to be visible rather than absorbed.
		proxy_warning("extq: refusing to reset a backend left mid-batch (%s:%d, %s); "
			"discarding the connection so its work is rolled back\n",
			_myds->myconn->parent ? _myds->myconn->parent->address : "?",
			_myds->myconn->parent ? _myds->myconn->parent->port : 0,
			_myds->myconn->native_mode ? "native" : "libpq");
		_myds->destroy_MySQL_Connection_From_Pool(false);
		return;
	}
	PgSQL_Data_Stream* new_myds = NULL;
	PgSQL_Connection* mc = _myds->myconn;
	// we remove the connection from the original data stream
	_myds->detach_connection();
	_myds->unplug_backend();

	// we create a brand new session, a new data stream, and attach the connection to it
	PgSQL_Session* new_sess = new PgSQL_Session();
	new_sess->mybe = new_sess->find_or_create_backend(mc->parent->myhgc->hid);

	new_myds = new_sess->mybe->server_myds;
	new_myds->attach_connection(mc);
	new_myds->assign_fd_from_pgsql_conn();
	new_myds->myds_type = MYDS_BACKEND;
	new_sess->to_process = 1;
	new_myds->wait_until = thread->curtime + pgsql_thread___connect_timeout_server * 1000;   // max_timeout
	mc->last_time_used = thread->curtime;
	new_myds->myprot.init(&new_myds, new_myds->myconn->userinfo, NULL);
	new_sess->status = RESETTING_CONNECTION;
	mc->async_state_machine = ASYNC_IDLE; // may not be true, but is used to correctly perform error handling
	mc->auto_increment_delay_token = 0;
	new_myds->DSS = STATE_MARIADB_QUERY;
	thread->register_session_connection_handler(new_sess, true);
	if (new_myds->mypolls == NULL) {
		thread->mypolls.add(POLLIN | POLLOUT, new_myds->fd, new_myds, thread->curtime);
	}
	int rc = new_sess->handler();
	if (rc == -1) {
		unsigned int sess_idx = thread->mysql_sessions->len - 1;
		thread->unregister_session(sess_idx);
		delete new_sess;
	}
}

PgSQL_Local_Reply PgSQL_Session::handle_command_query_kill(PtrSize_t* pkt) {
#if PROXYSQL_PGSQL_TRANSACTION_POOLING
	if (transaction_pooling()) return PgSQL_Local_Reply::NONE;
#endif
	assert(pkt);
	unsigned char cmd = *(static_cast<unsigned char*>(pkt->ptr));
	if (cmd != 'Q' && cmd != 'E')
		return PgSQL_Local_Reply::NONE;

	if (!CurrentQuery.QueryParserArgs.digest_text)
		return PgSQL_Local_Reply::NONE;

	if (!client_myds ||
		!client_myds->myconn ||
		!client_myds->myconn->userinfo ||
		!client_myds->myconn->userinfo->username) {
		return PgSQL_Local_Reply::NONE;
	}

	PgSQL_Connection* mc = client_myds->myconn;
	if (CurrentQuery.PgQueryCmd == PGSQL_QUERY_CANCEL_BACKEND || 
		CurrentQuery.PgQueryCmd == PGSQL_QUERY_TERMINATE_BACKEND) {
				
		if (cmd == 'Q') {
			// Simple query protocol - only handle literal values
			// Parameterized queries in simple protocol are invalid and will be handled by PostgreSQL
			return handle_literal_kill_query(pkt, mc) ? PgSQL_Local_Reply::SENT : PgSQL_Local_Reply::NONE;
		} else {
			// cmd == 'E' - Execute phase of extended query protocol
			// Check if this is a parameterized query (contains $1)
			// Note: This simple check might have false positives if $1 appears in comments or string literals
			// but those cases would fail later when checking bind_msg or parameter validation
			const char* digest_text = CurrentQuery.QueryParserArgs.digest_text;

			// Use protocol facts (Bind) 
			const PgSQL_Bind_Message* bind_msg = CurrentQuery.extended_query_info.bind_msg;
			const bool is_parameterized = bind_msg && bind_msg->data().num_param_values > 0;
			if (is_parameterized) {
				// Check that we have exactly one parameter
				if (bind_msg->data().num_param_values != 1) {
					send_parameter_error_response("function requires exactly one parameter");
					l_free(pkt->size, pkt->ptr);
					return PgSQL_Local_Reply::SENT_ERROR;
				}
				auto param_reader = bind_msg->get_param_value_reader();
				PgSQL_Param_Value param;
				if (param_reader.next(&param)) {
					// Get parameter format (default to text format 0)
					uint16_t param_format = 0;
					if (bind_msg->data().num_param_formats == 1) {
						// Single format applies to all parameters
						auto format_reader = bind_msg->get_param_format_reader();
						format_reader.next(&param_format);
					}
								
					// Extract PID from parameter
					int32_t pid = extract_pid_from_param(param, param_format);
					if (pid > 0) {
						// Determine if this is terminate or cancel
						int tki = -1;
						if (CurrentQuery.PgQueryCmd == PGSQL_QUERY_TERMINATE_BACKEND) {
							tki = 0;  // Connection terminate
						} else if (CurrentQuery.PgQueryCmd == PGSQL_QUERY_CANCEL_BACKEND) {
							tki = 1;  // Query cancel
						}
									
						if (tki >= 0) {
							return handle_kill_success(pid, tki, digest_text, mc, pkt) ? PgSQL_Local_Reply::SENT : PgSQL_Local_Reply::NONE;
						}
					} else {
						// Invalid parameter - send appropriate error response
						if (pid == -2) {
							// NULL parameter
							send_parameter_error_response("NULL is not allowed", PGSQL_ERROR_CODES::ERRCODE_NULL_VALUE_NOT_ALLOWED);
						} else if (pid == -1) {
							// Invalid format (not a valid integer)
							send_parameter_error_response("invalid input syntax for integer", PGSQL_ERROR_CODES::ERRCODE_INVALID_PARAMETER_VALUE);
						} else if (pid == 0) {
							// PID <= 0 (non-positive)
							send_parameter_error_response("PID must be a positive integer", PGSQL_ERROR_CODES::ERRCODE_INVALID_PARAMETER_VALUE);
						}
						l_free(pkt->size, pkt->ptr);
						return PgSQL_Local_Reply::SENT_ERROR;
					}
				} else {
					// No parameter available - this shouldn't happen
					return PgSQL_Local_Reply::NONE;
				}
			} else {
				// Literal query in extended protocol
				return handle_literal_kill_query(pkt, mc) ? PgSQL_Local_Reply::SENT : PgSQL_Local_Reply::NONE;
			}
		}
	}

	return PgSQL_Local_Reply::NONE;
}

int32_t PgSQL_Session::extract_pid_from_param(const PgSQL_Param_Value& param, uint16_t format) const {

	if (param.len == -1) {
		// NULL parameter
		return -2; // Special value for NULL
	}
	
	/* ---------------- TEXT FORMAT ---------------- */
	if (format == 0) {
		// Text format
		if (param.len == 0) {
			// Empty string
			return -1;
		}
		
		// Convert text to integer
		std::string str_val(reinterpret_cast<const char*>(param.value), param.len);

		// Parse the integer (allow leading +/- and whitespace, then validate semantics)
		char* endptr;
		errno = 0;
		long pid = strtol(str_val.c_str(), &endptr, 10);

		// Require full consumption (ignoring trailing whitespace)
		while (endptr && *endptr && isspace(static_cast<unsigned char>(*endptr))) endptr++;
		if (endptr == str_val.c_str() || (endptr && *endptr) || errno == ERANGE) {
			return -1;
		}
		
		// Check valid range
		if (pid <= 0) {
			return 0; // Special value for non-positive
		}
		if (pid > INT_MAX) {
			return -1; // Out of range
		}
		
		return static_cast<int32_t>(pid);
	} 

	/* ---------------- BINARY FORMAT ---------------- */
	// PostgreSQL sends int4 or int8 for integer parameters
	if (format == 1) { // Binary format (format == 1)
		
		if (param.len == 4) {
			// uint32 in network byte order
			uint32_t host_u32;
			get_uint32be(reinterpret_cast<const unsigned char*>(param.value), &host_u32);
			if (host_u32 & 0x80000000u) { // negative int4
				return 0;
			}
			int32_t pid = static_cast<int32_t>(host_u32);
			return pid;
		} 
		
		if (param.len == 8) {
			// int64 in network byte order (PostgreSQL sends int8 for some integer types)
			uint64_t host_u64 = 0;
			get_uint64be(reinterpret_cast<const unsigned char*>(param.value), &host_u64);
			if (host_u64 & 0x8000000000000000ull) { // negative int8
				return 0;
			}
			if (host_u64 > static_cast<uint64_t>(INT32_MAX)) {
				return -1; // out of range for PID
			}
			int64_t pid = static_cast<int64_t>(host_u64);
			return static_cast<int32_t>(pid);
		}

		// Invalid integer width for Bind
		return -1;
	}

	char buf[INET6_ADDRSTRLEN];
	switch (client_myds->client_addr->sa_family) {
	case AF_INET: {
		struct sockaddr_in* ipv4 = (struct sockaddr_in*)client_myds->client_addr;
		inet_ntop(client_myds->client_addr->sa_family, &ipv4->sin_addr, buf, INET_ADDRSTRLEN);
		break;
	}
	case AF_INET6: {
		struct sockaddr_in6* ipv6 = (struct sockaddr_in6*)client_myds->client_addr;
		inet_ntop(client_myds->client_addr->sa_family, &ipv6->sin6_addr, buf, INET6_ADDRSTRLEN);
		break;
	}
	default:
		snprintf(buf, sizeof(buf), "localhost");
		break;
	}
	// Unknown format code
	proxy_error("Unknown parameter format code: %u received from client %s:%d", format, buf, client_myds->addr.port);
	return -1;
}

void PgSQL_Session::send_parameter_error_response(const char* error_message, PGSQL_ERROR_CODES error_code) {
	if (!client_myds) return;
	
	// Create proper PostgreSQL error message
	std::string full_error = std::string("invalid input syntax for integer: \"") + 
		(error_message ? error_message : "parameter error") + "\"";
	client_myds->setDSS_STATE_QUERY_SENT_NET();
	// The client's Sync is already in, so the error carries the unit's ReadyForQuery even with messages
	// still queued behind it: they are discarded.
	client_myds->myprot.generate_error_packet(true, true,
		full_error.c_str(), error_code, false, true, NULL, txn_state_for_local_error());
	
	RequestEnd(NULL, true);
}

bool PgSQL_Session::handle_kill_success(int32_t pid, int tki, const char* digest_text, PgSQL_Connection* mc, PtrSize_t* pkt) {

	proxy_debug(PROXY_DEBUG_MYSQL_QUERY_PROCESSOR, 2, "Killing %s %d\n",
		(tki == 0 ? "CONNECTION" : "QUERY"), pid);
	GloPTH->kill_connection_or_query(pid, 0, mc->userinfo->username, (tki == 0 ? false : true));
	client_myds->DSS = STATE_QUERY_SENT_NET;

	std::unique_ptr<SQLite3_result> resultset = std::make_unique<SQLite3_result>(1);
	resultset->add_column_definition(SQLITE_TEXT, tki == 0 ? "pg_terminate_backend" : "pg_cancel_backend");
	char* pta[1];
	pta[0] = (char*)"t";
	resultset->add_row(pta);
	bool send_ready_packet = local_reply_gets_ready();
	unsigned int nTxn = NumActiveTransactions();
	char txn_state = (nTxn ? 'T' : 'I');
	SQLite3_to_Postgres(client_myds->PSarrayOUT, resultset.get(), nullptr, 0, digest_text, send_ready_packet, txn_state);

	RequestEnd(NULL, false);
	l_free(pkt->size, pkt->ptr);
	return true;
}

bool PgSQL_Session::handle_literal_kill_query(PtrSize_t* pkt, PgSQL_Connection* mc) {
	// Handle literal query (original implementation)
	char* qu = pgsql_query_strip_comments((char*)CurrentQuery.QueryPointer, CurrentQuery.QueryLength,
		pgsql_thread___query_digests_lowercase);
	std::string nq(qu);

	re2::RE2::Options opt2(RE2::Quiet);
	opt2.set_case_sensitive(false);
	const char* pattern = "^SELECT\\s+(?:pg_catalog\\.)?PG_(TERMINATE|CANCEL)_BACKEND\\s*\\(\\s*(\\d+)\\s*\\)\\s*;?\\s*$";
	re2::RE2 re(pattern, opt2);
	std::string tk;
	uint32_t id = 0;
	RE2::FullMatch(nq, re, &tk, &id);
	
	proxy_debug(PROXY_DEBUG_MYSQL_QUERY_PROCESSOR, 2, "filtered query= \"%s\"\n", qu);
	free(qu);

	if (id > 0) {
		int tki = -1;
		// Note: tk will capture "TERMINATE" or "CANCEL" (case insensitive match)
		if (strcasecmp(tk.c_str(), "TERMINATE") == 0) {
			tki = 0;  // Connection terminate
		} else if (strcasecmp(tk.c_str(), "CANCEL") == 0) {
			tki = 1;  // Query cancel
		}
		if (tki >= 0) {
			return handle_kill_success(id, tki, CurrentQuery.QueryParserArgs.digest_text, mc, pkt);
		}
	}
	return false;
}

void PgSQL_Session::finishQuery(PgSQL_Data_Stream* myds, PgSQL_Connection* myconn, bool sticky_backend_connection) {
	// The backend connection can already be gone. A frame refused while the backend was mid-batch
	// discards it on the spot, and one caller runs straight into here afterwards. There is nothing
	// left to finish, and every line below dereferences it.
	if (myds->myconn == nullptr) {
		return;
	}
#if PROXYSQL_PGSQL_TRANSACTION_POOLING
	if (relay_exiting && release_relay_backend(myds)) return;
#endif
	myds->myconn->reduce_auto_increment_delay_token();
	if (locked_on_hostgroup >= 0) {
		if (qpo->multiplex == -1) {
			myds->myconn->set_status(true, STATUS_PGSQL_CONNECTION_NO_MULTIPLEX);
		}
	}

	// The connection carries a group the client has not ended with its Sync: it stays with this
	// session, ahead of every multiplexing rule. Released early, the work would be rolled back
	// behind the client's back, or a delayed release would hand it to the pool later.
	if ((extq_group_open || extq_flush_segment) && myds->myconn->is_pipeline_active()) {
		myconn->async_state_machine = ASYNC_IDLE;
		myds->DSS = STATE_MARIADB_GENERIC;
		myds->wait_until = 0;
		myconn->multiplex_delayed = false;
		return;
	}

	const bool is_active_transaction = myds->myconn->IsActiveTransaction();
	const bool multiplex_disabled_by_status = myds->myconn->MultiplexDisabled(false);

	const bool multiplex_delayed = myds->myconn->auto_increment_delay_token > 0;
	const bool multiplex_delayed_with_timeout =
		!multiplex_disabled_by_status && multiplex_delayed && pgsql_thread___auto_increment_delay_multiplex_timeout_ms > 0;

	const bool multiplex_disabled = !multiplex_disabled_by_status && (!multiplex_delayed || multiplex_delayed_with_timeout);
	const bool conn_is_reusable = myds->myconn->reusable == true && !is_active_transaction && multiplex_disabled;

	if (pgsql_thread___multiplexing && conn_is_reusable) {
		if ((pgsql_thread___connection_delay_multiplex_ms || multiplex_delayed_with_timeout) && mirror == false) {
			if (multiplex_delayed_with_timeout) {
				uint64_t delay_multiplex_us = pgsql_thread___connection_delay_multiplex_ms * 1000;
				uint64_t auto_increment_delay_us = pgsql_thread___auto_increment_delay_multiplex_timeout_ms * 1000;
				uint64_t delay_us = delay_multiplex_us > auto_increment_delay_us ? delay_multiplex_us : auto_increment_delay_us;

				myds->wait_until = thread->curtime + delay_us;
			} else {
				myds->wait_until = thread->curtime + pgsql_thread___connection_delay_multiplex_ms * 1000;
			}

			myconn->async_state_machine = ASYNC_IDLE;
			myconn->multiplex_delayed = true;
			myds->DSS = STATE_MARIADB_GENERIC;
		} else if (sticky_backend_connection == true) {
			myconn->async_state_machine = ASYNC_IDLE;
			myds->DSS = STATE_MARIADB_GENERIC;
			myds->wait_until = 0;
			myconn->multiplex_delayed = false;
		} else {
			// CONNECTION BEING DETACHED - Reset transaction state
			// This handles: (1) normal pool return, (2) pipeline reset, (3) connection destroyed
			// When connection detaches, any in-flight transaction state becomes invalid
			if (transaction_state_manager) {
				transaction_state_manager->reset_state();
			}
			myconn->multiplex_delayed = false;
			myds->wait_until = 0;
			myds->DSS = STATE_NOT_INITIALIZED;
			if (myconn->is_pipeline_active() == true) {
				create_new_session_and_reset_connection(myds);
			} else {
				myds->return_MySQL_Connection_To_Pool();
			}
		}
		if (transaction_persistent == true) {
			transaction_persistent_hostgroup = -1;
		}
	} else {
		myconn->multiplex_delayed = false;
		myconn->compute_unknown_transaction_status();
		myconn->async_state_machine = ASYNC_IDLE;
		myds->DSS = STATE_MARIADB_GENERIC;
		if (transaction_persistent == true) {
			if (transaction_persistent_hostgroup == -1) { // change only if not set already, do not allow to change it again
				if (myds->myconn->IsActiveTransaction() == true) { // only active transaction is important here. Ignore other criterias
					transaction_persistent_hostgroup = current_hostgroup;
				}
			} else {
				if (myds->myconn->IsActiveTransaction() == false) { // a transaction just completed
					transaction_persistent_hostgroup = -1;
				}
			}
		}
	}
}

bool PgSQL_Session::known_query_for_locked_on_hostgroup(uint64_t digest) {
	bool ret = false;
	/*switch (digest) {
	case 1732998280766099668ULL: // "SET @OLD_CHARACTER_SET_CLIENT=@@CHARACTER_SET_CLIENT"
		ret = true;
		break;
	default:
		break;
	}*/
	return ret;
}

void PgSQL_Session::unable_to_parse_set_statement(bool* lock_hostgroup, bool known) {
	// we couldn't parse the query
	string query_str = string((char*)CurrentQuery.QueryPointer, CurrentQuery.QueryLength);
	const char* digest_text = CurrentQuery.get_digest_text();
	string digest_str = digest_text ? string(digest_text) : query_str;
	const string& nqn = (pgsql_thread___parse_failure_logs_digest == true && digest_text ? digest_str : query_str);
	proxy_debug(PROXY_DEBUG_MYSQL_QUERY_PROCESSOR, 5, "Locking hostgroup for query %s\n", query_str.c_str());
	// A SET the caller forwards on purpose is no parse failure: it is logged as a lock, not as a bug to report.
	known = known || known_query_for_locked_on_hostgroup(CurrentQuery.QueryParserArgs.digest);
	if (qpo->multiplex == -1) {
		// we have no rule about this SET statement. We set hostgroup locking
		if (locked_on_hostgroup < 0) {
			proxy_debug(PROXY_DEBUG_MYSQL_QUERY_PROCESSOR, 5, "SET query to cause setting lock_hostgroup: %s\n", nqn.c_str());
			if (known) {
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
			if (known) {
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

void PgSQL_Session::detected_broken_connection(const char* file, unsigned int line, const char* func, const char* action, PgSQL_Connection* myconn, bool verbose) {
	
	const char* code = PgSQL_Error_Helper::get_error_code(PGSQL_ERROR_CODES::ERRCODE_RAISE_EXCEPTION);
	const char* msg = "Detected offline server prior to statement execution";

	if (myconn->is_error_present() == true) {
		code = myconn->get_error_code_str();
		msg = myconn->get_error_message().c_str();
	}
	
	unsigned long long last_used = thread->curtime - myconn->last_time_used;
	last_used /= 1000;
	if (verbose) {
		proxy_error_inline(file, line, func, "Detected a broken connection while %s on (%d,%s,%d,%d) , FD (Conn:%d , MyDS:%d) , user %s , last_used %llums ago : %s, %s\n", action, myconn->parent->myhgc->hid, myconn->parent->address, myconn->parent->port, myconn->get_backend_pid(), myconn->myds->fd, myconn->fd, myconn->userinfo->username, last_used, code, msg);
	} else {
		proxy_error_inline(file, line, func, "Detected a broken connection while %s on (%d,%s,%d,%d) , user %s , last_used %llums ago : %s, %s\n", action, myconn->parent->myhgc->hid, myconn->parent->address, myconn->parent->port, myconn->get_backend_pid(), myconn->userinfo->username, last_used, code, msg);
	}
}

void PgSQL_Session::generate_status_one_hostgroup(int hid, std::string& s) {
	SQLite3_result* resultset = PgHGM->SQL3_Connection_Pool(false, &hid);
	json j_res;
	if (resultset->rows_count) {
		for (std::vector<SQLite3_row*>::iterator it = resultset->rows.begin(); it != resultset->rows.end(); ++it) {
			SQLite3_row* r = *it;
			json j; // one json for each row
			for (int i = 0; i < resultset->columns; i++) {
				// using the format j["name"] == "value"
				j[resultset->column_definition[i]->name] = (r->fields[i] ? std::string(r->fields[i]) : std::string("(null)"));
			}
			j_res.push_back(j); // the row json is added to the final json
		}
	}
	else {
		j_res = json::array();
	}
	s = j_res.dump();
	delete resultset;
}

bool PgSQL_Session::is_in_transaction() const {
	return transaction_state_manager && transaction_state_manager->is_in_transaction();
}

// PostgreSQL aborts the transaction block on any error, so after an error of ProxySQL's
// own making a client inside one must be told 'E', not the 'I' an idle session gets.
//
// Whether the client is inside one is asked of the backend that holds the transaction,
// not of the keyword tracker: a real transaction always pins its backend, and the
// tracker can still say BEGIN long after the backend went idle.
//
// The backend never saw this error. One still at 'T' would commit the transaction on
// a later COMMIT, so the session is poisoned: every statement is answered with 25P02
// until the client ends the transaction with a ROLLBACK/COMMIT -- over either protocol
// -- and end_poisoned_transaction() discards that backend then. The backend is NOT
// touched here, because callers may still be using it. A backend already at 'E' agrees
// with the client and handles the ROLLBACK itself, unless it is mid-batch (the frame
// reset about to follow drops it) or 'backend_lost' says the caller is about to drop it.
//
// The SET variables tracked since BEGIN are put back when the transaction ends, as a
// real ROLLBACK does (rollback_tracked_txn_state()). That needs the backend attached,
// so a caller about to drop it -- or whose frame reset will, for a mid-batch one -- gets
// it done now; otherwise recovery does it.
char PgSQL_Session::txn_state_for_local_error(bool backend_lost) {
	if (tx_poisoned) return 'E';
	bool in_txn = false;
	bool backend_agrees = true;
	bool mid_batch = false;
	for (unsigned int i = 0; mybes && i < mybes->len; i++) {
		PgSQL_Backend* _mybe = (PgSQL_Backend*)mybes->index(i);
		PgSQL_Connection* conn = (_mybe && _mybe->server_myds) ? _mybe->server_myds->myconn : NULL;
		if (conn == NULL) continue;
		// A BEGIN earlier in the frame is not in the last ReadyForQuery yet; the tracker has seen it.
		if (conn->IsKnownActiveTransaction() == false && (conn->is_pipeline_active() == false ||
			transaction_state_manager == NULL || transaction_state_manager->is_in_transaction() == false)) continue;
		in_txn = true;
		if (conn->is_pipeline_active()) mid_batch = true;
		if (backend_lost || conn->is_pipeline_active() || conn->get_transaction_status_char() != 'E') {
			backend_agrees = false;
		}
	}
	if (in_txn == false) return 'I';
	// In an extended-query message's handler on a native connection, the error is failed on the
	// backend itself (extq_after_message(), extq_fail_on_backend()), which then reports 'E' and keeps
	// the transaction. Poisoning would refuse ROLLBACK TO SAVEPOINT and drop the connection at ROLLBACK.
	if (backend_agrees == false && !backend_lost && extq_in_handler &&
		(extq_buffering || extq_error_holder() != nullptr)) {
		return 'E';
	}
	if (backend_agrees == false) {
		tx_poisoned = true;
		poisoned_extq.reset();
		thread->status_variables.tx_poisoned_total++;
		if (backend_lost || mid_batch) rollback_tracked_txn_state();
	}
	return 'E';
}

// Give the client back the SET variables it had at BEGIN, the way a ROLLBACK forwarded
// to the backend would, for a transaction that ends without one reaching it. The
// tracker's rollback rewrites the attached backend's bookkeeping too, so it needs one;
// without it the snapshot can only be dropped.
void PgSQL_Session::rollback_tracked_txn_state() {
	if (transaction_state_manager == NULL) return;
	// A frame's implicit transaction ends with the backend too: its SETs go back on both copies.
	transaction_state_manager->resolve_implicit(true);
	if (transaction_state_manager->is_in_transaction() &&
		mybe && mybe->server_myds && mybe->server_myds->myconn) {
		transaction_state_manager->handle_transaction("ROLLBACK");
	} else {
		transaction_state_manager->reset_state();
	}
}

// get_pg_transaction_status() works in both backend modes; it says PQTRANS_ACTIVE (not
// idle) for libpq while a result is still owed, and PQTRANS_UNKNOWN for a dead backend:
// neither is an answer, so the tracker is left alone. is_pipeline_active() covers a
// batch the backend has not concluded yet, whose last ReadyForQuery predates it.
//
// Opening a tracked transaction is skipped while the session is locked on a hostgroup:
// handle_transaction_state() does not feed the tracker there, so nothing would ever
// close it again before the next cycle boundary. A COMMIT or ROLLBACK run mid-batch
// would go unseen and the DISCARD ALL after it ([BEGIN, Sync] then [COMMIT, DISCARD ALL,
// Sync]) would be refused as inside an explicit transaction -- 25001 with 'E', backend
// destroyed, session poisoned -- instead of with the pipelined refusal and 'I' (#6417).
// Dropping a stale transaction when the backend reports idle stays safe either way.
void PgSQL_Session::sync_txn_tracker_with_backend(PgSQL_Connection* myconn, bool mid_batch, bool failed) {
	if (mid_batch || transaction_state_manager == NULL || myconn == NULL) return;
	if (myconn->is_pipeline_active()) return;
	const PGTransactionStatusType txn_status = myconn->get_pg_transaction_status();
	switch (txn_status) {
	case PQTRANS_IDLE:
		transaction_state_manager->set_aborted(false);
		if (transaction_state_manager->has_implicit()) {
			// The frame's implicit transaction ended: rolled back by its error, else committed.
			transaction_state_manager->resolve_implicit(failed);
		} else if (transaction_state_manager->is_in_transaction()) {
			// The tracker missed how the transaction ended, and the SET variables it tracks
			// depend on it: a rollback puts back their values at BEGIN. What was just run
			// tells: a statement that failed and left the backend idle ended the transaction
			// with a rollback (a failed COMMIT does); otherwise the last transaction end among
			// its statements ('SELECT 1; ROLLBACK'). In any other case it is not known.
			const char* digest = NULL;
			std::string query_holder;
			std::unique_ptr<char, decltype(&free)> aux_digest(nullptr, &free);
			if (status == PROCESSING_QUERY) {
				digest = CurrentQuery.get_digest_text();
				if (!digest && CurrentQuery.QueryPointer && CurrentQuery.QueryLength > 0) {
					query_holder.assign((const char*)CurrentQuery.QueryPointer, CurrentQuery.QueryLength);
					aux_digest.reset(pgsql_query_full_digest(query_holder.c_str()));
					digest = aux_digest.get();
				}
			} else if (status == PROCESSING_STMT_EXECUTE && CurrentQuery.extended_query_info.stmt_info) {
				digest = CurrentQuery.extended_query_info.stmt_info->digest_text;
				if (!digest && CurrentQuery.extended_query_info.stmt_info->query) {
					query_holder.assign(CurrentQuery.extended_query_info.stmt_info->query,
						CurrentQuery.extended_query_info.stmt_info->query_length);
					aux_digest.reset(pgsql_query_full_digest(query_holder.c_str()));
					digest = aux_digest.get();
				}
			}
			char ended_by = 0;
			if (is_extended_query_status(status) && failed) {
				// One statement per message, each one fed to the tracker: the failed one ended it.
				ended_by = 'R';
			} else if (failed) {
				// A multi-statement query of D8 gave the tracker every statement before the failed one.
				const char* first = pgsql_stmt_skip_lead(digest, NULL);
				if (multi_query.active || (first != NULL && pgsql_digest_next_stmt(first, NULL) == NULL)) ended_by = 'R';
			} else {
				ended_by = PgSQL_ExplicitTxnStateMgr::txn_end_in_digest(digest);
			}
			transaction_state_manager->sync_with_backend(false, ended_by);
		}
		break;
	case PQTRANS_INTRANS:
	case PQTRANS_INERROR:
		// A COMMIT in an aborted transaction is a rollback (PgSQL_ExplicitTxnStateMgr::commit()), and
		// the abort already put the settings back. Not under a hostgroup lock: the tracker is not fed there.
		transaction_state_manager->set_aborted(txn_status == PQTRANS_INERROR && locked_on_hostgroup == -1);
		// PostgreSQL made the frame's statements before its BEGIN part of the transaction.
		transaction_state_manager->adopt_implicit();
		if (locked_on_hostgroup == -1) {
			transaction_state_manager->sync_with_backend(true);
		}
		break;
	default:
		break;
	}
}

// See the tx_poisoned field. Plain ROLLBACK / ABORT / COMMIT / END end a poisoned
// transaction, over either protocol. A poison raised by a local error
// (txn_state_for_local_error()) leaves the backend holding the transaction attached
// and still open: it never saw the error. Dropping it is what rolls that transaction
// back, so neither COMMIT nor the next statement can carry its work forward. The
// tracked SET variables go back to their BEGIN values first, while that backend is
// still attached.
//
// A backend that holds session state (a session advisory lock, a temp table, ...) is not
// dropped: that state dies with it, and PostgreSQL would have kept it. It is sent a ROLLBACK
// instead, as soon as the session is idle (start_poison_rollback()).
void PgSQL_Session::end_poisoned_transaction() {
	thread->status_variables.tx_poisoned_recovered_total++;
	rollback_tracked_txn_state();
	for (unsigned int i = 0; mybes && i < mybes->len; i++) {
		PgSQL_Backend* _mybe = (PgSQL_Backend*)mybes->index(i);
		if (_mybe && _mybe->server_myds && _mybe->server_myds->myconn &&
			_mybe->server_myds->myconn->IsActiveTransaction()) {
			PgSQL_Connection* c = _mybe->server_myds->myconn;
			if (c->holds_session_state() && c->is_pipeline_active() == false) {
				c->rollback_pending = true;
				poison_rollback_pending = true;
			} else {
				_mybe->server_myds->destroy_MySQL_Connection_From_Pool(false);
			}
		}
	}
	tx_poisoned = false;
	poisoned_extq.reset();
}

bool PgSQL_Session::start_poison_rollback() {
	PgSQL_Backend* owed = nullptr;
	bool more = false;
	for (unsigned int i = 0; mybes && i < mybes->len; i++) {
		PgSQL_Backend* _mybe = (PgSQL_Backend*)mybes->index(i);
		if (_mybe && _mybe->server_myds && _mybe->server_myds->myconn && _mybe->server_myds->myconn->rollback_pending) {
			if (owed == nullptr) owed = _mybe; else more = true;
		}
	}
	// Another one is still owed: the session comes back here once this rollback is done.
	poison_rollback_pending = more;
	if (owed == nullptr) return false;
	PgSQL_Connection* c = owed->server_myds->myconn;
	c->rollback_pending = false;
	c->reset_session_rollback_only = true;
	mybe = owed;
	previous_status.push(status);
	owed->server_myds->wait_until = thread->curtime + pgsql_thread___connect_timeout_server * 1000;
	set_status(RESETTING_CONNECTION_V2);
	return true;
}

// A Flush in a transaction ProxySQL has marked failed. PostgreSQL answers each message as it arrives;
// here they get the same answers at the Flush. A refused frame gets its 25P02, with no ReadyForQuery,
// and the rest of the group is ignored until the Sync. One that executes a transaction end rolls the
// transaction back and runs as any segment. One that only prepares, binds, describes or closes is
// answered here, without a backend, and the transaction stays failed.
bool PgSQL_Session::poisoned_flush() {
	if (poisoned_extq.refused) {
		thread->status_variables.tx_poisoned_rejected_statements_total++;
		PG_pkt pgpkt{};
		write_tx_poisoned_error(pgpkt);
		auto buff = pgpkt.detach();
		client_myds->PSarrayOUT->add((void*)buff.first, buff.second);
		poisoned_extq.reset();
		extq_enter_discard('E');
		return true;
	}
	if (poisoned_extq.executes) {
		end_poisoned_transaction();
		return false;
	}
	if (extended_query_frame.empty()) {
		return false;
	}
	// The handlers below must not end their replies with a ReadyForQuery.
	extq_flush_segment = true;
	while (extended_query_frame.empty() == false) {
		auto packet = std::move(extended_query_frame.front());
		extended_query_frame.pop();
		std::visit([&](auto&& msg) {
			using T = std::decay_t<decltype(msg)>;
			if constexpr (std::is_same_v<T, std::unique_ptr<PgSQL_Parse_Message>>) {
				// The classifier accepted only a transaction end with no parameter types, so the text
				// is valid: it is recorded as any prepared statement, and backends prepare it lazily.
				const PgSQL_Parse_Data& d = msg->data();
				PgSQL_STMT_Local* local_stmts = client_myds->myconn->local_stmts;
				const Parse_Param_Types no_types;
				const uint64_t hash = local_stmts->compute_hash(client_myds->myconn->userinfo->username,
					client_myds->myconn->userinfo->dbname, d.query_string, strlen(d.query_string) + 1, no_types,
					client_myds->myconn->var_hash[PGSQL_SEARCH_PATH], static_cast<uint8_t>(pooling_mode));
				std::shared_ptr<const PgSQL_STMT_Global_info> stmt_info = GloPgStmt->find_prepared_statement_by_hash(hash);
				CurrentQuery.begin((unsigned char*)d.query_string, strlen(d.query_string) + 1, false, stmt_info.get());
				if (stmt_info == nullptr) {
					stmt_info = GloPgStmt->add_prepared_statement(hash, client_myds->myconn->userinfo->username,
						client_myds->myconn->userinfo->dbname, (const char*)CurrentQuery.QueryPointer, CurrentQuery.QueryLength,
						Parse_Param_Types(), CurrentQuery.QueryParserArgs.first_comment, CurrentQuery.QueryParserArgs.digest_text,
						CurrentQuery.QueryParserArgs.digest, CurrentQuery.PgQueryCmd,
						pgsql_query_scan(CurrentQuery.get_digest_text(), d.query_string));
				}
				// The unnamed statement may already exist: it is replaced, its count moved to the new one.
				auto it = local_stmts->stmt_name_to_global_info.find(d.stmt_name);
				local_stmts->client_insert(stmt_info, std::string(d.stmt_name),
					it != local_stmts->stmt_name_to_global_info.end() ? &it->second : nullptr);
				client_myds->myprot.generate_parse_completion_packet(true, false, 'E');
				RequestEnd(NULL, false);
			} else if constexpr (std::is_same_v<T, std::unique_ptr<PgSQL_Describe_Message>>) {
				PG_pkt pgpkt{};
				pgpkt.set_multi_pkt_mode(true);
				if (msg->data().stmt_type == 'S') {
					// A transaction end takes no parameters and returns no rows.
					pgpkt.put_char('t');
					pgpkt.put_uint32(6);
					pgpkt.put_uint16(0);
				}
				pgpkt.put_char('n');
				pgpkt.put_uint32(4);
				pgpkt.set_multi_pkt_mode(false);
				auto buff = pgpkt.detach();
				client_myds->PSarrayOUT->add((void*)buff.first, buff.second);
			} else if constexpr (std::is_same_v<T, std::unique_ptr<PgSQL_Bind_Message>>) {
				handle_post_sync_bind_message(msg.get());
			} else if constexpr (std::is_same_v<T, std::unique_ptr<PgSQL_Close_Message>>) {
				handle_post_sync_close_message(msg.get());
			}
		}, packet);
	}
	extq_segment_done();
	return true;
}

// Classify the extended-query message just queued while the session is poisoned (the
// back of extended_query_frame). The frame may end the transaction only if every
// message serves a plain ROLLBACK / ABORT / COMMIT / END: Parse of one, Bind of one to
// the unnamed portal, Describe of either, Close, and Execute of that portal -- the
// shape pgjdbc, among others, sends for rollback()/commit(), with the statement named
// once it is server-prepared. PostgreSQL itself accepts exactly these in an aborted
// transaction. Anything else marks the frame refused.
void PgSQL_Session::classify_poisoned_extq_message() {
	if (extended_query_frame.empty() || poisoned_extq.refused) return;
	// The kind of a statement the frame binds or describes: one Parsed earlier in this
	// frame wins, as it will replace (unnamed) or fail to replace (named) the existing one.
	auto stmt_kind = [this](const char* name) -> char {
		for (auto it = poisoned_extq.stmts.rbegin(); it != poisoned_extq.stmts.rend(); ++it) {
			if (it->first == name) return it->second;
		}
		const PgSQL_STMT_Global_info* stmt_info =
			client_myds->myconn->local_stmts->find_stmt_info_from_stmt_name(name);
		// Declared parameter types make it a statement that takes parameters.
		if (stmt_info == NULL || stmt_info->parse_param_types.empty() == false) return 0;
		return classify_poisoned_txn_end(stmt_info->query, stmt_info->query_length);
	};
	// The transaction is ended at the Sync, before the frame runs, so every message of an
	// accepted frame has to be one that cannot then fail -- the client would be told of an
	// error, and PostgreSQL would have left the transaction aborted. What PostgreSQL rejects
	// is refused here instead, with the 25P02 that keeps the session poisoned: a Parse
	// redefining a named statement that exists, and parameters (declared, supplied, or more
	// than one parameter format) that a transaction end does not take (#6424).
	const bool accepted = std::visit([&](auto& msg) -> bool {
		using T = std::decay_t<decltype(msg)>;
		if constexpr (std::is_same_v<T, std::unique_ptr<PgSQL_Parse_Message>>) {
			const PgSQL_Parse_Data& d = msg->data();
			if (d.num_param_types != 0) return false;
			if (d.stmt_name[0] != '\0') {
				// The name is taken if the latest word on it in this frame is a Parse, or, with
				// none, if the statement exists. A Close earlier in the frame frees it, as in
				// PostgreSQL: Close(S, name) then Parse(name, 'ROLLBACK') is accepted.
				auto it = std::find_if(poisoned_extq.stmts.rbegin(), poisoned_extq.stmts.rend(),
					[&d](const std::pair<std::string, char>& s) { return s.first == d.stmt_name; });
				const bool taken = (it != poisoned_extq.stmts.rend()) ? it->second != 0 :
					client_myds->myconn->local_stmts->find_stmt_info_from_stmt_name(d.stmt_name) != NULL;
				if (taken) return false;
			}
			const char kind = classify_poisoned_txn_end(d.query_string, strlen(d.query_string));
			if (kind == 0) return false;
			poisoned_extq.stmts.emplace_back(d.stmt_name, kind);
			return true;
		} else if constexpr (std::is_same_v<T, std::unique_ptr<PgSQL_Bind_Message>>) {
			const PgSQL_Bind_Data& d = msg->data();
			if (d.portal_name[0] != '\0') return false;
			if (d.num_param_values != 0 || d.num_param_formats > 1) return false;
			poisoned_extq.portal = stmt_kind(d.stmt_name);
			return poisoned_extq.portal != 0;
		} else if constexpr (std::is_same_v<T, std::unique_ptr<PgSQL_Describe_Message>>) {
			const PgSQL_Describe_Data& d = msg->data();
			if (d.stmt_type == 'P') return d.stmt_name[0] == '\0' && poisoned_extq.portal != 0;
			return stmt_kind(d.stmt_name) != 0;
		} else if constexpr (std::is_same_v<T, std::unique_ptr<PgSQL_Close_Message>>) {
			const PgSQL_Close_Data& d = msg->data();
			if (d.stmt_type == 'S') {
				// Closed for the rest of the frame: a later Parse may reuse the name, a later
				// Bind or Describe of it would fail.
				poisoned_extq.stmts.emplace_back(d.stmt_name, 0);
				return true;
			}
			if (d.stmt_name[0] != '\0') return false;
			poisoned_extq.portal = 0;
			return true;
		} else {
			const PgSQL_Execute_Data& d = msg->data();
			if (d.portal_name[0] != '\0' || poisoned_extq.portal == 0) return false;
			msg->poisoned_txn_end = poisoned_extq.portal;
			poisoned_extq.executes = true;
			return true;
		}
	}, extended_query_frame.back());
	if (accepted == false) {
		// Nothing of a refused frame is run: drop what is queued, swallow the rest.
		poisoned_extq.refused = true;
		reset_extended_query_frame();
	}
}

/**
 * @brief Sets the previous status of the PgSQL session according to the current status, with an option to allow EXECUTE statements.
 *
 * This method updates the previous status of the PgSQL session based on its current status. It employs a switch statement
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
 * which double-opens the exclude block at line 6399 and breaks coverage
 * capture for the whole file with a "overlapping exclude directives"
 * error.)
 */
void PgSQL_Session::set_previous_status_mode3(bool allow_execute) {
	// Leaving PROCESSING_* to (re)acquire or reset the backend connection: any
	// backend statement id obtained so far belongs to a connection that is being
	// replaced (retry) or whose statements are being discarded (reset). Clear it so
	// that the id is regenerated/looked up on the connection actually used, instead
	// of sending 'proxysql_ps_<stale id>' to a different backend. See issue #6197.
	CurrentQuery.extended_query_info.stmt_backend_id = 0;
	switch (status) {
	case PROCESSING_QUERY:
	case PROCESSING_STMT_PREPARE:
	case PROCESSING_STMT_DESCRIBE:
	// PROCESSING_STMT_BIND (named-portal Bind, Task P1) is restored after CONNECTING_SERVER
	// exactly like DESCRIBE — always push it (there is no allow_execute suppression for Bind).
	case PROCESSING_STMT_BIND:
	// PROCESSING_STMT_CLOSE (named-portal Close, Task P2) likewise — a Close needing a
	// fresh backend connection restores after CONNECTING_SERVER exactly like DESCRIBE/BIND.
	case PROCESSING_STMT_CLOSE:
	case PROCESSING_EXTQ_BATCH:
		previous_status.push(status);
		break;
	case PROCESSING_STMT_EXECUTE:
		if (allow_execute == true) {
			previous_status.push(PROCESSING_STMT_EXECUTE);
			break;
		}
	// fall back
	default:
		// LCOV_EXCL_START
		assert(0); // Assert to indicate an unexpected status value
		break;
		// LCOV_EXCL_STOP
	}
}

bool PgSQL_Session::switch_normal_to_fast_forward_mode(PtrSize_t& pkt, std::string_view command, SESSION_FORWARD_TYPE session_type) {

	if (session_fast_forward || session_type == SESSION_FORWARD_TYPE_PERMANENT) return true;

	// Check if there are pending packets in client_myds->PSarrayIN
	// This is an error condition, we cannot switch to fast forward mode
	if (client_myds && client_myds->PSarrayIN && client_myds->PSarrayIN->len) {
		proxy_error("Cannot switch to fast forward mode: unexpected pending packets in client_myds->PSarrayIN (len=%u). Command: %.*s\n",
			client_myds->PSarrayIN->len, (int)command.size(), command.data());
		return false;
	}

	// A COPY relays raw bytes, so this stream needs the backend's TLS.
	// switch_fast_forward_to_normal_mode() gives it back. Borrow it before any
	// state is committed, so a refusal leaves the session in normal mode instead
	// of relaying plaintext on an encrypted socket.
	assert(mybe->server_myds->myconn != NULL);
	if (mybe->server_myds->adopt_backend_tls() == false) {
		proxy_error("Cannot switch to fast forward mode: the backend TLS transport could not be borrowed. Command: %.*s\n",
			(int)command.size(), command.data());
		return false;
	}

	// we use a switch to write the command in the info message
	std::string client_info;
	// we add the client details in the info message
	if (client_myds && client_myds->addr.addr) {
		client_info += " from client " + std::string(client_myds->addr.addr) + ":" + std::to_string(client_myds->addr.port);
	}
	proxy_info("Received command '%.*s'%s. Switching to Fast Forward mode (Session Type:0x%02X)\n",
		(int)command.size(), command.data(), client_info.c_str(), session_type);
	session_fast_forward = session_type;

	mybe->server_myds->reinit_queues(); // reinitialize the queues in the myds . By default, they are not active
	// We reinitialize the 'wait_until' since this session shouldn't wait for processing as
	// we are now transitioning to 'FAST_FORWARD'.
	mybe->server_myds->wait_until = 0;
	assert(mybe->server_myds->DSS != STATE_NOT_INITIALIZED);

	// In case of having a connection, we need to make user to reset the state machine
	// for current server 'PgSQL_Data_Stream'
	mybe->server_myds->DSS = STATE_READY;
	// myds needs to have encrypted value set correctly
		
	set_status(FAST_FORWARD); // we can set status to FAST_FORWARD

	mybe->server_myds->PSarrayOUT->add(pkt.ptr, pkt.size);

	// as we are in FAST_FORWARD mode, we directly send the packet to the backend.
	// need to reset mysql_real_query
	mybe->server_myds->pgsql_real_query.reset();
	CurrentQuery.end();

	return true;
}

#if PROXYSQL_PGSQL_TRANSACTION_POOLING
// From checkout to release the session holds a backend, as a normal request does: this is what
// max_transaction_time and max_transaction_idle_time are checked against.
void PgSQL_Session::begin_relay_transaction() {
	active_transactions = 1;
	transaction_started_at = thread->curtime;
}

void PgSQL_Session::end_relay_request() {
	reset_relay();
	active_transactions = 0;
	transaction_started_at = 0;
	mybe->server_myds->max_connect_time = 0;
	client_myds->DSS = STATE_SLEEP;
	status = WAITING_CLIENT_DATA;
	previous_hostgroup = current_hostgroup;
}

bool PgSQL_Session::release_relay_backend(PgSQL_Data_Stream *server) {
	auto *mc = server->myconn;
	if (!mc || !mc->reusable || !mc->healthy) return false;
	mc->multiplex_delayed = false;
	mc->async_state_machine = ASYNC_IDLE;
	server->wait_until = 0;
	server->DSS = STATE_NOT_INITIALIZED;
	if (server->killed_at) {
		// The cancel is on a connection of its own, so the backend can get it after the query it was for.
		server->destroy_MySQL_Connection_From_Pool(false);
		server->fd = 0;
		server->killed_at = 0;
	} else {
		server->return_MySQL_Connection_To_Pool();
	}
	return true;
}
#endif

void PgSQL_Session::switch_fast_forward_to_normal_mode() {
	if (session_fast_forward == SESSION_FORWARD_TYPE_NONE) return;

	// only handle temporary session ff
	if (session_fast_forward & SESSION_FORWARD_TYPE_TEMPORARY) {
#if PROXYSQL_PGSQL_TRANSACTION_POOLING
		const bool relay_exit = (session_fast_forward == SESSION_FORWARD_TYPE_TRANSACTION_RELAY);
		if (relay_exit == false)
#endif
		{
			// we use a switch to write the command in the info message
			std::string client_info;
			// we add the client details in the info message
			if (client_myds && client_myds->addr.addr) {
				client_info += " for client " + std::string(client_myds->addr.addr) + ":" + std::to_string(client_myds->addr.port);
			}
			proxy_info("Switching back to Normal mode (Session Type:0x%02X)%s\n",
				session_fast_forward, client_info.c_str());
		}
		session_fast_forward = SESSION_FORWARD_TYPE_NONE;
		PgSQL_Data_Stream* myds = mybe->server_myds;
		PgSQL_Connection* myconn = myds->myconn;
#if PROXYSQL_PGSQL_TRANSACTION_POOLING
		if (relay_exit) {
			relay_exiting = true;
#if PROXYSQL_PGSQL_RELAY_FAST_EXIT
			// No SQL request state was created. Retire the scheduler turn
			// and let detach_connection give the borrowed TLS back once.
#ifdef PROXYSQL31
			if (waiter_node.session) thread->leave_waiter(this);
			hostgroup_pool_wait.finish(thread->curtime);
#endif
			end_relay_request();
			if (!release_relay_backend(myds)) {
				myds->release_backend_tls();
				finishQuery(myds, myconn, false);
			}
			relay_exiting = false;
			return;
#endif
		}
#endif
		// Give TLS back before normal processing uses the connection again.
		myds->release_backend_tls();
		RequestEnd(myds, false);
		finishQuery(myds, myconn, false);
#if PROXYSQL_PGSQL_TRANSACTION_POOLING
		if (relay_exit) relay_exiting = false;
#endif
	} else {
		// cannot switch Permanent Fast Forward to Normal
		assert(0);
	}
}

void PgSQL_Session::handle_post_sync_error(PGSQL_ERROR_CODES errcode, const char* errmsg, bool fatal) {
	client_myds->setDSS_STATE_QUERY_SENT_NET();
	client_myds->myprot.generate_error_packet(true, true, errmsg, errcode, fatal, true, NULL,
		txn_state_for_local_error());
	client_myds->DSS = STATE_SLEEP;
	status = WAITING_CLIENT_DATA;
}

void PgSQL_Session::handle_post_sync_locked_on_hostgroup_error(const char* query, int query_len) {
	client_myds->DSS = STATE_QUERY_SENT_NET;
	int l = query_len;
	char* end = (char*)"";
	if (l > 256) {
		l = 253;
		end = (char*)"...";
	}
	std::string nqn = string(query, l); // truncate string to 253 characters
	const char* err_msg = "Session trying to reach HG %d while locked on HG %d . Rejecting query: %s%s";
	char* buf = (char*)malloc(strlen(err_msg) + strlen(nqn.c_str()) + strlen(end) + 64);
	snprintf(buf, strlen(err_msg) + strlen(nqn.c_str()) + strlen(end) + 64, err_msg, current_hostgroup, locked_on_hostgroup, nqn.c_str(), end);
	client_myds->myprot.generate_error_packet(true, true, buf, PGSQL_ERROR_CODES::ERRCODE_RAISE_EXCEPTION,
		false, true, NULL, txn_state_for_local_error());
	free(buf);
	thread->status_variables.stvar[st_var_hostgroup_locked_queries]++;
	RequestEnd(NULL, true);
}

int PgSQL_Session::handle_post_sync_parse_message(PgSQL_Parse_Message* parse_msg) {
	PROXY_TRACE();
	thread->status_variables.stvar[st_var_frontend_stmt_prepare]++;
	thread->status_variables.stvar[st_var_queries]++;

	bool lock_hostgroup = false;
	const PgSQL_Parse_Data& parse_data = parse_msg->data();
	PgSQL_Extended_Query_Info& extended_query_info = CurrentQuery.extended_query_info;

	Parse_Param_Types parse_param_type;
	if (parse_data.num_param_types > 0) {
		parse_param_type.resize(parse_data.num_param_types);
		auto param_type_reader = parse_msg->get_param_types_reader(); // get the reader for the param types
		for (uint16_t i = 0; i < parse_data.num_param_types; ++i) {
			if (!param_type_reader.next(&parse_param_type[i])) {
				proxy_error("Failed to read result format at index %u\n", i);
				return 2;
			}
		}
	}

	// Look the text up before begin(): when the client already holds it under this name, or any
	// client has prepared it, begin() copies the cached digest instead of parsing the text again.
	PgSQL_STMT_Local* local_stmts = client_myds->myconn->local_stmts;
	std::string client_stmt_name(parse_data.stmt_name);
	auto local_stmt_info_itr = local_stmts->stmt_name_to_global_info.find(client_stmt_name);
	uint64_t hash = local_stmts->compute_hash(
		client_myds->myconn->userinfo->username,
		client_myds->myconn->userinfo->dbname,
		parse_data.query_string,
		strlen(parse_data.query_string) + 1,
		parse_param_type,
		client_myds->myconn->var_hash[PGSQL_SEARCH_PATH], static_cast<uint8_t>(pooling_mode)
	);
	const bool local_hit = local_stmt_info_itr != local_stmts->stmt_name_to_global_info.end() &&
		local_stmt_info_itr->second && local_stmt_info_itr->second->hash == hash;
	std::shared_ptr<const PgSQL_STMT_Global_info> stmt_info;
	if (local_hit == false) {
		stmt_info = GloPgStmt->find_prepared_statement_by_hash(hash);
	}

	CurrentQuery.begin((unsigned char*)parse_data.query_string, strlen(parse_data.query_string) + 1, false,
		local_hit ? local_stmt_info_itr->second.get() : stmt_info.get());
	// parse_msg memory will be freed in pgsql_real_query.end(), if message is sent to backend server
	// CurrentQuery.stmt_client_name may briefly become a dangling pointer until CurrentQuery.end() is invoked

	extended_query_info.stmt_client_name = parse_data.stmt_name;
	extended_query_info.parse_param_types = std::move(parse_param_type);

	timespec begint;
	timespec endt;
	if (thread->variables.stats_time_query_processor) {
		clock_gettime(CLOCK_THREAD_CPUTIME_ID, &begint);
	}
	qpo = GloPgQPro->process_query(this, (unsigned char*)parse_data.query_string, strlen(parse_data.query_string) + 1, &CurrentQuery);
	if (thread->variables.stats_time_query_processor) {
		clock_gettime(CLOCK_THREAD_CPUTIME_ID, &endt);
		thread->status_variables.stvar[st_var_query_processor_time] = thread->status_variables.stvar[st_var_query_processor_time] +
			(endt.tv_sec * 1000000000 + endt.tv_nsec) -
			(begint.tv_sec * 1000000000 + begint.tv_nsec);
	}
	assert(qpo);	// GloPgQPro->process_mysql_query() should always return a qpo
	// A rewrite replaces the text, so the hash and the cache lookup above no longer apply.
	const bool rewritten = qpo->new_query != nullptr;

	// Same check and the same reason as the simple-query path: after the query processor,
	// so the digest is what gets inspected rather than the bytes the client sent.
	// Recomputed per statement; see the simple-query path. PostgreSQL rejects a Parse holding
	// more than one statement, but the digest still goes through the same scan: it skips the
	// comments kept by query_digests_keep_comment, including one cut short of its terminator.
	CurrentQuery.scan_found = session_query_scan(this, CurrentQuery.get_digest_text(), parse_data.query_string);
	listen_pending = (CurrentQuery.scan_found & PGSQL_SCAN_LISTEN) != 0;
	if (listen_pending && listen_can_be_supported() == false) {
		listen_pending = false;
		proxy_warning("LISTEN command is not supported\n");
		handle_post_sync_error(PGSQL_ERROR_CODES::ERRCODE_FEATURE_NOT_SUPPORTED, "LISTEN is not supported", false);
		return 2;
	}

	auto parse_pkt = parse_msg->detach(); // detach the packet from the parse message

	if (extended_query_exec_qp) {
		// setting 'prepared' to prevent fetching results from the cache if the digest matches
		const PgSQL_Local_Reply reply = handler___status_WAITING_CLIENT_DATA___STATE_SLEEP___PGSQL_QUERY_qpo(&parse_pkt, &lock_hostgroup, PGSQL_EXTENDED_QUERY_TYPE_PARSE);
		if (reply != PgSQL_Local_Reply::NONE) {
			// parse_pkt memory is already freed in the handler
			return reply == PgSQL_Local_Reply::SENT_ERROR ? 2 : 0;
		}
		extended_query_exec_qp = false; // reset the flag, we have processed the query and destination_hostgroup is set
	} else {

		if (qpo->new_query) {
			handler_WCD_SS_MCQ_qpo_QueryRewrite(&parse_pkt);
		}

		if (parse_pkt.size > (unsigned int)pgsql_thread___max_allowed_packet) {
			handler_WCD_SS_MCQ_qpo_LargePacket(&parse_pkt);
			return 2; // an error: discard the rest of the frame
		}

		if (qpo->error_msg) {
			handler_WCD_SS_MCQ_qpo_error_msg(&parse_pkt);
			return 2; // an error: discard the rest of the frame
		}

		assert(previous_hostgroup != -1); // previous_hostgroup should be set before 
		current_hostgroup = previous_hostgroup; // reset current hostgroup to previous hostgroup
		proxy_debug(PROXY_DEBUG_MYSQL_COM, 5, "Session=%p client_myds=%p. Using previous hostgroup '%d'\n",
			this, client_myds, previous_hostgroup);
	}

	if (pgsql_thread___set_query_lock_on_hostgroup == 1) {
		if (locked_on_hostgroup < 0) {
			if (lock_hostgroup) {
				// we are locking on hostgroup now
				locked_on_hostgroup = current_hostgroup;
			}
		}
		if (locked_on_hostgroup >= 0) {
			if (current_hostgroup != locked_on_hostgroup) {
				handle_post_sync_locked_on_hostgroup_error((const char*)CurrentQuery.QueryPointer, CurrentQuery.QueryLength);
				l_free(parse_pkt.size, parse_pkt.ptr);
				return 2;
			}
		}
	}

	// If a client provides a statement name that already exists in the local map
	// (local_stmt_info_itr, found above), validate whether it can be reused.
	// Only the *unnamed* statement ("") may be redefined.

	// ----------------------------------------------------------------------
	// 1) Reject redefinition of a named prepared statement
	//    (only the empty statement name is allowed to be overwritten).
	// ----------------------------------------------------------------------
	// While a unit is buffered, a name Parsed or closed earlier in the unit counts as it will be
	// once those replies settle.
	const bool name_taken = extq_buffering ? extq_find_stmt(client_stmt_name.c_str()) != nullptr :
		local_stmt_info_itr != local_stmts->stmt_name_to_global_info.end();
	if (name_taken) {
		if (!client_stmt_name.empty()) {
			const std::string& errmsg = "prepared statement \"" + client_stmt_name + "\" already exist";
			handle_post_sync_error(PGSQL_ERROR_CODES::ERRCODE_DUPLICATE_PSTATEMENT,
				errmsg.c_str(), false);
			l_free(parse_pkt.size, parse_pkt.ptr);
			return 2;
		}
	}

	// ----------------------------------------------------------------------
	// 2) Hash of the current query: computed above, again only if a rule rewrote the text
	// ----------------------------------------------------------------------
	if (rewritten) {
		hash = local_stmts->compute_hash(
			client_myds->myconn->userinfo->username,
			client_myds->myconn->userinfo->dbname,
			(const char*)CurrentQuery.QueryPointer,
			CurrentQuery.QueryLength,
			CurrentQuery.extended_query_info.parse_param_types,
			client_myds->myconn->var_hash[PGSQL_SEARCH_PATH], static_cast<uint8_t>(pooling_mode)
		);
	}

	// ----------------------------------------------------------------------
	// 3) Local-cache fast path:
	//    If the client already prepared this same SQL under the same name,
	//    and the hash matches, reuse the existing global statement.
	//    (A buffered unit takes step 4, which records the name for later.)
	//    Neither this nor step 4 answers in a transaction that failed on the backend: the Parse
	//    goes there and is refused, as PostgreSQL refuses it, instead of getting a ParseComplete.
	// ----------------------------------------------------------------------
	const bool txn_failed = txn_failed_on_backend();
	if (txn_failed == false && extq_buffering == false && local_stmt_info_itr != local_stmts->stmt_name_to_global_info.end()) {
		auto& local_stmt_info = local_stmt_info_itr->second;

		// Exact match found; treat as a parse success and continue normally.
		if (local_stmt_info && local_stmt_info->hash == hash) {
			extended_query_info.stmt_global_id = local_stmt_info->statement_id;
			client_myds->setDSS_STATE_QUERY_SENT_NET();
			char txn_state = NumActiveTransactions() > 0 ? 'T' : 'I';
			bool send_ready_packet = local_reply_gets_ready();
			client_myds->myprot.generate_parse_completion_packet(true, send_ready_packet, txn_state);
			RequestEnd(NULL, false);
			l_free(parse_pkt.size, parse_pkt.ptr);
			return 0;
		}
	}

	// ----------------------------------------------------------------------
	// 4) Global-cache lookup:
	//    If another session already prepared an identical statement (same hash),
	//    link the local name to that shared global entry. 
	//    Looked up above already, unless the text was rewritten or the local
	//    entry matched (a buffered unit gets here even then).
	// ----------------------------------------------------------------------
	if (rewritten || local_hit) {
		stmt_info = GloPgStmt->find_prepared_statement_by_hash(hash);
	}
	if (stmt_info && txn_failed == false) {
		std::shared_ptr<const PgSQL_STMT_Global_info>* local_stmt_info_ptr = nullptr;
		if (local_stmt_info_itr != local_stmts->stmt_name_to_global_info.end()) {
			local_stmt_info_ptr = &local_stmt_info_itr->second;  // reference to shared_ptr inside map
		}
		if (extq_buffering) {
			// The name is the client's once this reply settles: an earlier message may still fail.
			extq_names[client_stmt_name] = stmt_info;
			extq_pending = { 'I', client_stmt_name, stmt_info };
		} else {
			local_stmts->client_insert(stmt_info, client_stmt_name, local_stmt_info_ptr);
		}
		extended_query_info.stmt_global_id = stmt_info->statement_id;
		client_myds->setDSS_STATE_QUERY_SENT_NET();
		char txn_state = NumActiveTransactions() > 0 ? 'T' : 'I';
		bool send_ready_packet = local_reply_gets_ready();
		client_myds->myprot.generate_parse_completion_packet(true, send_ready_packet, txn_state);
		RequestEnd(NULL, false);
		l_free(parse_pkt.size, parse_pkt.ptr);
		return 0;
	}

	// ----------------------------------------------------------------------
	// 5) The local name is being reused but does not match the SQL/hash.
	//    Clean up the old entry before creating a new global statement later.
	//    (A buffered unit replaces it when the new statement's reply settles.)
	// ----------------------------------------------------------------------
	if (extq_buffering == false && local_stmt_info_itr != local_stmts->stmt_name_to_global_info.end()) {
		auto& local_stmt_info = local_stmt_info_itr->second;

		// Decrement global reference and remove stale local pointer
		if (local_stmt_info) {
			GloPgStmt->ref_count_client(local_stmt_info.get(), -1);
			local_stmt_info.reset();
		}
		local_stmts->stmt_name_to_global_info.erase(local_stmt_info_itr);
	}

	if (extq_last_message_gets_sync(false)) {
		extended_query_info.flags |= PGSQL_EXTENDED_QUERY_FLAG_SYNC;
	}

	// Fallback: forward to backend
	mybe = find_or_create_backend(current_hostgroup);

	// set query retries
	mybe->server_myds->query_retries_on_failure = pgsql_thread___query_retries_on_failure;
	// if a number of retries is set in mysql_query_rules, that takes priority
	if (qpo) {
		if (qpo->retries >= 0) {
			mybe->server_myds->query_retries_on_failure = qpo->retries;
		}
	}

	status = PROCESSING_STMT_PREPARE;
	mybe->server_myds->connect_retries_on_failure = pgsql_thread___connect_retries_on_failure;
	pause_until = 0;
	mybe->server_myds->wait_until = 0;
	mybe->server_myds->killed_at = 0;
	mybe->server_myds->kill_type = 0;
	mybe->server_myds->cancel_query = false;
	mybe->server_myds->pgsql_real_query.init(&parse_pkt); // Transfer packet ownership
	mybe->server_myds->statuses.questions++;

	client_myds->setDSS_STATE_QUERY_SENT_NET();
	return 1;
}

int PgSQL_Session::handle_post_sync_describe_message(PgSQL_Describe_Message* describe_msg) {
	PROXY_TRACE();
	//thread->status_variables.stvar[st_var_frontend_stmt_describe]++; // FIXME
	thread->status_variables.stvar[st_var_queries]++;

	const PgSQL_Describe_Data& describe_data = describe_msg->data();
	const char* stmt_client_name = NULL;
	const char* portal_name = NULL;
	bool lock_hostgroup = false;
	uint8_t stmt_type = describe_data.stmt_type;
	// Set for a NAMED-portal Describe ('P') so the lookup below sources the resolved
	// statement from the registry entry (which owns a shared_ptr that outlives a
	// deallocation of the statement) instead of local_stmts. Task P2.
	const PgSQL_STMT_Global_info* named_portal_stmt_info = nullptr;

	// An unnamed portal already executed, suspended or finished, is described on the backend, like a named one.
	PgSQL_Portal_Ref held_unnamed;
	const bool held_unnamed_portal = stmt_type == 'P' && describe_data.stmt_name[0] == '\0' &&
		!bind_waiting_for_execute && pgsql_thread___use_native_backend_protocol &&
		extq_find_portal("", held_unnamed);
	switch (stmt_type) {
	case 'P': // Portal
		if (describe_data.stmt_name[0] != '\0' || held_unnamed_portal) {
			// --- Named-portal Describe (Task P2, native-mode only) ---
			// Gate keys on the THREAD VARIABLE (the mode this session's backend conns use),
			// not on any bound backend conn (none exists at message-intake time). libpq mode
			// keeps rejecting named portals byte-identically (invariant 1).
			if (!pgsql_thread___use_native_backend_protocol) {
				handle_post_sync_error(PGSQL_ERROR_CODES::ERRCODE_FEATURE_NOT_SUPPORTED,
					"only unnamed portals are supported", false);
				return 2;
			}
			// Registry lookup: a missing portal returns the same UNDEFINED_CURSOR bytes as
			// the unnamed path, now with the real name.
			PgSQL_Portal_Ref portal;
			if (!extq_find_portal(describe_data.stmt_name, portal)) {
				const std::string& errmsg = "portal \"" + std::string(describe_data.stmt_name) + "\" does not exist";
				handle_post_sync_error(PGSQL_ERROR_CODES::ERRCODE_UNDEFINED_CURSOR, errmsg.c_str(), false);
				return 2;
			}
			// Describe->Execute fold: only when the NEXT frame message is an Execute of the
			// SAME portal (libpq emits Describe('P')+Execute back-to-back). Different portal
			// name → standalone Describe dispatch below. NO caching for portal describes.
			if (extended_query_frame.empty() == false) {
				if (auto* execute_msg = std::get_if<std::unique_ptr<PgSQL_Execute_Message>>(&extended_query_frame.front())) {
					if (*execute_msg &&
						strcmp((*execute_msg)->data().portal_name, describe_data.stmt_name) == 0) {
						(*execute_msg)->send_describe_portal_result = true;
						return 0;
					}
				}
			}
			portal_name = portal.name; // STABLE registry key (describe_msg is freed later)
			stmt_client_name = portal.bind->data().stmt_name;
			named_portal_stmt_info = portal.stmt.get();
			break;
		}

		// if we are describing a portal, Bind message must exists
		if (!bind_waiting_for_execute) {
			const std::string& errmsg = "portal \"" + std::string(describe_data.stmt_name) + "\" does not exist";
			handle_post_sync_error(PGSQL_ERROR_CODES::ERRCODE_UNDEFINED_CURSOR, errmsg.c_str(), false);
			return 2;
		}

		if (extended_query_frame.empty() == false) {
			// Peek at the next message in the extended query frame.
			// If the client explicitly sent a Describe followed by Execute,
			// we can skip re-executing Describe (to avoid redundancy, since libpq’s
			// PQsendQueryPrepared always emits Bind/Describe Portal/Execute in order) and
			// include its RowDescription once in the result set.
			// If the client did not send a Describe, we must NOT include a RowDescription.
			if (auto* execute_msg = std::get_if<std::unique_ptr<PgSQL_Execute_Message>>(&extended_query_frame.front())) {
				if (*execute_msg) {
					(*execute_msg)->send_describe_portal_result = true;
					return 0;
				}
			}
		}

		portal_name = describe_data.stmt_name; // currently only supporting unanmed portals
		stmt_client_name = bind_waiting_for_execute->data().stmt_name; // data() will always be a valid pointer
		assert(strcmp(portal_name, bind_waiting_for_execute->data().portal_name) == 0); // portal name should match the one in bind_waiting_for_execute
		break;
	case 'S': // Statement
		stmt_client_name = describe_data.stmt_name;
		break;
	default:
		assert(0); // Invalid statement type, should never happen
	}
	assert(stmt_client_name);

	// Look up an existing local statement info for client-provided statement name. A named
	// portal ('P') sources it from the registry entry (owns a shared_ptr) instead.
	const PgSQL_STMT_Global_info* stmt_info = named_portal_stmt_info ? named_portal_stmt_info :
		extq_buffering ? extq_find_stmt(stmt_client_name).get() :
		client_myds->myconn->local_stmts->find_stmt_info_from_stmt_name(stmt_client_name);
	if (!stmt_info) {
		const std::string& errmsg = stmt_client_name[0] != '\0' ? ("prepared statement \"" + std::string(stmt_client_name) + "\" does not exist") :
			"unnamed prepared statement does not exist";
		handle_post_sync_error(PGSQL_ERROR_CODES::ERRCODE_INVALID_SQL_STATEMENT_NAME, errmsg.c_str(), false);
		return 2;
	}

    // describe_msg memory will be freed in pgsql_real_query.end()
    // CurrentQuery.stmt_client_name may briefly become a dangling pointer until CurrentQuery.end() is invoked
	PgSQL_Extended_Query_Info& extended_query_info = CurrentQuery.extended_query_info;
	extended_query_info.stmt_client_name = stmt_client_name;
	extended_query_info.stmt_client_portal_name = portal_name;
	extended_query_info.stmt_global_id = stmt_info->statement_id;
	extended_query_info.stmt_info = stmt_info;
	extended_query_info.stmt_type = stmt_type;
	// The unnamed portal's Bind is still held here: it goes to the backend with its Execute. A
	// Describe of that portal without the Execute right after it needs the Bind sent first, or the
	// backend describes a portal that does not exist. The native one-at-a-time step sends it.
	extended_query_info.bind_msg = (stmt_type == 'P' && named_portal_stmt_info == nullptr) ?
		bind_waiting_for_execute.get() : nullptr;
	CurrentQuery.start_time = thread->curtime;

	timespec begint;
	timespec endt;
	if (thread->variables.stats_time_query_processor) {
		clock_gettime(CLOCK_THREAD_CPUTIME_ID, &begint);
	}
	qpo = GloPgQPro->process_query(this, nullptr, 0, &CurrentQuery);
	assert(qpo);	// GloPgQPro->process_mysql_query() should always return a qpo

	if (qpo->max_lag_ms >= 0) {
		thread->status_variables.stvar[st_var_queries_with_max_lag_ms]++;
	}
	if (thread->variables.stats_time_query_processor) {
		clock_gettime(CLOCK_THREAD_CPUTIME_ID, &endt);
		thread->status_variables.stvar[st_var_query_processor_time] = thread->status_variables.stvar[st_var_query_processor_time] +
			(endt.tv_sec * 1000000000 + endt.tv_nsec) -
			(begint.tv_sec * 1000000000 + begint.tv_nsec);
	}

	// setting 'prepared' to prevent fetching results from the cache if the digest matches
	if (extended_query_exec_qp) {
		auto describe_pkt = describe_msg->get_raw_pkt(); 
		const PgSQL_Local_Reply reply = handler___status_WAITING_CLIENT_DATA___STATE_SLEEP___PGSQL_QUERY_qpo(&describe_pkt,
			&lock_hostgroup, PGSQL_EXTENDED_QUERY_TYPE_DESCRIBE);
		if (reply != PgSQL_Local_Reply::NONE) {
			// describe_pkt memory is already freed in the handler
			// we can detach the describe_msg now
			describe_msg->detach();
			return reply == PgSQL_Local_Reply::SENT_ERROR ? 2 : 0;
		}
		extended_query_exec_qp = false;
	} else {
		assert(previous_hostgroup != -1); // previous_hostgroup should be set before 
		current_hostgroup = previous_hostgroup; // reset current hostgroup to previous hostgroup
		proxy_debug(PROXY_DEBUG_MYSQL_COM, 5, "Session=%p client_myds=%p. Using previous hostgroup '%d'\n",
			this, client_myds, previous_hostgroup);
	}
	if (pgsql_thread___set_query_lock_on_hostgroup == 1) {
		if (locked_on_hostgroup < 0) {
			if (lock_hostgroup) {
				// we are locking on hostgroup now
				locked_on_hostgroup = current_hostgroup;
			}
		}
		if (locked_on_hostgroup >= 0) {
			if (current_hostgroup != locked_on_hostgroup) {
				handle_post_sync_locked_on_hostgroup_error(CurrentQuery.extended_query_info.stmt_info->query, 
					CurrentQuery.extended_query_info.stmt_info->query_length);
				return 2;
			}
		}
	}
	
	if (extq_last_message_gets_sync(stmt_type == 'P')) {
		extended_query_info.flags |= PGSQL_EXTENDED_QUERY_FLAG_SYNC;
	}

	mybe = find_or_create_backend(current_hostgroup);

	// set query retries
	mybe->server_myds->query_retries_on_failure = pgsql_thread___query_retries_on_failure;
	// if a number of retries is set in mysql_query_rules, that takes priority
	if (qpo) {
		if (qpo->retries >= 0) {
			mybe->server_myds->query_retries_on_failure = qpo->retries;
		}
	}

	status = PROCESSING_STMT_DESCRIBE;
	mybe->server_myds->connect_retries_on_failure = pgsql_thread___connect_retries_on_failure;
	pause_until = 0;
	mybe->server_myds->wait_until = 0;
	mybe->server_myds->killed_at = 0;
	mybe->server_myds->kill_type = 0;
	mybe->server_myds->cancel_query = false;
	auto describe_pkt = describe_msg->detach(); // detach the packet from the describe message
	mybe->server_myds->pgsql_real_query.init(&describe_pkt); // Transfer packet ownership
	mybe->server_myds->statuses.questions++;
	client_myds->setDSS_STATE_QUERY_SENT_NET();
	return 1;
}

int PgSQL_Session::handle_post_sync_close_message(PgSQL_Close_Message* close_msg) {
	PROXY_TRACE();
	thread->status_variables.stvar[st_var_frontend_stmt_close]++;
	thread->status_variables.stvar[st_var_queries]++;
	const PgSQL_Close_Data& close_data = close_msg->data(); // this will always be a valid pointer
	uint8_t stmt_type = close_data.stmt_type;
	
	// An unnamed portal already executed is closed on the backend, like a named one, so PostgreSQL frees it now.
	PgSQL_Portal_Ref held_unnamed;
	const bool held_unnamed_portal = stmt_type == 'P' && close_data.stmt_name[0] == '\0' &&
		!bind_waiting_for_execute && pgsql_thread___use_native_backend_protocol &&
		extq_find_portal("", held_unnamed);
	switch (stmt_type) {
	case 'P': // Portal
		if (close_data.stmt_name[0] != '\0' || held_unnamed_portal) {
			// --- Named-portal Close (Task P2, native-mode only) ---
			// libpq mode keeps rejecting named portals byte-identically (invariant 1);
			// gate on the thread variable, not on a backend conn (none bound here).
			if (!pgsql_thread___use_native_backend_protocol) {
				handle_post_sync_error(PGSQL_ERROR_CODES::ERRCODE_FEATURE_NOT_SUPPORTED, "only unnamed portals are supported", false);
				return 2;
			}
			PgSQL_Portal_Ref portal;
			if (!extq_find_portal(close_data.stmt_name, portal)) {
				// Portal we never registered. PostgreSQL's Close is idempotent — it
				// returns a bare CloseComplete for a non-existent portal. We have no
				// registry record and thus no guaranteed backend holding it, so we
				// synthesize that byte-identical CloseComplete locally rather than
				// round-tripping to an arbitrary connection (the observable result is
				// the same). A registered portal (below) DOES round-trip so the backend
				// stays authoritative for its actual state.
				break;
			}
			// TEMPORARY (#6412): previous_hostgroup is "the hostgroup of the last request",
			// not the portal's owner. A simple-query cache hit under transaction_persistent=0
			// leaves it at -1 while the portal is still registered, and the backend there may
			// not be the connection that bound the portal. Rather than abort, drop the entry
			// and synthesize the CloseComplete locally, like the unregistered case above.
			// Protocol portals are never holdable, so the backend portal dies with the txn.
			// A portal opened earlier in this unit is not bound anywhere yet: its Bind set
			// previous_hostgroup, and the unit binds it on that backend.
			{
				const bool opened_in_unit = extq_buffering && extq_portals.count(portal.name) != 0;
				const auto held = opened_in_unit ? named_portals.end() : named_portals.find(portal.name);
				const PgSQL_Backend* owner = (previous_hostgroup != -1) ? find_backend(previous_hostgroup) : nullptr;
				if (held != named_portals.end() && (owner == nullptr || owner->server_myds == nullptr
					|| owner->server_myds->myconn == nullptr
					|| owner->server_myds->myconn != held->second.bound_conn)) {
					proxy_debug(PROXY_DEBUG_MYSQL_COM, 5, "Session=%p client_myds=%p. Close of portal '%s' with no attached owner (previous_hostgroup=%d), completing locally\n",
						this, client_myds, portal.name, previous_hostgroup);
					named_portals.erase(held);
					break;
				}
			}
			// Registered portal: dispatch a REAL backend Close('P', name) round-trip on
			// the connection that holds it (previous_hostgroup — the portal is pinned
			// there since the Bind), forward the backend's CloseComplete '3', and evict
			// the entry on rc0. Source the resolved statement from the registry entry so
			// process_query / logging / the epilogue have a valid stmt_info (the CLOSE_P
			// wire drive itself needs only the portal name).
			closing_portal_name = portal.name;
			const PgSQL_STMT_Global_info* stmt_info = portal.stmt.get();
			assert(stmt_info);
			PgSQL_Extended_Query_Info& extended_query_info = CurrentQuery.extended_query_info;
			extended_query_info.stmt_client_portal_name = closing_portal_name.c_str(); // stable session-owned
			extended_query_info.stmt_client_name = portal.bind->data().stmt_name;
			extended_query_info.stmt_global_id = stmt_info->statement_id;
			extended_query_info.stmt_info = stmt_info;
			extended_query_info.stmt_type = 'P';
			CurrentQuery.start_time = thread->curtime;

			timespec begint;
			timespec endt;
			if (thread->variables.stats_time_query_processor) {
				clock_gettime(CLOCK_THREAD_CPUTIME_ID, &begint);
			}
			qpo = GloPgQPro->process_query(this, nullptr, 0, &CurrentQuery);
			assert(qpo);
			if (qpo->max_lag_ms >= 0) {
				thread->status_variables.stvar[st_var_queries_with_max_lag_ms]++;
			}
			if (thread->variables.stats_time_query_processor) {
				clock_gettime(CLOCK_THREAD_CPUTIME_ID, &endt);
				thread->status_variables.stvar[st_var_query_processor_time] = thread->status_variables.stvar[st_var_query_processor_time] +
					(endt.tv_sec * 1000000000 + endt.tv_nsec) -
					(begint.tv_sec * 1000000000 + begint.tv_nsec);
			}
			// A Close targets the connection holding the portal: always route to the
			// pinned previous_hostgroup, never re-route via the query processor. Consume
			// the per-frame exec-qp flag either way.
			extended_query_exec_qp = false;
			current_hostgroup = previous_hostgroup; // != -1: checked above
			if (pgsql_thread___set_query_lock_on_hostgroup == 1 && locked_on_hostgroup >= 0) {
				if (current_hostgroup != locked_on_hostgroup) {
					handle_post_sync_locked_on_hostgroup_error(stmt_info->query, stmt_info->query_length);
					return 2;
				}
			}
			if (extq_last_message_gets_sync(true)) {
				extended_query_info.flags |= PGSQL_EXTENDED_QUERY_FLAG_SYNC;
			}
			mybe = find_or_create_backend(current_hostgroup);
			mybe->server_myds->query_retries_on_failure = pgsql_thread___query_retries_on_failure;
			if (qpo && qpo->retries >= 0) {
				mybe->server_myds->query_retries_on_failure = qpo->retries;
			}
			status = PROCESSING_STMT_CLOSE;
			mybe->server_myds->connect_retries_on_failure = pgsql_thread___connect_retries_on_failure;
			pause_until = 0;
			mybe->server_myds->wait_until = 0;
			mybe->server_myds->killed_at = 0;
			mybe->server_myds->kill_type = 0;
			mybe->server_myds->cancel_query = false;
			mybe->server_myds->statuses.questions++;
			// NOTE: no pgsql_real_query transfer — the CLOSE_P drive builds Close('P',
			// portal) from extended_query_info.stmt_client_portal_name; the close_msg (and
			// its packet) is freed by the frame's unique_ptr after this returns.
			client_myds->setDSS_STATE_QUERY_SENT_NET();
			return 1;
		}
		bind_waiting_for_execute.reset(nullptr); // release the ownership of the bind message
		break;
	case 'S': // Statement
		if (extq_buffering) {
			// Closed once this reply settles: an earlier message may still fail.
			extq_names[close_data.stmt_name] = nullptr;
			extq_pending = { 'C', close_data.stmt_name, nullptr };
		} else {
			client_myds->myconn->local_stmts->client_close(close_data.stmt_name);
		}
		break;
	default:
		assert(0); // this should never occur
	}

	client_myds->setDSS_STATE_QUERY_SENT_NET();
	unsigned int nTxn = NumActiveTransactions();
	char txn_state = (nTxn ? 'T' : 'I');
	bool send_ready_packet = local_reply_gets_ready();
	client_myds->myprot.generate_close_completion_packet(true, send_ready_packet, txn_state);
	client_myds->DSS = STATE_SLEEP;
	status = WAITING_CLIENT_DATA;
	return 0;
}

int PgSQL_Session::handle_post_sync_bind_message(PgSQL_Bind_Message* bind_msg) {
	PROXY_TRACE();
	//thread->status_variables.stvar[st_var_frontend_stmt_bind]++;
	thread->status_variables.stvar[st_var_queries]++;

	const PgSQL_Bind_Data& bind_data = bind_msg->data();
	bool lock_hostgroup = false;
	const char* portal_name = bind_data.portal_name;
	const char* stmt_client_name = bind_data.stmt_name;

	// A named portal takes the native immediate-dispatch path (registered in
	// named_portals, real BindComplete forwarded). The unnamed portal keeps the
	// deferred single-slot stash + synthesized BindComplete, byte-identical in both
	// modes (invariant 2). libpq mode rejects named portals byte-identically (invariant 1).
	const bool is_named_portal = (portal_name[0] != '\0');
	if (is_named_portal && !pgsql_thread___use_native_backend_protocol) {
		handle_post_sync_error(PGSQL_ERROR_CODES::ERRCODE_FEATURE_NOT_SUPPORTED, "only unnamed portals are supported", false);
		return 2;
	}

	// Look up an existing local statement info for client-provided statement name.
	// For a named portal we keep a shared_ptr so the global statement outlives the
	// extended-query frame (portals persist across frames within a txn); the
	// unknown-statement error bytes are identical to the unnamed path either way.
	std::shared_ptr<const PgSQL_STMT_Global_info> stmt_info_sp;
	const PgSQL_STMT_Global_info* stmt_info;
	if (is_named_portal) {
		stmt_info_sp = extq_find_stmt(stmt_client_name);
		stmt_info = stmt_info_sp.get();
	} else {
		stmt_info = extq_buffering ? extq_find_stmt(stmt_client_name).get() :
			client_myds->myconn->local_stmts->find_stmt_info_from_stmt_name(stmt_client_name);
	}
	if (!stmt_info) {
		const std::string& errmsg = stmt_client_name[0] != '\0' ? ("prepared statement \"" + std::string(stmt_client_name) + "\" does not exist") :
			"unnamed prepared statement does not exist";
		handle_post_sync_error(PGSQL_ERROR_CODES::ERRCODE_INVALID_SQL_STATEMENT_NAME, errmsg.c_str(), false);
		return 2;
	}

	PgSQL_Extended_Query_Info& extended_query_info = CurrentQuery.extended_query_info;
	extended_query_info.stmt_client_name = stmt_client_name;
	extended_query_info.stmt_client_portal_name = portal_name;
	extended_query_info.stmt_global_id = stmt_info->statement_id;
	extended_query_info.stmt_info = stmt_info;
	CurrentQuery.start_time = thread->curtime;

	if (extended_query_exec_qp) {
		timespec begint;
		timespec endt;
		if (thread->variables.stats_time_query_processor) {
			clock_gettime(CLOCK_THREAD_CPUTIME_ID, &begint);
		}
		qpo = GloPgQPro->process_query(this, nullptr, 0, &CurrentQuery);
		assert(qpo);	// GloPgQPro->process_mysql_query() should always return a qpo

		if (qpo->max_lag_ms >= 0) {
			thread->status_variables.stvar[st_var_queries_with_max_lag_ms]++;
		}
		if (thread->variables.stats_time_query_processor) {
			clock_gettime(CLOCK_THREAD_CPUTIME_ID, &endt);
			thread->status_variables.stvar[st_var_query_processor_time] = thread->status_variables.stvar[st_var_query_processor_time] +
				(endt.tv_sec * 1000000000 + endt.tv_nsec) -
				(begint.tv_sec * 1000000000 + begint.tv_nsec);
		}
	
		auto bind_pkt = bind_msg->get_raw_pkt();

		const PgSQL_Local_Reply reply = handler___status_WAITING_CLIENT_DATA___STATE_SLEEP___PGSQL_QUERY_qpo(&bind_pkt,
			&lock_hostgroup, PGSQL_EXTENDED_QUERY_TYPE_BIND);
		if (reply != PgSQL_Local_Reply::NONE) {
			// bind_msg now has dangling pointer to bind_pkt, which is already freed in the handler
			bind_msg->detach(); // detach the packet from the bind message
			return reply == PgSQL_Local_Reply::SENT_ERROR ? 2 : 0;
		}
		extended_query_exec_qp = false;
	} else {
		assert(previous_hostgroup != -1); // previous_hostgroup should be set before 
		current_hostgroup = previous_hostgroup; // reset current hostgroup to previous hostgroup
		proxy_debug(PROXY_DEBUG_MYSQL_COM, 5, "Session=%p client_myds=%p. Using previous hostgroup '%d'\n",
			this, client_myds, previous_hostgroup);
	}

	if (pgsql_thread___set_query_lock_on_hostgroup == 1) {
		if (locked_on_hostgroup < 0) {
			if (lock_hostgroup) {
				// we are locking on hostgroup now
				locked_on_hostgroup = current_hostgroup;
			}
		}
		if (locked_on_hostgroup >= 0) {
			if (current_hostgroup != locked_on_hostgroup) {
				handle_post_sync_locked_on_hostgroup_error(CurrentQuery.extended_query_info.stmt_info->query,
					CurrentQuery.extended_query_info.stmt_info->query_length);
				return 2;
			}
		}
	}

	// Bind can be the first routed message of this cycle. Describe/Execute
	// must inherit THIS route, not the previous request's route (which is -1
	// after a simple-query cache hit, and may differ after a rule reload).
	previous_hostgroup = current_hostgroup;

	if (is_named_portal) {
		// --- Named-portal Bind: dispatch to the backend immediately (Task P1) ---
		// Sync-terminate iff this Bind is the last message in its client frame, matching
		// the unnamed Execute/Describe drives.
		if (extq_last_message_gets_sync(true)) {
			extended_query_info.flags |= PGSQL_EXTENDED_QUERY_FLAG_SYNC;
		}
		// Stash the in-flight bind: released message (owns the raw bytes the native drive
		// re-reads for params) + resolved global stmt. Committed into named_portals only
		// on a successful BindComplete (rc0), so a backend-rejected Bind (e.g. 42P03
		// duplicate portal) leaves any existing registry entry intact.
		pending_named_bind.portal_name = portal_name;
		pending_named_bind.bind_msg.reset(bind_msg->release());
		pending_named_bind.stmt_info = stmt_info_sp;
		pending_named_bind.active = true;
		extended_query_info.stmt_client_portal_name = pending_named_bind.portal_name.c_str();
		extended_query_info.bind_msg = pending_named_bind.bind_msg.get();

		// Mirror the tail of handle_post_sync_execute_message (backend dispatch), minus
		// the pgsql_real_query transfer: BIND carries no query text and the native drive
		// reads the Bind bytes straight from extended_query_info.bind_msg (RunQuery's BIND
		// case passes nullptr/0 for the query, like DESCRIBE/EXECUTE).
		mybe = find_or_create_backend(current_hostgroup);
		mybe->server_myds->query_retries_on_failure = pgsql_thread___query_retries_on_failure;
		if (qpo && qpo->retries >= 0) {
			mybe->server_myds->query_retries_on_failure = qpo->retries;
		}
		status = PROCESSING_STMT_BIND;
		mybe->server_myds->connect_retries_on_failure = pgsql_thread___connect_retries_on_failure;
		pause_until = 0;
		mybe->server_myds->wait_until = 0;
		mybe->server_myds->killed_at = 0;
		mybe->server_myds->kill_type = 0;
		mybe->server_myds->cancel_query = false;
		mybe->server_myds->statuses.questions++;
		client_myds->setDSS_STATE_QUERY_SENT_NET();
		return 1;
	}

	// A new unnamed Bind replaces the unnamed portal: the old one no longer exists for the client.
	named_portals.erase("");
	if (extq_buffering) {
		// Also for the rest of the unit, and an Execute earlier in it must not record its portal on settle.
		extq_portals[""] = nullptr;
	}
	bind_waiting_for_execute.reset(bind_msg->release()); // release the ownership of the bind message
	client_myds->setDSS_STATE_QUERY_SENT_NET();
	unsigned int nTxn = NumActiveTransactions();
	char txn_state = (nTxn ? 'T' : 'I');
	bool send_ready_packet = local_reply_gets_ready();
	client_myds->myprot.generate_bind_completion_packet(true, send_ready_packet, txn_state);
	client_myds->DSS = STATE_SLEEP;
	status = WAITING_CLIENT_DATA;
	return 0;
}

#ifdef PROXYSQL31
bool PgSQL_Session::try_extended_query_cache(PgSQL_Execute_Message* execute_msg) {
	CurrentQuery.stmt_cache_valid = false;
	const auto* stmt = CurrentQuery.extended_query_info.stmt_info;
	if (!extended_cache_frame_eligible || !extended_query_frame.empty() ||
		!bind_waiting_for_execute ||
		!is_extended_query_ready_for_query() || execute_msg->data().max_rows != 0 ||
		!qpo || qpo->cache_ttl <= 0 || qpo->new_query || qpo->error_msg ||
		qpo->create_new_conn || qpo->multiplex == 0 || qpo->max_lag_ms >= 0 ||
		locked_on_hostgroup >= 0 || !untracked_option_parameters.empty() ||
		NumActiveTransactions() != 0 || transaction_persistent_hostgroup != -1 ||
		(pgsql_thread___init_connect && pgsql_thread___init_connect[0]) ||
		!stmt || stmt->PgQueryCmd != PGSQL_QUERY_SELECT || !stmt->digest_text ||
		strcasestr(stmt->digest_text, " INTO ") ||
		strcasestr(stmt->digest_text, " FOR UPDATE") || strcasestr(stmt->digest_text, " FOR SHARE") ||
		strcasestr(stmt->digest_text, " FOR NO KEY UPDATE") || strcasestr(stmt->digest_text, " FOR KEY SHARE"))
		return false;
	// An attached backend can carry transaction, temporary-table or other
	// session-local state, or an unfinished pipeline. Leave those sessions alone.
	for (unsigned int i = 0; i < mybes->len; ++i) {
		const auto* backend = (PgSQL_Backend*)mybes->index(i);
		if (backend->server_myds && backend->server_myds->myconn) return false;
	}
	const auto& bind = *bind_waiting_for_execute;
	const auto& packet = bind.get_raw_pkt();
	// The existing Bind parser has validated both NUL-terminated names.
	// Preserve all formats/counts/NULL markers/lengths/values byte-for-byte.
	const size_t skip = 5 + strlen(bind.data().portal_name) + 1 + strlen(bind.data().stmt_name) + 1;
	if (skip > packet.size) return false;
	SpookyHash hash;
	hash.Init(0, 0);
	auto field = [&](const void* data, size_t length) {
		hash.Update(&length, sizeof(length));
		if (length) hash.Update(data, length);
	};
	field(stmt->query, stmt->query_length);
	field(stmt->parse_param_types.data(), stmt->parse_param_types.size() * sizeof(uint32_t));
	field((const unsigned char*)packet.ptr + skip, packet.size - skip);
	const bool describe = execute_msg->send_describe_portal_result;
	field(&describe, sizeof(describe));
	// Include actual tracked values, not only their 32-bit comparison hashes.
	// Unset and explicitly set values remain distinct (conservative misses).
	const auto* conn = client_myds->myconn;
	for (unsigned int i = 0; i < PGSQL_NAME_LAST_HIGH_WM; ++i) {
		const char* value = conn->variables[i].value;
		field(value, value ? strlen(value) + 1 : 0);
		value = conn->startup_parameters[i];
		field(value, value ? strlen(value) + 1 : 0);
	}
	CurrentQuery.stmt_cache_key[0] = 0x5047455843510001ULL; // Extended cache domain/version, includes a NUL.
	CurrentQuery.stmt_cache_key[1] = current_hostgroup;
	hash.Final(&CurrentQuery.stmt_cache_key[2], &CurrentQuery.stmt_cache_key[3]);
	CurrentQuery.stmt_cache_valid = true;
	const auto entry = GloPgQC->get(conn->userinfo->hash,
		(const unsigned char*)CurrentQuery.stmt_cache_key, sizeof(CurrentQuery.stmt_cache_key),
		thread->curtime / 1000, qpo->cache_ttl);
	if (!entry) return false;
	client_myds->setDSS_STATE_QUERY_SENT_NET();
	PgSQL_Data_Stream::copy_buffer_to_resultset(client_myds->PSarrayOUT, entry->value, entry->length, 'I');
	CurrentQuery.rows_sent = entry->rows_sent;
	CurrentQuery.affected_rows = entry->affected_rows;
	CurrentQuery.have_affected_rows = entry->affected_rows != static_cast<uint64_t>(-1);
	status = PROCESSING_STMT_EXECUTE;
	RequestEnd(nullptr, false);
	bind_waiting_for_execute.reset(nullptr);
	extended_query_phase = EXTQ_PHASE_IDLE;
	return true;
}
#endif // PROXYSQL31

int PgSQL_Session::handle_post_sync_execute_message(PgSQL_Execute_Message* execute_msg) {
	PROXY_TRACE();
	//thread->status_variables.stvar[st_var_frontend_stmt_describe]++; // FIXME
	thread->status_variables.stvar[st_var_queries]++;

	bool lock_hostgroup = false;
	const PgSQL_Execute_Data& execute_data = execute_msg->data();

	// An unnamed portal already executed, suspended or finished, is still bound on the backend, recorded
	// under the empty name. An Execute with no new Bind runs it by name, exactly as for a named portal.
	PgSQL_Portal_Ref held_unnamed;
	const bool resume_unnamed = execute_data.portal_name[0] == '\0' && !bind_waiting_for_execute &&
		pgsql_thread___use_native_backend_protocol && extq_find_portal("", held_unnamed);
	const bool is_named_portal = (execute_data.portal_name[0] != '\0') || resume_unnamed;
	const char* portal_name = execute_data.portal_name;
	const PgSQL_STMT_Global_info* stmt_info = nullptr;
	PgSQL_Extended_Query_Info& extended_query_info = CurrentQuery.extended_query_info;

	if (is_named_portal) {
		// --- Named-portal Execute / resume (Task P2, native-mode only) ---
		// libpq mode keeps rejecting named portals byte-identically (invariant 1);
		// gate on the thread variable, not on a backend conn (none bound here).
		if (!pgsql_thread___use_native_backend_protocol) {
			handle_post_sync_error(PGSQL_ERROR_CODES::ERRCODE_FEATURE_NOT_SUPPORTED, "only unnamed portals are supported", false);
			return 2;
		}
		// Registry lookup: a missing portal returns the same ERRCODE_UNDEFINED_CURSOR
		// "portal \"X\" does not exist" bytes as the unnamed path, now with the real name.
		PgSQL_Portal_Ref portal;
		if (!extq_find_portal(portal_name, portal)) {
			const std::string& errmsg = "portal \"" + std::string(portal_name) + "\" does not exist";
			handle_post_sync_error(PGSQL_ERROR_CODES::ERRCODE_UNDEFINED_CURSOR, errmsg.c_str(), false);
			return 2;
		}
		stmt_info = portal.stmt.get();
		assert(stmt_info); // a registered portal always carries its resolved global stmt
		// The portal is ALREADY bound on the backend: the native drive skips Bind and
		// emits only Execute(portal, max_rows) (+ folded Describe('P') iff requested).
		// stmt_client_portal_name points at the STABLE map key (execute_msg is freed at
		// pgsql_real_query.end(); the key lives with the registry entry).
		extended_query_info.stmt_client_portal_name = portal.name;
		extended_query_info.stmt_client_name = portal.bind->data().stmt_name;
		extended_query_info.stmt_global_id = stmt_info->statement_id;
		extended_query_info.stmt_info = stmt_info;
		extended_query_info.bind_msg = portal.bind;
		// Resume after PortalSuspended is just another Execute here.
		extended_query_info.max_rows = execute_data.max_rows;
		extended_query_info.flags |= PGSQL_EXTENDED_QUERY_FLAG_PORTAL_ALREADY_BOUND;
		extended_query_info.flags |= execute_msg->send_describe_portal_result ?
			PGSQL_EXTENDED_QUERY_FLAG_DESCRIBE_PORTAL : PGSQL_EXTENDED_QUERY_FLAG_NONE;
	} else {
		if (!bind_waiting_for_execute) {
			const std::string& errmsg = "portal \"" + std::string(portal_name) + "\" does not exist";
			handle_post_sync_error(PGSQL_ERROR_CODES::ERRCODE_UNDEFINED_CURSOR, errmsg.c_str(), false);
			return 2;
		}
		assert(strcmp(portal_name, bind_waiting_for_execute->data().portal_name) == 0); // portal name should match the one in bind_waiting_for_execute

		// bind_waiting_for_execute will be released on CurrentQuery.end() call or session destory
		const char* stmt_client_name = bind_waiting_for_execute->data().stmt_name;

		// Look up an existing local statement info for client-provided statement name
		stmt_info = extq_buffering ? extq_find_stmt(stmt_client_name).get() :
			client_myds->myconn->local_stmts->find_stmt_info_from_stmt_name(stmt_client_name);
		if (!stmt_info) {
			const std::string& errmsg = stmt_client_name[0] != '\0' ? ("prepared statement \"" + std::string(stmt_client_name) + "\" does not exist") :
				"unnamed prepared statement does not exist";
			handle_post_sync_error(PGSQL_ERROR_CODES::ERRCODE_INVALID_SQL_STATEMENT_NAME, errmsg.c_str(), false);
			return 2;
		}

		extended_query_info.stmt_client_portal_name = portal_name;
		extended_query_info.stmt_client_name = stmt_client_name;
		extended_query_info.stmt_global_id = stmt_info->statement_id;
		extended_query_info.stmt_info = stmt_info;
		extended_query_info.bind_msg = bind_waiting_for_execute.get();
		// Sent as is on a native connection, which then suspends the portal like PostgreSQL. The libpq
		// drive cannot express a row limit and returns every row.
		extended_query_info.max_rows = execute_data.max_rows;
		extended_query_info.flags |= execute_msg->send_describe_portal_result ?
			PGSQL_EXTENDED_QUERY_FLAG_DESCRIBE_PORTAL : PGSQL_EXTENDED_QUERY_FLAG_NONE;
	}
	CurrentQuery.start_time = thread->curtime;

	if (execute_msg->poisoned_txn_end) {
		// The ROLLBACK/COMMIT that ended a poisoned transaction: end_poisoned_transaction()
		// already rolled it back when the frame was accepted, so it is answered here the
		// way handler_poisoned_simple_query() answers it, and never reaches a backend.
		CurrentQuery.QueryPointer = (unsigned char*)stmt_info->query;
		CurrentQuery.QueryLength = stmt_info->query_length;
		client_myds->setDSS_STATE_QUERY_SENT_NET();
		PG_pkt pgpkt{};
		pgpkt.set_multi_pkt_mode(true);
		if (execute_msg->send_describe_portal_result) {
			pgpkt.write_generic('n', ""); // NoData: a transaction end returns no rows
		}
		write_poisoned_txn_end(pgpkt, execute_msg->poisoned_txn_end, this);
		if (local_reply_gets_ready()) {
			pgpkt.write_ReadyForQuery('I');
		}
		pgpkt.set_multi_pkt_mode(false);
		auto buff = pgpkt.detach();
		client_myds->PSarrayOUT->add((void*)buff.first, buff.second);
		RequestEnd(NULL, false);
		return 0;
	}

	timespec begint;
	timespec endt;

	if (thread->variables.stats_time_query_processor) {
		clock_gettime(CLOCK_THREAD_CPUTIME_ID, &begint);
	}
	qpo = GloPgQPro->process_query(this, nullptr, 0, &CurrentQuery);
	assert(qpo);	// GloPgQPro->process_mysql_query() should always return a qpo

	if (qpo->max_lag_ms >= 0) {
		thread->status_variables.stvar[st_var_queries_with_max_lag_ms]++;
	}
	if (thread->variables.stats_time_query_processor) {
		clock_gettime(CLOCK_THREAD_CPUTIME_ID, &endt);
		thread->status_variables.stvar[st_var_query_processor_time] = thread->status_variables.stvar[st_var_query_processor_time] +
			(endt.tv_sec * 1000000000 + endt.tv_nsec) -
			(begint.tv_sec * 1000000000 + begint.tv_nsec);
	}

	// required for SET statement parsing
	CurrentQuery.QueryPointer = (unsigned char*)stmt_info->query;
	CurrentQuery.QueryLength = stmt_info->query_length;
	CurrentQuery.QueryParserArgs.digest = stmt_info->digest;
	CurrentQuery.QueryParserArgs.digest_text = stmt_info->digest_text ? strdup(stmt_info->digest_text) : nullptr;
	CurrentQuery.QueryParserArgs.first_comment = stmt_info->first_comment ? strdup(stmt_info->first_comment) : nullptr;
	//

	if (extended_query_exec_qp) {
		auto execute_pkt = execute_msg->get_raw_pkt(); // detach the packet from the describe message
		// setting 'prepared' to prevent fetching results from the cache if the digest matches
		const PgSQL_Local_Reply reply = handler___status_WAITING_CLIENT_DATA___STATE_SLEEP___PGSQL_QUERY_qpo(&execute_pkt, &lock_hostgroup,
			PGSQL_EXTENDED_QUERY_TYPE_EXECUTE);
		if (reply != PgSQL_Local_Reply::NONE) {
			// execute_pkt memory is already freed in the handler
			execute_msg->detach(); // detach the packet from the execute message
			return reply == PgSQL_Local_Reply::SENT_ERROR ? 2 : 0;
		}
		extended_query_exec_qp = false;
	} else {
		// In a transaction that failed on the backend nothing is answered here, as in the handler above.
		const bool txn_failed = txn_failed_on_backend();
		if (qpo->OK_msg && txn_failed == false) {
			auto execute_pkt = execute_msg->detach(); // detach the packet from the describe message
			handler_WCD_SS_MCQ_qpo_OK_msg(&execute_pkt);
			return 0;
		}

		// As in the handler above: a statement prepared before the rule that blocks it, native mode only.
		if (qpo->error_msg && pgsql_thread___use_native_backend_protocol) {
			auto execute_pkt = execute_msg->detach();
			handler_WCD_SS_MCQ_qpo_error_msg(&execute_pkt);
			return 2;
		}

		assert(previous_hostgroup != -1); // previous_hostgroup should be set before 
		if (txn_failed == false) {
			if (CurrentQuery.QueryParserArgs.digest_text) {
				const char* dig = CurrentQuery.QueryParserArgs.digest_text;
				const PgSQL_Local_Reply reply = handler___status_WAITING_CLIENT_DATA___STATE_SLEEP___handle_special_commands(dig, &lock_hostgroup);
				if (reply != PgSQL_Local_Reply::NONE) {
					// if we are here, it means we have handled the special command
					return reply == PgSQL_Local_Reply::SENT_ERROR ? 2 : 0;
				}

				PGSQL_QUERY_command pg_query_cmd = extended_query_info.stmt_info->PgQueryCmd;
				if (pg_query_cmd == PGSQL_QUERY_CANCEL_BACKEND ||
					pg_query_cmd == PGSQL_QUERY_TERMINATE_BACKEND) {
					CurrentQuery.PgQueryCmd = pg_query_cmd;
					auto execute_pkt = execute_msg->get_raw_pkt(); // detach the packet from the describe message
					const PgSQL_Local_Reply kill_reply = handle_command_query_kill(&execute_pkt);
					if (kill_reply != PgSQL_Local_Reply::NONE) {
						execute_msg->detach(); // detach the packet from the execute message
						return kill_reply == PgSQL_Local_Reply::SENT_ERROR ? 2 : 0;
					}
				}
			} else if (!mirror && locked_on_hostgroup == -1) {
				// Classify set_config() from the query text even without a digest.
				const PgSQL_Local_Reply sc = handle_set_config(nullptr, &lock_hostgroup);
				if (sc != PgSQL_Local_Reply::NONE) {
					return sc == PgSQL_Local_Reply::SENT_ERROR ? 2 : 0;
				}
			}
		}
		current_hostgroup = previous_hostgroup; // reset current hostgroup to previous hostgroup
		proxy_debug(PROXY_DEBUG_MYSQL_COM, 5, "Session=%p client_myds=%p. Using previous hostgroup '%d'\n",
			this, client_myds, previous_hostgroup);
	}

	if (pgsql_thread___set_query_lock_on_hostgroup == 1) {
		if (locked_on_hostgroup < 0) {
			if (lock_hostgroup) {
				// we are locking on hostgroup now
				locked_on_hostgroup = current_hostgroup;
			}
		}
		if (locked_on_hostgroup >= 0) {
			if (current_hostgroup != locked_on_hostgroup) {
				handle_post_sync_locked_on_hostgroup_error(CurrentQuery.extended_query_info.stmt_info->query,
					CurrentQuery.extended_query_info.stmt_info->query_length);
				return 2;
			}
		}
	}

	if (extq_last_message_gets_sync(true)) {
		extended_query_info.flags |= PGSQL_EXTENDED_QUERY_FLAG_SYNC;
	}

#ifdef PROXYSQL31
	if (!is_named_portal && try_extended_query_cache(execute_msg)) return 0;
#endif

	mybe = find_or_create_backend(current_hostgroup);

	// set query retries
	mybe->server_myds->query_retries_on_failure = pgsql_thread___query_retries_on_failure;
	// if a number of retries is set in mysql_query_rules, that takes priority
	if (qpo) {
		if (qpo->retries >= 0) {
			mybe->server_myds->query_retries_on_failure = qpo->retries;
		}
	}

	status = PROCESSING_STMT_EXECUTE;
	mybe->server_myds->connect_retries_on_failure = pgsql_thread___connect_retries_on_failure;
	pause_until = 0;
	mybe->server_myds->wait_until = 0;
	mybe->server_myds->killed_at = 0;
	mybe->server_myds->kill_type = 0;
	mybe->server_myds->cancel_query = false;
	auto execute_pkt = execute_msg->detach(); // detach the packet from the execute message
	mybe->server_myds->pgsql_real_query.init(&execute_pkt); // Transfer ownership of the packet
	mybe->server_myds->statuses.questions++;
	client_myds->setDSS_STATE_QUERY_SENT_NET();
	return 1;
}

void PgSQL_Session::reset_extended_query_frame(bool backend_saw_error) {
#ifdef PROXYSQL31
	extended_cache_frame_stage = 0;
	extended_cache_frame_eligible = false;
#endif
	// An error in a part the client ended with Flush: its Sync is still to come, and PostgreSQL ignores
	// everything until it. Its ReadyForQuery carries the state the error left, read here before the
	// connection can be released or dropped below. Between parts the error went out with its own
	// ReadyForQuery, and the group ends with it.
	if (extq_flush_segment) {
		PgSQL_Connection* c = (mybe && mybe->server_myds) ? mybe->server_myds->myconn : nullptr;
		if (backend_saw_error && c) {
			extq_enter_discard(c->native_mode ? c->last_ready_for_query_status() : c->get_transaction_status_char());
		} else {
			extq_enter_discard(txn_state_for_local_error());
		}
	} else {
		// The error came with the client's Sync: the group is over.
		extq_group_open = false;
		extq_group_holds_work = false;
	}
	// Throwing the frame away throws away the client's Sync with it, leaving the backend holding an
	// unfinished batch. Unless the backend is the one that failed it, it never saw an error and still
	// believes the batch succeeded -- and telling it the batch is over COMMITS work the client was
	// told had failed. Dropping the connection is what makes PostgreSQL roll that back.
	if (backend_saw_error == false && mybe && mybe->server_myds && mybe->server_myds->myconn &&
		mybe->server_myds->myconn->is_pipeline_active() == true) {
		proxy_warning("extq: frame refused locally with the backend mid-batch; "
			"discarding the backend connection so its work is rolled back\n");
		if (transaction_state_manager) transaction_state_manager->resolve_implicit(true);
		mybe->server_myds->destroy_MySQL_Connection_From_Pool(false);
	}
	proxy_debug(PROXY_DEBUG_MYSQL_COM, 5, "Session=%p client_myds=%p. Discarding all '%lu' messages in extended query frame\n",
		this, client_myds, extended_query_frame.size());
	// Reset the extended query frame and bind to execute
	while (!extended_query_frame.empty()) {
		extended_query_frame.pop();
	}
	bind_waiting_for_execute.reset(nullptr);
	extended_query_phase = EXTQ_PHASE_IDLE;
	extq_backend_used = false;
	// NOTE: named_portals are deliberately NOT cleared here — portals outlive an
	// extended-query frame within a transaction. They are dropped only at txn end
	// (native_txn_status=='I' after a completed cycle) and in reset()/destructor.
}

// Discard the named-portal registry. Called when a completed cycle's ReadyForQuery
// reported txn-state 'I' (backend destroyed all portals at txn end / autocommit Sync)
// and from reset(). The unique_ptr<PgSQL_Bind_Message> entries free their raw bytes.
void PgSQL_Session::clear_named_portals() {
	if (named_portals.empty()) return;
	proxy_debug(PROXY_DEBUG_MYSQL_COM, 5, "Session=%p client_myds=%p. Clearing %lu named portal(s)\n",
		this, client_myds, (unsigned long)named_portals.size());
	named_portals.clear();
}

// A named portal only exists on the one backend connection that bound it, so when that
// connection is severed -- returned to the pool, destroyed, or handed off to be reset --
// the registry has to stop describing it. Left behind, a later Execute finds the entry,
// skips the Bind and asks a different connection for a portal it never bound.
// The entries are parked rather than freed: each owns the raw Bind packet that
// CurrentQuery's stmt/portal name pointers point into, and the event logger reads those
// in RequestEnd(), which on several teardown paths runs after the connection is gone.
// detached_portals is emptied at the end of RequestEnd(), past that read.
void PgSQL_Session::backend_connection_detached(const PgSQL_Connection* conn) {
	if (named_portals.empty() || conn == NULL) return;
	unsigned long moved = 0;
	for (auto it = named_portals.begin(); it != named_portals.end(); ) {
		auto next = it;
		++next;
		if (it->second.bound_conn == conn) {
			// The whole node moves, key included. An in-flight Execute/Describe points
			// stmt_client_portal_name at the map KEY itself, so erasing here and copying
			// the name into the other map would free the bytes that pointer is aimed at.
			detached_portals.erase(it->first);
			detached_portals.insert(named_portals.extract(it));
			moved++;
		}
		it = next;
	}
	if (moved) {
		proxy_debug(PROXY_DEBUG_MYSQL_COM, 5, "Session=%p client_myds=%p. Backend %p detached, discarding %lu named portal(s)\n",
			this, client_myds, conn, moved);
	}
}

// Commit the in-flight named Bind into the registry after a successful BindComplete.
// Replaces any prior entry for the same portal name only now (on success), so a
// backend-rejected Bind leaves the existing entry intact.
void PgSQL_Session::commit_pending_named_bind() {
	if (!pending_named_bind.active) return;
	PgSQL_Portal_Entry entry;
	entry.bind_msg = std::move(pending_named_bind.bind_msg);
	entry.stmt_info = std::move(pending_named_bind.stmt_info);
	entry.bound_on_backend = true;
	entry.suspended = false;
	// Remember which connection now holds the portal, so its teardown can take the
	// entry down with it and leave any other connection's portals alone.
	entry.bound_conn = (mybe && mybe->server_myds) ? mybe->server_myds->myconn : nullptr;
	named_portals[pending_named_bind.portal_name] = std::move(entry);
	pending_named_bind.portal_name.clear();
	pending_named_bind.active = false;
}

// ===== Buffered extended-query units (native protocol) =====
// From the first message of a unit bound for the backend, the handlers' messages for the backend are
// kept as entries instead of being sent one at a time with a Flush. At the Sync the entries go out in
// one write, built for the connection that carries them, and PgSQL_Extq_Registry matches the replies.

// Every buffered message keeps its query info and packet until its reply settles. A larger unit goes
// out in batches of this many, each ending in a Flush, so a client sending one Sync after thousands
// of messages cannot make ProxySQL hold all of them at once.
static const size_t EXTQ_BATCH_MAX_ENTRIES = 1024;

// The statements the session handles itself, which need everything before them to have run. The
// one-message path handles them: SET, RESET, DISCARD, DEALLOCATE and pg_backend_pid() at Execute,
// LISTEN and COPY at Parse. Leading whitespace and comments are skipped, as a digest has none.
static bool extq_special_text(const char* text) {
	if (text == nullptr) {
		return false;
	}
	for (;;) {
		while (*text && isspace((unsigned char)*text)) text++;
		if (text[0] == '-' && text[1] == '-') {
			while (*text && *text != '\n') text++;
			continue;
		}
		if (text[0] == '/' && text[1] == '*') {
			const char* end = strstr(text + 2, "*/");
			if (end == nullptr) return false;
			text = end + 2;
			continue;
		}
		break;
	}
	// Uppercase only: the loop below skips a keyword unless its first letter equals the statement's, uppercased.
	static const char* const keywords[] = { "SET", "RESET", "DISCARD", "DEALLOCATE", "LISTEN", "UNLISTEN", "COPY" };
	const char first = (char)toupper((unsigned char)text[0]);
	for (const char* k : keywords) {
		if (k[0] == first && pgsql_stmt_first_keyword_is(text, k)) return true;
	}
	return first == 'S' && strncasecmp(text, "SELECT pg_backend_pid()", 23) == 0;
}

static bool extq_special_stmt(const PgSQL_STMT_Global_info& s) {
	// While tracked, set_config() is handled at Execute like SET: batched, its value would not be
	// recorded. Untracked, it is an ordinary statement and stays in the batch.
	return s.PgQueryCmd == PGSQL_QUERY_CANCEL_BACKEND || s.PgQueryCmd == PGSQL_QUERY_TERMINATE_BACKEND ||
		(set_config_tracking_on() && (s.scan_found & (PGSQL_SCAN_SET_CONFIG | PGSQL_SCAN_PG_SETTINGS | PGSQL_SCAN_DO))) ||
		extq_special_text(s.digest_text ? s.digest_text : s.query);
}

PgSQL_Session::PgSQL_Extq_Entry::~PgSQL_Extq_Entry() {
	if (pkt.ptr) {
		l_free(pkt.size, pkt.ptr);
	}
}

// Whether this unit may be buffered: the native protocol, a plain PgSQL session, and any backend
// connection the session holds is native and has nothing in flight.
bool PgSQL_Session::extq_can_buffer() {
	if (pgsql_thread___use_native_backend_protocol == false || session_type != PROXYSQL_SESSION_PGSQL ||
		mirror || tx_poisoned || session_fast_forward != SESSION_FORWARD_TYPE_NONE ||
		(locked_on_hostgroup < 0 && untracked_option_parameters.empty() == false)) {
		return false;
	}
#ifdef PROXYSQL31
	if (extended_cache_frame_eligible) {
		return false;   // the extended query cache may answer this unit
	}
#endif
	for (unsigned int i = 0; i < mybes->len; i++) {
		PgSQL_Backend* be = (PgSQL_Backend*)mybes->index(i);
		PgSQL_Connection* c = (be && be->server_myds) ? be->server_myds->myconn : nullptr;
		// A connection with unsynced work cannot take a batch, except the one holding this session's
		// own group after a Flush, once every reply has been read.
		if (c && (c->native_mode == false || (c->is_pipeline_active() &&
			!(extq_group_holds_work && c->async_state_machine == ASYNC_IDLE)))) {
			return false;
		}
	}
	return true;
}

// A message the batch cannot carry: a statement the session handles itself, run by a Parse or by an
// Execute of the unnamed portal or of a named one.
bool PgSQL_Session::extq_must_stop(const PktType& msg) {
	return std::visit([&](auto&& m) -> bool {
		using T = std::decay_t<decltype(m)>;
		if constexpr (std::is_same_v<T, std::unique_ptr<PgSQL_Parse_Message>>) {
			return extq_special_text(m->data().query_string);
		} else if constexpr (std::is_same_v<T, std::unique_ptr<PgSQL_Execute_Message>>) {
			if (m->data().portal_name[0] != '\0') {
				PgSQL_Portal_Ref portal;
				return extq_find_portal(m->data().portal_name, portal) && extq_special_stmt(*portal.stmt);
			}
			if (!bind_waiting_for_execute) return false;
			const auto s = extq_find_stmt(bind_waiting_for_execute->data().stmt_name);
			return s && extq_special_stmt(*s);
		} else {   // Bind, Describe, Close
			return false;
		}
	}, msg);
}

// The statement a client name refers to. While a unit is buffered, a name Parsed or closed earlier
// in the unit counts as it will be once those replies settle.
std::shared_ptr<const PgSQL_STMT_Global_info> PgSQL_Session::extq_find_stmt(const char* name) {
	if (extq_buffering) {
		const auto it = extq_names.find(name);
		if (it != extq_names.end()) {
			return it->second;
		}
	}
	return client_myds->myconn->local_stmts->find_shared_stmt_info_from_stmt_name(name);
}

// The portal a client name refers to. While a unit is buffered, a portal bound or closed earlier in
// the unit counts as it will be once those replies settle. False when there is none.
bool PgSQL_Session::extq_find_portal(const char* name, PgSQL_Portal_Ref& ref) {
	if (extq_buffering) {
		const auto it = extq_portals.find(name);
		if (it != extq_portals.end()) {
			if (it->second == nullptr) {
				return false;
			}
			ref.name = it->first.c_str();
			ref.bind = it->second->bind.get();
			ref.stmt = it->second->stmt;
			return true;
		}
	}
	const auto it = named_portals.find(name);
	if (it == named_portals.end()) {
		return false;
	}
	ref.name = it->first.c_str();
	ref.bind = it->second.bind_msg.get();
	ref.stmt = it->second.stmt_info;
	return true;
}

// The message the handler has just readied for the backend (status PROCESSING_STMT_PREPARE, _BIND,
// _DESCRIBE, _EXECUTE or _CLOSE, as it left it) joins the batch instead of being sent. Its query info
// and rule result wait in the entry until its replies settle.
void PgSQL_Session::extq_buffer_message() {
	extq_entries.emplace_back();
	PgSQL_Extq_Entry& e = extq_entries.back();
	PgSQL_Extended_Query_Info& eqi = CurrentQuery.extended_query_info;
	PgSQL_MyDS_real_query& rq = mybe->server_myds->pgsql_real_query;
	e.pkt = rq.pkt;
	rq.reset();
	e.log_status = status;
	e.qpo_log = qpo->log;
	e.qpo_multiplex = qpo->multiplex;
	e.qpo_timeout = qpo->timeout;
	e.qpo_retries = qpo->retries;
	switch (status) {
	case PROCESSING_STMT_PREPARE: {
		e.type = 'P';
		e.commit = 'I';
		e.name = eqi.stmt_client_name;
		const char* user = client_myds->myconn->userinfo->username;
		const char* db = client_myds->myconn->userinfo->dbname;
		const uint64_t hash = PgSQL_STMT_Local::compute_hash(user, db, (const char*)CurrentQuery.QueryPointer,
			CurrentQuery.QueryLength, eqi.parse_param_types, client_myds->myconn->var_hash[PGSQL_SEARCH_PATH], static_cast<uint8_t>(pooling_mode));
		std::shared_ptr<const PgSQL_STMT_Global_info>& s = extq_new_stmts[hash];
		if (!s) {
			// No backend has prepared this text. It enters the global cache when its ParseComplete
			// arrives; until then the batch holds it, with statement_id 0.
			auto n = std::make_shared<PgSQL_STMT_Global_info>(0, user, db, (const char*)CurrentQuery.QueryPointer,
				CurrentQuery.QueryLength, Parse_Param_Types(eqi.parse_param_types), CurrentQuery.QueryParserArgs.first_comment, hash);
			if (CurrentQuery.QueryParserArgs.digest_text) {
				n->digest_text = strdup(CurrentQuery.QueryParserArgs.digest_text);
				n->digest = CurrentQuery.QueryParserArgs.digest;
			}
			n->PgQueryCmd = CurrentQuery.PgQueryCmd;
			n->scan_found = CurrentQuery.scan_found;
			n->calculate_mem_usage();
			s = n;
		}
		e.stmt = s;
		extq_names[e.name] = s;
		break;
	}
	case PROCESSING_STMT_DESCRIBE:
		e.type = 'D';
		e.target = eqi.stmt_type;
		if (e.target == 'S') {
			e.stmt = extq_find_stmt(eqi.stmt_client_name);
		} else if ((eqi.stmt_client_portal_name && eqi.stmt_client_portal_name[0] != '\0') || !bind_waiting_for_execute) {
			// A named portal, opened earlier in the unit or before it: described by name.
			PgSQL_Portal_Ref portal;
			extq_find_portal(eqi.stmt_client_portal_name, portal);
			e.portal = eqi.stmt_client_portal_name;
			e.portal_bound = e.portal.empty();
			e.name = eqi.stmt_client_name;
			e.stmt = portal.stmt;
		} else {
			// A Describe of the unnamed portal with no Execute right after it. The portal is bound
			// only when its Execute is sent, so the Bind goes out ahead of the Describe.
			e.name = bind_waiting_for_execute->data().stmt_name;
			e.stmt = extq_find_stmt(e.name.c_str());
			const PtrSize_t& raw = bind_waiting_for_execute->get_raw_pkt();
			e.bind_bytes.assign((const char*)raw.ptr, raw.size);
		}
		break;
	case PROCESSING_STMT_EXECUTE:
		e.type = 'E';
		e.describe_portal = (eqi.flags & PGSQL_EXTENDED_QUERY_FLAG_DESCRIBE_PORTAL) != 0;
		if (eqi.flags & PGSQL_EXTENDED_QUERY_FLAG_PORTAL_ALREADY_BOUND) {
			// A named portal: run by name, with its row limit and no Bind.
			PgSQL_Portal_Ref portal;
			extq_find_portal(eqi.stmt_client_portal_name, portal);
			e.portal = eqi.stmt_client_portal_name;
			e.portal_bound = e.portal.empty();
			e.name = eqi.stmt_client_name;
			e.stmt = portal.stmt;
			e.max_rows = eqi.max_rows;
		} else {
			// The Execute carries the client's Bind, as on the one-message path.
			e.bind = std::move(bind_waiting_for_execute);
			e.stmt = extq_find_stmt(e.bind->data().stmt_name);
			e.max_rows = eqi.max_rows;
			// The portal stays bound after it, suspended or not: a later message in this unit uses it by name.
			extq_portals[""] = &e;
		}
		break;
	case PROCESSING_STMT_BIND:
		// A named Bind. The portal counts as open for the rest of the unit; named_portals gets it
		// when its BindComplete settles, so a Bind the backend refuses leaves no trace.
		e.type = 'B';
		e.portal = pending_named_bind.portal_name;
		e.bind = std::move(pending_named_bind.bind_msg);
		e.stmt = std::move(pending_named_bind.stmt_info);
		e.name = e.bind->data().stmt_name;
		pending_named_bind.portal_name.clear();
		pending_named_bind.active = false;
		extq_portals[e.portal] = &e;
		break;
	case PROCESSING_STMT_CLOSE: {
		// A named Close. The portal counts as closed for the rest of the unit; named_portals drops it
		// when its CloseComplete settles.
		PgSQL_Portal_Ref portal;
		extq_find_portal(closing_portal_name.c_str(), portal);
		e.type = 'C';
		e.portal = std::move(closing_portal_name);
		e.portal_bound = e.portal.empty();
		closing_portal_name.clear();
		e.name = eqi.stmt_client_name;
		e.stmt = portal.stmt;
		extq_portals[e.portal] = nullptr;
		break;
	}
	default:
		assert(0);
	}
	e.info.sess = this;
	e.info.swap(CurrentQuery);
	if (e.portal.empty() == false || e.portal_bound) {
		// The query info pointed at names inside the portal's Bind, which a Close later in the unit
		// can free before this entry is logged: point it at the entry's own copies.
		e.info.extended_query_info.stmt_client_portal_name = e.portal.c_str();
		e.info.extended_query_info.stmt_client_name = e.name.c_str();
		e.info.extended_query_info.bind_msg = nullptr;
	} else if (e.type == 'D' && e.target == 'P') {
		// The name pointed into the unnamed Bind, which a later Bind in the unit frees.
		e.info.extended_query_info.stmt_client_name = e.name.c_str();
	}
	if (e.type != 'P' && e.stmt) {
		// Only a Parse carries its own text. The others kept whatever text the message before them
		// left, often a Parse already freed, and logging the entry would read it: use the
		// statement's, which the entry keeps alive.
		e.info.QueryPointer = (unsigned char*)e.stmt->query;
		e.info.QueryLength = e.stmt->query_length;
	}
	GloPgQPro->delete_QP_out(qpo);
	previous_hostgroup = current_hostgroup;
}

// A message handled while the unit is buffered. A reply the handler gave goes into the batch, to
// follow the replies of the messages before it, and what it changes waits until it settles.
// Takes back what the handler just queued for the client. A handler ends its reply with a
// ReadyForQuery when the message is the last of the frame, and with every error; the unit's own
// comes once the batch is over, so these are dropped. 'error' is set when the reply is an error.
std::string PgSQL_Session::extq_take_replies(unsigned int out_before, bool& error) {
	std::string written;
	while (client_myds->PSarrayOUT->len > out_before) {
		PtrSize_t p;
		client_myds->PSarrayOUT->remove_index(out_before, &p);
		written.append((const char*)p.ptr, p.size);
		l_free(p.size, p.ptr);
	}
	std::string bytes;
	for (size_t off = 0; off + 5 <= written.size(); ) {
		const unsigned char* l = (const unsigned char*)written.data() + off + 1;
		const size_t len = 1 + (((uint32_t)l[0] << 24) | ((uint32_t)l[1] << 16) | ((uint32_t)l[2] << 8) | (uint32_t)l[3]);
		if (written[off] != 'Z') {
			bytes.append(written, off, len);
		}
		error = error || written[off] == 'E';
		off += len;
	}
	return bytes;
}

int PgSQL_Session::extq_after_message(int rc, unsigned int out_before, enum session_status st_before) {
	if (rc == -1) {
		return -1;
	}
	bool error = (rc == 2);
	std::string bytes = extq_take_replies(out_before, error);
	PgSQL_Extq_Commit pending = std::move(extq_pending);
	extq_pending = {};
	if (rc == 1) {
		extq_buffer_message();
		status = st_before;
	} else if (bytes.empty() == false || error) {
		extq_entries.emplace_back();
		PgSQL_Extq_Entry& e = extq_entries.back();
		e.local = std::move(bytes);
		e.error = error;
		e.commit = pending.commit;
		e.name = std::move(pending.name);
		e.stmt = std::move(pending.stmt);
	}
	if (error) {
		// ProxySQL's own error: PostgreSQL would skip the rest of the unit and fail its transaction,
		// explicit or implicit. The backend is made to fail at this same point, so the work before it
		// ends as it would there, including a BEGIN earlier in this unit that has not run yet.
		reset_extended_query_frame(true);
		return extq_finish(true);
	}
	if (extended_query_frame.empty()) {
		// The unit ends where the client ended it: with its Sync, or with its Flush, unless it only
		// parsed or described.
		return extq_finish(extq_flush_segment == false || extq_segment_releasable());
	}
	if (extq_entries.size() >= EXTQ_BATCH_MAX_ENTRIES) {
		// This much goes now, ending in a Flush so its replies come back; the rest of the unit is
		// buffered once they have. A Sync here would commit this part on its own.
		extq_resume = true;
		return extq_finish(false);
	}
	return 0;
}

// The native connection holding a transaction or this unit's unsynced work, whose status still says
// idle until its ReadyForQuery: where ProxySQL's own error is failed. nullptr when there is none.
PgSQL_Backend* PgSQL_Session::extq_error_holder() {
	for (unsigned int i = 0; i < mybes->len; i++) {
		PgSQL_Backend* be = (PgSQL_Backend*)mybes->index(i);
		PgSQL_Connection* c = (be && be->server_myds) ? be->server_myds->myconn : nullptr;
		if (c && c->native_mode && (c->is_pipeline_active() ||
			c->get_transaction_status_char() == 'T' || c->get_transaction_status_char() == 'E')) {
			return be;
		}
	}
	return nullptr;
}

// ProxySQL's own error in a unit that is not being buffered. The backend never saw it, so it goes as a
// one-entry batch that fails on extq_error_holder(). Returns 2, the error staying local, when there
// is no such connection.
int PgSQL_Session::extq_fail_on_backend(unsigned int out_before) {
	PgSQL_Backend* holder = extq_error_holder();
	if (holder == nullptr) {
		return 2;
	}
	bool error = true;
	std::string bytes = extq_take_replies(out_before, error);
	reset_extended_query_frame(true);
	extq_entries.emplace_back();
	PgSQL_Extq_Entry& e = extq_entries.back();
	e.local = std::move(bytes);
	e.error = true;
	current_hostgroup = holder->hostgroup_id;
	return extq_finish(true);
}

// The walk over the unit is done: at its Sync, or cut short by a message the batch cannot carry, by
// the batch's size or by ProxySQL's own error. The batch goes to the backend: status
// PROCESSING_EXTQ_BATCH, returns 1.
int PgSQL_Session::extq_finish(bool synced) {
	extq_buffering = false;
	extq_sync = synced;
	mybe = find_or_create_backend(current_hostgroup);
	// The first statement for the backend took the connection under its own rules; its retries
	// count for the batch.
	mybe->server_myds->query_retries_on_failure = pgsql_thread___query_retries_on_failure;
	for (const PgSQL_Extq_Entry& e : extq_entries) {
		if (e.type) {
			if (e.qpo_retries >= 0) {
				mybe->server_myds->query_retries_on_failure = e.qpo_retries;
			}
			break;
		}
	}
	mybe->server_myds->connect_retries_on_failure = pgsql_thread___connect_retries_on_failure;
	pause_until = 0;
	mybe->server_myds->wait_until = 0;
	mybe->server_myds->killed_at = 0;
	mybe->server_myds->kill_type = 0;
	mybe->server_myds->cancel_query = false;
	status = PROCESSING_EXTQ_BATCH;
	client_myds->setDSS_STATE_QUERY_SENT_NET();
	return 1;
}

// Builds the bytes and the expected replies for the connection about to carry the batch: which
// statements it holds decides which Parses ProxySQL adds. Runs again for a new connection when the
// batch is retried.
// Returns false when a message cannot be encoded for the backend; nothing is then sent.
bool PgSQL_Session::extq_render(PgSQL_Connection* myconn) {
	if (extq_swapped >= 0) {
		// A failed attempt lent this statement's query info to the error path; it is retried.
		CurrentQuery.swap(extq_entries[extq_swapped].info);
		extq_swapped = -1;
	}
	extq_out.clear();
	extq_registry.clear();
	extq_last_settle = thread->curtime;
	std::map<const PgSQL_STMT_Global_info*, uint32_t> prepared;   // by this batch, on this connection
	char name[32];
	auto parse = [&](PgSQL_Extq_Entry& e, uint32_t i, Extq_Reply reply) {
		e.parse_id = myconn->local_stmts->generate_new_backend_stmt_id();
		build_backend_stmt_name(name, e.parse_id);
		pg_build_parse(extq_out, name, e.stmt->query, e.stmt->parse_param_types.data(),
			(uint16_t)e.stmt->parse_param_types.size());
		extq_registry.push({ Extq_Kind::PARSE, reply, i, std::string() });
		prepared[e.stmt.get()] = e.parse_id;
	};
	// The connection's name for e's statement. ProxySQL prepares it first when the connection lacks
	// it; that Parse is ProxySQL's own, so its success is not passed on.
	auto backend_name = [&](PgSQL_Extq_Entry& e, uint32_t i) -> const char* {
		auto it = prepared.find(e.stmt.get());
		uint32_t id = (it != prepared.end()) ? it->second :
			e.stmt->statement_id ? myconn->local_stmts->find_backend_stmt_id_from_global_id(e.stmt->statement_id) : 0;
		if (id == 0) {
			parse(e, i, Extq_Reply::DROP);
			id = e.parse_id;
		}
		build_backend_stmt_name(name, id);
		return name;
	};
	for (uint32_t i = 0; i < extq_entries.size(); i++) {
		PgSQL_Extq_Entry& e = extq_entries[i];
		e.parse_id = 0;
		// A query rule's timeout bounds its statement alone. A Flush before it brings back the replies
		// before it as it starts, and one after it brings back its own as it ends, so
		// extq_arm_timeout() can give it its own deadline.
		const bool timed = (e.type == 'E' && e.qpo_timeout > 0);
		if (timed) {
			pg_build_flush(extq_out);
		}
		switch (e.type) {
		case 0:
			if (e.error) {
				// A statement that cannot parse fails the backend's transaction where ProxySQL's own
				// error is; the client gets ProxySQL's error in place of the backend's.
				pg_build_parse(extq_out, "", "PROXYSQL_FAILED_STATEMENT", nullptr, 0);
				extq_registry.push({ Extq_Kind::PARSE, Extq_Reply::SUBSTITUTE, i, e.local });
				break;
			}
			// The kind is not used for ProxySQL's own replies.
			extq_registry.push({ Extq_Kind::EXECUTE, Extq_Reply::LOCAL, i, e.local });
			break;
		case 'P':
			if (prepared.count(e.stmt.get())) {
				// The same text Parsed earlier in this batch under another name: the connection
				// already holds it, so this Parse is answered here once the earlier one succeeds.
				extq_registry.push({ Extq_Kind::PARSE, Extq_Reply::LOCAL, i, std::string("1\0\0\0\4", 5) });
			} else {
				parse(e, i, Extq_Reply::RELAY);
			}
			break;
		case 'D':
			if (e.target == 'S') {
				pg_build_describe(extq_out, 'S', backend_name(e, i));
				extq_registry.push({ Extq_Kind::DESCRIBE_S, Extq_Reply::RELAY, i, std::string() });
			} else if (e.portal.empty() == false || e.portal_bound) {
				pg_build_describe(extq_out, 'P', e.portal.c_str());
				extq_registry.push({ Extq_Kind::DESCRIBE_P, Extq_Reply::RELAY, i, std::string() });
			} else {
				if (!pg_build_bind_rename(extq_out, (const unsigned char*)e.bind_bytes.data(), e.bind_bytes.size(), backend_name(e, i))) {
					return false;
				}
				extq_registry.push({ Extq_Kind::BIND, Extq_Reply::DROP, i, std::string() });
				pg_build_describe(extq_out, 'P', "");
				extq_registry.push({ Extq_Kind::DESCRIBE_P, Extq_Reply::RELAY, i, std::string() });
			}
			break;
		case 'E': {
			if (e.portal.empty() == false || e.portal_bound) {
				// Bound already, earlier in the unit or before it: only the Execute goes.
				if (e.describe_portal) {
					pg_build_describe(extq_out, 'P', e.portal.c_str());
					extq_registry.push({ Extq_Kind::DESCRIBE_P, Extq_Reply::RELAY, i, std::string() });
				}
				pg_build_execute(extq_out, e.portal.c_str(), e.max_rows);
				extq_registry.push({ Extq_Kind::EXECUTE, Extq_Reply::RELAY, i, std::string() });
				break;
			}
			// Its BindComplete was given to the client when the Bind was handled.
			const PtrSize_t& raw = e.bind->get_raw_pkt();
			if (!pg_build_bind_rename(extq_out, (const unsigned char*)raw.ptr, raw.size, backend_name(e, i))) {
				return false;
			}
			extq_registry.push({ Extq_Kind::BIND, Extq_Reply::DROP, i, std::string() });
			if (e.describe_portal) {
				pg_build_describe(extq_out, 'P', "");
				extq_registry.push({ Extq_Kind::DESCRIBE_P, Extq_Reply::RELAY, i, std::string() });
			}
			pg_build_execute(extq_out, "", e.max_rows);
			extq_registry.push({ Extq_Kind::EXECUTE, Extq_Reply::RELAY, i, std::string() });
			break;
		}
		case 'B': {
			// The client's own Bind, with the connection's name for the statement; the client gets
			// the backend's BindComplete.
			const PtrSize_t& raw = e.bind->get_raw_pkt();
			if (!pg_build_bind_rename(extq_out, (const unsigned char*)raw.ptr, raw.size, backend_name(e, i))) {
				return false;
			}
			extq_registry.push({ Extq_Kind::BIND, Extq_Reply::RELAY, i, std::string() });
			break;
		}
		case 'C':
			pg_build_close(extq_out, 'P', e.portal.c_str());
			extq_registry.push({ Extq_Kind::CLOSE, Extq_Reply::RELAY, i, std::string() });
			break;
		}
		if (timed) {
			pg_build_flush(extq_out);
		}
	}
	if (extq_sync_drop_ready || extq_flush_segment) {
		// The Sync sent after an error in a part of its unit, or the one that ends or recovers a part
		// ended with Flush: its ReadyForQuery is not the client's.
		extq_registry.drop_ready();
	}
	if (extq_sync) {
		pg_build_sync(extq_out);
		extq_registry.push({ Extq_Kind::SYNC, Extq_Reply::RELAY, (uint32_t)extq_entries.size(), std::string() });
	} else {
		pg_build_flush(extq_out);
	}
	extq_eqi = {};
	extq_eqi.flags = PGSQL_EXTENDED_QUERY_FLAG_SYNC;
	extq_eqi.batch_out = &extq_out;
	extq_eqi.batch_registry = &extq_registry;
	return true;
}

// PostgreSQL sends a batch's replies at a Sync or a Flush, or when its send buffer fills, not as each
// statement ends. So one deadline covers the Executes whose replies have not come yet: the sum of
// their timeouts (query rule, hostgroup or global default), none when one of them has none. The sum
// stops at an Execute whose query rule sets a timeout: Flushes surround it, and when the replies before
// it arrive the deadline is armed again with its timeout alone.
void PgSQL_Session::extq_arm_timeout() {
	unsigned long long total = 0;
	bool unbounded = false;
	const int saved = qpo->timeout;
	qpo->timeout = -1;
	SetQueryTimeout();   // the default, for a batch with no Execute
	const unsigned long long fallback = mybe->server_myds->wait_until;
	for (const PgSQL_Extq_Entry& e : extq_entries) {
		if (e.type != 'E' || e.logged) {
			continue;
		}
		qpo->timeout = e.qpo_timeout;
		SetQueryTimeout();
		if (mybe->server_myds->wait_until == 0) {
			unbounded = true;
		} else {
			total += mybe->server_myds->wait_until - thread->curtime;
		}
		if (e.qpo_timeout > 0) {
			break;
		}
	}
	qpo->timeout = saved;
	mybe->server_myds->wait_until = unbounded ? 0 : total ? thread->curtime + total : fallback;
}

// Applies to the client's statement names what a settled reply changed.
void PgSQL_Session::extq_commit(PgSQL_Extq_Entry& e) {
	PgSQL_STMT_Local* local_stmts = client_myds->myconn->local_stmts;
	if (e.commit == 'I') {
		auto it = local_stmts->stmt_name_to_global_info.find(e.name);
		local_stmts->client_insert(e.stmt, e.name, it != local_stmts->stmt_name_to_global_info.end() ? &it->second : nullptr);
	} else if (e.commit == 'C') {
		local_stmts->client_close(e.name);
	}
	e.commit = 0;
}

// Logs a statement whose reply settled, and feeds the digest statistics and the transaction tracking,
// as RequestEnd() does for a statement sent on its own: its query info is CurrentQuery meanwhile.
void PgSQL_Session::extq_log(PgSQL_Extq_Entry& e, const Extq_Event& ev, PgSQL_Data_Stream* myds) {
	e.logged = true;
	PgSQL_Connection* myconn = myds->myconn;
	PgSQL_Query_Info& qi = e.info;
	qi.start_time = std::max(qi.start_time, extq_last_settle);
	qi.rows_sent = ev.rows;
	if (ev.affected_rows != UINT64_MAX) {
		qi.affected_rows = ev.affected_rows;
		qi.have_affected_rows = true;
	}
	CurrentQuery.swap(qi);
	const enum session_status saved_status = status;
	const int saved_log = qpo->log;
	const int saved_multiplex = qpo->multiplex;
	status = e.log_status;
	qpo->log = e.qpo_log;
	qpo->multiplex = e.qpo_multiplex;
	const bool failed = (ev.outcome == Extq_Outcome::ERROR);
	PgSQL_ErrorInfo later_error;
	if (failed) {
		handler_minus1_LogErrorDuringQuery(myconn);
	} else {
		if (e.type == 'E') {
			handle_transaction_state();
			if (e.stmt->digest_text) {
				myconn->ProcessQueryAndSetStatusFlags(e.stmt->digest_text,
					locked_on_hostgroup == -1 ? transaction_state_manager->get_savepoint_count() : -1);
			}
		}
		// The connection may hold the error of a later statement of the batch; this record must not.
		std::swap(later_error, myconn->error_info);
	}
	LogQuery(myds);
	if (failed == false) {
		std::swap(later_error, myconn->error_info);
	}
	CurrentQuery.end();
	status = saved_status;
	qpo->log = saved_log;
	qpo->multiplex = saved_multiplex;
	CurrentQuery.swap(qi);
	extq_last_settle = thread->curtime;
}

// Applies what each settled reply changed, in order: the statements the connection holds, the
// client's statement names, and the statement's log record. Returns whether an Execute settled.
bool PgSQL_Session::extq_settle(PgSQL_Data_Stream* myds) {
	PgSQL_Connection* myconn = myds->myconn;
	Extq_Event ev;
	bool executed = false;
	while (extq_registry.next_event(ev)) {
		PgSQL_Extq_Entry& e = extq_entries[ev.entry];
		if (ev.reply == Extq_Reply::LOCAL || ev.reply == Extq_Reply::SUBSTITUTE) {
			if (ev.outcome == Extq_Outcome::OK) {
				extq_commit(e);
			}
			continue;   // logged when ProxySQL gave the reply
		}
		if (ev.kind == Extq_Kind::PARSE && ev.outcome == Extq_Outcome::OK) {
			// The connection now holds the statement as proxysql_ps_<parse_id>. A text no backend had
			// enters the global cache now, and the batch uses the cached statement from here on.
			const PgSQL_STMT_Global_info* s = e.stmt.get();
			std::shared_ptr<const PgSQL_STMT_Global_info> reg = GloPgStmt->add_prepared_statement(s->hash,
				client_myds->myconn->userinfo->username, client_myds->myconn->userinfo->dbname, s->query, s->query_length,
				Parse_Param_Types(s->parse_param_types), s->first_comment, s->digest_text, s->digest, s->PgQueryCmd, s->scan_found);
			if (s->statement_id == 0) {
				for (PgSQL_Extq_Entry& x : extq_entries) {
					if (x.stmt.get() != s) continue;
					x.stmt = reg;
					x.info.extended_query_info.stmt_global_id = reg->statement_id;
					if (x.info.extended_query_info.stmt_info == s) {
						x.info.extended_query_info.stmt_info = reg.get();
					}
				}
			}
			myconn->local_stmts->backend_insert(reg, e.parse_id);
			thread->status_variables.stvar[st_var_backend_stmt_prepare]++;
		}
		if (ev.outcome == Extq_Outcome::SKIPPED || e.logged) {
			continue;
		}
		if (ev.outcome == Extq_Outcome::OK) {
			// Only a statement's last reply settles it: not ProxySQL's own Parse, not the Bind an
			// Execute carries, not a Describe that goes with an Execute or its Bind.
			const bool last = (e.type == 'P' && ev.kind == Extq_Kind::PARSE) ||
				(e.type == 'B' && ev.kind == Extq_Kind::BIND) ||
				(e.type == 'C' && ev.kind == Extq_Kind::CLOSE) ||
				(e.type == 'D' && (ev.kind == Extq_Kind::DESCRIBE_S || ev.kind == Extq_Kind::DESCRIBE_P)) ||
				(e.type == 'E' && ev.kind == Extq_Kind::EXECUTE);
			if (last == false) {
				continue;
			}
			extq_commit(e);
			if (e.type == 'B') {
				// The portal is open on this connection now.
				PgSQL_Portal_Entry& p = named_portals[e.portal];
				p.bind_msg = std::move(e.bind);
				p.stmt_info = e.stmt;
				p.bound_on_backend = true;
				p.suspended = false;
				p.bound_conn = myconn;
			} else if (e.type == 'C') {
				named_portals.erase(e.portal);
			} else if (e.type == 'E') {
				extq_backend_used = true;
				if (e.portal.empty() == false) {
					const auto it = named_portals.find(e.portal);
					if (it != named_portals.end()) {
						it->second.suspended = ev.suspended;
					}
				} else if (e.bind ? extq_portals[""] == &e : named_portals.count("") != 0) {
					// The unnamed portal, kept under the empty name, suspended or not: it stays open until
					// PostgreSQL destroys it, and a finished one still answers a Describe and an Execute.
					// The Execute that carried its Bind hands the Bind over, unless a later unnamed Bind or
					// Close in the unit already replaced or closed the portal.
					PgSQL_Portal_Entry& p = named_portals[""];
					if (e.bind) {
						p.bind_msg = std::move(e.bind);
						p.stmt_info = e.stmt;
						p.bound_on_backend = true;
						p.bound_conn = myconn;
					}
					p.suspended = ev.suspended;
				}
			}
		} else if (ev.kind != Extq_Kind::PARSE && e.stmt && backend_stmt_is_stale(myconn, client_myds->myconn, e.stmt.get())) {
			// Forget it, so the next batch prepares it again instead of failing the same way.
			proxy_warning("native extq: backend fd=%d refused a prepared statement (%s); it will be prepared again\n",
				myconn->fd, myconn->get_error_code_str());
			myconn->local_stmts->backend_erase(e.stmt->statement_id, myconn->is_stale_stmt_error());
		}
		extq_log(e, ev, myds);
		executed |= (e.type == 'E');
	}
	return executed;
}

// The batch is over: its ReadyForQuery came, or, cut short, its last reply did. Everything goes to
// the client, the settled replies are applied, and the connection is kept or released as after any
// statement. Returns 1 when the rest of the unit runs one message at a time, -1 when the session must
// end because it is being killed.
int PgSQL_Session::extq_unit_done(PgSQL_Data_Stream* myds) {
	PgSQL_Connection* myconn = myds->myconn;
	ready_queued_ptr = nullptr;
	if (myconn->query_result) {
		const bool result_ready = (myconn->query_result->get_result_packet_type() & PGSQL_QUERY_RESULT_READY) != 0;
		myconn->query_result->get_resultset(client_myds->PSarrayOUT);
		if (ready_may_get_settings(myconn)) note_ready_queued(result_ready);
	}
	extq_settle(myds);
	if (myconn->is_error_present() && killed == true &&
		myconn->get_error_code() == PGSQL_ERROR_CODES::ERRCODE_QUERY_CANCELED) {
		return -1;
	}
	const bool backend_error = myconn->is_error_present();
	if (extq_discard_until_sync && extq_sync) {
		// ProxySQL's own error, failed on the backend after the session started discarding: the
		// backend's dropped ReadyForQuery is the state the client's Sync reports.
		extq_discard_status = myconn->last_ready_for_query_status();
	}
	if (backend_error) {
		// The error reached the client in its place in the batch, and the backend has concluded it.
		PgHGM->p_update_pgsql_error_counter(p_pgsql_error_type::pgsql, myconn->parent->myhgc->hid,
			myconn->parent->address, myconn->parent->port, myconn->get_counter_error_code_str());
		myconn->reset_error();
	}
	if (active_transactions != 0 && myconn->IsKnownActiveTransaction() == false && myconn->is_pipeline_active() == false) {
		active_transactions = NumActiveTransactions();
		if (active_transactions == 0) {
			transaction_started_at = 0;
		}
	}
	qpo->log = 0;   // each statement was logged as its reply settled
	if (extq_sync == false && backend_error == false && extq_flush_segment && extended_query_frame.empty()) {
		// The client's Flush ended the unit: the connection keeps the group's work for its Sync.
		RequestEnd(myds, false);
		finishQuery(myds, myconn, true);
		extq_clear();
		extq_segment_done();
		return 0;
	}
	if (extq_sync == false && backend_error == false) {
		// Cut short: the rest of the unit goes on the same connection, which still holds the batch's
		// unsynced work. After a size cut it is buffered again; before a message the batch cannot
		// carry it runs one message at a time.
#ifdef DEBUG
		dbg_extended_query_backend_conn = myconn;   // the debug check that one connection serves the whole unit
#endif
		const bool resume = extq_resume;
		RequestEnd(myds, false);
		finishQuery(myds, myconn, true);
		extq_clear();
		extq_allowed = resume;
		return 1;
	}
	if (extq_sync == false || (backend_error && extq_flush_segment)) {
		// The error ended the unit: PostgreSQL skips the rest of it, until the client's Sync.
		reset_extended_query_frame(true);
	}
	// The unit is over: correct the transaction tracker from the backend's ReadyForQuery, as
	// the one-message-at-a-time path does. Without it COMMIT AND CHAIN leaves the tracker saying
	// no transaction, and a later DISCARD ALL is refused with the wrong error (#6417).
	sync_txn_tracker_with_backend(myconn, false, backend_error);
	report_settings_at_ready(myconn);
	// At 'I' the backend has destroyed every portal; otherwise an open one pins the connection.
	const bool clear_portals = myconn->last_ready_for_query_status() == 'I';
	const bool sticky = !clear_portals && named_portals.empty() == false;
	RequestEnd(myds, false);
	if (clear_portals) {
		clear_named_portals();
	}
	finishQuery(myds, myconn, sticky);
	extq_clear();
	if (extq_flush_segment && extq_discard_until_sync == false) {
		// A segment the client ended with Flush, ended with a Sync because it only parsed or described.
		extq_segment_done();
		return 0;
	}
	extq_group_end();
	return 0;
}

// The connection failed before the batch ended. The replies that arrived are applied first; the
// generic error path then reports the first statement whose reply had not settled.
void PgSQL_Session::extq_unit_failed(PgSQL_Data_Stream* myds) {
	extq_settle(myds);
	// A sent batch is not sent again once the backend replied to any of it. Until its Sync it runs as
	// one transaction that is rolled back when the connection dies, so one Execute is as safe to resend
	// as one statement; with more, an earlier one may have committed on its own (a COMMIT, or a command
	// such as CREATE DATABASE). A batch that was never sent is always safe to send.
	int executes = 0;
	for (const PgSQL_Extq_Entry& e : extq_entries) {
		executes += (e.type == 'E');
	}
	if (myds->myconn && myds->myconn->async_state_machine != ASYNC_IDLE &&
		(extq_registry.answered() || executes > 1)) {
		myds->query_retries_on_failure = 0;
	}
	for (uint32_t i = 0; i < extq_entries.size(); i++) {
		PgSQL_Extq_Entry& e = extq_entries[i];
		if (e.type && e.logged == false) {
			CurrentQuery.swap(e.info);
			extq_swapped = (int)i;
			qpo->log = e.qpo_log;
			return;
		}
	}
	qpo->log = 0;
}

bool PgSQL_Session::extq_held_backend_stale() const {
	const PgSQL_Backend* held = extq_held_backend();
	const PgSQL_Connection* s = held && held->server_myds ? held->server_myds->myconn : nullptr;
	for (int i = 0; s && i < PGSQL_NAME_LAST_HIGH_WM; i++) {
		const uint32_t h = client_myds->myconn->var_hash[i];
		if (i != PGSQL_NAME_LAST_LOW_WM && h && h != s->var_hash[i] && !s->var_absent[i]) {
			return true;
		}
	}
	return false;
}

bool PgSQL_Session::extq_held_unsynced() const {
	return extq_held_backend() != nullptr;
}

PgSQL_Backend* PgSQL_Session::extq_held_backend() const {
	for (unsigned int i = 0; mybes && i < mybes->len; i++) {
		PgSQL_Backend* be = (PgSQL_Backend*)mybes->index(i);
		if (be && be->server_myds && be->server_myds->myconn && be->server_myds->myconn->is_pipeline_active()) {
			return be;
		}
	}
	return nullptr;
}

// The Query ends the group, as it would on the backend: its reply goes out without its ReadyForQuery,
// then on success the held work is concluded with a Sync, whose ReadyForQuery is the client's; on an
// error the held connection is dropped, which rolls that work back, and the ReadyForQuery follows.
void PgSQL_Session::extq_end_group_after_local_query(unsigned int out_before) {
	bool error = false;
	const std::string bytes = extq_take_replies(out_before, error);
	if (bytes.empty() == false) {
		void* p = l_alloc(bytes.size());
		memcpy(p, bytes.data(), bytes.size());
		client_myds->PSarrayOUT->add(p, bytes.size());
	}
	PgSQL_Backend* held = extq_held_backend();
	if (error == false && held) {
		set_status(extq_sync_step(true));
		return;
	}
	const char txn_state = txn_state_for_local_error();
	extq_group_end();
	if (held) {
		mybe = held;
		reset_extended_query_frame();
	}
	client_myds->myprot.generate_ready_for_query_packet(true, txn_state);
}

bool PgSQL_Session::extq_last_message_gets_sync(bool has_effects) {
	return extended_query_frame.empty() && (extq_flush_segment == false || (has_effects == false && extq_segment_releasable()));
}

// Ends a segment that only parsed or described with a Sync, as PR #6526 did for such frames, so the
// connection is shared again. The Sync changes nothing on the backend: no row was read or written, no
// portal or transaction is left. Its ReadyForQuery is dropped; the client's Sync gets one later.
bool PgSQL_Session::extq_segment_releasable() {
	return extq_flush_segment && extq_segment_effects == false && extq_group_holds_work == false &&
		named_portals.empty() && NumActiveTransactions() == 0 && is_in_transaction() == false;
}

void PgSQL_Session::extq_segment_done() {
	extq_flush_segment = false;
	extq_group_open = true;
	extq_group_holds_work = extq_held_unsynced();
	extended_query_phase = EXTQ_PHASE_IDLE;
	status = WAITING_CLIENT_DATA;
	client_myds->DSS = STATE_SLEEP;
}

void PgSQL_Session::extq_group_end() {
	bind_waiting_for_execute.reset(nullptr);
	extended_query_phase = EXTQ_PHASE_IDLE;
	extq_backend_used = false;
	extq_flush_segment = false;
	extq_group_open = false;
	extq_group_holds_work = false;
#ifdef PROXYSQL31
	// A group a simple Query ends gets no Sync to reset this. Left past every eligible shape, the next
	// group would skip the extended query cache.
	extended_cache_frame_stage = 0;
#endif
}

// The SET that syncs the variable would end the group's transaction before the Query, committing work
// PostgreSQL rolls back if the Query fails. The Query is refused, and the connection dropped, which rolls
// that work back. A message of a frame is refused the same way (an unset, see
// handler_again___verify_backend_user_db()), and the rest of its frame with it.
void PgSQL_Session::extq_refuse_query_variable_sync(PgSQL_Data_Stream* myds) {
	const char txn_state = txn_state_for_local_error(true);
	// A part the client ended with Flush gets its ReadyForQuery at the client's Sync.
	const bool send_ready_packet = extq_flush_segment == false;
	// Dropping the connection rolls back the frame's implicit transaction too.
	if (transaction_state_manager) transaction_state_manager->resolve_implicit(true);
	myds->destroy_MySQL_Connection_From_Pool(false);
	// Left queued, the rest of the frame would run ahead of the client's next one.
	reset_extended_query_frame();
	// Nothing the refused frame did reaches the client.
	frame_reset_mask = 0;
	client_myds->myprot.generate_error_packet(true, send_ready_packet, "Tracked variables out of sync inside an extended-query group",
		PGSQL_ERROR_CODES::ERRCODE_FEATURE_NOT_SUPPORTED, false, true, NULL, txn_state);
	RequestEnd(myds, true);
}

void PgSQL_Session::extq_record_pending_set(int idx, const char* value, bool datestyle_default) {
	extq_pending_var = PgSQL_Pending_Var {};
	extq_pending_var.idx = idx;
	extq_pending_var.unset = (value == nullptr);
	if (value) {
		extq_pending_var.value = value;
	}
	if (datestyle_default) {
		extq_pending_var.datestyle_default = true;
		// As for a reset form: the backend may report its own start value, so its ParameterStatus is dropped and
		// the client copy reported at the frame's ReadyForQuery.
		frame_reset_mask |= 1ULL << PGSQL_DATESTYLE;
		settings_report_pending = true;
	}
}

void PgSQL_Session::extq_record_pending_reset(bool all, int idx) {
	extq_pending_var = PgSQL_Pending_Var {};
	extq_pending_var.idx = all ? 0 : idx;
	extq_pending_var.reset = true;
	extq_pending_var.all = all;
	// Set now: the backend's ParameterStatus can come with the reset's own reply.
	frame_reset_mask |= all ? ~0ULL : (1ULL << idx);
	// Native mode reports these settings itself at the frame's ReadyForQuery.
	settings_report_pending = true;
}

// Runs only when a tracked setting differs inside a frame: from the variable check, once per message.
bool PgSQL_Session::extq_may_follow_reset() {
	bool all = false;
	int idx = 0;
	const PgSQL_STMT_Global_info* stmt = CurrentQuery.extended_query_info.stmt_info;
	switch (status) {
	case PROCESSING_STMT_CLOSE:
		return true;
	case PROCESSING_STMT_PREPARE:
		return CurrentQuery.QueryPointer && pgsql_classify_reset_form((const char*)CurrentQuery.QueryPointer, all, idx);
	case PROCESSING_STMT_BIND:
	case PROCESSING_STMT_DESCRIBE:
	case PROCESSING_STMT_EXECUTE:
		return stmt && pgsql_classify_reset_form(stmt->query, all, idx);
	case PROCESSING_EXTQ_BATCH:
		for (const PgSQL_Extq_Entry& e : extq_entries) {
			if (e.type == 0 || e.type == 'C') continue;   // ProxySQL's own reply, or a Close
			if (!e.stmt || !pgsql_classify_reset_form(e.stmt->query, all, idx)) return false;
		}
		return true;
	default:
		return false;
	}
}

void PgSQL_Session::extq_apply_pending_var() {
	const int idx = extq_pending_var.idx;
	// The client copy changes here (SET, reset form, set_config()); libpq mode reports it at ReadyForQuery.
	settings_report_pending = true;
	// Outside a transaction the frame's implicit one holds the SET: a later error in the frame undoes it.
	if (transaction_state_manager) transaction_state_manager->begin_implicit();
	if (extq_pending_var.reset) {
		// What the backend did: each setting is back at its start value there, which for a non-critical
		// one (never a startup option) is the server's default. The client's is its login value.
		PgSQL_Connection* server = mybe->server_myds->myconn;
		for (int i = 0; i < PGSQL_NAME_LAST_HIGH_WM; i++) {
			if (i == PGSQL_NAME_LAST_LOW_WM || (extq_pending_var.all == false && i != idx)) continue;
			const auto [value, hash] = client_myds->myconn->get_startup_parameter_and_hash((enum pgsql_variable_name)i);
			if (hash == 0) {
				pgsql_variables.client_reset_value(this, i, false);
			} else {
				pgsql_variables.client_set_hash_and_value(this, i, value, hash);
			}
			if (i < PGSQL_NAME_LAST_LOW_WM) {
				const auto [start, start_hash] = server->get_startup_parameter_and_hash((enum pgsql_variable_name)i);
				pgsql_variables.server_set_hash_and_value(this, i, start, start_hash);
			} else {
				pgsql_variables.server_reset_value(this, i, false);
			}
			if (i == PGSQL_DATESTYLE) {
				current_datestyle = PgSQL_DateStyle_Util::parse_datestyle(value);
			}
		}
		client_myds->myconn->reorder_dynamic_variables_idx();
		server->reorder_dynamic_variables_idx();
	} else if (extq_pending_var.unset) {
		pgsql_variables.client_reset_value(this, idx, true);
		pgsql_variables.server_reset_value(this, idx, true);
	} else {
		const std::string& value = extq_pending_var.value;
		// A DateStyle with only a format or an order keeps the other part from the backend's DateStyle, which a reset
		// earlier in the same query may have left at the backend's start value: then the backend's result is not known.
		// (The value here is already whole, so a whole one is synced again too: one more SET, only in this case.)
		const bool datestyle_merged = idx == PGSQL_DATESTYLE &&
			pgsql_variables.client_get_hash(this, idx) != pgsql_variables.server_get_hash(this, idx);
		if (pgsql_variables.client_set_value(this, idx, value, true)) {
			// DEFAULT in a DateStyle list is the backend's start value there. Where that is not the client's login
			// value the backend's DateStyle is not known: the strict rule covers the rest of the frame (the copies
			// differ), and the next frame's sync sends the client's.
			if (datestyle_merged ||
				(extq_pending_var.datestyle_default && reset_differs(mybe->server_myds->myconn, false, PGSQL_DATESTYLE))) {
				pgsql_variables.server_reset_value(this, idx, true);
			} else {
				pgsql_variables.server_set_value(this, idx, value.c_str(), true);
			}
		}
		if (idx == PGSQL_DATESTYLE) {
			current_datestyle = PgSQL_DateStyle_Util::parse_datestyle(value);
		}
	}
	extq_drop_pending_var();
}

void PgSQL_Session::extq_drop_pending_var() {
	extq_pending_var.idx = -1;
}

// The first word of a statement the split returned (it starts at the word): equal to a keyword exactly when
// pgsql_stmt_first_keyword_is() matches it, so one pass over the word serves every keyword test below.
static std::string_view multi_stmt_first_word(const char* text) {
	size_t n = 0;
	while (isalnum((unsigned char)text[n]) || text[n] == '_' || text[n] == '$') n++;
	return std::string_view(text, n);
}

static bool multi_stmt_word_is(std::string_view w, const char* keyword) {
	return w.size() == strlen(keyword) && strncasecmp(w.data(), keyword, w.size()) == 0;
}

static bool multi_stmt_word_in(std::string_view w, std::initializer_list<const char*> keywords) {
	for (const char* k : keywords) {
		if (multi_stmt_word_is(w, k)) return true;
	}
	return false;
}

// The first keyword of a statement that may be transaction control. PREPARE is among them: the tracker
// reads PREPARE TRANSACTION as a COMMIT and ignores SQL PREPARE, and the single check refuses either
// after a reset like any other statement.
static bool multi_stmt_txn_keyword(std::string_view word) {
	return multi_stmt_word_in(word, { "BEGIN", "START", "COMMIT", "END", "ROLLBACK", "ABORT", "SAVEPOINT", "RELEASE", "PREPARE" });
}

// PostgreSQL converts a query to the server encoding before it reads it; the split reads the client's
// bytes. In a client-only encoding (SJIS, BIG5, GBK, UHC, GB18030, JOHAB, SHIFT_JIS_2004) a character can
// end in a backslash or a ';', so text there that is not all ASCII is not split.
// The encoding is looked up (a table search) only when client_encoding changes.
bool PgSQL_Session::is_ambiguous_client_text(const char* query, size_t len) {
	const uint32_t enc_hash = pgsql_variables.client_get_hash(this, PGSQL_CLIENT_ENCODING);
	if (enc_hash != multi_enc_hash) {
		const char* enc = pgsql_variables.client_get_value(this, PGSQL_CLIENT_ENCODING);
		multi_enc_client_only = enc && PgSQL_Connection::valid_server_encoding_id(PgSQL_Connection::char_to_encoding(enc)) == 0;
		multi_enc_hash = enc_hash;
	}
	return multi_enc_client_only && std::any_of(query, query + len, [](char c) { return (unsigned char)c >= 0x80; });
}

const char* PgSQL_Session::classify_multi_stmts() {
	PgSQL_Multi_Query& m = multi_query;
	const char* query = (const char*)CurrentQuery.QueryPointer;
	const size_t len = strnlen(query, CurrentQuery.QueryLength);
	m = {};
	if (is_ambiguous_client_text(query, len)) return "non-ASCII text in a client-only client_encoding";
	// PostgreSQL reads the whole query with the standard_conforming_strings the sync gives the backend: the
	// client's.
	const char* scs = pgsql_variables.client_get_value(this, PGSQL_STANDARD_CONFORMING_STRINGS);
	bool atomic_body = false;
	const std::vector<std::string_view> parts = pgsql_split_statements(query, len, scs && strcmp(scs, "off") == 0, &atomic_body);
	m.text.assign(query, len);
	// The split ends a BEGIN ATOMIC body by counting CASE and END words, which a body can also use as labels
	// (`SELECT 1 AS end`), so none of its statements is trusted or applied, and the count guard cannot catch
	// every misreading (one body that ends early and one that ends late keep the count). The query goes out as
	// written; apply_multi_stmts() decides from PostgreSQL's count (or the switch to fast forward locks).
	if (atomic_body) {
		m.atomic_body = true;
		m.stmts.resize(1);   // a placeholder (OTHER): active stays in step with stmts
		m.active = true;
		return nullptr;
	}
	// The copy with each statement NUL-terminated, for the single-statement classifiers.
	for (const std::string_view& part : parts) {
		const size_t end = (part.data() - query) + part.size();
		if (end < m.text.size()) m.text[end] = '\0';
	}
	bool copy = false;      // a COPY statement
	bool settings = false;  // a SET or reset form to apply
	// A DateStyle with only a format or an order keeps the other part from the DateStyle the statements before it
	// leave, so the check follows them; the session's own value is restored on return.
	struct Restore { PgSQL_DateStyle_t& to; const PgSQL_DateStyle_t v; ~Restore() { to = v; } } restore { current_datestyle, current_datestyle };
	bool after_txn = false;  // a transaction statement can undo a DateStyle set before it, in or before the query
	m.stmts.reserve(parts.size());
	for (const std::string_view& part : parts) {
		PgSQL_Multi_Stmt st;
		st.off = part.data() - query;
		const char* text = m.text.c_str() + st.off;
		// Each classifier matches only statements that start with one of its words: those words pick which to run.
		const std::string_view word = multi_stmt_first_word(text);
		const bool set = multi_stmt_word_is(word, "SET");
		const char* cause = "SET statement";
		if ((set || multi_stmt_word_is(word, "RESET")) && pgsql_classify_reset_form(text, st.all, st.idx)) {
			// Of a setting ProxySQL does not track: locks, as that RESET alone does.
			st.kind = (st.all || st.idx != PGSQL_NAME_LAST_HIGH_WM) ? PgSQL_Multi_Stmt::RESET : PgSQL_Multi_Stmt::LOCK;
			cause = "RESET statement";
		} else if ((set || multi_stmt_word_in(word, { "CLOSE", "UNLISTEN", "DEALLOCATE", "DISCARD", "SELECT" })) &&
			pgsql_is_pool_cleanup(text)) {
			st.kind = PgSQL_Multi_Stmt::CLEANUP;
		} else if (set) {
			st.kind = classify_multi_set(text, st.idx, st.value, st.datestyle_default, after_txn);
		} else if (multi_stmt_txn_keyword(word)) {
			st.kind = PgSQL_Multi_Stmt::TXN;
			after_txn = true;
		} else if (multi_stmt_word_is(word, "COPY")) {
			copy = true;
		}
		if (st.kind == PgSQL_Multi_Stmt::LOCK) {
			m = {};   // clears active too: in step with stmts
			return cause;
		}
		settings |= st.kind == PgSQL_Multi_Stmt::SET || st.kind == PgSQL_Multi_Stmt::RESET;
		if (st.kind == PgSQL_Multi_Stmt::SET && st.idx == PGSQL_DATESTYLE) {
			current_datestyle = PgSQL_DateStyle_Util::parse_datestyle(st.value);
		} else if (st.kind == PgSQL_Multi_Stmt::RESET && (st.all || st.idx == PGSQL_DATESTYLE)) {
			// What extq_apply_pending_var() gives the client copy: its login value.
			const auto [login, login_hash] = client_myds->myconn->get_startup_parameter_and_hash(PGSQL_DATESTYLE);
			if (login_hash) current_datestyle = PgSQL_DateStyle_Util::parse_datestyle(login);
		}
		m.stmts.push_back(std::move(st));
	}
	// COPY can switch the session to fast forward, where nothing is applied after the ReadyForQuery. With no SET
	// or reset form there is nothing to apply, and the query goes on as before D8 (`BEGIN; COPY t FROM STDIN;
	// COMMIT`). With one it locks, as `RESET ..; COPY ..` did.
	if (copy) {
		m = {};   // clears active too: in step with stmts
		return settings ? "COPY statement" : nullptr;
	}
	m.active = m.stmts.empty() == false;   // the only place that sets it: in step with stmts
	return nullptr;
}

// Read the way handler___status_WAITING_CLIENT_DATA___STATE_SLEEP___handle_SET_command() reads a SET alone.
PgSQL_Multi_Stmt::Kind PgSQL_Session::classify_multi_set(const char* text, int& idx, std::string& value,
	bool& datestyle_default, bool after_txn) {
	// SET [LOCAL|SESSION] TRANSACTION only changes the transaction already open.
	if (PgSQL_Variables::is_set_transaction_stmt(text)) return PgSQL_Multi_Stmt::OTHER;
	char* dig = pgsql_query_full_digest(text);
	const bool tracked = dig && match_regexes && match_regexes[1]->match(dig);
	free(dig);
	std::string nq(text);
	RE2::GlobalReplace(&nq, re_versioned_set_comment, "SET\\1");
	RE2::GlobalReplace(&nq, re_inline_comment, "");
	nq.erase(nq.find_last_not_of(" ;") + 1);
	if (tracked == false || RE2::PartialMatch(nq, re_set_time_zone_interval)) return PgSQL_Multi_Stmt::LOCK;
	std::map<std::string, std::vector<std::string>> set;
	if (pgsql_thread___set_parser_algorithm == 3 || pgsql_thread___query_processor_parser == 1) {
		set = parsersql_parse_set_pgsql(nq);
	} else {
		thread->thr_SetParser->set_query(nq);
		set = thread->thr_SetParser->parse1v2();
	}
	// A PostgreSQL SET names one setting.
	if (set.size() != 1 || set.begin()->second.empty()) return PgSQL_Multi_Stmt::LOCK;
	const std::string& var = set.begin()->first;
	const std::vector<std::string>& ignored = pgsql_variables.ignore_vars;
	// An ignored setting alone is answered by ProxySQL and never reaches a backend. Here it does, and would stay on
	// that connection in the pool for the next client: the lock keeps the connection out of the pool.
	if (std::find(ignored.begin(), ignored.end(), var) != ignored.end()) return PgSQL_Multi_Stmt::LOCK;
	idx = PGSQL_NAME_LAST_HIGH_WM;
	for (int i = 0; i < PGSQL_NAME_LAST_HIGH_WM && idx == PGSQL_NAME_LAST_HIGH_WM; i++) {
		if (i != PGSQL_NAME_LAST_LOW_WM && variable_name_exists(pgsql_tracked_variables[i], var.c_str())) idx = i;
	}
	if (idx == PGSQL_NAME_LAST_HIGH_WM) return PgSQL_Multi_Stmt::LOCK;
	const std::vector<std::string>& values = set.begin()->second;
	value = values.front();
	for (size_t i = 1; i < values.size(); i++) value += ", " + values[i];
	if (IS_PGTRACKED_VAR_OPTION_SET_NO_STRIP_VALUE(pgsql_tracked_variables[idx]) == 0) {
		PgSQL_Set_Stmt_Parser::unquote_if_quoted(value);
	}
	datestyle_default = idx == PGSQL_DATESTYLE && PgSQL_DateStyle_Util::holds_default(value);
	// A DateStyle with only a format or an order takes the other part from the DateStyle in effect. After a
	// transaction statement that may be one it undid, which the check cannot know: the backend decides (locks).
	// DEFAULT takes the missing part from the login value, which no transaction statement changes.
	if (idx == PGSQL_DATESTYLE && after_txn && datestyle_default == false) {
		const PgSQL_DateStyle_t ds = PgSQL_DateStyle_Util::parse_datestyle(value);
		if (ds.format == DATESTYLE_FORMAT_NONE || ds.order == DATESTYLE_ORDER_NONE) return PgSQL_Multi_Stmt::LOCK;
	}
	switch (check_tracked_value(idx, value)) {
	case PgSQL_Apply_Result::APPLIED:
		return PgSQL_Multi_Stmt::SET;
	case PgSQL_Apply_Result::UNCHANGED:
		return PgSQL_Multi_Stmt::CLEANUP;   // nothing to record
	default:
		return PgSQL_Multi_Stmt::LOCK;      // an INTERVAL time zone, or a value the validator refuses
	}
}

bool PgSQL_Session::reset_differs(PgSQL_Connection* backend, bool all, int idx) {
	for (int v = 0; v < PGSQL_NAME_LAST_HIGH_WM; v++) {
		if (v == PGSQL_NAME_LAST_LOW_WM || (all == false && v != idx)) continue;
		// A non-critical setting is never a startup option: the backend starts with the server's default.
		const uint32_t start = v < PGSQL_NAME_LAST_LOW_WM ?
			backend->get_startup_parameter_and_hash((enum pgsql_variable_name)v).second : 0;
		if (client_myds->myconn->get_startup_parameter_and_hash((enum pgsql_variable_name)v).second != start) return true;
	}
	return false;
}

bool PgSQL_Session::multi_stmts_refused(PgSQL_Connection* backend) {
	bool stale = false;
	for (const PgSQL_Multi_Stmt& m : multi_query.stmts) {
		if (stale && (m.kind == PgSQL_Multi_Stmt::OTHER || m.kind == PgSQL_Multi_Stmt::TXN)) return true;
		// A DateStyle SET with DEFAULT in its list resets the setting it names, as a reset form does.
		if (stale == false && (m.kind == PgSQL_Multi_Stmt::RESET || m.datestyle_default)) stale = reset_differs(backend, m.all, m.idx);
	}
	return false;
}

void PgSQL_Session::lock_multi_stmts(PgSQL_Connection* backend, const char* what) {
	if (what) warn_multi_statement_lock(what);
	if (pgsql_thread___set_query_lock_on_hostgroup == 1) {
		if (locked_on_hostgroup < 0) {
			locked_on_hostgroup = current_hostgroup;
			thread->status_variables.stvar[st_var_hostgroup_locked]++;
			thread->status_variables.stvar[st_var_hostgroup_locked_set_cmds]++;
		}
		locked_on_hostgroup_and_all_variables_set = true;
		backend->set_status(true, STATUS_PGSQL_CONNECTION_NO_MULTIPLEX);
	}
}

void PgSQL_Session::apply_multi_stmts(PgSQL_Connection* backend) {
	const size_t n = multi_query.stmts.size();
	const size_t done = multi_query.done;
	// One CommandComplete per statement: PostgreSQL ran all n, or failed after at most n - 1. Any other count
	// means the split differs from PostgreSQL's, and no result can be matched to its statement. The backend is
	// then authoritative, as for a SET ProxySQL cannot follow: nothing is applied, the session locks, and its
	// connection is reset before another client gets it (no multiplexing). An error at the implicit commit (a
	// deferred constraint) is no error after all n: PostgreSQL sends the last statement's CommandComplete only
	// after that commit (exec_simple_query()), so the error is the last statement's. Native mode has already
	// dropped the backend's ParameterStatus for a setting a reset in the query covers; the client is not told it.
	// With a BEGIN ATOMIC body nothing is applied. One CREATE FUNCTION|PROCEDURE alone changes no setting: the
	// query starts with CREATE and PostgreSQL completed at most 1 statement (0: the first failed, nothing ran).
	// Anything more locks the same way.
	const bool atomic = multi_query.atomic_body;
	const bool lone_create = atomic && done <= 1 &&
		pgsql_stmt_first_keyword_is(pgsql_stmt_skip_lead(multi_query.text.c_str(), NULL), "CREATE");
	if (atomic ? !lone_create : (backend->is_error_present() ? done >= n : done != n)) {
		const std::string what = atomic ? "a BEGIN ATOMIC body (" + std::to_string(done) + " completed)" :
			"a statement split PostgreSQL does not share (" + std::to_string(done) + " completed, " +
			std::to_string(n) + " split)";
		lock_multi_stmts(backend, what.c_str());
		return;
	}
	if (atomic) return;
	// The statements after the one that failed never ran.
	for (size_t i = 0; i < done; i++) {
		const PgSQL_Multi_Stmt& m = multi_query.stmts[i];
		switch (m.kind) {
		case PgSQL_Multi_Stmt::SET:
			// Counted as apply_tracked_variable() counts one sent alone.
			if (m.idx == PGSQL_CLIENT_ENCODING) __sync_fetch_and_add(&PgHGM->status.frontend_set_client_encoding, 1);
			extq_record_pending_set(m.idx, m.value.c_str(), m.datestyle_default);
			extq_apply_pending_var();
			break;
		case PgSQL_Multi_Stmt::RESET:
			extq_record_pending_reset(m.all, m.idx);
			extq_apply_pending_var();
			break;
		case PgSQL_Multi_Stmt::TXN:
			if (transaction_state_manager) {
				const char* text = multi_query.text.c_str() + m.off;
				// Digested only when the tracker would read the written text differently (a comment or a literal).
				if (PgSQL_TxnCmdParser::reads_as_digest(text)) {
					transaction_state_manager->handle_transaction(text, text);
				} else {
					char* digest = pgsql_query_full_digest(text);
					if (digest) transaction_state_manager->handle_transaction(digest, text);
					free(digest);
				}
			}
			break;
		default:
			break;
		}
	}
}

// The reported setting PostgreSQL names `name`, or -1.
static int reported_setting_idx(const char* name) {
	for (int idx = 0; idx < PGSQL_NAME_LAST_LOW_WM; idx++) {
		if (IS_PGTRACKED_VAR_OPTION_SET_PARAM_STATUS(pgsql_tracked_variables[idx]) &&
			strcasecmp(pgsql_tracked_variables[idx].set_variable_name, name) == 0) {
			return idx;
		}
	}
	return -1;
}

void PgSQL_Session::note_reported_setting(const char* name, const char* value) {
	const int idx = reported_setting_idx(name);
	if (idx < 0 || value == nullptr) return;
	reported_hash[idx] = SpookyHash::Hash32(value, strlen(value), 10);
}

// Whether the ReadyForQuery a result moves to the client may get settings written before it, so that its
// place is worth recording: an ordinary statement pays only this test. Native mode writes only the settings a
// reset covered this frame. libpq writes any changed client copy, and the copy can change after the result is
// moved (extq_apply_pending_var(), the tracker's restores at the boundary), so a pending change or a snapshot
// to restore also counts. A new setter of settings_report_pending that runs after the transfer must be
// covered here, or its report waits for the next ReadyForQuery. Inline: every caller is in this file, and as a
// call it costs more than its tests.
inline bool PgSQL_Session::ready_may_get_settings(const PgSQL_Connection* backend) const {
	if (backend->native_mode) return frame_reset_mask != 0;
	// The snapshot test last: ordinary statements outside a transaction reach it, inline (2 loads, a compare).
	return settings_report_pending || multi_query.active || extq_pending_var.idx >= 0 ||
		(transaction_state_manager && transaction_state_manager->has_snapshot());
}

void PgSQL_Session::note_ready_queued(bool ready) {
	PtrSizeArray* out = client_myds->PSarrayOUT;
	// A complete result ends with its ReadyForQuery, so it is the last 6 bytes of its last packet.
	if (ready && out->len && out->index(out->len - 1)->size >= 6) {
		ready_queued_ptr = out->index(out->len - 1)->ptr;
		ready_queued_size = out->index(out->len - 1)->size;
	} else {
		ready_queued_ptr = nullptr;
	}
}

bool PgSQL_Session::relay_backend_parameter_status(const unsigned char* payload, uint32_t len) {
#if PROXYSQL_PGSQL_TRANSACTION_POOLING
	if (untracked_transaction_pooling() && (status == PROCESSING_QUERY || status == PROCESSING_STMT_EXECUTE ||
		status == PROCESSING_EXTQ_BATCH))
		relay_track_parameter_status(payload, len);
#endif
	const char* name = (const char*)payload;
	const size_t name_len = strnlen(name, len);
	if (name_len + 1 >= len) return true;   // malformed: forwarded as it is
	const int idx = reported_setting_idx(name);
	if (idx < 0) return true;
	if (frame_reset_mask & (1ULL << idx)) return false;
	const char* value = name + name_len + 1;
	reported_hash[idx] = SpookyHash::Hash32(value, strnlen(value, len - name_len - 1), 10);
	return true;
}

// The ParameterStatus PostgreSQL sends with a ReadyForQuery: one for each reported setting whose value
// changed since the client was last told. That value is the client copy, once the frame's boundary has
// put back what the frame undid. Native mode: the backend reports its own, except for the settings a
// reset covered this frame, which it reports with its start value (dropped as they arrive). libpq keeps
// every one to itself. In both modes only the settings the backend reports are written (PostgreSQL 16
// does not report search_path). They go in before the ReadyForQuery already queued for the client;
// without one they wait for the next. Called by report_settings_at_ready() only when settings_report_pending.
void PgSQL_Session::report_pending_settings(PgSQL_Connection* myconn) {
	const bool libpq = myconn && myconn->native_mode == false && myconn->pgsql_conn;
	if (libpq == false && frame_reset_mask == 0) {
		settings_report_pending = false;   // native: the backend reported every change itself
		return;
	}
	// Only before the ReadyForQuery recorded when it was queued, and only while nothing follows it.
	PtrSizeArray* out = client_myds->PSarrayOUT;
	PtrSize_t* last = out->len ? out->index(out->len - 1) : nullptr;
	if (ready_queued_ptr == nullptr || last == nullptr || last->ptr != ready_queued_ptr || last->size != ready_queued_size) return;
	ready_queued_ptr = nullptr;
	const unsigned char* z = (const unsigned char*)last->ptr + last->size - 6;
	const auto changed = changed_settings(myconn, libpq ? ~0ULL : frame_reset_mask);
	frame_reset_mask = 0;
	settings_report_pending = false;
	if (changed.empty()) return;
	std::string bytes;
	for (const auto& [name, value] : changed) {
		const uint32_t len = 4 + name.size() + 1 + value.size() + 1;
		bytes += 'S';
		for (int s = 24; s >= 0; s -= 8) bytes += (char)((len >> s) & 0xff);
		bytes.append(name.c_str(), name.size() + 1);
		bytes.append(value.c_str(), value.size() + 1);
	}
	const size_t keep = last->size - 6;
	unsigned char* p = (unsigned char*)l_alloc(last->size + bytes.size());
	memcpy(p, last->ptr, keep);
	memcpy(p + keep, bytes.data(), bytes.size());
	memcpy(p + keep + bytes.size(), z, 6);
	l_free(last->size, last->ptr);
	last->ptr = p;
	last->size += bytes.size();
}

std::vector<std::pair<std::string, std::string>> PgSQL_Session::changed_settings(PgSQL_Connection* backend, uint64_t mask) {
	std::vector<std::pair<std::string, std::string>> changed;
	const PgSQL_Connection* c = client_myds->myconn;
	for (int idx = 0; idx < PGSQL_NAME_LAST_LOW_WM; idx++) {
		if ((mask & (1ULL << idx)) == 0 || reported_hash[idx] == 0 || c->var_hash[idx] == reported_hash[idx] ||
			c->variables[idx].value == nullptr || !IS_PGTRACKED_VAR_OPTION_SET_PARAM_STATUS(pgsql_tracked_variables[idx])) continue;
		const char* name = pgsql_tracked_variables[idx].set_variable_name;
		if (backend && backend->get_pg_parameter_status(name) == nullptr) continue;
		changed.emplace_back(name, c->variables[idx].value);
		reported_hash[idx] = c->var_hash[idx];
	}
	return changed;
}

void PgSQL_Session::extq_enter_discard(char status) {
	extq_discard_until_sync = true;
	extq_discard_status = status;
}

bool PgSQL_Session::local_reply_gets_ready() const {
	return is_extended_query_ready_for_query() && extq_held_unsynced() == false;
}

// The held connection still has extended-query work that no Sync concluded. A Sync goes to it: the
// client's own, whose reply (a ReadyForQuery, or a commit's error first) reaches the client, or one of
// ProxySQL's, before a simple Query, whose ReadyForQuery is dropped. Native connections take it as a
// batch with nothing but the Sync; libpq ones through the resync step.
enum session_status PgSQL_Session::extq_sync_step(bool relay) {
	PgSQL_Backend* held = extq_held_backend();
	assert(held);
	mybe = held;
	current_hostgroup = held->hostgroup_id;
	if (held->server_myds->myconn->native_mode) {
		extq_clear();
		extq_sync_drop_ready = (relay == false);
		extq_finish(true);
		return PROCESSING_EXTQ_BATCH;
	}
	held->server_myds->myconn->resync_relay = relay;
	client_myds->setDSS_STATE_QUERY_SENT_NET();
	return RESYNCHRONIZING_CONNECTION;
}

void PgSQL_Session::extq_clear() {
	extq_allowed = false;
	extq_sync_drop_ready = false;
	extq_buffering = false;
	extq_resume = false;
	extq_entries.clear();
	extq_registry.clear();
	extq_out.clear();
	extq_eqi = {};
	extq_names.clear();
	extq_new_stmts.clear();
	extq_portals.clear();
	extq_pending = {};
	extq_swapped = -1;
}

int  PgSQL_Session::handler___status_WAITING_CLIENT_DATA___STATE_SLEEP___PGSQL_SYNC() {
	PROXY_TRACE();
	if (session_type != PROXYSQL_SESSION_PGSQL) { // only PgSQL module supports prepared statement!!
		client_myds->setDSS_STATE_QUERY_SENT_NET();
		client_myds->myprot.generate_error_packet(true, true, "Prepared statements not supported", PGSQL_ERROR_CODES::ERRCODE_FEATURE_NOT_SUPPORTED,
			false, true);
		client_myds->DSS = STATE_SLEEP;
		status = WAITING_CLIENT_DATA;
		return 0;
	}

	proxy_debug(PROXY_DEBUG_MYSQL_COM, 5, "Session=%p client_myds=%p. Processing '%lu' pending messages in extended query frame\n",
		this, client_myds, extended_query_frame.size());

	if (extended_query_frame.empty() == true) {
		if (extq_flush_segment) {
			// The client's Flush ended this segment: no Sync, no ReadyForQuery.
			return 0;
		}
		if (extq_held_unsynced()) {
			// The backend holds work no Sync concluded: the ReadyForQuery is its to give.
			status = extq_sync_step(true);
			return 1;
		}
		client_myds->setDSS_STATE_QUERY_SENT_NET();
		unsigned int nTxn = NumActiveTransactions();
		const char txn_state = (nTxn ? 'T' : 'I');
		client_myds->myprot.generate_ready_for_query_packet(true, txn_state);
		writeout();
		client_myds->DSS = STATE_SLEEP;
		status = WAITING_CLIENT_DATA;
		extended_query_phase = EXTQ_PHASE_IDLE;
		extq_backend_used = false;
		return 0;
	}

	extq_clear();
	extq_allowed = extq_can_buffer();
	return handler___status_PROCESSING_EXTENDED_QUERY_SYNC();
}

int PgSQL_Session::handler___status_PROCESSING_EXTENDED_QUERY_SYNC() {
	PROXY_TRACE();
	if (extq_allowed && extq_must_stop(extended_query_frame.front())) {
		if (extq_buffering) {
			return extq_finish(false);   // the message stays queued: the batch goes out first
		}
		extq_allowed = false;   // the rest of the unit runs one message at a time
	}
	// we have pending packets, so we will process them now
	auto packet = std::move(extended_query_frame.front()); // get the packet from the queue
	extended_query_frame.pop(); // remove the packet from the queue

	int rc = -1;
	const unsigned int out_before = client_myds->PSarrayOUT->len;
	const enum session_status st_before = status;

	extq_in_handler = true;
	rc = std::visit([&](auto&& msg_ptr) -> int {
		using T = std::decay_t<decltype(msg_ptr)>;
		if constexpr (std::is_same_v<T, std::unique_ptr<PgSQL_Parse_Message>>) {
			extended_query_phase = (extended_query_phase & ~EXTQ_PHASE_PROCESSING_MASK)
				| EXTQ_PHASE_PROCESSING_PARSE;
			return handle_post_sync_parse_message(msg_ptr.get());
		}
		else if constexpr (std::is_same_v<T, std::unique_ptr<PgSQL_Describe_Message>>) {
			extended_query_phase = (extended_query_phase & ~EXTQ_PHASE_PROCESSING_MASK)
				| EXTQ_PHASE_PROCESSING_DESCRIBE;
			return handle_post_sync_describe_message(msg_ptr.get());
		}
		else if constexpr (std::is_same_v<T, std::unique_ptr<PgSQL_Close_Message>>) {
			extended_query_phase = (extended_query_phase & ~EXTQ_PHASE_PROCESSING_MASK)
				| EXTQ_PHASE_PROCESSING_CLOSE;
			return handle_post_sync_close_message(msg_ptr.get());
		}
		else if constexpr (std::is_same_v<T, std::unique_ptr<PgSQL_Bind_Message>>) {
			extended_query_phase = (extended_query_phase & ~EXTQ_PHASE_PROCESSING_MASK)
				| EXTQ_PHASE_PROCESSING_BIND;
			return handle_post_sync_bind_message(msg_ptr.get());
		}
		else if constexpr (std::is_same_v<T, std::unique_ptr<PgSQL_Execute_Message>>) {
			extended_query_phase = (extended_query_phase & ~EXTQ_PHASE_PROCESSING_MASK)
				| EXTQ_PHASE_PROCESSING_EXECUTE;
			const int r = handle_post_sync_execute_message(msg_ptr.get());
			// PostgreSQL opens the batch's implicit transaction block when a statement
			// actually runs. A Parse or Bind that reached the backend does not open it
			// -- libpq mode prepares eagerly, so counting those refuses a lone
			// DISCARD ALL that PostgreSQL accepts.
			if (r == 1) extq_backend_used = true;
			return r;
		}
		else {
			proxy_error("Unknown extended query message\n");
			assert(false);
			return -1;
		}
		}, packet);
	extq_in_handler = false;
	// What went to the backend beyond a Parse or a statement's Describe: kept until the client's Sync.
	if (rc == 1 && (status == PROCESSING_STMT_EXECUTE || status == PROCESSING_STMT_BIND || status == PROCESSING_STMT_CLOSE ||
		(status == PROCESSING_STMT_DESCRIBE && CurrentQuery.extended_query_info.stmt_type == 'P'))) {
		extq_segment_effects = true;
	}

	if (extq_buffering) {
		rc = extq_after_message(rc, out_before, st_before);
	} else if (rc == 2) {
		rc = extq_fail_on_backend(out_before);
	}

	if (rc == 2) {
		// incase of error, we discard all pending messages
		reset_extended_query_frame();
		rc = 0;
	}

	return rc;
}

bool PgSQL_Session::handler___status_WAITING_CLIENT_DATA___STATE_SLEEP___PGSQL_PARSE(PtrSize_t& pkt) {
	if (session_type != PROXYSQL_SESSION_PGSQL) { // only PgSQL module supports prepared statement!!
		l_free(pkt.size, pkt.ptr);
		client_myds->setDSS_STATE_QUERY_SENT_NET();
		client_myds->myprot.generate_error_packet(true, true, "Prepared statements not supported", PGSQL_ERROR_CODES::ERRCODE_FEATURE_NOT_SUPPORTED,
			false, true);
		client_myds->DSS = STATE_SLEEP;
		status = WAITING_CLIENT_DATA;
		return true;
	}
	
	std::unique_ptr<PgSQL_Parse_Message> parse_msg(new PgSQL_Parse_Message());
	bool rc = parse_msg->parse(pkt);
	if (rc == false) {
		l_free(pkt.size, pkt.ptr);
		client_myds->setDSS_STATE_QUERY_SENT_NET();
		client_myds->myprot.generate_error_packet(true, false, "invalid string in message", PGSQL_ERROR_CODES::ERRCODE_PROTOCOL_VIOLATION,
			true, true);
		writeout();
		return false;
	}
#ifdef PROXYSQL31
	extended_cache_frame_stage = 255;
#endif
	extended_query_frame.push(std::move(parse_msg)); // we will process it later, after sync packet
	return true;
}

bool PgSQL_Session::handler___status_WAITING_CLIENT_DATA___STATE_SLEEP___PGSQL_DESCRIBE(PtrSize_t& pkt) {
	if (session_type != PROXYSQL_SESSION_PGSQL) { // only PgSQL module supports prepared statement!!
		l_free(pkt.size, pkt.ptr);
		client_myds->setDSS_STATE_QUERY_SENT_NET();
		client_myds->myprot.generate_error_packet(true, true, "Prepared statements not supported", PGSQL_ERROR_CODES::ERRCODE_FEATURE_NOT_SUPPORTED,
			false, true);
		client_myds->DSS = STATE_SLEEP;
		status = WAITING_CLIENT_DATA;
		return true;
	}

	std::unique_ptr<PgSQL_Describe_Message> describe_msg(new PgSQL_Describe_Message());
	bool rc = describe_msg->parse(pkt);
	if (rc == false) {
		l_free(pkt.size, pkt.ptr);
		client_myds->setDSS_STATE_QUERY_SENT_NET();
		client_myds->myprot.generate_error_packet(true, false, "invalid string in message", PGSQL_ERROR_CODES::ERRCODE_PROTOCOL_VIOLATION,
			true, true);
		writeout();
		return false;
	}
#ifdef PROXYSQL31
	extended_cache_frame_stage = extended_cache_frame_stage == 1 && describe_msg->data().stmt_type == 'P' ? 2 : 255;
#endif
	extended_query_frame.push(std::move(describe_msg)); // we will process it later, after sync packet
	return true;
}

bool PgSQL_Session::handler___status_WAITING_CLIENT_DATA___STATE_SLEEP___PGSQL_CLOSE(PtrSize_t& pkt) {
	if (session_type != PROXYSQL_SESSION_PGSQL) { // only PgSQL module supports prepared statement!!
		l_free(pkt.size, pkt.ptr);
		client_myds->setDSS_STATE_QUERY_SENT_NET();
		client_myds->myprot.generate_error_packet(true, true, "Prepared statements not supported", PGSQL_ERROR_CODES::ERRCODE_FEATURE_NOT_SUPPORTED,
			false, true);
		client_myds->DSS = STATE_SLEEP;
		status = WAITING_CLIENT_DATA;
		return true;
	}
	std::unique_ptr<PgSQL_Close_Message> close_msg(new PgSQL_Close_Message());
	bool rc = close_msg->parse(pkt);
	if (rc == false) {
		l_free(pkt.size, pkt.ptr);
		client_myds->setDSS_STATE_QUERY_SENT_NET();
		client_myds->myprot.generate_error_packet(true, false, "invalid string in message", PGSQL_ERROR_CODES::ERRCODE_PROTOCOL_VIOLATION,
			true, true);
		writeout();
		return false;
	}
#ifdef PROXYSQL31
	extended_cache_frame_stage = 255;
#endif
	extended_query_frame.push(std::move(close_msg)); // we will process it later, after sync packet
	return true;
}

bool PgSQL_Session::handler___status_WAITING_CLIENT_DATA___STATE_SLEEP___PGSQL_BIND(PtrSize_t& pkt) {
	if (session_type != PROXYSQL_SESSION_PGSQL) { // only PgSQL module supports prepared statement!!
		l_free(pkt.size, pkt.ptr);
		client_myds->setDSS_STATE_QUERY_SENT_NET();
		client_myds->myprot.generate_error_packet(true, true, "Prepared statements not supported", PGSQL_ERROR_CODES::ERRCODE_FEATURE_NOT_SUPPORTED,
			false, true);
		client_myds->DSS = STATE_SLEEP;
		status = WAITING_CLIENT_DATA;
		return true;
	}
	std::unique_ptr<PgSQL_Bind_Message> bind_msg(new PgSQL_Bind_Message());
	bool rc = bind_msg->parse(pkt);
	if (rc == false) {
		l_free(pkt.size, pkt.ptr);
		client_myds->setDSS_STATE_QUERY_SENT_NET();
		client_myds->myprot.generate_error_packet(true, false, "invalid string in message", PGSQL_ERROR_CODES::ERRCODE_PROTOCOL_VIOLATION,
			true, true);
		writeout();
		return false;
	}
#ifdef PROXYSQL31
	extended_cache_frame_stage = extended_cache_frame_stage == 0 ? 1 : 255;
#endif
	extended_query_frame.push(std::move(bind_msg)); // we will process it later, after sync packet
	return true;

}

bool PgSQL_Session::handler___status_WAITING_CLIENT_DATA___STATE_SLEEP___PGSQL_EXECUTE(PtrSize_t& pkt) {
	if (session_type != PROXYSQL_SESSION_PGSQL) { // only PgSQL module supports prepared statement!!
		l_free(pkt.size, pkt.ptr);
		client_myds->setDSS_STATE_QUERY_SENT_NET();
		client_myds->myprot.generate_error_packet(true, true, "Prepared statements not supported", PGSQL_ERROR_CODES::ERRCODE_FEATURE_NOT_SUPPORTED,
			false, true);
		client_myds->DSS = STATE_SLEEP;
		status = WAITING_CLIENT_DATA;
		return true;
	}
	std::unique_ptr<PgSQL_Execute_Message> execute_msg(new PgSQL_Execute_Message());
	bool rc = execute_msg->parse(pkt);
	if (rc == false) {
		l_free(pkt.size, pkt.ptr);
		client_myds->setDSS_STATE_QUERY_SENT_NET();
		client_myds->myprot.generate_error_packet(true, false, "invalid string in message", PGSQL_ERROR_CODES::ERRCODE_PROTOCOL_VIOLATION,
			true, true);
		writeout();
		return false;
	}
#ifdef PROXYSQL31
	extended_cache_frame_stage = (extended_cache_frame_stage == 1 || extended_cache_frame_stage == 2) ? 3 : 255;
#endif
	extended_query_frame.push(std::move(execute_msg)); // we will process it later, after sync packet
	return true;

}

bool PgSQL_Session::handler___rc0_PROCESSING_STMT_PREPARE(enum session_status& st, PgSQL_Data_Stream* myds) {
	thread->status_variables.stvar[st_var_backend_stmt_prepare]++;

	// An implicit prepare keeps the key the client prepared under: the client may have changed its
	// search_path since, and a new key would leave its statement missing on this connection for good.
	const uint64_t hash = (CurrentQuery.extended_query_info.flags & PGSQL_EXTENDED_QUERY_FLAG_IMPLICIT_PREPARE) ?
		CurrentQuery.extended_query_info.stmt_info->hash :
		PgSQL_STMT_Local::compute_hash(client_myds->myconn->userinfo->username, client_myds->myconn->userinfo->dbname,
			(const char*)CurrentQuery.QueryPointer, CurrentQuery.QueryLength, CurrentQuery.extended_query_info.parse_param_types,
			client_myds->myconn->var_hash[PGSQL_SEARCH_PATH], static_cast<uint8_t>(pooling_mode));
	auto stmt_info = GloPgStmt->add_prepared_statement(hash,
		client_myds->myconn->userinfo->username,
		client_myds->myconn->userinfo->dbname,
		(const char*)CurrentQuery.QueryPointer,
		CurrentQuery.QueryLength,
		std::move(CurrentQuery.extended_query_info.parse_param_types),
		CurrentQuery.QueryParserArgs.first_comment,
		CurrentQuery.QueryParserArgs.digest_text,
		CurrentQuery.QueryParserArgs.digest,
		CurrentQuery.PgQueryCmd,
		CurrentQuery.scan_found // from the Parse handler's scan
		);
	assert(stmt_info); // GloPgStmt->add_prepared_statement() should always return a valid pointer

	PgSQL_Extended_Query_Info& extended_query_info = CurrentQuery.extended_query_info;
	extended_query_info.stmt_info = stmt_info.get();

	myds->myconn->local_stmts->backend_insert(stmt_info, extended_query_info.stmt_backend_id);
	st = status;
	
	if (previous_status.empty() == false) {
		CurrentQuery.extended_query_info.flags &= ~PGSQL_EXTENDED_QUERY_FLAG_IMPLICIT_PREPARE;
		myds->myconn->async_state_machine = ASYNC_IDLE;
		myds->DSS = STATE_MARIADB_GENERIC;
		st = previous_status.top();
		previous_status.pop();

		return true;
	}
	// We only perform the client_insert when there is no previous status, this
	// is, when 'PROCESSING_STMT_PREPARE' is reached directly without transitioning from a previous status
	// like 'PROCESSING_STMT_EXECUTE'.
	assert(extended_query_info.stmt_client_name);
#ifdef DEBUG
	auto* stmt_info_dbg = client_myds->myconn->local_stmts->find_stmt_info_from_stmt_name(extended_query_info.stmt_client_name);
	assert(stmt_info_dbg == nullptr);
#endif
	client_myds->myconn->local_stmts->client_insert(stmt_info, extended_query_info.stmt_client_name, nullptr);

	return false;
}

char* PgSQL_Session::get_current_query(int max_length) {
	const char *query_ptr = NULL;
	int query_len = 0;

	if (!(mybe && mybe->server_myds && mybe->server_myds->myconn)) {
		return NULL;
	}

	if (CurrentQuery.extended_query_info.stmt_info == NULL) { // text protocol
		query_ptr = reinterpret_cast<const char*>(CurrentQuery.QueryPointer);
		query_len = CurrentQuery.QueryLength;
	} else { // prepared statement
		query_ptr = CurrentQuery.extended_query_info.stmt_info->query;
		query_len = CurrentQuery.extended_query_info.stmt_info->query_length;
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
			// for truncated queries, add three dots at the end when they fit
			size_t cp_len = static_cast<size_t>(query_len) - 3;
			memcpy(res, query_ptr, cp_len);
			memcpy(res + cp_len, "...", 3);
		} else {
			memcpy(res, query_ptr, query_len);
		}
		res[query_len] = '\0';
	}

	return res;
}

// Optimized single‐pass parser for PostgreSQL DateStyle strings.
// It supports input in one of these forms:
//   - "ISO, MDY"  (two tokens separated by a comma)
//   - "ISO"       (a single token; the second string will be empty)
// Leading and trailing whitespace is removed from each token.
std::vector<std::string> PgSQL_DateStyle_Util::split_datestyle(std::string_view input) {

	if (input.empty())
		return {};

	std::string token1, token2;
	// Reserve capacity in case the input is large (typically not needed for DateStyle)
	token1.reserve(input.size());
	token2.reserve(input.size());

	// Track last non-space character positions; -1 means “none yet.”
	int lastNonSpace1 = -1, lastNonSpace2 = -1;
	// currentToken: 1 = populating token1, 2 = populating token2.
	int currentToken = 1;

	for (char c : input) {
		if (c == ',') {
			// When a comma is encountered, finalize token1 and switch to token2.
			if (currentToken == 1) {
				if (lastNonSpace1 != -1) {
					token1.resize(lastNonSpace1 + 1); // trim trailing whitespace from token1
				}
				currentToken = 2;
			}
			else {
				// More than one comma encountered – not allowed.
				proxy_error("Invalid \"datestyle\" value was provided. %s\n", input.data());
				return {};
			}
		}
		else {
			// Determine which token to fill.
			std::string* currentStr = (currentToken == 1) ? &token1 : &token2;
			int* lastNonSpace = (currentToken == 1) ? &lastNonSpace1 : &lastNonSpace2;

			// Cache is-space check.
			bool is_space = fast_isspace(static_cast<unsigned char>(c));
			// Skip leading whitespace for a new token.
			if (currentStr->empty() && is_space) {
				continue;
			}
			// Append the character.
			currentStr->push_back(c);
			// Update lastNonSpace index if the character is not a whitespace.
			if (!is_space) {
				*lastNonSpace = static_cast<int>(currentStr->size()) - 1;
			}
		}
	}

	// Final trimming for the token being built.
	if (currentToken == 1) {
		if (lastNonSpace1 != -1) {
			token1.resize(lastNonSpace1 + 1);
		}
	}
	else { // currentToken == 2
		if (lastNonSpace2 != -1) {
			token2.resize(lastNonSpace2 + 1);
		}
	}

	std::vector<std::string> result;
	result.reserve(2);
	for (const std::string& token : { token1, token2 }) {
		if (!token.empty()) {
			result.emplace_back(token);
		}
	}
	return result;
}

bool PgSQL_DateStyle_Util::holds_default(std::string_view input) {
	for (const std::string& token : split_datestyle(input)) {
		if (strcasecmp(token.c_str(), "DEFAULT") == 0) return true;
	}
	return false;
}

PgSQL_DateStyle_t PgSQL_DateStyle_Util::parse_datestyle(std::string_view input, const PgSQL_DateStyle_t* reset_datestyle) {
    PgSQL_DateStyleFormat_t newDateStyle = DATESTYLE_FORMAT_NONE;
    PgSQL_DateStyleOrder_t newDateOrder = DATESTYLE_ORDER_NONE;
    bool have_style = false;
    bool have_order = false;
    bool have_default = false;
    bool ok = true;

    auto split_tokens = split_datestyle(input);

    if (split_tokens.empty()) {
        return { DATESTYLE_FORMAT_NONE, DATESTYLE_ORDER_NONE };
    }

    for (std::string_view token : split_tokens) {
        const char* tok = token.data();
        if (strcasecmp(tok, "ISO") == 0) {
            if (have_style && newDateStyle != DATESTYLE_FORMAT_ISO)
                ok = false;     /* conflicting styles */
            newDateStyle = DATESTYLE_FORMAT_ISO;
            have_style = true;
        }
        else if (strcasecmp(tok, "SQL") == 0) {
            if (have_style && newDateStyle != DATESTYLE_FORMAT_SQL)
                ok = false;     /* conflicting styles */
            newDateStyle = DATESTYLE_FORMAT_SQL;
            have_style = true;
        }
        else if (strncasecmp(tok, "POSTGRES", sizeof("POSTGRES") - 1) == 0) {
            if (have_style && newDateStyle != DATESTYLE_FORMAT_POSTGRES)
                ok = false;     /* conflicting styles */
            newDateStyle = DATESTYLE_FORMAT_POSTGRES;
            have_style = true;
        }
        else if (strcasecmp(tok, "GERMAN") == 0) {
            if (have_style && newDateStyle != DATESTYLE_FORMAT_GERMAN)
                ok = false;     /* conflicting styles */
            newDateStyle = DATESTYLE_FORMAT_GERMAN;
            have_style = true;
            /* GERMAN also sets DMY, unless explicitly overridden */
            if (!have_order)
                newDateOrder = DATESTYLE_ORDER_DMY;
        }
        else if (strcasecmp(tok, "YMD") == 0) {
            if (have_order && newDateOrder != DATESTYLE_ORDER_YMD)
                ok = false;     /* conflicting orders */
            newDateOrder = DATESTYLE_ORDER_YMD;
            have_order = true;
        }
        else if (strcasecmp(tok, "DMY") == 0 || 
			strncasecmp(tok, "EURO", sizeof("EURO") - 1) == 0) {
            if (have_order && newDateOrder != DATESTYLE_ORDER_DMY)
                ok = false;     /* conflicting orders */
            newDateOrder = DATESTYLE_ORDER_DMY;
            have_order = true;
        }
        else if (strcasecmp(tok, "MDY") == 0 ||
			strcasecmp(tok, "US") == 0 ||
			strncasecmp(tok, "NONEURO", sizeof("NONEURO") - 1) == 0) {
            if (have_order && newDateOrder != DATESTYLE_ORDER_MDY)
                ok = false;     /* conflicting orders */
            newDateOrder = DATESTYLE_ORDER_MDY;
            have_order = true;
        }
        else if (reset_datestyle && strcasecmp(tok, "DEFAULT") == 0) {
            // As in PostgreSQL: DEFAULT fills what no earlier word set, from the session's reset
            // value, and a later word still overrides it. Without this, 'DEFAULT, DMY' is refused.
            if (!have_style)
                newDateStyle = reset_datestyle->format;
            if (!have_order)
                newDateOrder = reset_datestyle->order;
            have_default = true;
        }
        else {
            ok = false;     /* unrecognized key word, refused by PostgreSQL */
        }
    }

	// if the provided datestyle includes both style and order, ensure both values are valid.
	if (split_tokens.size() == 2 && have_default == false && (have_style && have_order) == false) {
		proxy_debug(PROXY_DEBUG_MYSQL_QUERY_PROCESSOR, 5, "Invalid \"datestyle\" value. %s\n", input.data());
		return { DATESTYLE_FORMAT_NONE, DATESTYLE_ORDER_NONE };
	}

    if (!ok) {
        proxy_debug(PROXY_DEBUG_MYSQL_QUERY_PROCESSOR, 5, "Conflicting \"datestyle\" value. %s\n", input.data());
        return { DATESTYLE_FORMAT_NONE, DATESTYLE_ORDER_NONE };
    }

    return { newDateStyle, newDateOrder };
}

std::string PgSQL_DateStyle_Util::datestyle_to_string(PgSQL_DateStyle_t datestyle, const PgSQL_DateStyle_t& default_datestyle) {

	if (datestyle.format == DATESTYLE_FORMAT_NONE && datestyle.order == DATESTYLE_ORDER_NONE) {
		return {};
	}

	if (datestyle.format == DATESTYLE_FORMAT_NONE && default_datestyle.format != DATESTYLE_FORMAT_NONE) {
		datestyle.format = default_datestyle.format;
	}

	if (datestyle.order == DATESTYLE_ORDER_NONE && default_datestyle.order != DATESTYLE_ORDER_NONE) {
		datestyle.order = default_datestyle.order;
	}

	std::string result;
	result.reserve(32);
	switch (datestyle.format)
	{
	case DATESTYLE_FORMAT_ISO:
		result.append("ISO");
		break;
	case DATESTYLE_FORMAT_SQL:
		result.append("SQL");
		break;
	case DATESTYLE_FORMAT_GERMAN:
		result.append("German");
		break;
	default:
		result.append("Postgres");
		break;
	}

	switch (datestyle.order)
	{
	case DATESTYLE_ORDER_YMD:
		result.append(", YMD");
		break;
	case DATESTYLE_ORDER_DMY:
		result.append(", DMY");
		break;
	default:
		result.append(", MDY");
		break;
	}

	return result;
}

std::string PgSQL_DateStyle_Util::datestyle_to_string(std::string_view input, const PgSQL_DateStyle_t& default_datestyle) {
	return datestyle_to_string(parse_datestyle(input), default_datestyle);
}

#ifdef PROXYSQLFFTO
void PgSQL_Session::observe_ffto_client_packet(const PtrSize_t& pkt) {
	if (!pkt.ptr || pkt.size == 0) return;
	if (!pgsql_thread___ffto_enabled || ffto_bypassed) return;

	std::size_t current_buffered = m_ffto ? m_ffto->get_buffered_size() : 0;
	if (current_buffered + pkt.size > (size_t)pgsql_thread___ffto_max_buffer_size) {
		ffto_bypassed = true;
		if (m_ffto) {
			m_ffto->on_close();
		}
		m_ffto.reset();
		return;
	}

	if (!m_ffto) {
		m_ffto = std::make_unique<PgSQLFFTO>(this);
	}
	if (m_ffto) {
		m_ffto->on_client_data((const char*)pkt.ptr, pkt.size);
	}
}

void PgSQL_Session::observe_ffto_server_packet(const PtrSize_t& pkt) {
	if (!pkt.ptr || pkt.size == 0) return;
	if (!pgsql_thread___ffto_enabled || ffto_bypassed || !m_ffto) return;

	std::size_t current_buffered = m_ffto->get_buffered_size();
	if (current_buffered + pkt.size > (size_t)pgsql_thread___ffto_max_buffer_size) {
		ffto_bypassed = true;
		m_ffto->on_close();
		m_ffto.reset();
		return;
	}

	m_ffto->on_server_data((const char*)pkt.ptr, pkt.size);
}
#endif
