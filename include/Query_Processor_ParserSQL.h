/**
 * @file Query_Processor_ParserSQL.h
 * @brief Adapter layer between the standalone ParserSQL library and ProxySQL's query processor.
 *
 * @details This header declares the three capabilities that ParserSQL provides to ProxySQL:
 *
 *   1. **Digest generation** — produces a normalized query text and a 64-bit hash, compatible
 *      with ProxySQL's existing SpookyHash-based digest infrastructure.
 *   2. **Command type detection** — classifies a query as SELECT, INSERT, SET, etc., mapping
 *      ParserSQL's internal `StmtType` enum to ProxySQL's `MYSQL_COM_QUERY_command` /
 *      `PGSQL_QUERY_command` enums.
 *   3. **SET statement parsing** — walks the AST of a SET statement to extract variable-value
 *      pairs, producing the same `map<string, vector<string>>` format used by ProxySQL's
 *      regex-based `MySQL_Set_Stmt_Parser`.
 *
 * These capabilities are toggled at runtime by two global variables:
 *
 *   - `mysql-query_processor_parser` (0 or 1): enables ParserSQL as the query parser instead
 *     of the default tokenizer-based implementation (c_tokenizer / pgsql_tokenizer).
 *   - `mysql-set_parser_algorithm` (1, 2, or 3): selects the SET parsing backend (1 = legacy
 *     regex, 2 = ProxySQL's internal parser, 3 = ParserSQL).
 *
 * The ParserSQL library is vendored as a static library; both repositories remain independent.
 * Thread safety is achieved through per-thread parser instances (`thread_local`), so none of
 * the functions declared here require external synchronization.
 */

#ifndef PROXYSQL_QUERY_PROCESSOR_PARSERSQL_H
#define PROXYSQL_QUERY_PROCESSOR_PARSERSQL_H

#include "MySQL_User_Variables.h"
#include "proxysql_structs.h"
#include <map>
#include <string>
#include <vector>

#ifdef PROXYSQL31
#include <memory>
namespace sql_parser { struct FunctionAnalysis; }
using Query_Function_Analysis = std::shared_ptr<const sql_parser::FunctionAnalysis>;

// Snapshot the lexical settings that affect the interpretation of SQL text.
uint8_t mysql_function_lexical_mode(const char* sql_mode, bool no_backslash_escapes);
uint8_t pgsql_function_lexical_mode(const char* standard_conforming_strings);
Query_Function_Analysis parsersql_query_functions_mysql(const char* query, size_t length, uint8_t mode);
Query_Function_Analysis parsersql_query_functions_pgsql(const char* query, size_t length, uint8_t mode);
#endif

enum class UserVariableQueryDisposition : uint8_t {
	LEGACY,
	SUPPORTED_SET,
	SAFE,
	UNSAFE_FALLBACK
};

struct UserVariableQueryDecision {
	UserVariableQueryDisposition disposition;
	bool parsersql_called;
	bool legacy_udv_status_safe;
};

/**
 * @brief Initialize digest metadata for the selected ParserSQL integration.
 *
 * v3.0 uses ParserSQL's AST emitter for eligible complete statements and the
 * legacy tokenizer for fallback cases; both use SpookyHash. Its
 * experimental parser mode does not extract first-comment annotations.
 * Newer tiers retain legacy-tokenizer digests pending the design in #6508.
 * The caller owns allocated digest text unless it points at qp->buf.
 */
void parsersql_digest_init_mysql(SQP_par_t* qp, const char* query, int query_length);

/**
 * @brief PostgreSQL variant of the selected ParserSQL digest integration.
 *
 * Identical to parsersql_digest_init_mysql() but targets PostgreSQL syntax.
 *
 * Controlled by `mysql-query_processor_parser`.
 *
 * @param qp           Output structure (see parsersql_digest_init_mysql).
 * @param query         Raw SQL query bytes.
 * @param query_length  Length of `query` in bytes.
 */
void parsersql_digest_init_pgsql(SQP_par_t* qp, const char* query, int query_length);

/**
 * @brief Classifies a MySQL query by its command type.
 *
 * Parses the query and maps the resulting StmtType to a
 * `MYSQL_COM_QUERY_command` enum value (e.g. MYSQL_COM_QUERY_SELECT).
 * Returns MYSQL_COM_QUERY_UNKNOWN for unrecognised statements.
 *
 * Controlled by `mysql-query_processor_parser`.
 *
 * @param query         Raw SQL query bytes.
 * @param query_length  Length of `query` in bytes.
 * @return              The detected command type.
 */
enum MYSQL_COM_QUERY_command parsersql_command_type_mysql(const char* query, int query_length);

/**
 * @brief Classifies a PostgreSQL query by its command type.
 *
 * Parses the query and maps the resulting StmtType to a
 * `PGSQL_QUERY_command` enum value. Returns PGSQL_QUERY_UNKNOWN for
 * unrecognised statements.
 *
 * Controlled by `mysql-query_processor_parser`.
 *
 * @param query         Raw SQL query bytes.
 * @param query_length  Length of `query` in bytes.
 * @return              The detected command type.
 */
enum PGSQL_QUERY_command parsersql_command_type_pgsql(const char* query, int query_length);

/**
 * @brief Parses a MySQL SET statement into variable-value pairs.
 *
 * Walks the AST produced by the MySQL ParserSQL parser and extracts each
 * `SET var = value` assignment into a `map<string, vector<string>>`, matching
 * the output format of ProxySQL's regex-based `MySQL_Set_Stmt_Parser`.
 * Variable names are normalised (lowercased, scope prefixes stripped, legacy
 * aliases resolved).
 *
 * Controlled by `mysql-set_parser_algorithm` (value 3).
 *
 * @param query  The SET statement to parse.
 * @param session_scope_only Require only session assignments (including
 *               LOCAL). Reject the whole map before scope normalization if any
 *               target is global, persistent, or a user variable. Used by
 *               session-variable tracking.
 * @return       Map from normalised variable name to its value(s). Empty map
 *               if the query is not a valid SET statement or is not parsed in
 *               full (trailing `;` and whitespace are allowed; trailing tokens,
 *               including a second statement, are not).
 */
std::map<std::string, std::vector<std::string>> parsersql_parse_set_mysql(
    const std::string& query, bool session_scope_only = false);

/**
 * @brief Parses a PostgreSQL SET statement into variable-value pairs.
 *
 * Identical to parsersql_parse_set_mysql() but targets PostgreSQL syntax.
 *
 * Controlled by `mysql-set_parser_algorithm` (value 3).
 *
 * @param query  The SET statement to parse.
 * @return       Map from normalised variable name to its value(s). Empty map
 *               if the query is not a valid SET statement.
 */
std::map<std::string, std::vector<std::string>> parsersql_parse_set_pgsql(const std::string& query);

/** What a query does with PostgreSQL's set_config(), as far as the query text shows. */
enum class PgSetConfigVerdict : uint8_t {
	NOT_SET_CONFIG, ///< changes no setting
	TRACK,          ///< the bare call with literal arguments, session-level: follow it
	LOCAL_ERROR,    ///< PostgreSQL refuses it before it runs: answer with `message`
	LOCK,           ///< changes, or may change, a setting in a way that cannot be followed
};
/** The error of a LOCAL_ERROR verdict; the caller maps it to a SQLSTATE. */
enum class PgSetConfigError : uint8_t {
	NONE,
	UNDEFINED_FUNCTION, ///< 42883: an argument of the wrong type, function lookup fails
	INVALID_BOOLEAN,    ///< 22P02: is_local is a string that is no boolean
	NULL_NAME,          ///< 22004: the setting name is NULL
	EMPTY_NAME,         ///< 42704: the setting name is ''
};
struct PgSetConfigCall {
	bool qualified = false; ///< the call explicitly names pg_catalog
	PgSetConfigVerdict verdict = PgSetConfigVerdict::NOT_SET_CONFIG;
	PgSetConfigError error = PgSetConfigError::NONE;
	std::string message;     ///< LOCAL_ERROR: PostgreSQL's text, verbatim
	std::string name;        ///< TRACK: setting name, decoded, case as written
	bool value_null = false; ///< TRACK: the value is NULL (reset to the default)
	std::string value;       ///< TRACK: value, decoded
	std::string column;      ///< TRACK: name of the result column
};

/**
 * @brief Classifies a PostgreSQL query for set_config() tracking.
 *
 * Pure: no session state and no ProxySQL globals, so it can move to the ParserSQL repository
 * with its tests. Call it only for a query whose digest scan found set_config, pg_settings or
 * DO: anything ParserSQL does not parse in full is LOCK. Tracked-name lookup, ignored names and
 * value validation are the caller's.
 *
 * @param standard_conforming_strings The client's setting: when off, PostgreSQL reads '\' in
 *        plain strings as an escape and ParserSQL does not, so every call is LOCK.
 */
PgSetConfigCall parsersql_classify_set_config_pgsql(const char* query, size_t len,
	bool standard_conforming_strings);

UserVariableQueryDecision mysql_user_variable_query_disposition(
	const char* query, size_t query_length,
	bool must_classify_and_sync, bool plain_text_com_query,
	bool supported_user_variable_set);

UserVariableQueryDecision mysql_user_variable_raw_query_disposition(
	const char* query, size_t query_length,
	bool must_classify_and_sync, bool plain_text_com_query,
	bool supported_user_variable_set, bool digest_available);

bool parsersql_set_changes_user_variable_replay_context_mysql(
	const char* query, size_t query_length);

bool mysql_user_variable_is_replay_context_name(
	const char* variable, size_t variable_length);

bool mysql_user_variable_unsafe_query_locks_hostgroup(
	int query_rule_multiplex, bool already_locked);

bool mysql_user_variable_backend_result_requires_binding(
	bool backend_success, bool unsafe_fallback,
	bool replay_context_change, int query_rule_multiplex);

bool mysql_user_variable_fallback_uses_qpo_epilogue(
	bool unsafe_fallback, bool replay_context_change);

#endif
