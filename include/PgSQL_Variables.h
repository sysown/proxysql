#ifndef PGSQL_VARIABLES_H
#define PGSQL_VARIABLES_H

#include "proxysql.h"

#include <cstdint>
#include <vector>
#include <memory>

class PgSQL_Session;

extern void print_backtrace(void);

typedef bool (*pgsql_verify_var)(PgSQL_Session* session, int idx, uint32_t client_hash, uint32_t server_hash);
typedef bool (*pgsql_update_var)(PgSQL_Session* session, int idx, int &_rc);

/**
 * @brief True when `text` is one reset form: RESET x, RESET ALL, RESET TIME ZONE,
 *        SET [SESSION] x {TO|=} DEFAULT, SET TIME ZONE {DEFAULT|LOCAL}, SET NAMES DEFAULT or a bare
 *        SET NAMES.
 *
 * The backend puts such a setting back to its own start value, which is not this client's login
 * value when another client opened the connection: the startup option the connection was opened
 * with, or for a setting without one the server's default (which a configuration reload can
 * change). This only reads the syntax; what the reset leaves is the caller's business.
 *
 * @param text A digest or a raw statement text: case-insensitive, comments and one trailing ';' allowed.
 * @param all Set for RESET ALL.
 * @param idx The tracked setting, or PGSQL_NAME_LAST_HIGH_WM when it is untracked (or for RESET ALL).
 */
bool pgsql_classify_reset_form(const char* text, bool& all, int& idx);

/**
 * @brief D8: a statement that may follow a reset in a simple multi-statement query besides another reset
 *        form and a tracked SET: CLOSE, UNLISTEN, DISCARD SEQUENCES|TEMP|TEMPORARY|PLANS, DEALLOCATE,
 *        SELECT pg_advisory_unlock_all(), and SET SESSION AUTHORIZATION DEFAULT (a no-op in a session not
 *        locked on a hostgroup).
 * @param text One statement, NUL-terminated after it.
 */
bool pgsql_is_pool_cleanup(const char* text);

enum class PgSQL_App_Name_Set {
	OTHER,       // not a SET of the name; SET LOCAL and the reset forms are here too
	NAME,        // the name was read
	UNREADABLE   // a SET of the name whose value is in a form not read here (E'', $$, a list, ...)
};

/**
 * @brief Reads SET [SESSION] application_name {TO | =} value from the query text: the shared SET parser
 *        changes spaces and comments inside a literal.
 * @param text One statement, NUL-terminated after it.
 * @param scs_off standard_conforming_strings is off, so '\' in a literal is an escape.
 * @param name The name, or for UNREADABLE the value's text for the error message.
 */
PgSQL_App_Name_Set pgsql_read_set_application_name(const char* text, bool scs_off, std::string& name);

/** @brief Whether the text is SHOW application_name and nothing else. */
bool pgsql_is_show_application_name(const char* text);

/** @brief The name as PostgreSQL stores it: bytes outside printable ASCII as \xNN, then cut to 63 bytes. */
std::string pgsql_clean_application_name(const char* name);

/** @brief The value as an SQL literal that reads the same whatever standard_conforming_strings is. */
std::string pgsql_quote_literal(const std::string& value);

bool update_server_variable(PgSQL_Session* session, int idx, int &_rc);
bool verify_server_variable(PgSQL_Session* session, int idx, uint32_t client_hash, uint32_t server_hash);

class PgSQL_Variables {
	static pgsql_verify_var verifiers[PGSQL_NAME_LAST_HIGH_WM];
	static pgsql_update_var updaters[PGSQL_NAME_LAST_HIGH_WM];

public:
	std::string variables_regexp;
	// ignore_vars is a list of all variables that proxysql will parse but ignore its value
	std::vector<std::string> ignore_vars;
public:
	PgSQL_Variables();
	~PgSQL_Variables();

	/**
	 * @brief Builds the pattern that routes a SET digest to the tracked-variable path.
	 *
	 * The variable name must be followed by the end of the digest, whitespace or '='.
	 * A plain prefix test would also send untracked names such as 'timezone_abbreviations'
	 * or the custom 'timezone.foo' down that path, where they are forwarded without
	 * locking the hostgroup. '\b' is not enough either: '.' is a non-word character.
	 *
	 * @param vars_regexp Alternation of the tracked and ignored names ('variables_regexp').
	 * @return The pattern, to be matched case-insensitively with RE2::PartialMatch().
	 */
	static std::string build_set_tracked_vars_regexp(const std::string& vars_regexp);

	/**
	 * @brief True when the statement `text` holds is 'SET [LOCAL|SESSION] TRANSACTION ...'.
	 *
	 * That form, including 'TRANSACTION SNAPSHOT', changes only the current transaction.
	 * PostgreSQL accepts it only inside a transaction block, where the session already
	 * holds its backend, and outside one it is a no-op that only raises a WARNING. Nothing
	 * survives the transaction, so there is nothing to track and no reason to lock the
	 * hostgroup. TRANSACTION must follow SET or its one scope word directly: the session-wide
	 * 'SET SESSION CHARACTERISTICS AS TRANSACTION ...' does not match.
	 *
	 * The words are read as PostgreSQL's lexer reads them: case-insensitive, and separated by
	 * whitespace, line comments or block comments, which nest. Leading whitespace and comments
	 * are skipped. After TRANSACTION comes a separator, ';' or the end of the text, and only
	 * whitespace and comments may follow any ';' (quotes are not read, so none can hide one).
	 *
	 * @param text A query text or a digest (query_digests_keep_comment keeps block comments).
	 */
	static bool is_set_transaction_stmt(const char* text);

	/**
	 * @brief True when a SET is 'SET [LOCAL|SESSION] TRANSACTION ...'.
	 *
	 * Both the digest and the query text must pass is_set_transaction_stmt(). The digest
	 * alone is not enough: ParserSQL 1.1.0 (pgsql-query_processor_parser=1) digests
	 * 'SET SESSION CHARACTERISTICS AS TRANSACTION READ ONLY' as 'SET TRANSACTION READ ONLY'.
	 *
	 * @param digest Digest text of the query.
	 * @param query  Query text exactly as the client sent it, comments included.
	 */
	static bool is_set_transaction(const char* digest, const char* query);

	bool client_set_value(PgSQL_Session* session, int idx, const std::string& value, bool reorder_dynamic_variables_idx);
	bool client_set_hash_and_value(PgSQL_Session* session, int idx, const std::string& value, uint32_t hash);
	void client_reset_value(PgSQL_Session* session, int idx, bool reorder_dynamic_variables_idx);
	const char* client_get_value(PgSQL_Session* session, int idx) const;
	uint32_t client_get_hash(PgSQL_Session* session, int idx) const;

	void server_set_value(PgSQL_Session* session, int idx, const char* value, bool reorder_dynamic_variables_idx);
	void server_set_hash_and_value(PgSQL_Session* session, int idx, const char* value, uint32_t hash);
	void server_reset_value(PgSQL_Session* session, int idx, bool reorder_dynamic_variables_idx);
	const char* server_get_value(PgSQL_Session* session, int idx) const;
	uint32_t server_get_hash(PgSQL_Session* session, int idx) const;

	bool verify_variable(PgSQL_Session* session, int idx) const;
	bool update_variable(PgSQL_Session* session, session_status status, int &_rc);
};

#endif // PGSQL_VARIABLES_H
