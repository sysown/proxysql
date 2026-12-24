/**
 * @file pgsql_txn_state_unit-t.cpp
 * @brief Unit tests for PgSQL_TxnCmdParser and PgSQL_ExplicitTxnStateMgr.
 *
 * Tests the pure parsing logic of PgSQL_TxnCmdParser::parse() which tokenizes
 * SQL transaction commands and returns a TxnCmd struct with .type and .savepoint.
 *
 * Also tests the PgSQL_ExplicitTxnStateMgr state machine, including
 * handle_transaction(), savepoint management, reset_state(), accessors,
 * and fill_internal_session() JSON serialization. These tests require
 * a minimal PgSQL_Session with a wired-up client_myds->myconn chain.
 *
 * Also D8's count guard in PgSQL_Session::apply_multi_stmts(), driven on a
 * fabricated session (see the section above main()).
 */

#include "tap.h"
#include "test_globals.h"
#include "test_init.h"
#include "proxysql.h"
#include "PgSQL_ExplicitTxnStateMgr.h"
#include "PgSQL_Session.h"
#include "PgSQL_Data_Stream.h"
#include "PgSQL_Connection.h"
#include "PgSQL_Backend.h"
#include "PgSQL_Thread.h"
#include "c_tokenizer.h"
#include "../deps/json/json.hpp"

#include <cstring>
#include <string>

// ============================================================
// BEGIN variants
// ============================================================

static void test_parser_begin() {
	PgSQL_TxnCmdParser parser;
	auto result = parser.parse("BEGIN");
	ok(result.type == TxnCmd::Type::BEGIN, "parser: BEGIN recognized");
}

static void test_parser_begin_variants() {
	PgSQL_TxnCmdParser parser;

	auto r1 = parser.parse("BEGIN TRANSACTION");
	ok(r1.type == TxnCmd::Type::BEGIN, "parser: BEGIN TRANSACTION recognized");

	auto r2 = parser.parse("START TRANSACTION");
	ok(r2.type == TxnCmd::Type::BEGIN, "parser: START TRANSACTION recognized");

	auto r3 = parser.parse("begin");
	ok(r3.type == TxnCmd::Type::BEGIN, "parser: case-insensitive begin");

	auto r4 = parser.parse("Begin");
	ok(r4.type == TxnCmd::Type::BEGIN, "parser: mixed-case Begin");

	// START without TRANSACTION should be UNKNOWN
	auto r5 = parser.parse("START");
	ok(r5.type == TxnCmd::Type::UNKNOWN, "parser: bare START is UNKNOWN (needs TRANSACTION)");

	// BEGIN WORK is not standard PgSQL but test parser behavior
	auto r6 = parser.parse("BEGIN WORK");
	ok(r6.type == TxnCmd::Type::BEGIN, "parser: BEGIN WORK recognized");
}

// ============================================================
// COMMIT variants
// ============================================================

static void test_parser_commit() {
	PgSQL_TxnCmdParser parser;

	auto r1 = parser.parse("COMMIT");
	ok(r1.type == TxnCmd::Type::COMMIT, "parser: COMMIT recognized");

	auto r2 = parser.parse("commit");
	ok(r2.type == TxnCmd::Type::COMMIT, "parser: case-insensitive commit");

	// END is a synonym for COMMIT in PostgreSQL
	auto r3 = parser.parse("END");
	ok(r3.type == TxnCmd::Type::COMMIT, "parser: END recognized as COMMIT synonym");

	auto r4 = parser.parse("end");
	ok(r4.type == TxnCmd::Type::COMMIT, "parser: case-insensitive end");
}

// With pgsql-query_digests_keep_comment the digest keeps comments between the words.
static void test_parser_commit_comments() {
	PgSQL_TxnCmdParser parser;
	const auto is = [&](const char* q, TxnCmd::Type t) { return parser.parse(q).type == t; };
	ok(is("COMMIT AND CHAIN", TxnCmd::Type::COMMIT_AND_CHAIN) &&
		is("COMMIT /* c */ AND CHAIN", TxnCmd::Type::COMMIT_AND_CHAIN) &&
		is("COMMIT AND/* c */CHAIN", TxnCmd::Type::COMMIT_AND_CHAIN) &&
		is("COMMIT -- c\nAND CHAIN", TxnCmd::Type::COMMIT_AND_CHAIN) &&
		is("END /* a */ WORK /* b /* nested */ */ AND -- c\n CHAIN", TxnCmd::Type::COMMIT_AND_CHAIN),
		"parser: COMMIT AND CHAIN with comments between the words");
	ok(is("COMMIT /* c */ AND NO CHAIN", TxnCmd::Type::COMMIT) &&
		is("COMMIT /* c */ PREPARED ?", TxnCmd::Type::UNKNOWN) &&
		is("COMMIT /* c */", TxnCmd::Type::COMMIT),
		"parser: COMMIT with comments, AND NO CHAIN and COMMIT PREPARED");
	ok(is("PREPARE /* c */ TRANSACTION ?", TxnCmd::Type::COMMIT) &&
		is("PREPARE TRANSACTION /* c */ ?", TxnCmd::Type::COMMIT) &&
		is("PREPARE -- c\nTRANSACTION/* d */'g1'", TxnCmd::Type::COMMIT) &&
		is("PREPARE /* c */ p AS SELECT 1", TxnCmd::Type::UNKNOWN),
		"parser: PREPARE TRANSACTION with comments, SQL PREPARE is not");
}

// ============================================================
// ROLLBACK variants
// ============================================================

static void test_parser_rollback() {
	PgSQL_TxnCmdParser parser;

	auto r1 = parser.parse("ROLLBACK");
	ok(r1.type == TxnCmd::Type::ROLLBACK, "parser: ROLLBACK recognized");

	auto r2 = parser.parse("rollback");
	ok(r2.type == TxnCmd::Type::ROLLBACK, "parser: case-insensitive rollback");

	// ABORT is a synonym for ROLLBACK in PostgreSQL
	auto r3 = parser.parse("ABORT");
	ok(r3.type == TxnCmd::Type::ROLLBACK, "parser: ABORT recognized as ROLLBACK synonym");

	auto r4 = parser.parse("abort");
	ok(r4.type == TxnCmd::Type::ROLLBACK, "parser: case-insensitive abort");

	// ROLLBACK WORK / ROLLBACK TRANSACTION
	auto r5 = parser.parse("ROLLBACK WORK");
	ok(r5.type == TxnCmd::Type::ROLLBACK, "parser: ROLLBACK WORK recognized");

	auto r6 = parser.parse("ROLLBACK TRANSACTION");
	ok(r6.type == TxnCmd::Type::ROLLBACK, "parser: ROLLBACK TRANSACTION recognized");
}

// ============================================================
// ROLLBACK AND CHAIN
// ============================================================

static void test_parser_rollback_and_chain() {
	PgSQL_TxnCmdParser parser;

	auto r1 = parser.parse("ROLLBACK AND CHAIN");
	ok(r1.type == TxnCmd::Type::ROLLBACK_AND_CHAIN, "parser: ROLLBACK AND CHAIN recognized");

	auto r2 = parser.parse("rollback and chain");
	ok(r2.type == TxnCmd::Type::ROLLBACK_AND_CHAIN, "parser: case-insensitive rollback and chain");

	// ABORT AND CHAIN should also work (ABORT is synonym)
	auto r3 = parser.parse("ABORT AND CHAIN");
	ok(r3.type == TxnCmd::Type::ROLLBACK_AND_CHAIN, "parser: ABORT AND CHAIN recognized");
}

// ============================================================
// SAVEPOINT
// ============================================================

static void test_parser_savepoint() {
	PgSQL_TxnCmdParser parser;

	auto r1 = parser.parse("SAVEPOINT sp1");
	ok(r1.type == TxnCmd::Type::SAVEPOINT, "parser: SAVEPOINT recognized");
	ok(r1.savepoint == "sp1", "parser: savepoint name 'sp1' extracted");

	auto r2 = parser.parse("SAVEPOINT my_save_point");
	ok(r2.type == TxnCmd::Type::SAVEPOINT, "parser: SAVEPOINT with underscore name");
	ok(r2.savepoint == "my_save_point", "parser: savepoint name 'my_save_point' extracted");

	auto r3 = parser.parse("savepoint SP1");
	ok(r3.type == TxnCmd::Type::SAVEPOINT, "parser: case-insensitive savepoint keyword");
	ok(r3.savepoint == "sp1", "parser: unquoted savepoint name folds to lowercase");
}

// ============================================================
// ROLLBACK TO SAVEPOINT
// ============================================================

static void test_parser_rollback_to_savepoint() {
	PgSQL_TxnCmdParser parser;

	auto r1 = parser.parse("ROLLBACK TO SAVEPOINT sp1");
	ok(r1.type == TxnCmd::Type::ROLLBACK_TO, "parser: ROLLBACK TO SAVEPOINT recognized");
	ok(r1.savepoint == "sp1", "parser: ROLLBACK TO SAVEPOINT extracts name");

	// Without SAVEPOINT keyword
	auto r2 = parser.parse("ROLLBACK TO sp1");
	ok(r2.type == TxnCmd::Type::ROLLBACK_TO, "parser: ROLLBACK TO sp1 (no SAVEPOINT keyword)");
	ok(r2.savepoint == "sp1", "parser: ROLLBACK TO extracts name without SAVEPOINT keyword");

	// Case insensitive
	auto r3 = parser.parse("rollback to savepoint SP2");
	ok(r3.type == TxnCmd::Type::ROLLBACK_TO, "parser: case-insensitive rollback to savepoint");
	ok(r3.savepoint == "sp2", "parser: unquoted name folds to lowercase in rollback to");
}

// ============================================================
// RELEASE SAVEPOINT
// ============================================================

static void test_parser_release_savepoint() {
	PgSQL_TxnCmdParser parser;

	auto r1 = parser.parse("RELEASE SAVEPOINT sp1");
	ok(r1.type == TxnCmd::Type::RELEASE, "parser: RELEASE SAVEPOINT recognized");
	ok(r1.savepoint == "sp1", "parser: RELEASE SAVEPOINT extracts name");

	// Without SAVEPOINT keyword
	auto r2 = parser.parse("RELEASE sp1");
	ok(r2.type == TxnCmd::Type::RELEASE, "parser: RELEASE sp1 (no SAVEPOINT keyword)");
	ok(r2.savepoint == "sp1", "parser: RELEASE extracts name without SAVEPOINT keyword");

	// Case insensitive
	auto r3 = parser.parse("release savepoint SP2");
	ok(r3.type == TxnCmd::Type::RELEASE, "parser: case-insensitive release savepoint");
	ok(r3.savepoint == "sp2", "parser: unquoted name folds to lowercase in release");
}

// ============================================================
// Non-transaction commands and edge cases
// ============================================================

static void test_parser_non_txn_commands() {
	PgSQL_TxnCmdParser parser;

	auto r1 = parser.parse("SELECT 1");
	ok(r1.type == TxnCmd::Type::UNKNOWN, "parser: SELECT is UNKNOWN");

	auto r2 = parser.parse("INSERT INTO t VALUES (1)");
	ok(r2.type == TxnCmd::Type::UNKNOWN, "parser: INSERT is UNKNOWN");

	auto r3 = parser.parse("SET search_path TO public");
	ok(r3.type == TxnCmd::Type::UNKNOWN, "parser: SET is UNKNOWN");
}

static void test_parser_empty_and_whitespace() {
	PgSQL_TxnCmdParser parser;

	auto r1 = parser.parse("");
	ok(r1.type == TxnCmd::Type::UNKNOWN, "parser: empty input = UNKNOWN");

	auto r2 = parser.parse("   ");
	ok(r2.type == TxnCmd::Type::UNKNOWN, "parser: whitespace-only = UNKNOWN");
}

static void test_parser_semicolons() {
	PgSQL_TxnCmdParser parser;

	auto r1 = parser.parse("BEGIN;");
	ok(r1.type == TxnCmd::Type::BEGIN, "parser: BEGIN with trailing semicolon");

	auto r2 = parser.parse("COMMIT;");
	ok(r2.type == TxnCmd::Type::COMMIT, "parser: COMMIT with trailing semicolon");

	auto r3 = parser.parse("ROLLBACK;");
	ok(r3.type == TxnCmd::Type::ROLLBACK, "parser: ROLLBACK with trailing semicolon");
}

static void test_parser_leading_whitespace() {
	PgSQL_TxnCmdParser parser;

	auto r1 = parser.parse("  BEGIN");
	ok(r1.type == TxnCmd::Type::BEGIN, "parser: leading whitespace before BEGIN");

	auto r2 = parser.parse("\tCOMMIT");
	ok(r2.type == TxnCmd::Type::COMMIT, "parser: leading tab before COMMIT");
}

static void test_parser_reuse() {
	// Verify parser can be reused for multiple parses
	PgSQL_TxnCmdParser parser;

	auto r1 = parser.parse("BEGIN");
	ok(r1.type == TxnCmd::Type::BEGIN, "parser reuse: first parse BEGIN");

	auto r2 = parser.parse("COMMIT");
	ok(r2.type == TxnCmd::Type::COMMIT, "parser reuse: second parse COMMIT");

	auto r3 = parser.parse("SAVEPOINT sp1");
	ok(r3.type == TxnCmd::Type::SAVEPOINT, "parser reuse: third parse SAVEPOINT");
	ok(r3.savepoint == "sp1", "parser reuse: savepoint name correct after reuse");

	auto r4 = parser.parse("ROLLBACK TO sp1");
	ok(r4.type == TxnCmd::Type::ROLLBACK_TO, "parser reuse: fourth parse ROLLBACK TO");
	ok(r4.savepoint == "sp1", "parser reuse: rollback to name correct after reuse");
}

// ============================================================
// PgSQL_ExplicitTxnStateMgr — State Machine Tests
// ============================================================

/**
 * @brief Helper: Create a minimal PgSQL_Session suitable for state manager testing.
 *
 * Allocates a PgSQL_Session, sets connections_handler=true to avoid
 * PgHGM dereference in destructor, creates a client data stream and
 * connection, and wires them together.
 *
 * @return Pointer to the newly created session. Caller must use
 *         destroy_test_session() to clean up.
 */
static PgSQL_Session* create_test_session() {
	PgSQL_Session* sess = new PgSQL_Session();
	// Prevent destructor from dereferencing PgHGM (which is nullptr in tests)
	sess->connections_handler = true;

	// Create client data stream and connection
	PgSQL_Data_Stream* ds = new PgSQL_Data_Stream();
	ds->myds_type = MYDS_FRONTEND;
	PgSQL_Connection* conn = new PgSQL_Connection(true);
	ds->myconn = conn;

	// Populate critical variables (indices 0..PGSQL_NAME_LAST_LOW_WM-1).
	// The state manager's start_transaction() asserts that these have
	// non-zero hashes. Use the default values from pgsql_tracked_variables[].
	for (int idx = 0; idx < PGSQL_NAME_LAST_LOW_WM; idx++) {
		const char* def_val = pgsql_tracked_variables[idx].default_value;
		conn->variables[idx].value = strdup(def_val);
		conn->var_hash[idx] = SpookyHash::Hash32(def_val, strlen(def_val), 10);
	}

	sess->client_myds = ds;

	// Create a backend with server_myds->myconn for verify_server_variables()
	// and rollback(). In DEBUG builds, commit() and rollback() call
	// verify_server_variables() which dereferences session->mybe->server_myds->myconn.
	PgSQL_Backend* be = new PgSQL_Backend();
	PgSQL_Data_Stream* server_ds = new PgSQL_Data_Stream();
	PgSQL_Connection* server_conn = new PgSQL_Connection(false);
	// Populate server connection with same critical variables
	for (int idx = 0; idx < PGSQL_NAME_LAST_LOW_WM; idx++) {
		const char* def_val = pgsql_tracked_variables[idx].default_value;
		server_conn->variables[idx].value = strdup(def_val);
		server_conn->var_hash[idx] = SpookyHash::Hash32(def_val, strlen(def_val), 10);
	}
	server_ds->myconn = server_conn;
	be->server_myds = server_ds;
	sess->mybe = be;

	return sess;
}

/**
 * @brief Helper: Safely destroy a test session created by create_test_session().
 *
 * Sets client_myds to nullptr before destruction to avoid the session
 * destructor calling myconn->reset() (which asserts on startup_parameters).
 * Manually cleans up the data stream and connection.
 */
static void destroy_test_session(PgSQL_Session* sess) {
	// Clean up backend before session destruction
	if (sess->mybe) {
		PgSQL_Backend* be = sess->mybe;
		if (be->server_myds) {
			PgSQL_Data_Stream* sds = be->server_myds;
			if (sds->myconn) {
				delete sds->myconn;
				sds->myconn = nullptr;
			}
			be->server_myds = nullptr;
			delete sds;
		}
		sess->mybe = nullptr;
		delete be;
	}
	if (sess->client_myds) {
		PgSQL_Data_Stream* ds = sess->client_myds;
		// Detach connection before data stream destruction to avoid
		// the data stream destructor also deleting it
		PgSQL_Connection* conn = ds->myconn;
		ds->myconn = nullptr;
		delete conn;
		sess->client_myds = nullptr;
		delete ds;
	}
	delete sess;
}

// ============================================================
// Accessors on empty state (nullptr session is safe)
// ============================================================

static void test_statemgr_initial_state() {
	PgSQL_ExplicitTxnStateMgr mgr(nullptr);
	ok(mgr.is_in_transaction() == false, "statemgr: initially not in transaction");
	ok(mgr.get_savepoint_count() == 0, "statemgr: initially zero savepoints");
}

static void test_statemgr_reset_empty() {
	PgSQL_ExplicitTxnStateMgr mgr(nullptr);
	// reset_state() on empty state should be a no-op (no crash)
	mgr.reset_state();
	ok(mgr.is_in_transaction() == false, "statemgr: still not in transaction after reset on empty");
	ok(mgr.get_savepoint_count() == 0, "statemgr: still zero savepoints after reset on empty");
}

static void test_statemgr_fill_internal_session_empty() {
	PgSQL_ExplicitTxnStateMgr mgr(nullptr);
	nlohmann::json j;
	mgr.fill_internal_session(j);
	// When not in a transaction, fill_internal_session should not add anything
	ok(j.empty(), "statemgr: fill_internal_session produces empty JSON when no transaction");
}

// ============================================================
// handle_transaction() — unknown command
// ============================================================

static void test_statemgr_handle_unknown() {
	PgSQL_ExplicitTxnStateMgr mgr(nullptr);
	bool result = mgr.handle_transaction("SELECT 1");
	ok(result == false, "statemgr: handle_transaction returns false for unknown command");
	ok(mgr.is_in_transaction() == false, "statemgr: not in transaction after unknown command");
}

// ============================================================
// BEGIN / COMMIT lifecycle
// ============================================================

static void test_statemgr_begin_commit() {
	PgSQL_Session* sess = create_test_session();
	PgSQL_ExplicitTxnStateMgr* mgr = sess->transaction_state_manager;

	bool r1 = mgr->handle_transaction("BEGIN");
	ok(r1 == true, "statemgr: BEGIN returns true");
	ok(mgr->is_in_transaction() == true, "statemgr: in transaction after BEGIN");
	ok(mgr->get_savepoint_count() == 0, "statemgr: zero savepoints after BEGIN");

	bool r2 = mgr->handle_transaction("COMMIT");
	ok(r2 == true, "statemgr: COMMIT returns true");
	ok(mgr->is_in_transaction() == false, "statemgr: not in transaction after COMMIT");
	ok(mgr->get_savepoint_count() == 0, "statemgr: zero savepoints after COMMIT");

	destroy_test_session(sess);
}

// ============================================================
// BEGIN / ROLLBACK lifecycle
// ============================================================

static void test_statemgr_begin_rollback() {
	PgSQL_Session* sess = create_test_session();
	PgSQL_ExplicitTxnStateMgr* mgr = sess->transaction_state_manager;

	mgr->handle_transaction("BEGIN");
	ok(mgr->is_in_transaction() == true, "statemgr: in transaction after BEGIN (rollback test)");

	bool r1 = mgr->handle_transaction("ROLLBACK");
	ok(r1 == true, "statemgr: ROLLBACK returns true");
	ok(mgr->is_in_transaction() == false, "statemgr: not in transaction after ROLLBACK");

	destroy_test_session(sess);
}

// ============================================================
// BEGIN / ROLLBACK AND CHAIN lifecycle
// ============================================================

static void test_statemgr_rollback_and_chain() {
	PgSQL_Session* sess = create_test_session();
	PgSQL_ExplicitTxnStateMgr* mgr = sess->transaction_state_manager;

	mgr->handle_transaction("BEGIN");
	ok(mgr->is_in_transaction() == true, "statemgr: in transaction before ROLLBACK AND CHAIN");

	bool r1 = mgr->handle_transaction("ROLLBACK AND CHAIN");
	ok(r1 == true, "statemgr: ROLLBACK AND CHAIN returns true");
	// ROLLBACK AND CHAIN keeps the initial snapshot (stays in transaction)
	ok(mgr->is_in_transaction() == true, "statemgr: still in transaction after ROLLBACK AND CHAIN");
	ok(mgr->get_savepoint_count() == 0, "statemgr: savepoints cleared after ROLLBACK AND CHAIN");

	// Clean up by committing
	mgr->handle_transaction("COMMIT");
	ok(mgr->is_in_transaction() == false, "statemgr: not in transaction after final COMMIT");

	destroy_test_session(sess);
}

// ============================================================
// SAVEPOINT management
// ============================================================

static void test_statemgr_savepoint_add() {
	PgSQL_Session* sess = create_test_session();
	PgSQL_ExplicitTxnStateMgr* mgr = sess->transaction_state_manager;

	mgr->handle_transaction("BEGIN");

	bool r1 = mgr->handle_transaction("SAVEPOINT sp1");
	ok(r1 == true, "statemgr: SAVEPOINT sp1 returns true");
	ok(mgr->get_savepoint_count() == 1, "statemgr: one savepoint after SAVEPOINT sp1");

	bool r2 = mgr->handle_transaction("SAVEPOINT sp2");
	ok(r2 == true, "statemgr: SAVEPOINT sp2 returns true");
	ok(mgr->get_savepoint_count() == 2, "statemgr: two savepoints after SAVEPOINT sp2");

	// PostgreSQL allows a duplicate name: it is pushed, and the newest one is used
	bool r3 = mgr->handle_transaction("SAVEPOINT sp1");
	ok(r3 == true, "statemgr: duplicate SAVEPOINT sp1 returns true");
	ok(mgr->get_savepoint_count() == 3, "statemgr: three savepoints after duplicate");

	mgr->handle_transaction("COMMIT");
	ok(mgr->get_savepoint_count() == 0, "statemgr: zero savepoints after COMMIT");

	destroy_test_session(sess);
}

// ============================================================
// RELEASE SAVEPOINT
// ============================================================

static void test_statemgr_release_savepoint() {
	PgSQL_Session* sess = create_test_session();
	PgSQL_ExplicitTxnStateMgr* mgr = sess->transaction_state_manager;

	mgr->handle_transaction("BEGIN");
	mgr->handle_transaction("SAVEPOINT sp1");
	mgr->handle_transaction("SAVEPOINT sp2");
	ok(mgr->get_savepoint_count() == 2, "statemgr: two savepoints before RELEASE");

	// Release sp1 — this should also remove sp2 (everything after sp1)
	bool r1 = mgr->handle_transaction("RELEASE SAVEPOINT sp1");
	ok(r1 == true, "statemgr: RELEASE SAVEPOINT sp1 returns true");
	ok(mgr->get_savepoint_count() == 0, "statemgr: zero savepoints after RELEASE sp1 (removes sp1 and later)");
	ok(mgr->is_in_transaction() == true, "statemgr: still in transaction after RELEASE");

	// Release non-existent savepoint should fail
	bool r2 = mgr->handle_transaction("RELEASE SAVEPOINT nonexistent");
	ok(r2 == false, "statemgr: RELEASE non-existent savepoint returns false");

	mgr->handle_transaction("COMMIT");
	destroy_test_session(sess);
}

// ============================================================
// ROLLBACK TO SAVEPOINT
// ============================================================

static void test_statemgr_rollback_to_savepoint() {
	PgSQL_Session* sess = create_test_session();
	PgSQL_ExplicitTxnStateMgr* mgr = sess->transaction_state_manager;

	mgr->handle_transaction("BEGIN");
	mgr->handle_transaction("SAVEPOINT sp1");
	mgr->handle_transaction("SAVEPOINT sp2");
	mgr->handle_transaction("SAVEPOINT sp3");
	ok(mgr->get_savepoint_count() == 3, "statemgr: three savepoints before ROLLBACK TO");

	// Rollback to sp2 — this removes sp3 and keeps sp2 itself, as PostgreSQL does
	bool r1 = mgr->handle_transaction("ROLLBACK TO SAVEPOINT sp2");
	ok(r1 == true, "statemgr: ROLLBACK TO sp2 returns true");
	ok(mgr->get_savepoint_count() == 2, "statemgr: two savepoints after ROLLBACK TO sp2 (sp2 kept)");
	ok(mgr->is_in_transaction() == true, "statemgr: still in transaction after ROLLBACK TO");

	// Rollback to non-existent savepoint should fail
	bool r2 = mgr->handle_transaction("ROLLBACK TO SAVEPOINT nonexistent");
	ok(r2 == false, "statemgr: ROLLBACK TO non-existent savepoint returns false");

	mgr->handle_transaction("COMMIT");
	destroy_test_session(sess);
}

// ============================================================
// ROLLBACK while the client and backend records disagree
// ============================================================

static void set_record(PgSQL_Connection* conn, int idx, const char* value) {
	free(conn->variables[idx].value);
	conn->variables[idx].value = strdup(value);
	conn->var_hash[idx] = SpookyHash::Hash32(value, strlen(value), 10);
}

// A connection reset can be put off until a transaction ends, so inside one the client's record of
// a setting and the backend's can differ. ROLLBACK used to assert they were equal, which aborted the
// proxy. It must instead put both back to the value from BEGIN, which is where ROLLBACK leaves the
// backend.
static void test_statemgr_rollback_records_apart() {
	PgSQL_Session* sess = create_test_session();
	PgSQL_ExplicitTxnStateMgr* mgr = sess->transaction_state_manager;
	PgSQL_Connection* client = sess->client_myds->myconn;
	PgSQL_Connection* server = sess->mybe->server_myds->myconn;
	const uint32_t at_begin = client->var_hash[PGSQL_TIMEZONE];

	mgr->handle_transaction("BEGIN");
	set_record(client, PGSQL_TIMEZONE, "UTC");  // client moved, backend record left behind
	ok(mgr->handle_transaction("ROLLBACK") == true, "statemgr: ROLLBACK with client record ahead of backend");
	ok(client->var_hash[PGSQL_TIMEZONE] == at_begin && server->var_hash[PGSQL_TIMEZONE] == at_begin,
		"statemgr: both records back to the BEGIN value (client was ahead)");

	mgr->handle_transaction("BEGIN");
	set_record(server, PGSQL_TIMEZONE, "UTC");  // backend moved, client record unchanged
	ok(mgr->handle_transaction("ROLLBACK") == true, "statemgr: ROLLBACK with backend record ahead of client");
	ok(client->var_hash[PGSQL_TIMEZONE] == at_begin && server->var_hash[PGSQL_TIMEZONE] == at_begin,
		"statemgr: both records back to the BEGIN value (backend was ahead)");

	destroy_test_session(sess);
}

static void test_statemgr_rollback_to_savepoint_records_apart() {
	PgSQL_Session* sess = create_test_session();
	PgSQL_ExplicitTxnStateMgr* mgr = sess->transaction_state_manager;
	PgSQL_Connection* client = sess->client_myds->myconn;
	PgSQL_Connection* server = sess->mybe->server_myds->myconn;
	const uint32_t at_savepoint = client->var_hash[PGSQL_TIMEZONE];

	mgr->handle_transaction("BEGIN");
	mgr->handle_transaction("SAVEPOINT sp");
	set_record(client, PGSQL_TIMEZONE, "UTC");
	ok(mgr->handle_transaction("ROLLBACK TO SAVEPOINT sp") == true,
		"statemgr: ROLLBACK TO SAVEPOINT with client and backend records apart");
	ok(client->var_hash[PGSQL_TIMEZONE] == at_savepoint && server->var_hash[PGSQL_TIMEZONE] == at_savepoint,
		"statemgr: both records back to the SAVEPOINT value");

	mgr->handle_transaction("COMMIT");
	destroy_test_session(sess);
}

// ============================================================
// An extended frame's implicit transaction
// ============================================================

static bool record_is(PgSQL_Connection* conn, int idx, const char* value) {
	return conn->variables[idx].value && strcmp(conn->variables[idx].value, value) == 0 &&
		conn->var_hash[idx] == SpookyHash::Hash32(value, strlen(value), 10);
}

// What a successful extended SET does: both copies take the value (extq_apply_pending_var()).
static void set_both(PgSQL_Session* sess, int idx, const char* value) {
	set_record(sess->client_myds->myconn, idx, value);
	set_record(sess->mybe->server_myds->myconn, idx, value);
}

static bool both_are(PgSQL_Session* sess, int idx, const char* value) {
	return record_is(sess->client_myds->myconn, idx, value) &&
		record_is(sess->mybe->server_myds->myconn, idx, value);
}

// [SET TimeZone TO 'Europe/Paris', SELECT 1/0] Sync: PostgreSQL rolls the SET back with the frame.
static void test_statemgr_implicit_then_failed_restores() {
	PgSQL_Session* sess = create_test_session();
	PgSQL_ExplicitTxnStateMgr* mgr = sess->transaction_state_manager;
	set_both(sess, PGSQL_TIMEZONE, "UTC");

	mgr->begin_implicit();
	ok(mgr->has_implicit() == true && mgr->is_in_transaction() == false,
		"statemgr: an implicit snapshot is not an explicit transaction");
	set_both(sess, PGSQL_TIMEZONE, "Europe/Paris");
	mgr->resolve_implicit(true);
	ok(both_are(sess, PGSQL_TIMEZONE, "UTC"), "statemgr: failed frame puts both copies back to UTC");
	ok(mgr->has_implicit() == false && mgr->is_in_transaction() == false,
		"statemgr: no snapshot left after the failed frame");

	destroy_test_session(sess);
}

// [SET TimeZone TO 'Europe/Paris'] Sync: the frame commits, the SET stays.
static void test_statemgr_implicit_then_ok_drops() {
	PgSQL_Session* sess = create_test_session();
	PgSQL_ExplicitTxnStateMgr* mgr = sess->transaction_state_manager;
	set_both(sess, PGSQL_TIMEZONE, "UTC");

	mgr->begin_implicit();
	set_both(sess, PGSQL_TIMEZONE, "Europe/Paris");
	mgr->resolve_implicit(false);
	ok(both_are(sess, PGSQL_TIMEZONE, "Europe/Paris"), "statemgr: committed frame keeps Europe/Paris");
	ok(mgr->has_implicit() == false && mgr->is_in_transaction() == false,
		"statemgr: no snapshot left after the committed frame");

	destroy_test_session(sess);
}

// [SET TimeZone TO 'Europe/Paris', BEGIN] Sync, then ROLLBACK: PostgreSQL makes the SET part of the
// transaction the BEGIN opens, so the ROLLBACK undoes it.
static void test_statemgr_implicit_then_begin_adopts() {
	PgSQL_Session* sess = create_test_session();
	PgSQL_ExplicitTxnStateMgr* mgr = sess->transaction_state_manager;
	set_both(sess, PGSQL_TIMEZONE, "UTC");

	mgr->begin_implicit();
	set_both(sess, PGSQL_TIMEZONE, "Europe/Paris");
	ok(mgr->handle_transaction("BEGIN") == true && mgr->is_in_transaction() == true && mgr->has_implicit() == false,
		"statemgr: BEGIN turns the implicit snapshot into the transaction's");
	mgr->adopt_implicit();
	ok(mgr->is_in_transaction() == true, "statemgr: still in the transaction after adopt_implicit");
	mgr->handle_transaction("ROLLBACK");
	ok(both_are(sess, PGSQL_TIMEZONE, "UTC") && mgr->is_in_transaction() == false,
		"statemgr: ROLLBACK puts both copies back to the value before the frame");

	destroy_test_session(sess);
}

// [SET a, BEGIN, COMMIT, SET b, SELECT 1/0] Sync: the COMMIT keeps SET a; SET b starts a new implicit
// transaction, which the error rolls back.
static void test_statemgr_implicit_after_commit_is_new() {
	PgSQL_Session* sess = create_test_session();
	PgSQL_ExplicitTxnStateMgr* mgr = sess->transaction_state_manager;
	set_both(sess, PGSQL_TIMEZONE, "UTC");

	mgr->begin_implicit();
	set_both(sess, PGSQL_TIMEZONE, "Europe/Paris");
	mgr->handle_transaction("BEGIN");
	mgr->handle_transaction("COMMIT");
	ok(mgr->has_implicit() == false && mgr->is_in_transaction() == false,
		"statemgr: nothing tracked after the frame's COMMIT");
	mgr->begin_implicit();
	set_both(sess, PGSQL_TIMEZONE, "America/New_York");
	ok(mgr->has_implicit() == true, "statemgr: the SET after the COMMIT starts a new implicit snapshot");
	mgr->resolve_implicit(true);
	ok(both_are(sess, PGSQL_TIMEZONE, "Europe/Paris"), "statemgr: failed frame keeps the committed Europe/Paris");

	destroy_test_session(sess);
}

// ProxySQL ends a frame's implicit transaction itself (txn_state_for_local_error() on a stale 'T',
// end_poisoned_transaction()): the backend that ran the SET is dropped, so the SET is undone.
static void test_rollback_tracked_txn_state_restores_implicit() {
	PgSQL_Session* sess = create_test_session();
	PgSQL_ExplicitTxnStateMgr* mgr = sess->transaction_state_manager;
	set_both(sess, PGSQL_TIMEZONE, "UTC");

	mgr->begin_implicit();
	set_both(sess, PGSQL_TIMEZONE, "Europe/Paris");
	sess->rollback_tracked_txn_state();
	ok(both_are(sess, PGSQL_TIMEZONE, "UTC") && mgr->has_implicit() == false,
		"statemgr: rollback_tracked_txn_state() puts an implicit snapshot's SET back on both copies");

	destroy_test_session(sess);
}

// ============================================================
// COMMIT in an aborted transaction; PREPARE TRANSACTION (D4)
// ============================================================

// BEGIN at UTC; SET TimeZone 'Europe/Paris'; SAVEPOINT a; SET 'America/New_York'; an error (the
// abort puts back the savepoint's Europe/Paris); then `end`. PostgreSQL answers it with ROLLBACK, so
// both copies go back to UTC. AND CHAIN then opens the next transaction at once.
static void aborted_end_restores(const char* end) {
	PgSQL_Session* sess = create_test_session();
	PgSQL_ExplicitTxnStateMgr* mgr = sess->transaction_state_manager;
	set_both(sess, PGSQL_TIMEZONE, "UTC");

	mgr->handle_transaction("BEGIN");
	set_both(sess, PGSQL_TIMEZONE, "Europe/Paris");
	mgr->handle_transaction("SAVEPOINT a");
	set_both(sess, PGSQL_TIMEZONE, "America/New_York");
	mgr->set_aborted(true);
	mgr->handle_transaction(end);
	const bool chain = strstr(end, "AND CHAIN") != nullptr;
	ok(both_are(sess, PGSQL_TIMEZONE, "UTC") && mgr->is_in_transaction() == chain,
		"statemgr: '%s' in an aborted transaction is a rollback (both copies back to UTC)", end);

	mgr->reset_state();
	destroy_test_session(sess);
}

static void test_aborted_commit_restores() { aborted_end_restores("COMMIT"); }
static void test_aborted_end_restores() { aborted_end_restores("END"); }
static void test_aborted_commit_and_chain_restores() { aborted_end_restores("COMMIT AND CHAIN"); }
static void test_prepare_transaction_aborted_restores() { aborted_end_restores("PREPARE TRANSACTION ?"); }

// Not aborted: PREPARE TRANSACTION keeps the session's SETs, as COMMIT does.
static void test_prepare_transaction_is_commit() {
	PgSQL_TxnCmdParser parser;
	ok(parser.parse("PREPARE TRANSACTION 'g1'").type == TxnCmd::Type::COMMIT &&
		parser.parse("prepare transaction ?").type == TxnCmd::Type::COMMIT &&
		parser.parse("PREPARE TRANSACTION'g1'").type == TxnCmd::Type::COMMIT &&
		parser.parse("PREPARE p AS SELECT 1").type == TxnCmd::Type::UNKNOWN &&
		parser.parse("PREPARE transactions AS SELECT 1").type == TxnCmd::Type::UNKNOWN,
		"parser: PREPARE TRANSACTION is a COMMIT, SQL PREPARE is not");

	PgSQL_Session* sess = create_test_session();
	PgSQL_ExplicitTxnStateMgr* mgr = sess->transaction_state_manager;
	set_both(sess, PGSQL_TIMEZONE, "UTC");

	mgr->handle_transaction("BEGIN");
	set_both(sess, PGSQL_TIMEZONE, "Europe/Paris");
	ok(mgr->handle_transaction("PREPARE TRANSACTION ?") == true && mgr->is_in_transaction() == false &&
		both_are(sess, PGSQL_TIMEZONE, "Europe/Paris"),
		"statemgr: PREPARE TRANSACTION ends the transaction and keeps Europe/Paris");

	destroy_test_session(sess);
}

// COMMIT PREPARED and ROLLBACK PREPARED finish a prepared transaction, not the session's: no setting changes.
static void test_commit_rollback_prepared_ignored() {
	PgSQL_TxnCmdParser parser;
	ok(parser.parse("COMMIT PREPARED 'g1'").type == TxnCmd::Type::UNKNOWN &&
		parser.parse("commit prepared ?").type == TxnCmd::Type::UNKNOWN &&
		parser.parse("COMMIT PREPARED'g1'").type == TxnCmd::Type::UNKNOWN &&
		parser.parse("ROLLBACK PREPARED 'g1'").type == TxnCmd::Type::UNKNOWN &&
		parser.parse("rollback prepared ?").type == TxnCmd::Type::UNKNOWN &&
		parser.parse("ROLLBACK PREPARED'g1'").type == TxnCmd::Type::UNKNOWN &&
		parser.parse("COMMIT").type == TxnCmd::Type::COMMIT &&
		parser.parse("COMMIT;").type == TxnCmd::Type::COMMIT &&
		parser.parse("COMMIT AND CHAIN").type == TxnCmd::Type::COMMIT_AND_CHAIN &&
		parser.parse("END TRANSACTION").type == TxnCmd::Type::COMMIT &&
		parser.parse("ROLLBACK").type == TxnCmd::Type::ROLLBACK &&
		parser.parse("ROLLBACK WORK").type == TxnCmd::Type::ROLLBACK,
		"parser: COMMIT PREPARED and ROLLBACK PREPARED are not a COMMIT or ROLLBACK");

	// [SET TimeZone TO 'Europe/Paris', ROLLBACK PREPARED 'g1'] Sync where PostgreSQL runs it: the frame commits the SET.
	PgSQL_Session* sess = create_test_session();
	PgSQL_ExplicitTxnStateMgr* mgr = sess->transaction_state_manager;
	set_both(sess, PGSQL_TIMEZONE, "UTC");
	mgr->begin_implicit();
	set_both(sess, PGSQL_TIMEZONE, "Europe/Paris");
	const bool rp = mgr->handle_transaction("ROLLBACK PREPARED ?");
	const bool cp = mgr->handle_transaction("COMMIT PREPARED ?");
	ok(rp == false && cp == false && mgr->has_implicit() && both_are(sess, PGSQL_TIMEZONE, "Europe/Paris"),
		"statemgr: ROLLBACK PREPARED and COMMIT PREPARED leave the snapshot and Europe/Paris");

	destroy_test_session(sess);
}

// PostgreSQL leaves the aborted state at a successful ROLLBACK TO: a COMMIT after it commits.
static void test_rollback_to_clears_aborted() {
	PgSQL_Session* sess = create_test_session();
	PgSQL_ExplicitTxnStateMgr* mgr = sess->transaction_state_manager;
	set_both(sess, PGSQL_TIMEZONE, "UTC");

	mgr->handle_transaction("BEGIN");
	mgr->handle_transaction("SAVEPOINT a");
	set_both(sess, PGSQL_TIMEZONE, "Europe/Paris");
	mgr->set_aborted(true);
	mgr->handle_transaction("ROLLBACK TO a");
	set_both(sess, PGSQL_TIMEZONE, "America/New_York");
	mgr->handle_transaction("COMMIT");
	ok(both_are(sess, PGSQL_TIMEZONE, "America/New_York") && mgr->is_in_transaction() == false,
		"statemgr: COMMIT after ROLLBACK TO in an aborted transaction keeps the later SET");

	destroy_test_session(sess);
}

// The abort itself puts the settings back, as PostgreSQL's AbortTransaction / AbortSubTransaction do:
// to the newest savepoint's values, else to BEGIN's. Nothing is popped.

// (a) No savepoint: BEGIN at Paris, SET New York, error.
static void test_abort_restores_begin() {
	PgSQL_Session* sess = create_test_session();
	PgSQL_ExplicitTxnStateMgr* mgr = sess->transaction_state_manager;
	set_both(sess, PGSQL_TIMEZONE, "Europe/Paris");

	mgr->handle_transaction("BEGIN");
	set_both(sess, PGSQL_TIMEZONE, "America/New_York");
	mgr->set_aborted(true);
	ok(both_are(sess, PGSQL_TIMEZONE, "Europe/Paris") && mgr->is_in_transaction() == true,
		"statemgr: the abort puts both copies back to the BEGIN value and keeps the transaction");
	mgr->handle_transaction("COMMIT");
	ok(both_are(sess, PGSQL_TIMEZONE, "Europe/Paris") && mgr->is_in_transaction() == false,
		"statemgr: COMMIT after the abort leaves the BEGIN value");

	destroy_test_session(sess);
}

// (b) Inside a savepoint: the savepoint's values; ROLLBACK TO keeps them, and a later SET commits.
static void test_abort_restores_savepoint() {
	PgSQL_Session* sess = create_test_session();
	PgSQL_ExplicitTxnStateMgr* mgr = sess->transaction_state_manager;
	set_both(sess, PGSQL_TIMEZONE, "Europe/Paris");

	mgr->handle_transaction("BEGIN");
	mgr->handle_transaction("SAVEPOINT a");
	set_both(sess, PGSQL_TIMEZONE, "America/New_York");
	mgr->set_aborted(true);
	ok(both_are(sess, PGSQL_TIMEZONE, "Europe/Paris") && mgr->get_savepoint_count() == 1,
		"statemgr: an abort inside a savepoint puts back its value and pops nothing");
	mgr->handle_transaction("ROLLBACK TO a");
	ok(both_are(sess, PGSQL_TIMEZONE, "Europe/Paris"), "statemgr: ROLLBACK TO after the abort repeats it");
	set_both(sess, PGSQL_TIMEZONE, "Asia/Kolkata");
	mgr->handle_transaction("COMMIT");
	ok(both_are(sess, PGSQL_TIMEZONE, "Asia/Kolkata") && mgr->is_in_transaction() == false,
		"statemgr: the SET after ROLLBACK TO is committed");

	destroy_test_session(sess);
}

// (c) After RELEASE: the released savepoint's values are gone, so BEGIN's come back.
static void test_abort_after_release_restores_begin() {
	PgSQL_Session* sess = create_test_session();
	PgSQL_ExplicitTxnStateMgr* mgr = sess->transaction_state_manager;
	set_both(sess, PGSQL_TIMEZONE, "UTC");

	mgr->handle_transaction("BEGIN");
	set_both(sess, PGSQL_TIMEZONE, "Europe/Paris");
	mgr->handle_transaction("SAVEPOINT a");
	set_both(sess, PGSQL_TIMEZONE, "America/New_York");
	mgr->handle_transaction("RELEASE a");
	mgr->set_aborted(true);
	ok(both_are(sess, PGSQL_TIMEZONE, "UTC"), "statemgr: an abort after RELEASE puts back the BEGIN value");

	destroy_test_session(sess);
}

// (d) A second error while aborted (25P02) changes nothing.
static void test_second_abort_changes_nothing() {
	PgSQL_Session* sess = create_test_session();
	PgSQL_ExplicitTxnStateMgr* mgr = sess->transaction_state_manager;
	set_both(sess, PGSQL_TIMEZONE, "Europe/Paris");

	mgr->handle_transaction("BEGIN");
	set_both(sess, PGSQL_TIMEZONE, "America/New_York");
	mgr->set_aborted(true);
	set_both(sess, PGSQL_TIMEZONE, "Asia/Kolkata");  // stands in for anything a repeat restore would undo
	mgr->set_aborted(true);
	ok(both_are(sess, PGSQL_TIMEZONE, "Asia/Kolkata"), "statemgr: a second abort boundary restores nothing");

	destroy_test_session(sess);
}

// A prepared statement may be named "transaction" (unreserved in PostgreSQL): only a literal after
// TRANSACTION makes it PREPARE TRANSACTION.
static void test_prepare_named_transaction_is_not_commit() {
	PgSQL_TxnCmdParser parser;
	ok(parser.parse("PREPARE transaction AS SELECT 1").type == TxnCmd::Type::UNKNOWN &&
		parser.parse("PREPARE transaction (int) AS SELECT ?").type == TxnCmd::Type::UNKNOWN &&
		parser.parse("PREPARE transaction(int) AS SELECT ?").type == TxnCmd::Type::UNKNOWN &&
		parser.parse("PREPARE TRANSACTION").type == TxnCmd::Type::UNKNOWN,
		"parser: a prepared statement named transaction is not PREPARE TRANSACTION");
}

// ============================================================
// Savepoints as PostgreSQL's stack (D6)
// ============================================================

static void test_parser_savepoint_name_forms() {
	PgSQL_TxnCmdParser parser;
	ok(parser.parse("SAVEPOINT \"a\"\"B\"").savepoint == "a\"B" &&
		parser.parse("ROLLBACK TO savepoint").savepoint == "savepoint" &&
		parser.parse("RELEASE SAVEPOINT").savepoint == "savepoint" &&
		parser.parse("ROLLBACK TO \"to\"").savepoint == "to" &&
		parser.parse("RELEASE x; SAVEPOINT y").savepoint == "x" &&
		parser.parse("SAVEPOINT a--c\n").savepoint == "a" &&
		parser.parse("SAVEPOINT a/* c /* nested */ */").savepoint == "a",
		"parser: savepoint names: doubled quote, SAVEPOINT as the name, quoted keyword, statement end, comments");
}

// A quote with no space before it, U&"..." and names over 63 bytes, as PostgreSQL reads them.
static void test_parser_savepoint_name_edges() {
	PgSQL_TxnCmdParser parser;
	const TxnCmd sp = parser.parse("SAVEPOINT\"A\"");
	ok(sp.type == TxnCmd::Type::SAVEPOINT && sp.savepoint == "A", "parser: SAVEPOINT\"A\" is savepoint A");
	const TxnCmd rt = parser.parse("ROLLBACK TO\"A\"");
	ok(rt.type == TxnCmd::Type::ROLLBACK_TO && rt.savepoint == "A", "parser: ROLLBACK TO\"A\" is ROLLBACK TO A, not ROLLBACK");
	const TxnCmd rl = parser.parse("RELEASE SAVEPOINT\"A\"");
	ok(rl.type == TxnCmd::Type::RELEASE && rl.savepoint == "A", "parser: RELEASE SAVEPOINT\"A\" releases A");
	ok(parser.parse("SAVEPOINT U&\"Ab\"").savepoint == "Ab" && parser.parse("ROLLBACK TO u&\"Ab\"").savepoint == "Ab",
		"parser: U&\"Ab\" with no escape is the quoted name Ab");
	const std::string l63(63, 'x');
	ok(parser.parse("SAVEPOINT " + l63 + "1").savepoint == l63 && parser.parse("SAVEPOINT \"" + l63 + "2\"").savepoint == l63,
		"parser: a name over 63 bytes is cut to 63, quoted or not");
	// 62 ASCII bytes, then a 2-byte character across the cut: the whole character goes.
	ok(parser.parse("SAVEPOINT " + std::string(62, 'x') + "\xC3\xA9z").savepoint == std::string(62, 'x'),
		"parser: the 63-byte cut never splits a UTF-8 character");
	// PostgreSQL ends a -- comment at a CR as well as at a LF.
	ok(parser.parse("RELEASE --x\rsp1").savepoint == "sp1" && parser.parse("SAVEPOINT --x\r\nsp2").savepoint == "sp2",
		"parser: a -- comment ends at a CR");
}

// U&"..." escapes, decoded as PostgreSQL does before it compares or cuts the name (UTF-8 database).
static void test_parser_savepoint_name_unicode_escapes() {
	PgSQL_TxnCmdParser parser;
	ok(parser.parse("SAVEPOINT U&\"a\\0062\"").savepoint == "ab" &&
		parser.parse("ROLLBACK TO U&\"a\\+000062\"").savepoint == "ab" &&
		parser.parse("RELEASE U&\"\\0041\"").savepoint == "A",
		"parser: U&\"a\\0062\" and U&\"a\\+000062\" are the name ab, and case stays exact");
	ok(parser.parse("SAVEPOINT U&\"a!0062\" UESCAPE '!'").savepoint == "ab" &&
		parser.parse("ROLLBACK TO SAVEPOINT U&\"a!!\" UESCAPE '!'").savepoint == "a!",
		"parser: UESCAPE 'x' sets the escape character, and a doubled one is itself");
	ok(parser.parse("SAVEPOINT U&\"\\00e9\"").savepoint == "\xC3\xA9" &&
		parser.parse("SAVEPOINT U&\"\\+01F600\"").savepoint == "\xF0\x9F\x98\x80" &&
		parser.parse("SAVEPOINT U&\"\\D83D\\DE00\"").savepoint == "\xF0\x9F\x98\x80",
		"parser: U& escapes become UTF-8, and a UTF-16 surrogate pair is one character");
	ok(parser.parse("SAVEPOINT U&\"a\\\\b\"").savepoint == "a\\b", "parser: a doubled backslash in U&\"..\" is one backslash");
	ok(parser.parse("SAVEPOINT U&\"" + std::string(62, 'x') + "\\0061\\0062\"").savepoint == std::string(62, 'x') + "a",
		"parser: a U& name is decoded before the 63-byte cut");
	// PostgreSQL refuses these: the name stays as written, and nothing is read past its end.
	ok(parser.parse("SAVEPOINT U&\"a\\\"").savepoint == "a\\" &&
		parser.parse("SAVEPOINT U&\"\\00\"").savepoint == "\\00" &&
		parser.parse("SAVEPOINT U&\"\\+0000\"").savepoint == "\\+0000" &&
		parser.parse("SAVEPOINT U&\"\\D83D\"").savepoint == "\\D83D" &&
		parser.parse("SAVEPOINT U&\"\\D83Dx\"").savepoint == "\\D83Dx" &&
		parser.parse("SAVEPOINT U&\"\\0000\"").savepoint == "\\0000",
		"parser: a malformed U& escape leaves the name as written");
}

// With query_digests_keep_comment the digest keeps a leading comment: the command after it is still read.
static void test_parser_leading_comment() {
	PgSQL_TxnCmdParser parser;
	ok(parser.parse("/* app */ SAVEPOINT a").type == TxnCmd::SAVEPOINT && parser.parse("/* app */ SAVEPOINT a").savepoint == "a" &&
		parser.parse("-- app\nROLLBACK TO a").type == TxnCmd::ROLLBACK_TO &&
		parser.parse("/* a */ /* b /* c */ */ COMMIT").type == TxnCmd::COMMIT &&
		parser.parse("SAVEPOINT/* c */b").savepoint == "b" && parser.parse("BEGIN/* c */").type == TxnCmd::BEGIN,
		"parser: comments before or glued to the command word are skipped");
	ok(parser.parse("/* SAVEPOINT a */ SELECT 1").type == TxnCmd::UNKNOWN && parser.parse("/* open").type == TxnCmd::UNKNOWN &&
		parser.parse("--\r").type == TxnCmd::UNKNOWN,
		"parser: a command inside a comment, or only a comment, is no command");
}

// COMMIT AND CHAIN ends the transaction and opens the next one; AND NO CHAIN and PREPARED do not chain.
static void test_parser_commit_and_chain() {
	PgSQL_TxnCmdParser parser;
	ok(parser.parse("COMMIT AND CHAIN").type == TxnCmd::COMMIT_AND_CHAIN &&
		parser.parse("END TRANSACTION AND CHAIN").type == TxnCmd::COMMIT_AND_CHAIN &&
		parser.parse("commit work and chain").type == TxnCmd::COMMIT_AND_CHAIN &&
		parser.parse("COMMIT AND NO CHAIN").type == TxnCmd::COMMIT && parser.parse("COMMIT").type == TxnCmd::COMMIT &&
		parser.parse("COMMIT PREPARED 'g'").type == TxnCmd::UNKNOWN,
		"parser: COMMIT/END [WORK|TRANSACTION] AND CHAIN is its own command");
}

// PostgreSQL is in a transaction again right after COMMIT AND CHAIN: a SAVEPOINT after it in the same frame or
// Query has a snapshot to push, and ROLLBACK TO it puts back the value at the SAVEPOINT.
static void test_commit_and_chain_keeps_a_transaction() {
	PgSQL_Session* sess = create_test_session();
	PgSQL_ExplicitTxnStateMgr* mgr = sess->transaction_state_manager;
	set_both(sess, PGSQL_TIMEZONE, "Europe/Paris");
	mgr->handle_transaction("BEGIN");
	mgr->handle_transaction("COMMIT AND CHAIN");
	const bool chained = mgr->is_in_transaction();
	mgr->handle_transaction("SAVEPOINT a");
	set_both(sess, PGSQL_TIMEZONE, "Asia/Tokyo");
	mgr->handle_transaction("ROLLBACK TO a");
	ok(chained && mgr->get_savepoint_count() == 1 && both_are(sess, PGSQL_TIMEZONE, "Europe/Paris"),
		"statemgr: after COMMIT AND CHAIN, SAVEPOINT and ROLLBACK TO restore as in any transaction");
	mgr->handle_transaction("COMMIT");
	ok(mgr->is_in_transaction() == false && both_are(sess, PGSQL_TIMEZONE, "Europe/Paris"),
		"statemgr: the chained transaction ends at COMMIT");
	mgr->reset_state();
	destroy_test_session(sess);
}

// A partial DateStyle SET takes the part it lacks from current_datestyle: a ROLLBACK that puts DateStyle back must
// put that back too, or `SET DateStyle TO 'DMY'` after it would be filled from the undone format.
static void test_rollback_restores_current_datestyle() {
	PgSQL_Session* sess = create_test_session();
	PgSQL_ExplicitTxnStateMgr* mgr = sess->transaction_state_manager;
	set_both(sess, PGSQL_DATESTYLE, "ISO, MDY");
	sess->current_datestyle = PgSQL_DateStyle_Util::parse_datestyle("ISO, MDY");

	mgr->handle_transaction("BEGIN");
	mgr->handle_transaction("SAVEPOINT a");
	set_both(sess, PGSQL_DATESTYLE, "Postgres, DMY");
	sess->current_datestyle = PgSQL_DateStyle_Util::parse_datestyle("Postgres, DMY");
	mgr->handle_transaction("ROLLBACK TO a");
	const bool after_rollback_to = sess->current_datestyle.format == DATESTYLE_FORMAT_ISO &&
		sess->current_datestyle.order == DATESTYLE_ORDER_MDY;
	set_both(sess, PGSQL_DATESTYLE, "SQL, YMD");
	sess->current_datestyle = PgSQL_DateStyle_Util::parse_datestyle("SQL, YMD");
	mgr->handle_transaction("ROLLBACK");
	ok(after_rollback_to && sess->current_datestyle.format == DATESTYLE_FORMAT_ISO &&
		sess->current_datestyle.order == DATESTYLE_ORDER_MDY,
		"statemgr: ROLLBACK TO and ROLLBACK put current_datestyle back with DateStyle");

	mgr->reset_state();
	destroy_test_session(sess);
}

// Two live savepoints named a: its JSON entry is the newest snapshot alone, the one ROLLBACK TO a uses.
static void test_statemgr_fill_internal_session_duplicate_names() {
	PgSQL_Session* sess = create_test_session();
	PgSQL_ExplicitTxnStateMgr* mgr = sess->transaction_state_manager;

	mgr->handle_transaction("BEGIN");
	set_both(sess, PGSQL_BYTEA_OUTPUT, "escape");
	mgr->handle_transaction("SAVEPOINT a");
	// Unset again: a setting the client never set has no record.
	for (PgSQL_Connection* c : { sess->client_myds->myconn, sess->mybe->server_myds->myconn }) {
		free(c->variables[PGSQL_BYTEA_OUTPUT].value);
		c->variables[PGSQL_BYTEA_OUTPUT].value = nullptr;
		c->var_hash[PGSQL_BYTEA_OUTPUT] = 0;
	}
	mgr->handle_transaction("SAVEPOINT a");

	nlohmann::json j;
	mgr->fill_internal_session(j);
	const char* bytea = pgsql_tracked_variables[PGSQL_BYTEA_OUTPUT].set_variable_name;
	ok(j.contains("savepoints") && j["savepoints"].contains("a") && j["savepoints"]["a"].contains("TimeZone") &&
		j["savepoints"]["a"].contains(bytea) == false,
		"statemgr: a duplicate savepoint name shows the newest snapshot, not a merge with the older one");

	mgr->reset_state();
	destroy_test_session(sess);
}

// a at UTC, a again at New York: the newest a is used, and kept, until RELEASE drops it.
static void test_savepoint_duplicate_names_newest_wins() {
	PgSQL_Session* sess = create_test_session();
	PgSQL_ExplicitTxnStateMgr* mgr = sess->transaction_state_manager;
	set_both(sess, PGSQL_TIMEZONE, "UTC");

	mgr->handle_transaction("BEGIN");
	mgr->handle_transaction("SAVEPOINT a");
	set_both(sess, PGSQL_TIMEZONE, "America/New_York");
	mgr->handle_transaction("SAVEPOINT a");
	set_both(sess, PGSQL_TIMEZONE, "Asia/Kolkata");
	mgr->handle_transaction("ROLLBACK TO a");
	ok(both_are(sess, PGSQL_TIMEZONE, "America/New_York"), "statemgr: ROLLBACK TO a uses the newest a");
	set_both(sess, PGSQL_TIMEZONE, "Asia/Kolkata");
	mgr->handle_transaction("ROLLBACK TO a");
	ok(both_are(sess, PGSQL_TIMEZONE, "America/New_York"), "statemgr: ROLLBACK TO a again finds the same a");
	mgr->handle_transaction("RELEASE a");
	mgr->handle_transaction("ROLLBACK TO a");
	ok(both_are(sess, PGSQL_TIMEZONE, "UTC"), "statemgr: after RELEASE a, ROLLBACK TO a uses the outer a");

	mgr->handle_transaction("COMMIT");
	destroy_test_session(sess);
}

static void test_savepoint_rollback_to_keeps_savepoint() {
	PgSQL_Session* sess = create_test_session();
	PgSQL_ExplicitTxnStateMgr* mgr = sess->transaction_state_manager;
	set_both(sess, PGSQL_TIMEZONE, "UTC");

	mgr->handle_transaction("BEGIN");
	mgr->handle_transaction("SAVEPOINT a");
	mgr->handle_transaction("SAVEPOINT b");
	set_both(sess, PGSQL_TIMEZONE, "America/New_York");
	ok(mgr->handle_transaction("ROLLBACK TO a") == true && mgr->get_savepoint_count() == 1 &&
		both_are(sess, PGSQL_TIMEZONE, "UTC"),
		"statemgr: ROLLBACK TO a restores a, keeps a and drops b");
	ok(mgr->handle_transaction("ROLLBACK TO b") == false, "statemgr: b is gone after ROLLBACK TO a");

	destroy_test_session(sess);
}

static void test_savepoint_release_drops_later() {
	PgSQL_Session* sess = create_test_session();
	PgSQL_ExplicitTxnStateMgr* mgr = sess->transaction_state_manager;
	set_both(sess, PGSQL_TIMEZONE, "UTC");

	mgr->handle_transaction("BEGIN");
	mgr->handle_transaction("SAVEPOINT a");
	mgr->handle_transaction("SAVEPOINT b");
	mgr->handle_transaction("SAVEPOINT c");
	set_both(sess, PGSQL_TIMEZONE, "America/New_York");
	ok(mgr->handle_transaction("RELEASE b") == true && mgr->get_savepoint_count() == 1 &&
		both_are(sess, PGSQL_TIMEZONE, "America/New_York"),
		"statemgr: RELEASE b drops b and c, keeps a and the values");
	ok(mgr->handle_transaction("ROLLBACK TO c") == false && mgr->handle_transaction("ROLLBACK TO b") == false &&
		mgr->handle_transaction("ROLLBACK TO a") == true && both_are(sess, PGSQL_TIMEZONE, "UTC"),
		"statemgr: after RELEASE b only a is left");

	destroy_test_session(sess);
}

static void test_savepoint_quoted_name_exact() {
	PgSQL_Session* sess = create_test_session();
	PgSQL_ExplicitTxnStateMgr* mgr = sess->transaction_state_manager;
	set_both(sess, PGSQL_TIMEZONE, "UTC");

	mgr->handle_transaction("BEGIN");
	mgr->handle_transaction("SAVEPOINT \"Sp\"");
	set_both(sess, PGSQL_TIMEZONE, "America/New_York");
	ok(mgr->handle_transaction("ROLLBACK TO sp") == false && both_are(sess, PGSQL_TIMEZONE, "America/New_York"),
		"statemgr: quoted \"Sp\" does not match sp");
	ok(mgr->handle_transaction("ROLLBACK TO \"Sp\"") == true && both_are(sess, PGSQL_TIMEZONE, "UTC"),
		"statemgr: quoted \"Sp\" matches \"Sp\"");

	destroy_test_session(sess);
}

static void test_savepoint_unquoted_name_folds() {
	PgSQL_Session* sess = create_test_session();
	PgSQL_ExplicitTxnStateMgr* mgr = sess->transaction_state_manager;
	set_both(sess, PGSQL_TIMEZONE, "UTC");

	mgr->handle_transaction("BEGIN");
	mgr->handle_transaction("SAVEPOINT Sp");
	set_both(sess, PGSQL_TIMEZONE, "America/New_York");
	ok(mgr->handle_transaction("ROLLBACK TO sp") == true && both_are(sess, PGSQL_TIMEZONE, "UTC"),
		"statemgr: unquoted Sp matches sp");
	ok(mgr->handle_transaction("RELEASE \"sp\"") == true && mgr->get_savepoint_count() == 0,
		"statemgr: unquoted Sp matches quoted \"sp\"");

	destroy_test_session(sess);
}

// The digest can lowercase names and turn their digits into '?': the names come from the statement's text.
static void test_savepoint_names_from_raw_text() {
	PgSQL_Session* sess = create_test_session();
	PgSQL_ExplicitTxnStateMgr* mgr = sess->transaction_state_manager;
	set_both(sess, PGSQL_TIMEZONE, "UTC");

	mgr->handle_transaction("BEGIN");
	mgr->handle_transaction("SAVEPOINT sp?", "SAVEPOINT sp1");
	set_both(sess, PGSQL_TIMEZONE, "America/New_York");
	mgr->handle_transaction("SAVEPOINT sp?", "SAVEPOINT sp2");
	set_both(sess, PGSQL_TIMEZONE, "Asia/Kolkata");
	ok(mgr->handle_transaction("ROLLBACK TO sp?", "ROLLBACK TO sp1") == true && mgr->get_savepoint_count() == 1 &&
		both_are(sess, PGSQL_TIMEZONE, "UTC"),
		"statemgr: names read from the text, not the digest's sp?");

	mgr->handle_transaction("savepoint \"sp\"", "/* lead */ SAVEPOINT \"Sp\"");
	set_both(sess, PGSQL_TIMEZONE, "America/New_York");
	ok(mgr->handle_transaction("rollback to sp", "ROLLBACK TO sp") == false &&
		mgr->handle_transaction("rollback to \"sp\"", "-- lead\nROLLBACK /* a */ TO/* b */\"Sp\"/* c */;") == true &&
		both_are(sess, PGSQL_TIMEZONE, "UTC"),
		"statemgr: quoted name read from the text past comments, not from a lowercased digest");

	destroy_test_session(sess);
}

// The abort puts back the newest savepoint's values; ROLLBACK TO keeps that savepoint, so a second
// error after it puts back the same values, not BEGIN's.
static void test_abort_after_rollback_to_restores_savepoint() {
	PgSQL_Session* sess = create_test_session();
	PgSQL_ExplicitTxnStateMgr* mgr = sess->transaction_state_manager;
	set_both(sess, PGSQL_TIMEZONE, "UTC");

	mgr->handle_transaction("BEGIN");
	set_both(sess, PGSQL_TIMEZONE, "Europe/Paris");
	mgr->handle_transaction("SAVEPOINT a");
	set_both(sess, PGSQL_TIMEZONE, "America/New_York");
	mgr->set_aborted(true);
	mgr->handle_transaction("ROLLBACK TO a");
	ok(both_are(sess, PGSQL_TIMEZONE, "Europe/Paris"), "statemgr: error, ROLLBACK TO a gives a's value");
	set_both(sess, PGSQL_TIMEZONE, "Asia/Kolkata");
	mgr->set_aborted(true);
	ok(both_are(sess, PGSQL_TIMEZONE, "Europe/Paris"), "statemgr: a second error restores a's value, not BEGIN's");
	ok(mgr->handle_transaction("ROLLBACK TO a") == true && both_are(sess, PGSQL_TIMEZONE, "Europe/Paris"),
		"statemgr: ROLLBACK TO a again still finds a");
	mgr->handle_transaction("COMMIT");
	ok(both_are(sess, PGSQL_TIMEZONE, "Europe/Paris") && mgr->is_in_transaction() == false,
		"statemgr: COMMIT keeps a's value");

	destroy_test_session(sess);
}

// ============================================================
// reset_state() with active transaction
// ============================================================

static void test_statemgr_reset_active_transaction() {
	PgSQL_Session* sess = create_test_session();
	PgSQL_ExplicitTxnStateMgr* mgr = sess->transaction_state_manager;

	mgr->handle_transaction("BEGIN");
	mgr->handle_transaction("SAVEPOINT sp1");
	ok(mgr->is_in_transaction() == true, "statemgr: in transaction before reset");
	ok(mgr->get_savepoint_count() == 1, "statemgr: one savepoint before reset");

	mgr->reset_state();
	ok(mgr->is_in_transaction() == false, "statemgr: not in transaction after reset_state");
	ok(mgr->get_savepoint_count() == 0, "statemgr: zero savepoints after reset_state");

	destroy_test_session(sess);
}

// ============================================================
// fill_internal_session() with active transaction
// ============================================================

static void test_statemgr_fill_internal_session_active() {
	PgSQL_Session* sess = create_test_session();
	PgSQL_ExplicitTxnStateMgr* mgr = sess->transaction_state_manager;

	mgr->handle_transaction("BEGIN");
	mgr->handle_transaction("SAVEPOINT sp1");

	nlohmann::json j;
	mgr->fill_internal_session(j);

	// Should have "initial_state" key
	ok(j.contains("initial_state"), "statemgr: JSON contains 'initial_state' after BEGIN");
	// Should have "savepoints" with "sp1" key
	ok(j.contains("savepoints"), "statemgr: JSON contains 'savepoints' after SAVEPOINT");
	ok(j["savepoints"].contains("sp1"), "statemgr: JSON savepoints contains 'sp1'");

	mgr->reset_state();
	destroy_test_session(sess);
}

// ============================================================
// fill_internal_session() — transaction without savepoints
// ============================================================

static void test_statemgr_fill_internal_session_no_savepoints() {
	PgSQL_Session* sess = create_test_session();
	PgSQL_ExplicitTxnStateMgr* mgr = sess->transaction_state_manager;

	mgr->handle_transaction("BEGIN");

	nlohmann::json j;
	mgr->fill_internal_session(j);

	ok(j.contains("initial_state"), "statemgr: JSON has 'initial_state' with no savepoints");
	ok(!j.contains("savepoints"), "statemgr: JSON has no 'savepoints' key when none exist");

	mgr->reset_state();
	destroy_test_session(sess);
}

// NOTE: Duplicate BEGIN (BEGIN while already in transaction) is not tested here
// because it requires NumActiveTransactions() > 0, which needs a fully wired
// backend connection with an active transaction — too complex for unit testing.

// ============================================================
// SAVEPOINT case-insensitive lookup
// ============================================================

static void test_statemgr_savepoint_case_insensitive() {
	PgSQL_Session* sess = create_test_session();
	PgSQL_ExplicitTxnStateMgr* mgr = sess->transaction_state_manager;

	mgr->handle_transaction("BEGIN");
	mgr->handle_transaction("SAVEPOINT MyPoint");
	ok(mgr->get_savepoint_count() == 1, "statemgr: one savepoint after SAVEPOINT MyPoint");

	// The same name in another case: both fold to mypoint, and a duplicate is pushed
	bool r = mgr->handle_transaction("SAVEPOINT mypoint");
	ok(r == true, "statemgr: savepoint with the same folded name returns true");
	ok(mgr->get_savepoint_count() == 2, "statemgr: two savepoints after the same folded name");

	// Release with different case releases the newest one only
	bool r2 = mgr->handle_transaction("RELEASE SAVEPOINT MYPOINT");
	ok(r2 == true, "statemgr: RELEASE with different case succeeds");
	ok(mgr->get_savepoint_count() == 1, "statemgr: one savepoint after case-insensitive RELEASE (newest dropped)");

	mgr->handle_transaction("COMMIT");
	destroy_test_session(sess);
}

// ============================================================
// END as COMMIT synonym through state manager
// ============================================================

static void test_statemgr_end_as_commit() {
	PgSQL_Session* sess = create_test_session();
	PgSQL_ExplicitTxnStateMgr* mgr = sess->transaction_state_manager;

	mgr->handle_transaction("BEGIN");
	ok(mgr->is_in_transaction() == true, "statemgr: in transaction before END");

	bool r = mgr->handle_transaction("END");
	ok(r == true, "statemgr: END returns true");
	ok(mgr->is_in_transaction() == false, "statemgr: not in transaction after END (COMMIT synonym)");

	destroy_test_session(sess);
}

// ============================================================
// ABORT as ROLLBACK synonym through state manager
// ============================================================

static void test_statemgr_abort_as_rollback() {
	PgSQL_Session* sess = create_test_session();
	PgSQL_ExplicitTxnStateMgr* mgr = sess->transaction_state_manager;

	mgr->handle_transaction("BEGIN");
	ok(mgr->is_in_transaction() == true, "statemgr: in transaction before ABORT");

	bool r = mgr->handle_transaction("ABORT");
	ok(r == true, "statemgr: ABORT returns true");
	ok(mgr->is_in_transaction() == false, "statemgr: not in transaction after ABORT (ROLLBACK synonym)");

	destroy_test_session(sess);
}

// ============================================================
// Processlist query truncation
// ============================================================

static void test_current_query_short_truncation_limits() {
	PgSQL_Session* sess = create_test_session();
	std::string query = "SELECT 123456789";
	sess->CurrentQuery.QueryPointer =
		reinterpret_cast<unsigned char*>(query.data());
	sess->CurrentQuery.QueryLength = query.size();

	for (int max_length = 1; max_length <= 4; ++max_length) {
		char* current_query = sess->get_current_query(max_length);
		const std::string expected = max_length < 4
			? query.substr(0, max_length)
			: "S...";
		ok(current_query != nullptr && expected == current_query,
			"current query: max length %d is truncated safely", max_length);
		free(current_query);
	}

	char* current_query = sess->get_current_query();
	ok(current_query != nullptr && query == current_query,
		"current query: unlimited length preserves the complete query");
	free(current_query);

	destroy_test_session(sess);
}

// D8 (PgSQL_Session::apply_multi_stmts()) hands a transaction statement to the tracker as written, not as its
// digest, when PgSQL_TxnCmdParser::reads_as_digest() says so. The parser must then read both alike: same command
// type (the savepoint name is taken from the written text either way). Statements as pgsql_split_statements()
// returns them: they start at their first word and carry no ';'.
static const char* const raw_path_stmts[] = {
	"BEGIN", "begin", "BEGIN WORK", "BEGIN\tTRANSACTION", "BEGIN ISOLATION LEVEL SERIALIZABLE, READ ONLY",
	"START TRANSACTION ISOLATION LEVEL READ COMMITTED", "START\n  TRANSACTION",
	"COMMIT", "END TRANSACTION", "COMMIT AND CHAIN", "COMMIT AND NO CHAIN", "commit\r\nand chain",
	"ROLLBACK", "ABORT WORK", "ROLLBACK AND CHAIN", "ROLLBACK WORK AND NO CHAIN",
	"SAVEPOINT a", "SAVEPOINT \"a b\"", "SAVEPOINT \"a\"\"b\"", "SAVEPOINT savepoint",
	"ROLLBACK TO a", "ROLLBACK TO SAVEPOINT a", "ROLLBACK\tTO\nSAVEPOINT \"A\"",
	"ROLLBACK TRANSACTION TO SAVEPOINT savepoint", "ROLLBACK TO savepoint",
	"RELEASE a", "RELEASE SAVEPOINT \"a b\"", "RELEASE savepoint",
	"PREPARE p AS SELECT 1", "PREPARE \"transaction\" AS SELECT 1",
	"SAVEPOINT\"a\"", "ROLLBACK TO\"a b\"", "SAVEPOINT U&\"a\\0062\"", "SAVEPOINT \"a;b\"", "ROLLBACK TO \"a;b\"",
	"BEGIN\vWORK", "COMMIT\fAND CHAIN",
};
// Read differently as written: a comment (the digest drops it) or a literal (parse() knows only '..' and the
// digest's '?' after PREPARE TRANSACTION, not E'', $$ .. $$ or U&''). These take the digest.
static const char* const digest_path_stmts[] = {
	"ROLLBACK /* c */ TO a", "ROLLBACK -- c\nTO a", "SAVEPOINT \"a--b\"", "ROLLBACK TO \"a/*b\"",
	"PREPARE TRANSACTION 'g1'", "PREPARE TRANSACTION E'x\\'y'", "PREPARE TRANSACTION 'it''s'",
	"PREPARE TRANSACTION $$g$$", "PREPARE TRANSACTION U&'g\\0031'",
	"COMMIT PREPARED 'g1'", "ROLLBACK PREPARED E'a\\'b'", "PREPARE p(int) AS SELECT $1", "SAVEPOINT a$b",
};
static constexpr size_t n_raw_path = sizeof(raw_path_stmts) / sizeof(raw_path_stmts[0]);
static constexpr size_t n_digest_path = sizeof(digest_path_stmts) / sizeof(digest_path_stmts[0]);

static void test_parser_raw_text_reads_as_digest() {
	PgSQL_TxnCmdParser parser;
	for (const char* raw : raw_path_stmts) {
		char* digest = pgsql_query_full_digest(raw);
		const TxnCmd::Type from_raw = parser.parse(raw).type;
		const TxnCmd::Type from_digest = digest ? parser.parse(digest).type : TxnCmd::Type::UNKNOWN;
		ok(PgSQL_TxnCmdParser::reads_as_digest(raw) && digest != nullptr && from_raw == from_digest,
			"parser: written text reads as its digest: '%s' -> %d, digest '%s' -> %d",
			raw, (int)from_raw, digest ? digest : "(null)", (int)from_digest);
		free(digest);
	}
	for (const char* raw : digest_path_stmts) {
		ok(PgSQL_TxnCmdParser::reads_as_digest(raw) == false, "parser: '%s' takes the digest", raw);
	}
}

// Without a digest, handle_transaction_state() builds one only for a statement that may_be_txn_command() does not
// rule out. A command it wrongly rules out is one the tracker never sees.
static const char* const txn_first_word_stmts[] = {
	"  \n BEGIN", "/* c */ BEGIN", "/*c*/COMMIT", "-- c\nROLLBACK", "/* a /* b */ c */ SAVEPOINT s", "BEGIN;",
	"BEGIN/* c */", "COMMIT;SELECT 1", "abort", "End", "-- a\r-- b\n\t/* c */release s", "sTaRt transaction",
	"Prepare Transaction 'g'",
};
static const char* const other_first_word_stmts[] = {
	"SELECT 1", "INSERT INTO t VALUES (1) ON CONFLICT (id) DO UPDATE SET a = 2", "update t set begin = 1",
	"WITH a AS (SELECT 1) SELECT * FROM a", "/* BEGIN */ SELECT 1", "-- COMMIT\nSELECT 1", "BEGINNING", "BEGI",
	"commits", "SET x = 1", "SELECT 1; COMMIT",
};
static constexpr size_t n_txn_first_word = sizeof(txn_first_word_stmts) / sizeof(txn_first_word_stmts[0]);
static constexpr size_t n_other_first_word = sizeof(other_first_word_stmts) / sizeof(other_first_word_stmts[0]);

static void test_parser_may_be_txn_command() {
	for (const char* q : txn_first_word_stmts) {
		ok(PgSQL_TxnCmdParser::may_be_txn_command(q), "parser: '%s' may be a transaction command", q);
	}
	for (const char* q : other_first_word_stmts) {
		ok(PgSQL_TxnCmdParser::may_be_txn_command(q) == false, "parser: '%s' is no transaction command", q);
	}
	ok(PgSQL_TxnCmdParser::may_be_txn_command(std::string_view("COMMIT", 7)),
		"parser: the NUL that a Simple Query's length includes ends the word");

	// Statements put together from pieces: whatever is ruled out must be UNKNOWN by its digest too.
	static const char* const pieces[] = { "BEGIN", "commit", "END", "ROLLBACK", "Abort", "SAVEPOINT", "release", "START",
		"PREPARE", "TRANSACTION", "SELECT", "x", "1", "'a'", "\"b\"", "$$c$$", "E'\\''", "U&'d'", "::int", "/*", "*/", "/* e */",
		"--", "-- f\n", "\n", "\r", "\t", "\v", " ", " ", ";", ",", "(", ")", "-", "/", "$", "_", "\xc3\xa9" };
	uint32_t rnd = 6508;
	auto next = [&rnd](uint32_t n) { rnd = rnd * 1103515245u + 12345u; return (rnd >> 16) % n; };
	PgSQL_TxnCmdParser parser;
	std::string bad;
	unsigned ruled_out = 0, commands = 0;
	for (int i = 0; i < 200000 && bad.empty(); i++) {
		std::string q;
		for (uint32_t n = 1 + next(6); n > 0; n--) q += pieces[next(sizeof(pieces) / sizeof(pieces[0]))];
		char* digest = pgsql_query_full_digest(q.c_str());
		const bool is_command = parser.parse(digest).type != TxnCmd::Type::UNKNOWN;
		const bool may_be = PgSQL_TxnCmdParser::may_be_txn_command(q);
		if (is_command && may_be == false) bad = q;
		ruled_out += may_be == false;
		commands += is_command;
		free(digest);
	}
	ok(bad.empty(), "parser: no transaction command is ruled out (first: '%s')", bad.c_str());
	ok(ruled_out > 10000 && commands > 10000, "parser: the generated statements cover both answers (%u ruled out, %u commands)",
		ruled_out, commands);
}

// ============================================================
// D8's count guard in PgSQL_Session::apply_multi_stmts()
// ============================================================
//
// After the ReadyForQuery of a simple Query that D8 split into n statements, PostgreSQL reports one
// CommandComplete per statement it ran: all n, or at most n - 1 before an error. Any other count means the
// split was not PostgreSQL's: nothing is applied, the session locks on its hostgroup with all variables set,
// and the backend connection is kept out of the pool. With the splitter fixes (R2, Ruling 34) no known query
// reaches this end to end any more, so the guard is driven here directly.
//
// Ruling 35: a query with a BEGIN ATOMIC body applies nothing and locks the same way, unless it starts with
// CREATE and PostgreSQL completed at most 1 statement (one CREATE FUNCTION|PROCEDURE alone).

// Friend of PgSQL_Session (include/PgSQL_Session.h).
// a7d74332f: RequestEnd() clears the connect deadline of every backend, so one armed while a query waited for its
// backend cannot refuse the session's next query. No client action reaches that path any more (see
// pgsql-stale_connect_deadline-t.cpp): this is the guard against its revert.
class PgSQL_Session_RequestEndTest {
public:
	static bool clears_connect_deadline() {
		PgSQL_Session* sess = new PgSQL_Session();
		sess->connections_handler = true;   // keeps the destructor away from PgHGM
		// A fast-forward session goes straight to the cleanup, which clears the deadline for every request.
		sess->session_fast_forward = SESSION_FORWARD_TYPE_PERMANENT;
		PgSQL_Backend* be = new PgSQL_Backend();
		be->server_myds = new PgSQL_Data_Stream();
		be->server_myds->max_connect_time = 1;
		sess->mybes->add(be);
		sess->RequestEnd(nullptr, false);
		const bool cleared = be->server_myds->max_connect_time == 0;
		sess->mybes->remove_index_fast(0);
		delete be->server_myds;
		be->server_myds = nullptr;
		delete be;
		sess->session_fast_forward = SESSION_FORWARD_TYPE_NONE;
		delete sess;
		return cleared;
	}
};

static void test_request_end_clears_connect_deadline() {
	test_init_query_processor();   // RequestEnd() hands its query-processor output back to GloPgQPro
	ok(PgSQL_Session_RequestEndTest::clears_connect_deadline(), "session: RequestEnd() clears a backend's connect deadline");
	test_cleanup_query_processor();
}

class PgSQL_Session_MultiStmtGuardTest {
public:
	// The hostgroup the session is locked on (-1 for none): locked means locked on the session's own, 7.
	struct Outcome { int hostgroup; bool all_set; bool no_multiplex; };
	// A query split into `n` statements of a kind nothing is applied for (with a BEGIN ATOMIC body: the one
	// placeholder classify_multi_stmts() leaves), `done` CommandCompletes, then an error or not.
	static Outcome run(PgSQL_Thread* thread, size_t n, size_t done, bool error, bool atomic = false,
		const char* text = "SELECT 1; SELECT 2") {
		char* query = const_cast<char*>(text);
		PgSQL_Session* sess = new PgSQL_Session();
		sess->connections_handler = true;   // keeps the destructor away from PgHGM
		sess->thread = thread;
		sess->current_hostgroup = 7;
		sess->client_myds = new PgSQL_Data_Stream();
		sess->client_myds->addr.addr = strdup("127.0.0.1");
		sess->client_myds->addr.port = 5432;
		sess->CurrentQuery.QueryPointer = (unsigned char*)query;
		sess->CurrentQuery.QueryLength = strlen(query);
		sess->multi_query.text = query;
		sess->multi_query.stmts.resize(n);   // PgSQL_Multi_Stmt::OTHER
		sess->multi_query.active = true;
		sess->multi_query.atomic_body = atomic;
		sess->multi_query.done = done;
		PgSQL_Connection* backend = new PgSQL_Connection(false);
		if (error) backend->set_error("23505", "duplicate key value", false);

		sess->apply_multi_stmts(backend);
		const Outcome o = { sess->locked_on_hostgroup, sess->locked_on_hostgroup_and_all_variables_set,
			backend->get_status(STATUS_PGSQL_CONNECTION_NO_MULTIPLEX) };

		delete backend;
		sess->CurrentQuery.QueryPointer = nullptr;
		sess->multi_query = {};
		delete sess;
		return o;
	}
};

static const char* const guard_create = "CREATE FUNCTION f() RETURNS int LANGUAGE sql BEGIN ATOMIC SELECT 1; SELECT 2; END";
static const struct Guard_Case {
	size_t n, done; bool error, locks; const char* what; bool atomic = false; const char* text = "SELECT 1; SELECT 2";
} guard_cases[] = {
	{ 4, 4, false, false, "all 4 completed: applied, no lock" },
	{ 4, 3, false, true,  "3 of 4 completed without an error: the split saw more than PostgreSQL ran" },
	{ 4, 5, false, true,  "5 completed for 4 split: the split saw fewer" },
	{ 4, 3, true,  false, "an error after 3 of 4: the 4th failed, D5 decides, no lock" },
	{ 4, 4, true,  true,  "an error after all 4 completed: the split saw fewer" },
	{ 1, 0, true,  false, "an error in the only statement: no lock" },
	{ 1, 1, false, false, "BEGIN ATOMIC: one CREATE FUNCTION completed: no lock", true, guard_create },
	{ 1, 2, false, true,  "BEGIN ATOMIC: CREATE first, 2 completed: lock", true, guard_create },
	{ 1, 0, true,  false, "BEGIN ATOMIC: the CREATE failed, nothing ran: no lock", true, guard_create },
	{ 1, 1, true,  false, "BEGIN ATOMIC: CREATE completed, the next failed (rolled back): no lock", true, guard_create },
	{ 1, 1, false, false, "BEGIN ATOMIC: CREATE after a comment, lower case: no lock", true, " /* c */ -- d\n create function f() RETURNS int LANGUAGE sql BEGIN ATOMIC SELECT 1; END" },
	{ 1, 1, false, true,  "BEGIN ATOMIC: 1 completed but the query starts with SET: lock", true, "SET TimeZone TO 'UTC'; CREATE FUNCTION f() RETURNS int LANGUAGE sql BEGIN ATOMIC SELECT 1; END" },
};
static constexpr size_t n_guard_cases = sizeof(guard_cases) / sizeof(guard_cases[0]);

static void test_multi_stmt_count_guard() {
	const int saved_lock = pgsql_thread___set_query_lock_on_hostgroup;
	pgsql_thread___set_query_lock_on_hostgroup = 1;
	PgSQL_Thread* thread = new PgSQL_Thread();
	for (const auto& k : guard_cases) {
		const PgSQL_Session_MultiStmtGuardTest::Outcome o = PgSQL_Session_MultiStmtGuardTest::run(thread, k.n, k.done, k.error,
			k.atomic, k.text);
		const bool good = k.locks ? (o.hostgroup == 7 && o.all_set && o.no_multiplex) : (o.hostgroup == -1 && !o.all_set && !o.no_multiplex);
		ok(good, "guard: %s (locked on %d, all variables set %d, no multiplex %d)", k.what, o.hostgroup, o.all_set, o.no_multiplex);
	}
	pgsql_thread___set_query_lock_on_hostgroup = saved_lock;
}

int main() {
	plan(194 + n_raw_path + n_digest_path + n_txn_first_word + n_other_first_word + 3 + n_guard_cases);
	test_init_minimal();

	// --- Parser tests (54 tests) ---
	test_parser_begin();                            // 1
	test_parser_begin_variants();                   // 7
	test_parser_commit();                           // 4
	test_parser_commit_comments();                  // 3
	test_parser_rollback();                         // 6
	test_parser_rollback_and_chain();               // 3
	test_parser_savepoint();                        // 6
	test_parser_rollback_to_savepoint();            // 6
	test_parser_release_savepoint();                // 6
	test_parser_non_txn_commands();                 // 3
	test_parser_empty_and_whitespace();             // 2
	test_parser_semicolons();                       // 3
	test_parser_leading_whitespace();               // 2
	test_parser_reuse();                            // 6
	// Parser subtotal: 54

	// --- State Manager tests (58 tests) ---
	test_statemgr_initial_state();                  // 2
	test_statemgr_reset_empty();                    // 2
	test_statemgr_fill_internal_session_empty();    // 1
	test_statemgr_handle_unknown();                 // 2
	test_statemgr_begin_commit();                   // 6
	test_statemgr_begin_rollback();                 // 3
	test_statemgr_rollback_and_chain();             // 5
	test_statemgr_savepoint_add();                  // 7
	test_statemgr_release_savepoint();              // 5
	test_statemgr_rollback_to_savepoint();          // 5
	test_statemgr_reset_active_transaction();       // 4
	test_statemgr_fill_internal_session_active();   // 3
	test_statemgr_fill_internal_session_no_savepoints(); // 2
	test_statemgr_savepoint_case_insensitive();     // 5
	test_statemgr_end_as_commit();                  // 3
	test_statemgr_abort_as_rollback();              // 3
	test_statemgr_rollback_records_apart();         // 4
	test_statemgr_rollback_to_savepoint_records_apart(); // 2
	test_statemgr_implicit_then_failed_restores();  // 3
	test_statemgr_implicit_then_ok_drops();         // 2
	test_statemgr_implicit_then_begin_adopts();     // 3
	test_statemgr_implicit_after_commit_is_new();   // 3
	test_rollback_tracked_txn_state_restores_implicit(); // 1
	test_aborted_commit_restores();                 // 1
	test_aborted_end_restores();                    // 1
	test_aborted_commit_and_chain_restores();       // 1
	test_prepare_transaction_is_commit();           // 2
	test_prepare_transaction_aborted_restores();    // 1
	test_commit_rollback_prepared_ignored();        // 2
	test_rollback_to_clears_aborted();              // 1
	test_abort_restores_begin();                    // 2
	test_abort_restores_savepoint();                // 3
	test_abort_after_release_restores_begin();      // 1
	test_second_abort_changes_nothing();            // 1
	test_prepare_named_transaction_is_not_commit(); // 1
	test_parser_savepoint_name_forms();             // 1
	test_parser_savepoint_name_edges();             // 6
	test_parser_savepoint_name_unicode_escapes();   // 6
	test_parser_leading_comment();                  // 2
	test_parser_commit_and_chain();                 // 1
	test_savepoint_duplicate_names_newest_wins();   // 3
	test_statemgr_fill_internal_session_duplicate_names(); // 1
	test_rollback_restores_current_datestyle();     // 1
	test_commit_and_chain_keeps_a_transaction();    // 2
	test_savepoint_rollback_to_keeps_savepoint();   // 2
	test_savepoint_release_drops_later();           // 2
	test_savepoint_quoted_name_exact();             // 2
	test_savepoint_unquoted_name_folds();           // 2
	test_savepoint_names_from_raw_text();           // 2
	test_abort_after_rollback_to_restores_savepoint(); // 4
	// State manager subtotal: 131

	// --- Processlist query truncation (5 tests), RequestEnd (1) ---
	test_current_query_short_truncation_limits();   // 5
	test_request_end_clears_connect_deadline();     // 1
	// Grand total: 54 + 131 + 6 = 191

	test_parser_raw_text_reads_as_digest();         // n_raw_path + n_digest_path
	test_parser_may_be_txn_command();               // n_txn_first_word + n_other_first_word + 3

	test_multi_stmt_count_guard();                  // n_guard_cases

	test_cleanup_minimal();
	return exit_status();
}
