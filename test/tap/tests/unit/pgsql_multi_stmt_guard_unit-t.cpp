/**
 * @file pgsql_multi_stmt_guard_unit-t.cpp
 * @brief D8's count guard in PgSQL_Session::apply_multi_stmts().
 *
 * After the ReadyForQuery of a simple Query that D8 split into n statements, PostgreSQL reports one
 * CommandComplete per statement it ran: all n, or at most n - 1 before an error. Any other count means the
 * split was not PostgreSQL's: nothing is applied, the session locks on its hostgroup with all variables set,
 * and the backend connection is kept out of the pool. With the splitter fixes (R2, Ruling 34) no known query
 * reaches this end to end any more, so the guard is driven here directly.
 *
 * Ruling 35: a query with a BEGIN ATOMIC body applies nothing and locks the same way, unless it starts with
 * CREATE and PostgreSQL completed at most 1 statement (one CREATE FUNCTION|PROCEDURE alone).
 */
#include <cstring>
#include <string>

#include "tap.h"
#include "test_globals.h"
#include "test_init.h"
#include "PgSQL_Session.h"
#include "PgSQL_Data_Stream.h"
#include "PgSQL_Connection.h"
#include "PgSQL_Thread.h"

// Friend of PgSQL_Session (include/PgSQL_Session.h).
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

int main(int, char**) {
	plan(12);
	if (test_init_minimal() != 0) BAIL_OUT("test_init_minimal() failed");
	pgsql_thread___set_query_lock_on_hostgroup = 1;
	PgSQL_Thread* thread = new PgSQL_Thread();

	static const char* create = "CREATE FUNCTION f() RETURNS int LANGUAGE sql BEGIN ATOMIC SELECT 1; SELECT 2; END";
	const struct { size_t n, done; bool error, locks; const char* what; bool atomic = false; const char* text = "SELECT 1; SELECT 2"; } cases[] = {
		{ 4, 4, false, false, "all 4 completed: applied, no lock" },
		{ 4, 3, false, true,  "3 of 4 completed without an error: the split saw more than PostgreSQL ran" },
		{ 4, 5, false, true,  "5 completed for 4 split: the split saw fewer" },
		{ 4, 3, true,  false, "an error after 3 of 4: the 4th failed, D5 decides, no lock" },
		{ 4, 4, true,  true,  "an error after all 4 completed: the split saw fewer" },
		{ 1, 0, true,  false, "an error in the only statement: no lock" },
		{ 1, 1, false, false, "BEGIN ATOMIC: one CREATE FUNCTION completed: no lock", true, create },
		{ 1, 2, false, true,  "BEGIN ATOMIC: CREATE first, 2 completed: lock", true, create },
		{ 1, 0, true,  false, "BEGIN ATOMIC: the CREATE failed, nothing ran: no lock", true, create },
		{ 1, 1, true,  false, "BEGIN ATOMIC: CREATE completed, the next failed (rolled back): no lock", true, create },
		{ 1, 1, false, false, "BEGIN ATOMIC: CREATE after a comment, lower case: no lock", true, " /* c */ -- d\n create function f() RETURNS int LANGUAGE sql BEGIN ATOMIC SELECT 1; END" },
		{ 1, 1, false, true,  "BEGIN ATOMIC: 1 completed but the query starts with SET: lock", true, "SET TimeZone TO 'UTC'; CREATE FUNCTION f() RETURNS int LANGUAGE sql BEGIN ATOMIC SELECT 1; END" },
	};
	for (const auto& k : cases) {
		const PgSQL_Session_MultiStmtGuardTest::Outcome o = PgSQL_Session_MultiStmtGuardTest::run(thread, k.n, k.done, k.error,
			k.atomic, k.text);
		const bool good = k.locks ? (o.hostgroup == 7 && o.all_set && o.no_multiplex) : (o.hostgroup == -1 && !o.all_set && !o.no_multiplex);
		ok(good, "guard: %s (locked on %d, all variables set %d, no multiplex %d)", k.what, o.hostgroup, o.all_set, o.no_multiplex);
	}
	test_cleanup_minimal();
	return exit_status();
}
