/**
 * @file pgsql-set_reset_scenarios-t.cpp
 * @brief Tracked-setting checks that are not a message-for-message comparison with PostgreSQL.
 *
 * Data loss on the backend (B1), one SET per extended SET (B8), prepared transactions (B11),
 * refusals and the poisoned transaction after one (D2), pipelined frames in one write, PG 18
 * search_path reporting, a long pool-reset query and the hostgroup lock (D8), an extended RESET ALL whose
 * backend dies or whose session is locked (B4), a frame a query rule fails after its SET and
 * an error read before the client's Sync (B6). The comment above
 * each scenario names the task of the SET/RESET tracking plan that makes it pass.
 *
 * Every scenario runs in libpq and native backend mode, on a pool pinned to one backend
 * connection (see pgsql_set_reset_harness.h).
 *
 * INFRA: legacy-g4. Runtime state restored in memory only -- never SAVE ... TO DISK.
 */
#include "pgsql_set_reset_harness.h"

CommandLine cl;

using namespace srt;
using nlohmann::json;

static const char* MODE = "";

// Assertions per backend mode.
static const int B1_CHECKS = 3 * 2 * 2;
static const int CHECKS_PER_MODE = B1_CHECKS + 1 + 2 + 4 + 3 + 1 + 1 + 1 + 1 + 1 + 2 + 4 + 5 + 4
	+ 2    // scenario_split_disagrees: SJIS after a switch from UTF8
	+ 6    // scenario_reset_all_backend_death
	+ 4    // scenario_locked_reset_all (scenario_set_config_after_abort: SET_CONFIG_CHECKS)
	+ 4    // scenario_rule_error_after_set
	+ 4    // scenario_error_in_flush_segment
	+ 1    // scenario_copy_switch_refused
	+ 2    // scenario_reset_error_in_flush_segment
	+ 1    // scenario_pid_then_reset
	+ 3;   // scenario_comment_led_set_reset

static std::string rows_of(const std::string& table) {
	return backend_scalar("SELECT coalesce(string_agg(id::text, ',' ORDER BY id), '') FROM " + table, "?");
}

// The tag of the first CommandComplete of a reply, "" when there is none.
static std::string tag_of(const Reply& r) {
	for (const auto& m : r.msgs)
		if (m.size() > 3 && m[0] == 'C' && m[1] == '(') return m.substr(2, m.size() - 3);
	return "";
}

static int locked_on_hostgroup(PgConnection& c, std::string& why) {
	json j;
	if (!internal_session(c, j, why)) return -2;
	if (!j.contains("locked_on_hostgroup") || !j["locked_on_hostgroup"].is_number_integer()) {
		why = "no locked_on_hostgroup in PROXYSQL INTERNAL SESSION";
		return -2;
	}
	return j["locked_on_hostgroup"].get<int>();
}

// Task 2 (B1, D1). Table srt_b1(id int) made directly on PG. For form x protocol:
//   BEGIN; INSERT INTO srt_b1 VALUES (1); SET enable_seqscan TO off; SELECT 1; <form>; INSERT INTO srt_b1 VALUES (2); COMMIT
static void scenario_b1(Env& env) {
	for (const char* form : { "RESET enable_seqscan", "SET enable_seqscan TO DEFAULT", "RESET ALL" }) {
		for (const bool ext : { false, true }) {
			const char* proto = ext ? "extended" : "simple";
			std::string rows_on_backend = "?";
			char status_after_form = '?';
			std::string trace;
			try {
				if (!backend_exec("TRUNCATE srt_b1")) throw PgException("cannot truncate srt_b1");
				if (!env.open_backend_fresh()) throw PgException("cannot flush the pool");
				auto p = connect_to(true, LOGIN_OPTS);
				const std::vector<std::string> stmts = { "BEGIN", "INSERT INTO srt_b1 VALUES (1)", "SET enable_seqscan TO off",
					"SELECT 1", form, "INSERT INTO srt_b1 VALUES (2)", "COMMIT" };
				for (size_t i = 0; i < stmts.size(); i++) {
					const Reply r = run_frame(*p, { ext ? C(stmts[i]) : Q(stmts[i]) }, (int)i + 1);
					trace += "[" + fmt(r) + "] ";
					if (i == 4) status_after_form = r.status;
				}
				p.reset();
				rows_on_backend = rows_of("srt_b1");
			} catch (const std::exception& e) {
				trace += std::string("exception: ") + e.what();
			}
			ok(rows_on_backend == "1,2", "%s | B1 %s %s keeps both rows", MODE, form, proto);
			ok(status_after_form == 'T', "%s | B1 %s %s stays in the transaction", MODE, form, proto);
			if (rows_on_backend != "1,2" || status_after_form != 'T')
				diag("    rows on the backend '%s', status after the form '%c': %s", rows_on_backend.c_str(), status_after_form, trace.c_str());
		}
	}
}

// Task 3 (B8): one SET reaches the backend per extended SET. The Queries column of
// stats_pgsql_connection_pool counts every statement ProxySQL sends the backend, its own sync SETs
// included, and the pool is pinned to one connection that only this client uses. An extended SET that
// changes TimeZone must cost exactly what one that leaves it as it is costs: the same messages, and no
// sync SET before it or after it (a deferred sync would run before the SELECT 1 that follows each).
static long pool_queries(Env& env) {
	const std::string v = adminScalar(env.admin,
		"SELECT COALESCE(SUM(Queries),0) FROM stats.stats_pgsql_connection_pool WHERE hostgroup=" + std::to_string(env.hg));
	return v.empty() ? -1 : atol(v.c_str());
}

static void scenario_b8_one_set(Env& env) {
	// Per window: the statements the first frame sends, then those the SELECT 1 after it sends.
	std::pair<long, long> control = { -1, -1 }, unchanged = { -1, -1 }, changed = { -1, -1 };
	std::string why;
	try {
		if (!env.open_backend_fresh()) throw PgException("cannot flush the pool");
		auto p = connect_to(true, LOGIN_OPTS);
		run_frame(*p, { C("SELECT 1") }, 1);   // opens the backend and prepares SELECT 1 on it
		auto cost = [&](const std::string& first, int n) {
			const long q0 = pool_queries(env);
			why += "[" + fmt(run_frame(*p, { C(first) }, n)) + "] ";
			const long q1 = pool_queries(env);
			run_frame(*p, { C("SELECT 1") }, n + 1);
			return std::make_pair(q1 - q0, pool_queries(env) - q1);
		};
		// No SET: what the SELECT 1 costs. A SET frame itself costs more in native mode (one message at a
		// time), so it is compared only with the other SET frame.
		control = cost("SELECT 2", 2);
		unchanged = cost("SET TimeZone TO 'UTC'", 4);   // the login value: nothing to sync either way
		changed = cost("SET TimeZone TO 'Europe/Paris'", 6);
	} catch (const std::exception& e) {
		why += std::string(" exception: ") + e.what();
	}
	// A sync SET deferred to the next statement raises the SELECT 1 after the SET above the control's, even when
	// it is sent in both SET windows alike.
	const bool good = control.second > 0 && unchanged.second == control.second && changed.second == control.second &&
		unchanged.first > 0 && changed.first == unchanged.first;
	ok(good, "%s | B8 one SET reaches the backend per extended SET", MODE);
	diag("    statements sent (frame, then SELECT 1): SELECT 2 %ld+%ld, SET to the same value %ld+%ld, SET to a new value %ld+%ld%s%s",
		control.first, control.second, unchanged.first, unchanged.second, changed.first, changed.second,
		good ? "" : ": ", good ? "" : why.c_str());
}

// Task 5 (B11): only if max_prepared_transactions > 0 (skip otherwise); gid 'srt_b11'; ROLLBACK PREPARED at the end.
static void scenario_b11_enabled(Env& env) {
	const std::string mpt = backend_scalar("SHOW max_prepared_transactions", "0");
	if (mpt == "0") {
		skip(2, "needs max_prepared_transactions > 0");
		return;
	}
	backend_exec("ROLLBACK PREPARED 'srt_b11'");  // a leftover from an earlier run, if any
	std::string show_tz_after_prepare = "?", show_tz_after_commit_prepared = "?", trace;
	Reply prepare, commit_prepared;
	try {
		if (!env.open_backend_fresh()) throw PgException("cannot flush the pool");
		auto p = connect_to(true, LOGIN_OPTS);
		const std::vector<Frame> frames = { { C("SET TimeZone TO 'Europe/Paris'") }, { C("BEGIN") },
			{ C("SET TimeZone TO 'America/New_York'") }, { C("PREPARE TRANSACTION 'srt_b11'") } };
		int n = 1;
		for (const auto& f : frames) {
			prepare = run_frame(*p, f, n++);   // the last frame's reply is the PREPARE TRANSACTION's
			trace += "[" + fmt(prepare) + "] ";
		}
		auto v = shows_values(run_frame(*p, SH, n++));
		if (v.size() == 1) show_tz_after_prepare = v[0];
		commit_prepared = run_frame(*p, { C("COMMIT PREPARED 'srt_b11'") }, n++);
		trace += "[" + fmt(commit_prepared) + "] ";
		v = shows_values(run_frame(*p, SH, n++));
		if (v.size() == 1) show_tz_after_commit_prepared = v[0];
	} catch (const std::exception& e) {
		trace += std::string("exception: ") + e.what();
	}
	backend_exec("ROLLBACK PREPARED 'srt_b11'");
	// The SHOW after COMMIT PREPARED prints the same value whether it succeeded or not: its reply is checked too.
	const bool prepared = prepare.first_error.empty() && tag_of(prepare) == "PREPARE TRANSACTION";
	const bool committed = commit_prepared.first_error.empty() && tag_of(commit_prepared) == "COMMIT PREPARED";
	ok(prepared && show_tz_after_prepare == "America/New_York", "%s | B11 PREPARE TRANSACTION outside an aborted txn keeps the SET", MODE);
	ok(committed && show_tz_after_commit_prepared == "America/New_York", "%s | B11 COMMIT PREPARED changes no setting", MODE);
	if (!prepared || !committed || show_tz_after_prepare != "America/New_York" || show_tz_after_commit_prepared != "America/New_York")
		diag("    after PREPARE '%s', after COMMIT PREPARED '%s': %s", show_tz_after_prepare.c_str(),
		     show_tz_after_commit_prepared.c_str(), trace.c_str());
}

// Task 7 (D2): a simple Query before the Sync of a group that holds a reset is refused, and the
// group is rolled back.
static void scenario_q_mid_group(Env& env) {
	for (const char* q : { "SET TimeZone TO 'UTC'", "SELECT 1" }) {
		std::string err = "?", why;
		char z = '?';
		bool shows_match_pre_group = false;
		try {
			auto r = connect_to(false, LOGIN_OPTS);
			run_frame(*r, { C("SET TimeZone TO 'Europe/Paris'") }, 1);
			const Reply pre = run_frame(*r, SHOWS, 3);

			if (!env.open_backend_as(OTHER_OPTS)) throw PgException("cannot open the backend");
			auto p = connect_to(true, LOGIN_OPTS);
			run_frame(*p, { C("SET TimeZone TO 'Europe/Paris'") }, 1);
			// [Parse Bind Execute(RESET TimeZone)] Query(q) Sync, in one write.
			p->beginBuffering();
			emit_frame(*p, { C("RESET TimeZone"), Q(q) }, 2);
			p->endBuffering();
			const Reply g = read_quiet(*p, 1000);
			why = "group <" + fmt(g) + ">";
			err = g.first_error;
			z = g.status;
			const Reply post = run_frame(*p, SHOWS, 3);
			const std::string d = diff({ pre }, { post });
			shows_match_pre_group = d.empty();
			if (!d.empty()) why += "; SHOWS " + d;
		} catch (const std::exception& e) {
			why += std::string(" exception: ") + e.what();
		}
		ok(err == "0A000" && z == 'I', "%s | simple Query before Sync after a reset is refused: %s", MODE, q);
		ok(shows_match_pre_group, "%s | state after the refused group equals the state before it: %s", MODE, q);
		if (err != "0A000" || z != 'I' || !shows_match_pre_group) diag("    %s", why.c_str());
	}
}

// Task 7 (D2), Review Focus 1: after a refusal inside an explicit transaction nothing autocommits.
// Task 8 (D7): ProxySQL ends that transaction itself, so its ROLLBACK reports the TimeZone of BEGIN.
static void scenario_poisoned_after_refusal(Env& env) {
	std::string err1 = "?", err2 = "?", commit_tag = "?", rows_on_backend = "?", commit_tz = "(none)", trace;
	try {
		if (!backend_exec("TRUNCATE srt_poison")) throw PgException("cannot truncate srt_poison");
		if (!env.open_backend_as(OTHER_OPTS)) throw PgException("cannot open the backend");
		auto p = connect_to(true, LOGIN_OPTS);
		trace += "[" + fmt(run_frame(*p, { C("BEGIN"), C("SET TimeZone TO 'Europe/Paris'") }, 1)) + "] ";
		trace += "[" + fmt(run_frame(*p, { C("INSERT INTO srt_poison VALUES (1)") }, 2)) + "] ";
		const Reply r3 = run_frame(*p, { C("RESET TimeZone"), C("SELECT 1") }, 3);
		const Reply r4 = run_frame(*p, { C("INSERT INTO srt_poison VALUES (2)") }, 4);
		const Reply r5 = run_frame(*p, { C("COMMIT") }, 5);
		trace += "[" + fmt(r3) + "] [" + fmt(r4) + "] [" + fmt(r5) + "]";
		err1 = r3.first_error;
		err2 = r4.first_error;
		commit_tag = tag_of(r5);
		for (const auto& prm : r5.params)
			if (prm.first == "TimeZone") commit_tz = prm.second;
		p.reset();
		rows_on_backend = rows_of("srt_poison");
	} catch (const std::exception& e) {
		trace += std::string(" exception: ") + e.what();
	}
	ok(err1 == "0A000" && err2 == "25P02", "%s | poisoned: refusal, then 25P02", MODE);
	ok(commit_tag == "ROLLBACK" && rows_on_backend == "", "%s | poisoned: COMMIT ends as ROLLBACK, nothing committed", MODE);
	ok(commit_tz == "UTC", "%s | poisoned: that ROLLBACK reports S(TimeZone=UTC), the value at BEGIN", MODE);
	if (err1 != "0A000" || err2 != "25P02" || commit_tag != "ROLLBACK" || rows_on_backend != "" || commit_tz != "UTC")
		diag("    rows on the backend '%s': %s", rows_on_backend.c_str(), trace.c_str());
}

// Task 7 (D2), Review Focus 2: back-to-back Sync-terminated frames in one write (node-postgres
// pipeline:true, tokio-postgres). The sync must run between them.
static void scenario_pipelined_frames_one_write(Env& env) {
	std::string why;
	auto run = [](PgConnection& c) {
		std::vector<Reply> out;
		run_frame(c, { C("SET TimeZone TO 'Europe/Paris'") }, 1);
		c.beginBuffering();
		const int n1 = emit_frame(c, { C("RESET TimeZone") }, 2);
		const int n2 = emit_frame(c, SH, 3);
		c.endBuffering();
		out.push_back(read_reply(c, n1));
		out.push_back(read_reply(c, n2));
		return out;
	};
	try {
		auto r = connect_to(false, LOGIN_OPTS);
		const std::vector<Reply> ref = run(*r);
		if (!env.open_backend_as(OTHER_OPTS)) throw PgException("cannot open the backend");
		auto p = connect_to(true, LOGIN_OPTS);
		const std::vector<Reply> px = run(*p);
		why = diff(ref, px);
	} catch (const std::exception& e) {
		why = e.what();
	}
	ok(why.empty(), "%s | pipelined [RESET TimeZone] S [SHOW TimeZone] S in one write", MODE);
	if (!why.empty()) diag("    %s", why.c_str());
}

// Task 7 (D2): PostgreSQL 18 reports search_path; the backend's start value must not reach the client.
static void scenario_pg18_search_path(Env& env) {
	const std::string ver = backend_scalar("SHOW server_version_num", "0");
	if (atoi(ver.c_str()) < 180000) {
		skip(1, "needs PostgreSQL 18 (server_version_num %s)", ver.c_str());
		return;
	}
	bool no_start_value_reported = false;
	std::string trace;
	try {
		if (!env.open_backend_as(OTHER_OPTS)) throw PgException("cannot open the backend");
		auto p = connect_to(true, LOGIN_OPTS);
		no_start_value_reported = true;
		int n = 1;
		for (const Frame& f : std::vector<Frame>{ { C("SET search_path TO public") }, { C("RESET search_path") }, SHOWS }) {
			const Reply r = run_frame(*p, f, n++);
			trace += "[" + fmt(r) + "] ";
			// A failed SET or RESET reports nothing either: it would pass without testing anything.
			if (!r.first_error.empty()) no_start_value_reported = false;
			for (const auto& prm : r.params)
				if (prm.first == "search_path" && norm(prm.second) == "sa") no_start_value_reported = false;
			if (&f != &SHOWS) continue;
			const auto v = shows_values(r);
			if (v.size() != 8 || norm(v[1]) != norm(LOGIN_SHOWS[1])) no_start_value_reported = false;
		}
	} catch (const std::exception& e) {
		no_start_value_reported = false;
		trace += std::string("exception: ") + e.what();
	}
	ok(no_start_value_reported, "%s | PG18: no S(search_path=sa) after RESET search_path", MODE);
	if (!no_start_value_reported) diag("    %s", trace.c_str());
}

// Task 9 (D8), Review Focus 4: a pool-reset query longer than query_digests_max_query_length.
static void scenario_long_reset_query(Env& env) {
	std::string why;
	try {
		const std::string len = adminScalar(env.admin,
			"SELECT variable_value FROM global_variables WHERE variable_name='pgsql-query_digests_max_query_length'");
		const size_t max_len = len.empty() ? 65000 : (size_t)atol(len.c_str());
		// The padding comes first, so the reset form sits past the digest limit.
		const std::string q = "SELECT '" + std::string(max_len + 64, 'x') + "';\n"
			"SELECT pg_advisory_unlock_all();\nCLOSE ALL;\nUNLISTEN *;\nRESET ALL;";
		auto run = [&](PgConnection& c) {
			run_frame(c, { Q("SET TimeZone TO 'Europe/Paris'") }, 1);
			run_frame(c, { Q(q) }, 2);
			return run_frame(c, SHOWS, 3);
		};
		auto r = connect_to(false, LOGIN_OPTS);
		const Reply ref = run(*r);
		if (!env.open_backend_as(OTHER_OPTS)) throw PgException("cannot open the backend");
		auto p = connect_to(true, LOGIN_OPTS);
		const Reply px = run(*p);
		why = diff({ ref }, { px });
	} catch (const std::exception& e) {
		why = e.what();
	}
	ok(why.empty(), "%s | asyncpg reset padded past query_digests_max_query_length gives the login value", MODE);
	if (!why.empty()) diag("    %s", why.c_str());
}

// Task 9 (D8): an untracked SET in a multi-statement query that holds a reset still locks.
static void scenario_untracked_set_locks(Env& env) {
	int hg = -2;
	std::string why;
	try {
		if (!env.open_backend_as(OTHER_OPTS)) throw PgException("cannot open the backend");
		auto p = connect_to(true, LOGIN_OPTS);
		why = fmt(run_frame(*p, { Q("RESET ALL; SET work_mem TO '1MB'") }, 1));
		hg = locked_on_hostgroup(*p, why);
	} catch (const std::exception& e) {
		why += std::string(" exception: ") + e.what();
	}
	ok(hg >= 0, "%s | RESET ALL; SET work_mem TO '1MB' still locks the hostgroup", MODE);
	if (hg < 0) diag("    locked_on_hostgroup %d: %s", hg, why.c_str());
}

// D8, final review I1: the statements PostgreSQL ran must be the ones the split saw, or nothing can be
// applied. Each query below locks the session instead: the backend is then authoritative, nothing is applied,
// the client sees PostgreSQL's values, and the next client on that backend sees its own.
// - A BEGIN ATOMIC body (Ruling 34): the split ends one by counting CASE and END words, which a body may use as
//   column labels. Here one body ends early ("AS end") and one late ("AS case"), so the split keeps
//   PostgreSQL 16's count of 6 while it hides the RESET TimeZone. Nothing is applied, and it locks after its
//   ReadyForQuery: PostgreSQL completed 6 statements (Ruling 35).
// The count guard after the ReadyForQuery has no input left that reaches it (none is known that the split reads
// with another count than PostgreSQL): pgsql_multi_stmt_guard_unit-t checks it.
// - 0x95 0x5C is one SJIS character (U+8868) that ends in a backslash byte, so byte for byte E'<it>' does
//   not end. PostgreSQL converts to UTF8 first and runs 3 statements. In a client-only encoding such text is
//   not split at all. The query is built so that a byte-for-byte split also finds 3 statements (the "--"
//   comment, which it reads outside the comment, closes the literal and adds a ';'): the count guard cannot catch
//   it, it would miss SET TimeZone, and only the encoding check locks.
static void scenario_split_disagrees(Env& env) {
	// PostgreSQL: SELECT E'<U+8868>' | SET TimeZone TO 'Asia/Tokyo' | SET search_path TO other.
	// Byte for byte: SELECT E'..; SET TimeZone TO 'Asia/Tokyo' -- ' | SELECT 2 | SET search_path TO other.
	static const char* const SJIS_SPLIT_Q =
		"SELECT E'\x95\x5c'; SET TimeZone TO 'Asia/Tokyo' -- ' ; SELECT 2\n; SET search_path TO other";
	std::string sjis_opts = LOGIN_OPTS;
	sjis_opts.replace(sjis_opts.find("client_encoding=UTF8"), strlen("client_encoding=UTF8"), "client_encoding=SJIS");
	const struct { const char* name; std::string opts; std::string q; std::vector<std::string> shows;
		std::vector<std::string> pre = {}; } cases[] = {
		{ "BEGIN ATOMIC bodies with columns labelled end and case", LOGIN_OPTS,
		  "SET TimeZone TO 'Europe/Paris'; CREATE OR REPLACE FUNCTION public.srt_b() RETURNS int LANGUAGE sql "
		  "BEGIN ATOMIC SELECT 1 AS end; SELECT 2 AS end; END; CREATE OR REPLACE FUNCTION public.srt_a() RETURNS int "
		  "LANGUAGE sql BEGIN ATOMIC SELECT 1 AS case; END; RESET TimeZone; SELECT 1 AS end; SET search_path TO other",
		  { "UTC", "other" } },
		{ "SJIS text ending in a backslash byte", sjis_opts, SJIS_SPLIT_Q, { "Asia/Tokyo", "other" } },
		// The client-only check is cached per client_encoding: a UTF8 multi-statement query first, then SJIS.
		{ "SJIS text ending in a backslash byte, after a switch from UTF8", LOGIN_OPTS, SJIS_SPLIT_Q,
		  { "Asia/Tokyo", "other" }, { "SET TimeZone TO 'UTC'; SELECT 1", "SET client_encoding TO 'SJIS'" } },
	};
	for (const auto& k : cases) {
		int hg = -2;
		std::vector<std::string> shown;
		std::string why, lwhy;
		try {
			if (!env.open_backend_as(LOGIN_OPTS)) throw PgException("cannot open the backend");
			auto p = connect_to(true, k.opts);
			for (const std::string& s : k.pre) why += fmt(run_frame(*p, { Q(s) }, 1));
			why += fmt(run_frame(*p, { Q(k.q) }, 1));
			shown = shows_values(run_frame(*p, { Q("SHOW TimeZone"), Q("SHOW search_path") }, 2));
			hg = locked_on_hostgroup(*p, why);
			p.reset();
			auto p2 = connect_to(true, LOGIN_OPTS);
			const Reply a = run_frame(*p2, SHOWS, 1);
			auto r = connect_to(false, LOGIN_OPTS);
			lwhy = diff({ run_frame(*r, SHOWS, 1) }, { a });
		} catch (const std::exception& e) {
			why += std::string(" exception: ") + e.what();
			lwhy = "not reached";
		}
		const bool good = hg >= 0 && shown == k.shows;
		ok(good, "%s | split disagrees (%s): locks, the client sees PostgreSQL's values", MODE, k.name);
		if (!good) diag("    locked_on_hostgroup %d, SHOW %s / %s: %s", hg, shown.size() > 0 ? shown[0].c_str() : "?",
			shown.size() > 1 ? shown[1].c_str() : "?", why.c_str());
		ok(lwhy.empty(), "%s | split disagrees (%s): the next client on that backend sees its own values", MODE, k.name);
		if (!lwhy.empty()) diag("    %s", lwhy.c_str());
	}
}

// Ruling 35: a query with a BEGIN ATOMIC body applies nothing, and after its ReadyForQuery locks unless it starts
// with CREATE and PostgreSQL completed at most 1 statement. Run inside BEGIN .. ROLLBACK, so the functions and
// the SET never stay on the pooled backend.
// - A CREATE FUNCTION alone (its "; END" makes D8 read it): no lock, the next statement runs, the session stays
//   unpinned.
// - A SET after the body: PostgreSQL ran 2 statements, so it locks; the client sees PostgreSQL's values inside
//   the transaction and after its ROLLBACK, and the next client on that backend sees its own.
// Ruling 36: the switch to fast forward for a COPY .. FROM .. STDIN match (it also takes a column named copy and
// a table aliased stdin; RE2 \b also splits `x$copy`) ends the request without its ReadyForQuery: a D8 query
// locks there, the same way.
static void scenario_atomic_body(Env& env) {
	{
		int hg = -2;
		std::string why;
		Reply c, s;
		try {
			if (!env.open_backend_as(LOGIN_OPTS)) throw PgException("cannot open the backend");
			auto p = connect_to(true, LOGIN_OPTS);
			run_frame(*p, { Q("BEGIN") }, 1);
			c = run_frame(*p, { Q("CREATE FUNCTION public.srt_atomic1() RETURNS int LANGUAGE sql BEGIN ATOMIC SELECT 1; SELECT 2; END") }, 2);
			s = run_frame(*p, { Q("SELECT 1") }, 3);
			run_frame(*p, { Q("ROLLBACK") }, 4);
			why = fmt(c) + " / " + fmt(s);
			hg = locked_on_hostgroup(*p, why);
		} catch (const std::exception& e) {
			why += std::string(" exception: ") + e.what();
		}
		const bool good = c.first_error.empty() && s.first_error.empty() && s.status == 'T' && hg == -1;
		ok(good, "%s | BEGIN ATOMIC: a lone CREATE FUNCTION does not lock, the next statement runs", MODE);
		if (!good) diag("    locked_on_hostgroup %d: %s", hg, why.c_str());
	}
	const struct { const char* name; const char* q; } locks[] = {
		{ "BEGIN ATOMIC: CREATE FUNCTION then SET locks", "CREATE FUNCTION public.srt_atomic2() RETURNS int LANGUAGE sql "
		  "BEGIN ATOMIC SELECT 1 AS case; END; SET search_path TO other" },
		{ "fast forward: BEGIN ATOMIC, then a COPY match through x$copy, then SET locks", "CREATE FUNCTION public.srt_rv_cp() "
		  "RETURNS int LANGUAGE sql BEGIN ATOMIC SELECT 1; END; SELECT 1 AS x$copy FROM (SELECT 1) AS stdin; SET search_path TO other" },
		{ "fast forward: SET, then a COPY match (a column named copy) locks",
		  "SET search_path TO other; SELECT 1 AS copy FROM (SELECT 1) AS stdin" },
	};
	for (const auto& k : locks) {
		int hg = -2;
		std::string why, lwhy, sp_in = "?", sp_after = "?";
		try {
			if (!env.open_backend_as(LOGIN_OPTS)) throw PgException("cannot open the backend");
			auto p = connect_to(true, LOGIN_OPTS);
			run_frame(*p, { Q("BEGIN") }, 1);
			why = fmt(run_frame(*p, { Q(k.q) }, 2));
			hg = locked_on_hostgroup(*p, why);
			const auto in = shows_values(run_frame(*p, { Q("SHOW search_path") }, 3));
			run_frame(*p, { Q("ROLLBACK") }, 4);
			const auto after = shows_values(run_frame(*p, { Q("SHOW search_path") }, 5));
			if (in.size() == 1) sp_in = in[0];
			if (after.size() == 1) sp_after = after[0];
			p.reset();
			auto p2 = connect_to(true, LOGIN_OPTS);
			const Reply a = run_frame(*p2, SHOWS, 1);
			auto r = connect_to(false, LOGIN_OPTS);
			lwhy = diff({ run_frame(*r, SHOWS, 1) }, { a });
		} catch (const std::exception& e) {
			why += std::string(" exception: ") + e.what();
			lwhy = "not reached";
		}
		const bool good = hg >= 0 && sp_in == "other" && sp_after == LOGIN_SHOWS[1] && lwhy.empty();
		ok(good, "%s | %s, the client sees PostgreSQL's values, the next client its own", MODE, k.name);
		if (!good) diag("    locked_on_hostgroup %d, search_path in the transaction '%s', after ROLLBACK '%s': %s; next client: %s",
			hg, sp_in.c_str(), sp_after.c_str(), why.c_str(), lwhy.c_str());
	}
}

// A simple Query holding COPY .. FROM STDIN: `rows` go after its CopyInResponse.
static Reply run_copy_in(PgConnection& c, const std::string& q, const std::string& rows) {
	c.sendQuery(q);
	Reply r;
	for (;;) {
		char type = 0;
		std::vector<uint8_t> buf;
		c.readMessage(type, buf);
		if (type == 'G') {
			c.sendMessage('d', std::vector<uint8_t>(rows.begin(), rows.end()));
			c.sendMessage('c', {});
		}
		if (add_message(r, type, buf)) return r;
	}
}

// D8, final review I3 and M6: which multi-statement queries lock the hostgroup. COPY without a SET or reset
// form goes on as before D8 (it never locked); with one it locks, as `RESET ..; COPY` did. An untracked SET
// found only by the scan (the query does not start with SET) and a SET whose value the validator refuses lock
// too: the backend then has the say.
static void scenario_d8_locks(Env& env) {
	const struct { const char* name; const char* q; bool copy; bool locks; const char* tz; const char* error; } cases[] = {
		{ "BEGIN; COPY .. FROM STDIN; COMMIT does not lock", "BEGIN; COPY srt_copy FROM STDIN; COMMIT", true, false, "UTC", "" },
		{ "SET; COPY .. FROM STDIN locks", "SET TimeZone TO 'Europe/Paris'; COPY srt_copy FROM STDIN", true, true, "Europe/Paris", "" },
		{ "SELECT 1; SET work_mem TO '1MB' locks (scan bit only)", "SELECT 1; SET work_mem TO '1MB'", false, true, "UTC", "" },
		{ "SELECT 1; SET DateStyle TO 'bogus' locks (refused by the validator)", "SELECT 1; SET DateStyle TO 'bogus'", false, true, "UTC", "22023" },
		// Ruling 35/36: COPY takes the session to fast forward, where the count after the ReadyForQuery is never read:
		// it locks at the switch.
		{ "CREATE FUNCTION .. BEGIN ATOMIC ..; COPY .. FROM STDIN locks", "CREATE OR REPLACE FUNCTION public.srt_c() RETURNS int "
		  "LANGUAGE sql BEGIN ATOMIC SELECT 1; END; COPY srt_copy FROM STDIN", true, true, "UTC", "" },
	};
	for (const auto& k : cases) {
		int hg = -2;
		std::string tz = "?", rows = "?", why;
		Reply r;
		try {
			if (!backend_exec("TRUNCATE srt_copy")) throw PgException("cannot truncate srt_copy");
			if (!env.open_backend_as(LOGIN_OPTS)) throw PgException("cannot open the backend");
			auto p = connect_to(true, LOGIN_OPTS);
			r = k.copy ? run_copy_in(*p, k.q, "1\n") : run_frame(*p, { Q(k.q) }, 1);
			why = fmt(r);
			const auto v = shows_values(run_frame(*p, { Q("SHOW TimeZone") }, 2));
			if (v.size() == 1) tz = v[0];
			hg = locked_on_hostgroup(*p, why);
			rows = rows_of("srt_copy");
		} catch (const std::exception& e) {
			why += std::string(" exception: ") + e.what();
		}
		const bool good = (k.locks ? hg >= 0 : hg == -1) && tz == k.tz && r.first_error == k.error && r.status == 'I' &&
			(!k.copy || rows == "1");
		ok(good, "%s | D8 %s", MODE, k.name);
		if (!good) diag("    locked_on_hostgroup %d, TimeZone '%s', rows '%s': %s", hg, tz.c_str(), rows.c_str(), why.c_str());
	}
}

// A COPY that cannot switch to fast forward (the client's next query came in the same write) is refused before
// it reaches the backend: the D8 batch it ends ran nothing, so it must not leave the session locked.
static void scenario_copy_switch_refused(Env& env) {
	int hg = -2;
	std::string why;
	Reply r;
	try {
		if (!env.open_backend_as(LOGIN_OPTS)) throw PgException("cannot open the backend");
		auto p = connect_to(true, LOGIN_OPTS);
		p->beginBuffering();
		p->sendQuery("CREATE OR REPLACE FUNCTION public.srt_c() RETURNS int LANGUAGE sql BEGIN ATOMIC SELECT 1; END; "
			"COPY srt_copy FROM STDIN");
		p->sendQuery("SELECT 1");
		p->endBuffering();
		r = read_reply(*p, 2);
		why = fmt(r);
		hg = locked_on_hostgroup(*p, why);
	} catch (const std::exception& e) {
		why += std::string(" exception: ") + e.what();
	}
	const bool good = r.first_error == "08P01" && hg == -1;
	ok(good, "%s | a COPY refused at the switch to fast forward leaves the session unlocked", MODE);
	if (!good) diag("    locked_on_hostgroup %d: %s", hg, why.c_str());
}

// Task 7 fix round 1 (D2: no reset, nothing refused). A segment the client ends with Flush can leave the
// group open on no connection: ProxySQL answered it itself (the Parse of a statement already in the
// global cache), or it only parsed and described and its connection went back to the pool. The next
// segment's first message then runs on a pooled backend, and a setting that differs there is an ordinary
// sync, not a stale reset. postgres.js sends Parse, Describe, Flush for every query with an untyped
// parameter. In the released variant another client uses the one pooled connection in between and puts
// enable_seqscan back to its default there.
static void scenario_flush_segment_then_sync(Env& env) {
	static unsigned int seq = 0;
	for (const bool released : { false, true }) {
		std::string why;
		bool good = false;
		try {
			if (!env.open_backend_fresh()) throw PgException("cannot flush the pool");
			const std::string sql = "SELECT " + std::to_string(released ? 4343 : 4242) + " AS srt_flushprobe_" +
				std::to_string(getpid()) + "_" + std::to_string(++seq);
			if (released == false) {
				auto a = connect_to(true, LOGIN_OPTS);
				a->prepareStatement("srt_fp_a", sql, true);   // into the global statement cache; reads to ReadyForQuery
			}
			auto b = connect_to(true, LOGIN_OPTS);
			const Reply set = run_frame(*b, { Q("SET enable_seqscan TO off") }, 1);
			b->beginBuffering();
			b->prepareStatement("srt_fp_b", sql, false);
			if (released) b->describeStatement("srt_fp_b", false);
			b->sendFlush();
			b->endBuffering();
			// ParseComplete; with the Describe also ParameterDescription and RowDescription. No ReadyForQuery.
			Reply seg;
			for (const char want : released ? std::string("1tT") : std::string("1")) {
				char type = 0;
				std::vector<uint8_t> buf;
				b->readMessage(type, buf);
				add_message(seg, type, buf);
				if (type != want) throw PgException("first segment: got '" + std::string(1, type) + "' <" + fmt(seg) + ">");
			}
			if (released) {
				auto c = connect_to(true, LOGIN_OPTS);
				const Reply other = run_frame(*c, { Q("SELECT 1") }, 1);
				if (!other.first_error.empty()) throw PgException("other client: " + fmt(other));
			}
			b->beginBuffering();
			b->bindStatement("srt_fp_b", "", {});
			b->describePortal("", false);
			b->executePortal("", 0, false);
			b->sendSync();
			b->endBuffering();
			const Reply r = read_reply(*b, 1);
			const Reply sh = run_frame(*b, { C("SHOW enable_seqscan") }, 2);
			const std::string row = std::string("D(") + (released ? "4343" : "4242") + ")";
			good = set.first_error.empty() && r.first_error.empty() && r.status == 'I' &&
				std::find(r.msgs.begin(), r.msgs.end(), row) != r.msgs.end() && shows_values(sh) == std::vector<std::string>{ "off" };
			why = "segment <" + fmt(seg) + ">, frame <" + fmt(r) + ">, SHOW <" + fmt(sh) + ">";
		} catch (const std::exception& e) {
			why += std::string(" exception: ") + e.what();
		}
		ok(good, "%s | Flush segment %s, then a frame on a pooled backend with another enable_seqscan: synced, not refused",
			MODE, released ? "that only parsed and described, released" : "answered locally (cached Parse)");
		if (!good) diag("    %s", why.c_str());
	}
}

// Task 9 (D8): the Npgsql pool reset gives the login value and does not lock.
static void scenario_npgsql_reset_no_lock(Env& env) {
	int hg = -2;
	std::string tz = "?", why;
	Reply batch;
	try {
		if (!env.open_backend_as(OTHER_OPTS)) throw PgException("cannot open the backend");
		auto p = connect_to(true, LOGIN_OPTS);
		run_frame(*p, { Q("SET TimeZone TO 'Europe/Paris'") }, 1);
		batch = run_frame(*p, { Q("SET SESSION AUTHORIZATION DEFAULT;RESET ALL;CLOSE ALL;UNLISTEN *;"
		                          "SELECT pg_advisory_unlock_all();DISCARD SEQUENCES;DISCARD TEMP") }, 2);
		why = fmt(batch);
		const auto v = shows_values(run_frame(*p, { Q("SHOW TimeZone") }, 3));
		if (v.size() == 1) tz = v[0];
		hg = locked_on_hostgroup(*p, why);
	} catch (const std::exception& e) {
		why += std::string(" exception: ") + e.what();
	}
	const bool good = batch.first_error.empty() && batch.status == 'I' && hg == -1 && tz == "UTC";
	ok(good, "%s | Npgsql reset (SET SESSION AUTHORIZATION DEFAULT;RESET ALL;...) does not lock", MODE);
	if (!good) diag("    locked_on_hostgroup %d, TimeZone '%s': %s", hg, tz.c_str(), why.c_str());
}

// Leak check: the next client on the one pooled backend sees its own login values. "" when it does.
static std::string next_client_diff() {
	try {
		auto p2 = connect_to(true, LOGIN_OPTS);
		const Reply a = run_frame(*p2, SHOWS, 1);
		auto r = connect_to(false, LOGIN_OPTS);
		return diff({ run_frame(*r, SHOWS, 1) }, { a });
	} catch (const std::exception& e) {
		return std::string("next client: ") + e.what();
	}
}

// Whether the client was told a start value of the OTHER backend.
static bool reports_start_value(const Reply& r) {
	for (const auto& prm : r.params)
		if ((prm.first == "TimeZone" && prm.second == "Asia/Tokyo") || (prm.first == "search_path" && norm(prm.second) == "sa"))
			return true;
	return false;
}

// B4 (D2 + D5): the backend dies after the frame's RESET ALL ran. Outside a transaction ProxySQL ends the
// client's session, as PostgreSQL's FATAL does: either when the error reaches a statement (no retry with
// unsynced work held), or when the held backend breaks while the client is idle (PgSQL_Thread, "broken idle
// connection"). Inside one, pgsql-preserve_client_on_broken_backend_in_tx (default on) keeps the client: the
// transaction is poisoned, and its ROLLBACK must leave the values of BEGIN, as on PostgreSQL.
// The client of the two self-terminating cases logs in without extra_float_digits: it is never a startup
// option, so after RESET ALL the backend would hold the server default and the strict rule would refuse the
// statement after it. Without it the copies stay equal on a backend opened with the client's values.
static void scenario_reset_all_backend_death(Env& env) {
	std::string opts = LOGIN_OPTS;
	opts.erase(opts.find(" -c extra_float_digits=3"));
	const Frame kill_after_reset = { C("RESET ALL"), C("SELECT pg_terminate_backend(pg_backend_pid())") };
	auto report = [](bool good, const char* label, const std::string& why) {
		ok(good, "%s | B4 backend dies (%s)", MODE, label);
		if (!good) diag("    %s", why.c_str());
		const std::string lwhy = next_client_diff();
		ok(lwhy.empty(), "%s | B4 backend dies (%s): the next client sees its own values", MODE, label);
		if (!lwhy.empty()) diag("    %s", lwhy.c_str());
	};
	{
		const char* label = "in a transaction, by the statement after RESET ALL: poisoned, ROLLBACK gives the values of BEGIN";
		std::string why, told = "(none)", tracked = "?";
		bool good = false;
		try {
			if (!env.open_backend_as(opts)) throw PgException("cannot open the backend");
			auto p = connect_to(true, opts);
			std::vector<Reply> rs;
			rs.push_back(run_frame(*p, { C("SET TimeZone TO 'Europe/Paris'") }, 1));
			rs.push_back(run_frame(*p, { C("BEGIN") }, 2));
			p->beginBuffering();
			emit_frame(*p, kill_after_reset, 3);
			p->endBuffering();
			rs.push_back(read_quiet(*p, 1500));
			rs.push_back(run_frame(*p, { Q("ROLLBACK") }, 4));
			const Reply sh = run_frame(*p, SH, 5);
			const Reply& died = rs[2];
			const Reply& rb = rs[3];
			// The last TimeZone the client was told must be the one it has.
			for (const auto& r : rs)
				for (const auto& prm : r.params)
					if (prm.first == "TimeZone") told = prm.second;
			json j;
			if (internal_session(*p, j, why) && j["client"]["conn"].contains("TimeZone")) tracked = j["client"]["conn"]["TimeZone"];
			// 0A000 would be the strict rule: then the backend never died.
			good = !died.first_error.empty() && died.first_error != "0A000" && died.status == 'E' && rb.status == 'I' &&
				shows_values(sh) == std::vector<std::string>{ "Europe/Paris" } && told == "Europe/Paris" && tracked == "Europe/Paris";
			why += "died <" + fmt(died) + ">, ROLLBACK <" + fmt(rb) + ">, SHOW <" + fmt(sh) + ">, last told TimeZone '" + told +
				"', tracked '" + tracked + "'";
		} catch (const std::exception& e) {
			why += std::string(" exception: ") + e.what();
		}
		report(good, label, why);
	}
	{
		const char* label = "outside a transaction, by the statement after RESET ALL: the client loses its connection";
		std::string why;
		bool closed = false;
		try {
			if (!env.open_backend_as(opts)) throw PgException("cannot open the backend");
			auto p = connect_to(true, opts);
			const Reply set = run_frame(*p, { C("SET TimeZone TO 'Europe/Paris'") }, 1);
			if (!set.first_error.empty()) throw PgException("SET: " + fmt(set));
			try {
				p->beginBuffering();
				emit_frame(*p, kill_after_reset, 2);
				p->endBuffering();
				why = "frame <" + fmt(read_quiet(*p, 1500)) + ">";
				why += ", then SHOW <" + fmt(run_frame(*p, SH, 3)) + ">";
			} catch (const std::exception& e) {
				closed = true;
			}
		} catch (const std::exception& e) {
			why += std::string(" exception: ") + e.what();
		}
		report(closed, label, why);
	}
	{
		const char* label = "between RESET ALL + Flush and Sync, killed from outside: the client loses its connection";
		std::string why, before_kill = "?";
		bool good = false;
		try {
			if (!env.open_backend_as(OTHER_OPTS)) throw PgException("cannot open the backend");
			auto p = connect_to(true, LOGIN_OPTS);
			const Reply set = run_frame(*p, { C("SET TimeZone TO 'Europe/Paris'") }, 1);
			if (!set.first_error.empty()) throw PgException("SET: " + fmt(set));
			// Schema-qualified: ProxySQL answers a query that starts with "SELECT pg_backend_pid()" itself.
			const std::vector<std::string> pid = shows_values(run_frame(*p, { C("SELECT pg_catalog.pg_backend_pid()") }, 2));
			if (pid.size() != 1) throw PgException("no backend pid");
			p->beginBuffering();
			p->prepareStatement("srt_bd", "RESET ALL", false);
			p->bindStatement("srt_bd", "", {});
			p->executePortal("", 0, false);
			p->sendFlush();
			p->endBuffering();
			Reply seg;
			for (char type = 0; type != 'C';) {
				std::vector<uint8_t> buf;
				p->readMessage(type, buf);
				add_message(seg, type, buf);
				if (type == 'E' || type == 'Z') throw PgException("RESET ALL segment: <" + fmt(seg) + ">");
			}
			// The frame must still be open there: the RESET ALL ran in its implicit transaction. The state is
			// 'active', not 'idle in transaction': PostgreSQL goes idle only when it sends ReadyForQuery.
			before_kill = backend_scalar("SELECT state || ', in a transaction: ' || (xact_start IS NOT NULL) "
			                             "FROM pg_stat_activity WHERE pid = " + pid[0], "(gone)");
			if (!backend_exec("SELECT pg_terminate_backend(" + pid[0] + ")")) throw PgException("cannot kill the backend");
			for (int i = 0; i < 50 && backend_scalar("SELECT count(*) FROM pg_stat_activity WHERE pid = " + pid[0], "?") != "0"; i++)
				usleep(100 * 1000);
			Reply after;
			bool closed = false;
			try {
				p->sendSync();
				after = read_quiet(*p, 1500);
				after = run_frame(*p, SH, 3);
			} catch (const std::exception& e) {
				closed = true;
			}
			// Before the connection went, the client must not have been told the backend's start values.
			good = before_kill == "active, in a transaction: true" && closed && !reports_start_value(seg) && !reports_start_value(after);
			why += "backend before the kill '" + before_kill + "', closed " + (closed ? "yes" : "no") + ", segment <" + fmt(seg) +
				">, after the kill <" + fmt(after) + ">";
		} catch (const std::exception& e) {
			why += std::string(" exception: ") + e.what();
		}
		report(good, label, why);
	}
}

// B4 in a locked session: SET work_mem locks the hostgroup, and nothing syncs the backend after that.
// - other start values: an extended RESET ALL would leave the backend at them, so it is refused (0A000)
//   and changes nothing.
// - the client's own start values: it runs, and every reply has PostgreSQL's messages.
// ParameterStatus is not compared: in libpq backend mode a locked session relays none (the SET is not tracked
// there, so D7 has nothing to report). That predates this change; locked sessions are deferred (spec section 4).
static void scenario_locked_reset_all(Env& env) {
	auto msgs_diff = [](const std::vector<Reply>& ref, const std::vector<Reply>& px) -> std::string {
		for (size_t i = 0; i < ref.size() || i < px.size(); i++)
			if (i >= ref.size() || i >= px.size() || ref[i].msgs != px[i].msgs)
				return "frame " + std::to_string(i + 1) + ": REF <" + (i < ref.size() ? fmt(ref[i]) : "(missing)") +
				       "> / PROXY <" + (i < px.size() ? fmt(px[i]) : "(missing)") + ">";
		return "";
	};
	const std::vector<Frame> frames = {
		{ C("SET work_mem TO '1MB'") }, { C("SET TimeZone TO 'Europe/Paris'") }, { C("RESET ALL") },
		{ C("SHOW TimeZone"), C("SHOW work_mem") },
	};
	for (const bool same : { false, true }) {
		const char* label = same ? "same-values backend: runs as on PostgreSQL" : "other start values: refused, nothing changes";
		int hg = -2;
		std::string why;
		bool good = false;
		try {
			if (!env.open_backend_as(same ? LOGIN_OPTS : OTHER_OPTS)) throw PgException("cannot open the backend");
			auto p = connect_to(true, LOGIN_OPTS);
			std::vector<Reply> px, ref;
			px.push_back(run_frame(*p, frames[0], 1));
			hg = locked_on_hostgroup(*p, why);
			for (size_t i = 1; i < frames.size(); i++) px.push_back(run_frame(*p, frames[i], (int)i + 1));
			auto r = connect_to(false, LOGIN_OPTS);
			for (size_t i = 0; i < frames.size(); i++) ref.push_back(run_frame(*r, frames[i], (int)i + 1));
			if (same) {
				const std::string d = msgs_diff(ref, px);
				why += " " + d;
				good = hg >= 0 && d.empty();
			} else {
				const std::string d = msgs_diff({ ref[0], ref[1] }, { px[0], px[1] });
				good = hg >= 0 && d.empty() && px[2].first_error == "0A000" && px[2].status == 'I' &&
					compared_params(px[2]).empty() && shows_values(px[3]) == std::vector<std::string>{ "Europe/Paris", "1MB" };
				why += " " + d + " refused frame <" + fmt(px[2]) + ">, SHOW <" + fmt(px[3]) + ">";
			}
		} catch (const std::exception& e) {
			why += std::string(" exception: ") + e.what();
		}
		ok(good, "%s | B4 locked session, extended RESET ALL, %s", MODE, label);
		if (!good) diag("    locked_on_hostgroup %d:%s", hg, why.c_str());
		const std::string lwhy = next_client_diff();
		ok(lwhy.empty(), "%s | B4 locked session, extended RESET ALL, %s: the next client sees its own values", MODE, label);
		if (!lwhy.empty()) diag("    %s", lwhy.c_str());
	}
}

// B5 with set_config(), tracked only with pgsql-set_parser_algorithm=3 (a TimeZone one always locks, so
// search_path, DateStyle and IntervalStyle). After an aborted transaction, a set_config() that runs after the
// frame's or the Query's COMMIT / ROLLBACK / ROLLBACK TO is tracked as a SET is; one inside the failed
// transaction is refused by PostgreSQL and changes nothing. Each case runs against PostgreSQL (run_case()).
static std::vector<Frame> sc_aborted_then(std::vector<Frame> tail, bool in_savepoint = false) {
	std::vector<Frame> f = { { C("SET TimeZone TO 'Europe/Paris'") }, { C("BEGIN") }, { C("SET search_path TO public") } };
	if (in_savepoint) {
		f.push_back({ C("SAVEPOINT a") });
		f.push_back({ C("SET search_path TO sb") });
	}
	f.push_back({ C(EXT_ERROR) });
	f.insert(f.end(), tail.begin(), tail.end());
	return f;
}

static const std::vector<Case>& set_config_cases() {
	static const std::vector<Case> v = {
		{ "set_config: aborted, [ROLLBACK, set_config(search_path)]", Backend::OTHER, 0, 0,
		  sc_aborted_then({ { C("ROLLBACK"), C("SELECT set_config('search_path', 'sc', false)") }, SHOWS }) },
		{ "set_config: same-values backend: aborted, [ROLLBACK, set_config(search_path)]", Backend::SAME, 0, 0,
		  sc_aborted_then({ { C("ROLLBACK"), C("SELECT set_config('search_path', 'sc', false)") }, SHOWS }) },
		{ "set_config: aborted, [COMMIT, set_config(DateStyle)]", Backend::OTHER, 0, 0,
		  sc_aborted_then({ { C("COMMIT"), C("SELECT set_config('DateStyle', 'German', false)") }, SHOWS }) },
		{ "set_config: aborted, [ABORT, set_config(IntervalStyle)]", Backend::OTHER, 0, 0,
		  sc_aborted_then({ { C("ABORT"), C("SELECT set_config('IntervalStyle', 'iso_8601', false)") }, SHOWS }) },
		{ "set_config: aborted in savepoint, [ROLLBACK TO a, set_config(search_path)], COMMIT", Backend::OTHER, 0, 0,
		  sc_aborted_then({ { C("ROLLBACK TO a"), C("SELECT set_config('search_path', 'sc', false)") }, { C("COMMIT") }, SHOWS }, true) },
		{ "set_config: aborted, [COMMIT AND CHAIN, set_config(search_path)], ROLLBACK", Backend::OTHER, 0, 0,
		  sc_aborted_then({ { C("COMMIT AND CHAIN"), C("SELECT set_config('search_path', 'sc', false)") }, { C("ROLLBACK") }, SHOWS }) },
		{ "set_config: aborted, set_config refused, ROLLBACK", Backend::OTHER, 0, 0,
		  sc_aborted_then({ { C("SELECT set_config('search_path', 'sc', false)") }, { C("ROLLBACK") }, SHOWS }) },
		{ "set_config: aborted, [ROLLBACK, set_config(search_path, is_local)]", Backend::OTHER, 0, 0,
		  sc_aborted_then({ { C("ROLLBACK"), C("SELECT set_config('search_path', 'sc', true)") }, SHOWS }) },
		// Control: the same shape in a healthy session.
		{ "set_config: healthy, [SELECT 1, set_config(search_path)]", Backend::OTHER, 0, 0,
		  { { C("SET TimeZone TO 'Europe/Paris'") }, { C("SELECT 1"), C("SELECT set_config('search_path', 'sc', false)") }, SHOWS } },
		// B6: the frame's error undoes a set_config() in it, as it undoes a SET.
		{ "set_config: B6 [set_config(search_path), error]", Backend::OTHER, 0, 0,
		  { { C("SET TimeZone TO 'Europe/Paris'") }, { C("SELECT set_config('search_path', 'sc', false)"), C(EXT_ERROR) }, SHOWS } },
		{ "set_config: B6 [SET TimeZone, set_config(DateStyle), error]", Backend::OTHER, 0, 0,
		  { { C("SET TimeZone TO 'Europe/Paris'"), C("SELECT set_config('DateStyle', 'German', false)"), C(EXT_ERROR) }, SHOWS } },
	};
	return v;
}
static const int SET_CONFIG_CHECKS = 11 * 2 * 2;   // cases x (extended, simple) x (frames, next client)

// A simple Query of more than one statement holding set_config() locks the session, in a failed transaction as
// in a healthy one: ParserSQL cannot follow it. The backend is then authoritative: replies and SHOW values are
// PostgreSQL's. A locked session keeps no tracked copy and, in libpq backend mode, relays no ParameterStatus
// (locked sessions are deferred, spec section 4), so neither is compared.
static bool simple_set_config_multi(const Case& k) {
	for (const auto& f : k.frames)
		for (const auto& it : f)
			if (it.k == K::Q && it.a.find("set_config") != std::string::npos && it.a.find(';') != std::string::npos) return true;
	return false;
}

static void run_locked_case(Env& env, const Case& k) {
	std::string why;
	bool good = false;
	int hg = -2;
	try {
		auto r = connect_to(false, LOGIN_OPTS);
		std::vector<Reply> ref, px;
		for (size_t i = 0; i < k.frames.size(); i++) ref.push_back(run_frame(*r, k.frames[i], (int)i + 1));
		if (!env.open_backend_as(k.backend == Backend::OTHER ? OTHER_OPTS : LOGIN_OPTS)) throw PgException("cannot open the backend");
		auto p = connect_to(true, LOGIN_OPTS);
		for (size_t i = 0; i < k.frames.size(); i++) px.push_back(run_frame(*p, k.frames[i], (int)i + 1));
		hg = locked_on_hostgroup(*p, why);
		std::string d;
		for (size_t i = 0; i < ref.size() && d.empty(); i++)
			if (ref[i].msgs != px[i].msgs) d = "frame " + std::to_string(i + 1) + ": REF <" + fmt(ref[i]) + "> / PROXY <" + fmt(px[i]) + ">";
		good = hg >= 0 && d.empty();
		why += " " + d;
	} catch (const std::exception& e) {
		why += std::string(" exception: ") + e.what();
	}
	ok(good, "%s | %s | locks, replies as on PostgreSQL", MODE, k.name);
	if (!good) diag("    locked_on_hostgroup %d:%s", hg, why.c_str());
	const std::string lwhy = next_client_diff();
	ok(lwhy.empty(), "%s | %s | next client", MODE, k.name);
	if (!lwhy.empty()) diag("    %s", lwhy.c_str());
}

static void scenario_set_config_after_abort(Env& env) {
	std::string saved = adminScalar(env.admin,
		"SELECT variable_value FROM global_variables WHERE variable_name='pgsql-set_parser_algorithm'");
	if (saved.empty()) saved = "2";
	if (!execAdmin(env.admin, "SET pgsql-set_parser_algorithm=3") || !execAdmin(env.admin, "LOAD PGSQL VARIABLES TO RUNTIME")) {
		skip(SET_CONFIG_CHECKS, "cannot turn set_config() tracking on");
		return;
	}
	for (const Case& k : set_config_cases()) {
		run_case(env, k, MODE);
		Case v;
		if (to_simple(k, v)) {
			const std::string name = std::string("simple variant: ") + k.name;
			v.name = name.c_str();
			if (simple_set_config_multi(v)) run_locked_case(env, v);
			else run_case(env, v, MODE);
		}
	}
	execAdmin(env.admin, "SET pgsql-set_parser_algorithm=" + saved);
	execAdmin(env.admin, "LOAD PGSQL VARIABLES TO RUNTIME");
}

// B6 when ProxySQL fails the frame itself: a query rule's error_msg refuses a statement after a SET in the same
// frame. PostgreSQL rolls a frame's implicit transaction back when one of its statements fails, and ProxySQL
// drops the backend that ran the SET (reset_extended_query_frame()). The client must end up as after
// [SET, SELECT 1/0] on PostgreSQL: the SET undone, no ParameterStatus for it, and no snapshot left behind for a
// later transaction (BEGIN, SET, ROLLBACK must come back to the values before the frame).
static void scenario_rule_error_after_set(Env& env) {
	const std::string marker = "srt_b6_rule_blocked";
	const std::string rule_id = "9661";
	if (!execAdmin(env.admin, "INSERT INTO pgsql_query_rules (rule_id, active, match_pattern, error_msg, apply) VALUES (" +
	        rule_id + ",1,'" + marker + "','blocked by rule',1)") ||
	    !execAdmin(env.admin, "LOAD PGSQL QUERY RULES TO RUNTIME")) {
		skip(4, "cannot add the query rule");
		return;
	}
	const std::vector<Frame> tail = { { C("BEGIN") }, { C("SET TimeZone TO 'America/New_York'") }, { C("ROLLBACK") }, SHOWS };
	for (const bool same : { false, true }) {
		const char* label = same ? "same-values backend" : "other start values";
		std::string why;
		bool good = false;
		try {
			auto r = connect_to(false, LOGIN_OPTS);
			std::vector<Reply> ref;
			ref.push_back(run_frame(*r, { C("SET TimeZone TO 'Europe/Paris'"), C(EXT_ERROR) }, 1));
			for (size_t i = 0; i < tail.size(); i++) ref.push_back(run_frame(*r, tail[i], (int)i + 2));
			if (!env.open_backend_as(same ? LOGIN_OPTS : OTHER_OPTS)) throw PgException("cannot open the backend");
			auto p = connect_to(true, LOGIN_OPTS);
			std::vector<Reply> px;
			px.push_back(run_frame(*p, { C("SET TimeZone TO 'Europe/Paris'"), C("SELECT '" + marker + "'") }, 1));
			for (size_t i = 0; i < tail.size(); i++) px.push_back(run_frame(*p, tail[i], (int)i + 2));
			const Reply& blocked = px[0];
			// 42501: the rule's error_msg (handler_WCD_SS_MCQ_qpo_error_msg()), not a backend error.
			const bool blocked_ok = blocked.first_error == "42501" && blocked.status == 'I' && compared_params(blocked).empty();
			const std::string d = diff(std::vector<Reply>(ref.begin() + 1, ref.end()), std::vector<Reply>(px.begin() + 1, px.end()));
			good = blocked_ok && d.empty();
			why = "blocked frame <" + fmt(blocked) + ">" + (d.empty() ? "" : ", then " + d);
		} catch (const std::exception& e) {
			why += std::string(" exception: ") + e.what();
		}
		ok(good, "%s | B6 a query rule fails the frame after its SET, %s: the SET is undone", MODE, label);
		if (!good) diag("    %s", why.c_str());
		const std::string lwhy = next_client_diff();
		ok(lwhy.empty(), "%s | B6 a query rule fails the frame after its SET, %s: the next client sees its own values", MODE, label);
		if (!lwhy.empty()) diag("    %s", lwhy.c_str());
	}
	execAdmin(env.admin, "DELETE FROM pgsql_query_rules WHERE rule_id=" + rule_id);
	execAdmin(env.admin, "LOAD PGSQL QUERY RULES TO RUNTIME");
}

// B6 with the error in a Flush segment: the client sends [SET, error, Flush] and reads the error before it
// sends Sync. PostgreSQL's frame is not over until the Sync, and the SET must still be undone. In libpq backend
// mode the error is handled after the connection has left pipeline mode, and the tracker resolves the frame's
// snapshot there. In native mode the error goes to reset_extended_query_frame(), and the snapshot is resolved
// at the Sync's ReadyForQuery. Everything is compared with the same sequence sent straight to PostgreSQL: the
// segment, the Sync's reply and the values after it.
static void scenario_error_in_flush_segment(Env& env) {
	auto run = [](PgConnection& c) {
		std::vector<Reply> out;
		c.beginBuffering();
		c.prepareStatement("srt_b6f_set", "SET TimeZone TO 'Europe/Paris'", false);
		c.bindStatement("srt_b6f_set", "", {});
		c.executePortal("", 0, false);
		c.prepareStatement("srt_b6f_err", EXT_ERROR, false);
		c.bindStatement("srt_b6f_err", "", {});
		c.executePortal("", 0, false);
		c.sendFlush();
		c.endBuffering();
		Reply seg;
		for (char type = 0; type != 'E';) {
			std::vector<uint8_t> buf;
			c.readMessage(type, buf);
			add_message(seg, type, buf);
			if (type == 'Z') throw PgException("ReadyForQuery before the error: <" + fmt(seg) + ">");
		}
		out.push_back(seg);
		c.sendSync();
		out.push_back(read_reply(c, 1));
		out.push_back(run_frame(c, SHOWS, 3));
		return out;
	};
	for (const bool same : { false, true }) {
		const char* label = same ? "same-values backend" : "other start values";
		std::string why;
		bool good = false;
		try {
			auto r = connect_to(false, LOGIN_OPTS);
			const std::vector<Reply> ref = run(*r);
			if (!env.open_backend_as(same ? LOGIN_OPTS : OTHER_OPTS)) throw PgException("cannot open the backend");
			auto p = connect_to(true, LOGIN_OPTS);
			const std::vector<Reply> px = run(*p);
			why = diff(ref, px);
			good = why.empty();
		} catch (const std::exception& e) {
			why += std::string(" exception: ") + e.what();
		}
		ok(good, "%s | B6 [SET, error, Flush], Sync after the error is read, %s: as on PostgreSQL", MODE, label);
		if (!good) diag("    %s", why.c_str());
		const std::string lwhy = next_client_diff();
		ok(lwhy.empty(), "%s | B6 [SET, error, Flush], Sync after the error is read, %s: the next client sees its own values", MODE, label);
		if (!lwhy.empty()) diag("    %s", lwhy.c_str());
	}
}

// The reset of a Flush segment that then fails: PostgreSQL ignores the rest until the Sync, and ProxySQL answers
// that Sync itself. The reset's filter on the backend's ParameterStatus ends with the group, so the frames after
// it report their settings as PostgreSQL does. Same-values backend: on another one the strict rule refuses the
// error statement after the reset. Compared with the same sequence sent straight to PostgreSQL.
static void scenario_reset_error_in_flush_segment(Env& env) {
	auto run = [](PgConnection& c) {
		std::vector<Reply> out;
		out.push_back(run_frame(c, { C("SET TimeZone TO 'Europe/Paris'") }, 1));
		c.beginBuffering();
		c.prepareStatement("srt_rf_reset", "RESET TimeZone", false);
		c.bindStatement("srt_rf_reset", "", {});
		c.executePortal("", 0, false);
		c.prepareStatement("srt_rf_err", EXT_ERROR, false);
		c.bindStatement("srt_rf_err", "", {});
		c.executePortal("", 0, false);
		c.sendFlush();
		c.endBuffering();
		Reply seg;
		for (char type = 0; type != 'E';) {
			std::vector<uint8_t> buf;
			c.readMessage(type, buf);
			add_message(seg, type, buf);
			if (type == 'Z') throw PgException("ReadyForQuery before the error: <" + fmt(seg) + ">");
		}
		out.push_back(seg);
		c.sendSync();
		out.push_back(read_reply(c, 1));
		out.push_back(run_frame(c, { C("SET TimeZone TO 'Asia/Tokyo'") }, 4));
		out.push_back(run_frame(c, { Q("SET TimeZone TO 'Europe/Madrid'") }, 5));
		out.push_back(run_frame(c, { C("RESET TimeZone") }, 6));
		out.push_back(run_frame(c, SHOWS, 7));
		return out;
	};
	std::string why;
	bool good = false;
	try {
		auto r = connect_to(false, LOGIN_OPTS);
		const std::vector<Reply> ref = run(*r);
		if (!env.open_backend_as(LOGIN_OPTS)) throw PgException("cannot open the backend");
		auto p = connect_to(true, LOGIN_OPTS);
		const std::vector<Reply> px = run(*p);
		why = diff(ref, px);
		good = why.empty();
	} catch (const std::exception& e) {
		why += std::string(" exception: ") + e.what();
	}
	ok(good, "%s | [RESET, error, Flush], Sync, then more frames: ParameterStatus as on PostgreSQL", MODE);
	if (!good) diag("    %s", why.c_str());
	const std::string lwhy = next_client_diff();
	ok(lwhy.empty(), "%s | [RESET, error, Flush], Sync, then more frames: the next client sees its own values", MODE);
	if (!lwhy.empty()) diag("    %s", lwhy.c_str());
}

// SELECT pg_backend_pid() is answered by ProxySQL, but only as a statement alone: a query with more statements
// goes to the backend, and its RESET runs and is tracked.
static void scenario_pid_then_reset(Env& env) {
	std::string tz = "?", why;
	Reply r;
	try {
		if (!env.open_backend_as(LOGIN_OPTS)) throw PgException("cannot open the backend");
		auto p = connect_to(true, LOGIN_OPTS);
		run_frame(*p, { Q("SET TimeZone TO 'Europe/Paris'") }, 1);
		r = run_frame(*p, { Q("SELECT pg_backend_pid(); RESET TimeZone") }, 2);
		why = fmt(r);
		const auto v = shows_values(run_frame(*p, { Q("SHOW TimeZone") }, 3));
		if (v.size() == 1) tz = v[0];
	} catch (const std::exception& e) {
		why += std::string(" exception: ") + e.what();
	}
	const bool good = r.first_error.empty() && std::count(r.msgs.begin(), r.msgs.end(), "C(RESET)") == 1 && tz == "UTC";
	ok(good, "%s | SELECT pg_backend_pid(); RESET TimeZone runs the RESET", MODE);
	if (!good) diag("    TimeZone '%s': %s", tz.c_str(), why.c_str());
}

// pgsql-query_digests_keep_comment keeps a leading block comment in the digest: a SET or RESET behind one is
// tracked as without it.
static void scenario_comment_led_set_reset(Env& env) {
	const std::string saved = adminScalar(env.admin,
		"SELECT variable_value FROM global_variables WHERE variable_name='pgsql-query_digests_keep_comment'");
	execAdmin(env.admin, "SET pgsql-query_digests_keep_comment='true'");
	execAdmin(env.admin, "LOAD PGSQL VARIABLES TO RUNTIME");
	auto tracked_tz = [](PgConnection& c, std::string& why) {
		nlohmann::json j;
		if (!internal_session(c, j, why)) return std::string("?");
		const nlohmann::json& cc = j["client"]["conn"];
		return (cc.is_object() && cc.contains("TimeZone") && cc["TimeZone"].is_string()) ? cc["TimeZone"].get<std::string>() : std::string("(absent)");
	};
	std::string after_set = "?", after_reset = "?", after_long = "?", why;
	try {
		if (!env.open_backend_as(LOGIN_OPTS)) throw PgException("cannot open the backend");
		auto p = connect_to(true, LOGIN_OPTS);
		why += fmt(run_frame(*p, { Q("/* c */ SET TimeZone TO 'Europe/Paris'") }, 1));
		after_set = tracked_tz(*p, why);
		why += " | " + fmt(run_frame(*p, { Q("SET TimeZone TO 'Asia/Tokyo'") }, 2));
		why += " | " + fmt(run_frame(*p, { Q("/* c */ RESET TimeZone") }, 3));
		after_reset = tracked_tz(*p, why);
		// A comment over FIRST_COMMENT_MAX_LENGTH loses its "*/" in the digest: the RESET after it is still found.
		why += " | " + fmt(run_frame(*p, { Q("SET TimeZone TO 'Asia/Tokyo'") }, 4));
		why += " | " + fmt(run_frame(*p, { Q("SELECT 1; /*" + std::string(1100, 'x') + "*/ RESET TimeZone") }, 5));
		after_long = tracked_tz(*p, why);
	} catch (const std::exception& e) {
		why += std::string(" exception: ") + e.what();
	}
	execAdmin(env.admin, "SET pgsql-query_digests_keep_comment='" + (saved.empty() ? std::string("false") : saved) + "'");
	execAdmin(env.admin, "LOAD PGSQL VARIABLES TO RUNTIME");
	ok(norm(after_set) == "europe/paris", "%s | keep_comment: /* c */ SET TimeZone is tracked", MODE);
	ok(after_reset == "UTC", "%s | keep_comment: /* c */ RESET TimeZone is tracked", MODE);
	ok(after_long == "UTC", "%s | keep_comment: SELECT 1; /* long comment */ RESET TimeZone is tracked", MODE);
	if (norm(after_set) != "europe/paris" || after_reset != "UTC" || after_long != "UTC")
		diag("    tracked after the SET '%s', after the RESET '%s', after the long-comment RESET '%s': %s",
			after_set.c_str(), after_reset.c_str(), after_long.c_str(), why.c_str());
}

int main(int, char**) {
	plan((CHECKS_PER_MODE + SET_CONFIG_CHECKS) * 2);
	if (cl.getEnv()) return exit_status();

	std::unique_ptr<PGconn, decltype(&PQfinish)> admin_owner(nullptr, &PQfinish);
	{
		std::stringstream ss;
		ss << "host=" << cl.pgsql_admin_host << " port=" << cl.pgsql_admin_port
		   << " user=" << cl.admin_username << " password=" << cl.admin_password << " sslmode=disable";
		admin_owner.reset(PQconnectdb(ss.str().c_str()));
	}
	if (!admin_owner || PQstatus(admin_owner.get()) != CONNECTION_OK)
		BAIL_OUT("cannot proceed without an admin connection");
	PGconn* admin = admin_owner.get();
	const bool native_supported = pgsql_native_supported(admin);
	const std::string saved_native = adminScalar(admin,
		"SELECT variable_value FROM global_variables WHERE variable_name='pgsql-use_native_backend_protocol'");

	AuthMethodScope auth(admin);
	Env env;
	const bool env_ok = env.init(admin);
	auto cleanup = [&]() {
		if (native_supported && !saved_native.empty())
			setNativeMode(admin, saved_native == "true" || saved_native == "1");
		env.restore();
		auth.restore();
	};
	if (!auth.ok) { cleanup(); BAIL_OUT("failed to force frontend cleartext auth"); }
	if (!env_ok) { cleanup(); BAIL_OUT("cannot set up the backend pool"); }

	// Fixtures on PostgreSQL itself: a TEMP table would pin the session.
	if (!backend_exec("DROP TABLE IF EXISTS srt_b1") || !backend_exec("CREATE TABLE srt_b1 (id int)") ||
	    !backend_exec("DROP TABLE IF EXISTS srt_poison") || !backend_exec("CREATE TABLE srt_poison (id int)") ||
	    !backend_exec("DROP TABLE IF EXISTS srt_copy") || !backend_exec("CREATE TABLE srt_copy (id int)")) {
		cleanup();
		BAIL_OUT("cannot create the fixture tables on the backend");
	}

	static const char* MODE_NAME[2] = { "libpq", "native" };
	for (int mode = 0; mode < 2; mode++) {
		const bool native = (mode == 1);
		if (native && !native_supported) {
			skip(CHECKS_PER_MODE + SET_CONFIG_CHECKS, "native backend protocol is unavailable");
			continue;
		}
		if (native_supported && !setNativeMode(admin, native)) { cleanup(); BAIL_OUT("cannot set the backend protocol"); }
		if (!env.open_backend_fresh()) { cleanup(); BAIL_OUT("cannot flush the backend pool"); }
		MODE = MODE_NAME[mode];
		scenario_b1(env);
		scenario_b8_one_set(env);
		scenario_b11_enabled(env);
		scenario_q_mid_group(env);
		scenario_poisoned_after_refusal(env);
		scenario_pipelined_frames_one_write(env);
		scenario_pg18_search_path(env);
		scenario_long_reset_query(env);
		scenario_untracked_set_locks(env);
		scenario_split_disagrees(env);
		scenario_d8_locks(env);
		scenario_copy_switch_refused(env);
		scenario_atomic_body(env);
		scenario_npgsql_reset_no_lock(env);
		scenario_flush_segment_then_sync(env);
		scenario_reset_all_backend_death(env);
		scenario_locked_reset_all(env);
		scenario_set_config_after_abort(env);
		scenario_rule_error_after_set(env);
		scenario_error_in_flush_segment(env);
		scenario_reset_error_in_flush_segment(env);
		scenario_pid_then_reset(env);
		scenario_comment_led_set_reset(env);
	}

	backend_exec("DROP TABLE IF EXISTS srt_b1");
	backend_exec("DROP TABLE IF EXISTS srt_poison");
	backend_exec("DROP TABLE IF EXISTS srt_copy");
	backend_exec("DROP FUNCTION IF EXISTS public.srt_a()");
	backend_exec("DROP FUNCTION IF EXISTS public.srt_b()");
	backend_exec("DROP FUNCTION IF EXISTS public.srt_c()");
	backend_exec("DROP FUNCTION IF EXISTS public.srt_atomic1()");
	backend_exec("DROP FUNCTION IF EXISTS public.srt_atomic2()");
	backend_exec("DROP FUNCTION IF EXISTS public.srt_rv_cp()");
	cleanup();
	return exit_status();
}
