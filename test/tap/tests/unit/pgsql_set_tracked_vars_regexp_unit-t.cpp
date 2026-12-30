/**
 * @file pgsql_set_tracked_vars_regexp_unit-t.cpp
 * @brief Only a tracked or ignored name may send a SET down the tracked-variable path.
 *
 * match_regexes[1] decides whether a SET digest is parsed as a tracked variable. It used
 * to test only that the name started with one, so 'timezone_abbreviations' or the custom
 * 'timezone.foo' took that path too. There the parser returned a name nobody tracks, and
 * the SET reached the backend without locking the hostgroup: the connection went back to
 * the pool still carrying it, for the next client to inherit. See issue #6431.
 *
 * The pattern is built from the real name list and matched through Session_Regex, the
 * same class and options PgSQL_Thread uses.
 *
 * Also pgsql_classify_reset_form(), which tells the reset forms (RESET, SET .. TO DEFAULT, ...)
 * an extended frame forwards and resyncs afterwards, and pgsql_is_pool_cleanup(), the statements a
 * simple multi-statement query may hold after such a reset.
 *
 * Also the functions that read, clean and quote an application_name (issue #6982).
 */

#include "tap.h"
#include "test_globals.h"
#include "test_init.h"
#include "proxysql.h"
#include "Base_Thread.h"
#include "PgSQL_Variables.h"

#include <string>
#include <vector>

// Defined in test_globals.cpp; its constructor builds variables_regexp.
extern PgSQL_Variables pgsql_variables;

static std::string pattern;

static bool matches(const std::string& digest) {
	Session_Regex re(pattern.c_str());
	return re.match(digest.c_str());
}

// Digest shapes of SETs that target a tracked or ignored variable.
static const std::vector<std::string> tracked = {
	"SET timezone = ?",
	"SET timezone=?",
	"SET TimeZone TO ?",
	"SET TIME ZONE ?",
	"SET time zone ?",
	"SET SESSION search_path TO ?",
	"SET search_path TO ?,?",
	"SET names ?",
	"SET client_encoding TO ?",
	"SET datestyle TO ?",
	"SET DateStyle=?",
	"SET extra_float_digits = -?",
	"SET enable_sort = ?",
	"SET application_name = ?",   // ignored, still parsed
	"SET timezone",               // malformed, but still ours to forward without a lock
	"SET timezone\t= ?",
};

// Names that only start with a tracked one.
static const std::vector<std::string> untracked = {
	"SET timezone_abbreviations = ?",
	"SET timezone_abbreviations=?",
	"SET timezone.foo = ?",
	"SET timezone.foo TO ?",
	"SET enable_sort_x = ?",
	"SET SESSION search_path_x TO ?",
	"SET names_x ?",
	"SET datestyle.x=?",
	"SET application_name_x = ?",
	"SET TIME ZONE_x = ?",
};

// pgsql_classify_reset_form(): every spelling of a reset form, with the setting it covers.
struct Reset_Case { const char* text; bool all; int idx; };
static const std::vector<Reset_Case> reset_forms = {
	{ "RESET TimeZone", false, PGSQL_TIMEZONE },
	{ "reset timezone;", false, PGSQL_TIMEZONE },
	{ "RESET \"TimeZone\"", false, PGSQL_TIMEZONE },
	{ "/* c */ RESET   TimeZone", false, PGSQL_TIMEZONE },
	{ "-- c\nRESET ALL", true, PGSQL_NAME_LAST_HIGH_WM },
	{ "RESET ALL", true, PGSQL_NAME_LAST_HIGH_WM },
	{ "RESET TIME ZONE", false, PGSQL_TIMEZONE },
	{ "SET TimeZone TO DEFAULT", false, PGSQL_TIMEZONE },
	{ "SET TimeZone = DEFAULT", false, PGSQL_TIMEZONE },
	{ "SET TimeZone=DEFAULT", false, PGSQL_TIMEZONE },
	{ "SET SESSION TimeZone TO DEFAULT", false, PGSQL_TIMEZONE },
	{ "Set Search_Path = Default", false, PGSQL_SEARCH_PATH },
	{ "SET TIME ZONE DEFAULT", false, PGSQL_TIMEZONE },
	{ "SET TIME ZONE LOCAL", false, PGSQL_TIMEZONE },
	{ "SET  time  zone  local", false, PGSQL_TIMEZONE },
	{ "SET NAMES DEFAULT", false, PGSQL_CLIENT_ENCODING },
	{ "SET NAMES", false, PGSQL_CLIENT_ENCODING },
	{ "SET search_path TO DEFAULT", false, PGSQL_SEARCH_PATH },
	{ "SET extra_float_digits TO DEFAULT", false, PGSQL_EXTRA_FLOAT_DIGITS },
	{ "RESET enable_seqscan", false, PGSQL_ENABLE_SEQSCAN },
	{ "RESET my.custom", false, PGSQL_NAME_LAST_HIGH_WM },
};

static const std::vector<const char*> not_reset_forms = {
	"SET TimeZone TO 'UTC'",
	"SET LOCAL TimeZone TO DEFAULT",
	"SET TIME ZONE 'UTC'",
	"SET NAMES 'UTF8'",
	"SET TimeZone TO 'DEFAULT'",
	"SELECT 'RESET ALL'",
	"RESETX",
	"RESET",
	"RESET ALL; SELECT 1",
	"SET ROLE NONE",
	"SET SESSION AUTHORIZATION DEFAULT",
	"RESET SESSION AUTHORIZATION",
	"SET TimeZone TO DEFAULT, 'UTC'",
};

// pgsql_is_pool_cleanup(): what may follow a reset in a simple multi-statement query (D8), besides
// another reset form and a tracked SET.
static const std::vector<const char*> pool_cleanups = {
	"CLOSE ALL", "UNLISTEN *", "DISCARD SEQUENCES", "DISCARD TEMP", "discard temporary;", "DISCARD PLANS",
	"DEALLOCATE ALL", "SELECT pg_advisory_unlock_all()", "select pg_advisory_unlock_all ( );",
	"SELECT pg_catalog.pg_advisory_unlock_all()", "select PG_CATALOG . /* c */ pg_advisory_unlock_all();",
	"SET SESSION AUTHORIZATION DEFAULT",
};
static const std::vector<const char*> not_pool_cleanups = {
	"DISCARD ALL", "DISCARD", "SELECT 1", "SELECT pg_advisory_unlock_all() FROM t", "CLOSEALL",
	"SELECT app.pg_advisory_unlock_all()", "SELECT pg_catalog pg_advisory_unlock_all()",
	"SELECT pg_catalog.pg_catalog.pg_advisory_unlock_all()", "SELECT pg_catalog.pg_advisory_unlock_all() FROM t",
	"SET SESSION AUTHORIZATION 'bob'", "SET SESSION AUTHORIZATION DEFAULT, x", "SET ROLE NONE",
};

static void test_classify_reset_form() {
	for (const char* t : pool_cleanups) ok(pgsql_is_pool_cleanup(t), "pool cleanup: '%s'", t);
	for (const char* t : not_pool_cleanups) ok(!pgsql_is_pool_cleanup(t), "not a pool cleanup: '%s'", t);
	for (const auto& c : reset_forms) {
		bool all = false;
		int idx = -1;
		const bool r = pgsql_classify_reset_form(c.text, all, idx);
		ok(r && all == c.all && idx == c.idx,
		   "reset form: '%s' (got %d, all=%d, idx=%d)", c.text, r, all, idx);
	}
	for (const char* t : not_reset_forms) {
		bool all = false;
		int idx = -1;
		ok(!pgsql_classify_reset_form(t, all, idx), "not a reset form: '%s'", t);
	}
}

struct App_Name_Case {
	const char* text;
	bool scs_off;
	PgSQL_App_Name_Set result;
	const char* name;   // when result is NAME
};

// Issue #6982: the shared SET parser collapses spaces and drops comments inside a literal.
static const std::vector<App_Name_Case> app_name_sets = {
	{ "SET application_name TO 'a'", false, PgSQL_App_Name_Set::NAME, "a" },
	{ "set session Application_Name='a';", false, PgSQL_App_Name_Set::NAME, "a" },
	{ "SET \"application_name\" = 'a'", false, PgSQL_App_Name_Set::NAME, "a" },
	{ "/* c */ SET application_name TO 'a' -- c", false, PgSQL_App_Name_Set::NAME, "a" },
	{ "SET application_name TO 'it''s  /* x */; y'", false, PgSQL_App_Name_Set::NAME, "it's  /* x */; y" },
	{ "SET application_name TO 'DEFAULT'", false, PgSQL_App_Name_Set::NAME, "DEFAULT" },
	{ "SET application_name TO ''", false, PgSQL_App_Name_Set::NAME, "" },
	{ "SET application_name = MyApp", false, PgSQL_App_Name_Set::NAME, "myapp" },
	{ "SET application_name = \"MyApp\"", false, PgSQL_App_Name_Set::NAME, "MyApp" },
	{ "SET application_name TO 'a\\b'", false, PgSQL_App_Name_Set::NAME, "a\\b" },
	{ "SET application_name TO 'a\\b'", true, PgSQL_App_Name_Set::UNREADABLE, "" },
	{ "SET application_name TO 'a\\\\b'", true, PgSQL_App_Name_Set::NAME, "a\\b" },
	{ "SET application_name TO E'a'", false, PgSQL_App_Name_Set::NAME, "a" },
	{ "SET application_name TO  E'C:\\\\it''s';", false, PgSQL_App_Name_Set::NAME, "C:\\it's" },
	{ "SET application_name TO e'a\\\\'", true, PgSQL_App_Name_Set::NAME, "a\\" },
	{ "SET application_name TO E'a\\nb'", false, PgSQL_App_Name_Set::UNREADABLE, "" },
	{ "SET application_name TO E'a\\'b'", false, PgSQL_App_Name_Set::UNREADABLE, "" },
	{ "SET application_name TO E'a", false, PgSQL_App_Name_Set::UNREADABLE, "" },
	{ "SET application_name TO E 'a'", false, PgSQL_App_Name_Set::UNREADABLE, "" },   // PostgreSQL refuses it
	{ "SET application_name TO e", false, PgSQL_App_Name_Set::NAME, "e" },
	{ "SET application_name TO $$a$$", false, PgSQL_App_Name_Set::UNREADABLE, "" },
	{ "SET application_name TO U&'a'", false, PgSQL_App_Name_Set::UNREADABLE, "" },
	{ "SET application_name TO my-app", false, PgSQL_App_Name_Set::UNREADABLE, "" },
	{ "SET application_name TO 123", false, PgSQL_App_Name_Set::NAME, "123" },
	{ "SET application_name = 0;", false, PgSQL_App_Name_Set::NAME, "0" },
	{ "SET application_name TO 007", false, PgSQL_App_Name_Set::UNREADABLE, "" },   // PostgreSQL stores 7
	{ "SET application_name TO -1", false, PgSQL_App_Name_Set::UNREADABLE, "" },
	{ "SET application_name TO 1.5", false, PgSQL_App_Name_Set::UNREADABLE, "" },
	{ "SET application_name TO 1_000", false, PgSQL_App_Name_Set::UNREADABLE, "" },
	{ "SET application_name TO 12ab", false, PgSQL_App_Name_Set::UNREADABLE, "" },
	{ "SET application_name TO 'a', 'b'", false, PgSQL_App_Name_Set::UNREADABLE, "" },
	{ "SET application_name TO 'a' 'b'", false, PgSQL_App_Name_Set::UNREADABLE, "" },
	{ "SET application_name TO 'a", false, PgSQL_App_Name_Set::UNREADABLE, "" },
	{ "SET application_name TO \"\"", false, PgSQL_App_Name_Set::UNREADABLE, "" },   // PostgreSQL refuses it
	{ "SET application_name TO 'a'; SELECT 1", false, PgSQL_App_Name_Set::UNREADABLE, "" },
	{ "SET LOCAL application_name TO 'a'", false, PgSQL_App_Name_Set::OTHER, "" },
	{ "SET application_name TO DEFAULT", false, PgSQL_App_Name_Set::OTHER, "" },
	{ "SET application_name_x TO 'a'", false, PgSQL_App_Name_Set::OTHER, "" },
	{ "SET TimeZone TO 'a'", false, PgSQL_App_Name_Set::OTHER, "" },
	{ "SELECT 1", false, PgSQL_App_Name_Set::OTHER, "" },
};

static const std::vector<const char*> app_name_shows = {
	"SHOW application_name", "show \"application_name\" ;", "/* c */ SHOW Application_Name -- c",
};
static const std::vector<const char*> not_app_name_shows = {
	"SHOW application_name; SELECT 1", "SHOW ALL", "SHOW application_namex", "SHOW", "SELECT 1",
};

struct App_Name_Text {
	std::string in;
	std::string out;
};
// PostgreSQL 16's pg_clean_ascii(), then NAMEDATALEN - 1 bytes.
static const std::vector<App_Name_Text> app_name_cleaned = {
	{ "plain name", "plain name" },
	{ "", "" },
	{ "a\xc3\xa9\n", "a\\xc3\\xa9\\x0a" },
	{ "~\x7f", "~\\x7f" },
	{ std::string(63, 'x'), std::string(63, 'x') },
	{ std::string(64, 'x'), std::string(63, 'x') },
	{ std::string(61, 'x') + "\xc3", std::string(61, 'x') + "\\x" },
};
static const std::vector<App_Name_Text> app_name_quoted = {
	{ "", "''" },
	{ "a'b", "'a''b'" },
	{ "a\\'b", "E'a\\\\''b'" },
};

static void test_application_name() {
	for (const auto& c : app_name_sets) {
		std::string name;
		const PgSQL_App_Name_Set r = pgsql_read_set_application_name(c.text, c.scs_off, name);
		ok(r == c.result && (r != PgSQL_App_Name_Set::NAME || name == c.name),
		   "application_name SET, scs_off=%d: %s (got %d, '%s')", c.scs_off, c.text, (int)r, name.c_str());
	}
	for (const char* t : app_name_shows) ok(pgsql_is_show_application_name(t), "application_name SHOW: %s", t);
	for (const char* t : not_app_name_shows) ok(!pgsql_is_show_application_name(t), "not an application_name SHOW: %s", t);
	for (const auto& c : app_name_cleaned) {
		const std::string got = pgsql_clean_application_name(c.in.c_str());
		ok(got == c.out, "application_name of %zu bytes is stored as '%s' (got '%s')", c.in.size(), c.out.c_str(), got.c_str());
	}
	for (const auto& c : app_name_quoted) {
		const std::string got = pgsql_quote_literal(c.in);
		ok(got == c.out, "quoted as %s (got %s)", c.out.c_str(), got.c_str());
	}
}

int main(int, char**) {
	test_init_minimal();
	pattern = PgSQL_Variables::build_set_tracked_vars_regexp(pgsql_variables.variables_regexp);

	int n_names = 0;
	for (int i = 0; i < PGSQL_NAME_LAST_HIGH_WM; i++) {
		if (pgsql_tracked_variables[i].status != SETTING_VARIABLE) continue;
		n_names++;
		for (int a = 0; a < 2 && pgsql_tracked_variables[i].alias[a]; a++) n_names++;
	}

	plan(tracked.size() + untracked.size() + 5 * n_names + 1 + reset_forms.size() + not_reset_forms.size() +
		pool_cleanups.size() + not_pool_cleanups.size() + app_name_sets.size() + app_name_shows.size() +
		not_app_name_shows.size() + app_name_cleaned.size() + app_name_quoted.size());

	ok(pattern.find("timezone") != std::string::npos || pattern.find("TimeZone") != std::string::npos,
	   "pattern is built from the tracked names: %s", pattern.c_str());

	for (const auto& d : tracked) {
		ok(matches(d), "tracked: '%s' matches", d.c_str());
	}
	for (const auto& d : untracked) {
		ok(!matches(d), "untracked: '%s' does not match", d.c_str());
	}

	// Every tracked name and alias: the three ways to assign it match, and a longer name
	// that only starts with it, plain or as a custom GUC, does not.
	for (int i = 0; i < PGSQL_NAME_LAST_HIGH_WM; i++) {
		if (pgsql_tracked_variables[i].status != SETTING_VARIABLE) continue;
		std::vector<std::string> names = { pgsql_tracked_variables[i].set_variable_name };
		for (int a = 0; a < 2 && pgsql_tracked_variables[i].alias[a]; a++) {
			names.push_back(pgsql_tracked_variables[i].alias[a]);
		}
		for (const auto& name : names) {
			ok(matches("SET " + name + " = ?"), "'SET %s = ?' matches", name.c_str());
			ok(matches("SET " + name + "=?"), "'SET %s=?' matches", name.c_str());
			ok(matches("SET " + name + " TO ?"), "'SET %s TO ?' matches", name.c_str());
			ok(!matches("SET " + name + "_x = ?"), "'SET %s_x = ?' does not match", name.c_str());
			ok(!matches("SET " + name + ".x = ?"), "'SET %s.x = ?' does not match", name.c_str());
		}
	}

	test_classify_reset_form();
	test_application_name();

	test_cleanup_minimal();
	return exit_status();
}
