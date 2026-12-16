/**
 * @file mysql_optimizer_switch_unit-t.cpp
 * @brief Tracked value of optimizer_switch, and the value replayed on a backend
 *   connection (#6815).
 *
 * MySQL applies a SET of optimizer_switch on top of the session's value, and
 * applies 'default' first wherever it appears. The tracked value must hold every
 * flag the session set since its last 'default', and the replayed value must not
 * depend on the connection's previous value.
 */

#include "tap.h"
#include "test_globals.h"
#include "test_init.h"

#include "MySQL_Optimizer_Switch.h"

#include <string>

static std::string assign(const char* current, const std::string& assignment) {
	return mysql_optimizer_switch_assign(current, assignment);
}

int main() {
	plan(20);
	test_init_minimal();

	// Tracked value.
	ok(assign(nullptr, "mrr=off") == "mrr=off", "first SET: its flags");
	ok(assign("index_merge=off", "mrr=off") == "index_merge=off,mrr=off",
		"a SET keeps the flags the session set before");
	ok(assign("index_merge=off,mrr=off", "mrr=on") == "index_merge=off,mrr=on",
		"a flag set again keeps only its last value");
	ok(assign("index_merge=off", "MRR=off,Index_Merge=ON") == "MRR=off,Index_Merge=ON",
		"flag names are case-insensitive");
	ok(assign("index_merge=off", "default,mrr=off") == "mrr=off",
		"'default' drops the flags the session set before");
	ok(assign("index_merge=off", "mrr=off,default") == "mrr=off",
		"'default' applies first, wherever it is");
	ok(assign("index_merge=off", "DEFAULT") == "default", "SET optimizer_switch=DEFAULT: 'default'");
	ok(assign("index_merge=off", "default") == "default", "'default' alone: 'default'");
	ok(assign("index_merge=off", "") == "index_merge=off", "an empty value changes no flag");
	ok(assign(nullptr, "") == "default", "an empty value as first SET: 'default'");
	ok(assign("index_merge=off", "mrr=off,") == "index_merge=off,mrr=off", "a trailing comma is accepted");
	ok(assign("index_merge=off,mrr=off", "MRR=default") == "index_merge=off",
		"'<flag>=default' removes only the named override");

	// Values MySQL rejects are tracked unchanged, as before.
	ok(assign("index_merge=off", "mrr=off,mrr=on") == "mrr=off,mrr=on", "a flag twice: unchanged");
	ok(assign("index_merge=off", "default,mrr=off,default") == "default,mrr=off,default", "'default' twice: unchanged");
	ok(assign("index_merge=off", "mrr=maybe") == "mrr=maybe", "a flag value other than on, off, default: unchanged");
	ok(assign("index_merge=off", "mrr=off,,semijoin=off") == "mrr=off,,semijoin=off", "an empty element: unchanged");
	ok(assign("mrr=maybe", "semijoin=off") == "semijoin=off", "a SET after a rejected value keeps no flag of it");

	// Replayed value.
	ok(mysql_optimizer_switch_replay_value("index_merge=off,mrr=off") == "default,index_merge=off,mrr=off",
		"the replay applies 'default' first");
	ok(mysql_optimizer_switch_replay_value("default") == "default", "'default' is replayed alone");
	ok(mysql_optimizer_switch_replay_value("mrr=maybe") == "mrr=maybe", "a rejected value is replayed unchanged");

	test_cleanup_minimal();
	return exit_status();
}
