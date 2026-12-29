#include "tap.h"
#include "test_globals.h"
#include "test_init.h"
#include "proxysql.h"
#include "cpp.h"
#include "PgSQL_PreparedStatement.h"

#ifdef PROXYSQL31
// The runtime hostgroup-attribute loader uses this parser.
void init_myhgc_hostgroup_settings(const char* settings, PgSQL_HGC* hostgroup);
#endif

int main() {
#if defined(PROXYSQL31) && PROXYSQL_PGSQL_TRANSACTION_POOLING
	plan(10);
	if (test_init_minimal() || test_init_auth() || test_init_query_processor() || test_init_hostgroups())
		BAIL_OUT("pooling mode test initialization failed");
	PgHGM->wrlock();
	const int rc = PgHGM->create_new_server_in_hg(900, {"127.0.0.1", 1, "pooling unit"}, {1, 10, 0});
	auto* hg = PgHGM->MyHGC_find(900);
	if (rc || !hg) BAIL_OUT("hostgroup initialization failed");
	auto* server = hg->mysrvs->idx(0);
	ok(hg->pooling_policy.load() == 0, "hostgroups default to normal pooling");
	init_myhgc_hostgroup_settings(R"({"pooling_mode":"transaction"})", hg);
	const auto untracked = hg->pooling_policy.load();
	ok(pgsql_pooling_mode(untracked) == PgSQL_Pooling_Mode::Transaction, "transaction mode is selectable");
	init_myhgc_hostgroup_settings(R"({"pooling_mode":"invalid"})", hg);
	ok(hg->pooling_policy.load() == untracked, "invalid mode preserves the active policy");
	init_myhgc_hostgroup_settings(R"({"pooling_mode":"transaction"})", hg);
	ok(hg->pooling_policy.load() == untracked, "loading the same mode preserves its generation");

	auto* idle = new PgSQL_Connection(false);
	idle->parent = server;
	idle->pooling_policy = untracked;
	server->ConnectionsFree->add(idle);
	auto* checked_out = new PgSQL_Connection(false);
	checked_out->parent = server;
	checked_out->pooling_policy = untracked;
	checked_out->async_state_machine = ASYNC_IDLE;
	server->ConnectionsUsed->add(checked_out);
	init_myhgc_hostgroup_settings(R"({"pooling_mode":"transaction_tracked"})", hg);
	const auto tracked = hg->pooling_policy.load();
	ok(pgsql_pooling_mode(tracked) == PgSQL_Pooling_Mode::TransactionTracked && tracked != untracked,
		"tracked mode advances the policy generation");
	ok(server->ConnectionsFree->conns_length() == 0 && server->ConnectionsUsed->conns_length() == 1,
		"mode changes retire idle connections and preserve checked-out ownership");
	init_myhgc_hostgroup_settings(R"({"pooling_mode":"transaction"})", hg);
	ok(pgsql_pooling_mode(hg->pooling_policy.load()) == PgSQL_Pooling_Mode::Transaction &&
		hg->pooling_policy.load() != untracked, "returning to a mode never revives older connections");
	PgHGM->push_MyConn_to_pool(checked_out, false);
	ok(!server->ConnectionsUsed->conns_length() && !server->ConnectionsFree->conns_length(),
		"returns from an older generation are retired");
	init_myhgc_hostgroup_settings("{}", hg);
	ok(pgsql_pooling_mode(hg->pooling_policy.load()) == PgSQL_Pooling_Mode::Normal,
		"removing the setting restores normal pooling");
	PgHGM->wrunlock();

	const Parse_Param_Types params;
	const auto normal_key = PgSQL_STMT_Local::compute_hash("unit", "unit", "SELECT 1", 8, params, 42, 0);
	const auto transaction_key = PgSQL_STMT_Local::compute_hash("unit", "unit", "SELECT 1", 8, params, 42, 1);
	const auto tracked_key = PgSQL_STMT_Local::compute_hash("unit", "unit", "SELECT 1", 8, params, 42, 2);
	ok(normal_key != transaction_key && normal_key != tracked_key && transaction_key != tracked_key,
		"prepared statement metadata is isolated by pooling mode");
	test_cleanup_hostgroups();
	test_cleanup_query_processor();
	test_cleanup_auth();
	test_cleanup_minimal();
#else
	plan(1);
	skip(1, "PostgreSQL transaction pooling is unavailable in this build");
#endif
	return exit_status();
}
