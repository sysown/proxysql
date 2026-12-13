/**
 * @file tsdb_cluster_aggregator_unit-t.cpp
 * @brief Unit tests for the pure TSDB cluster aggregation planner
 *  (effective watermark + fetch-result bookkeeping).
 */

#include "tap.h"
#include "test_globals.h"
#include "test_init.h"
#include "TSDB_Cluster_Aggregator.h"
#include "proxysql.h"
#include "cpp.h"
#include "sqlite3db.h"
#include <memory>

int main() {
	plan(20);
	test_init_minimal();

	const long now = 1000000000L;

	// --- tsdb_agg_effective_watermark (5 oks) ---
	ok(tsdb_agg_effective_watermark(0, now, 24) == now - 24*3600,
		"no existing data: watermark = now - backfill horizon");
	ok(tsdb_agg_effective_watermark(-1, now, 24) == now - 24*3600,
		"negative existing max treated as none");
	ok(tsdb_agg_effective_watermark(now - 100, now, 24) == now - 100,
		"recent existing max wins over horizon");
	ok(tsdb_agg_effective_watermark(now - 200000, now, 24) == now - 200000,
		"existing history resumes before the backfill horizon");
	ok(tsdb_agg_effective_watermark(now - 100, now, 0) == now - 100,
		"zero backfill preserves an existing recovery cursor");

	// --- tsdb_agg_apply_fetch (6 oks) ---
	Tsdb_Agg_Fetch_Result r = tsdb_agg_apply_fetch(500, 0, 0, 1000);
	ok(r.new_watermark == 500 && r.caught_up == true,
		"empty fetch: watermark unchanged, caught up");

	r = tsdb_agg_apply_fetch(500, 999, 750, 1000);
	ok(r.new_watermark == 750, "partial fetch advances watermark to last row ts");
	ok(r.caught_up == true, "partial fetch (rows < limit) means caught up");

	r = tsdb_agg_apply_fetch(500, 1000, 800, 1000);
	ok(r.new_watermark == 800, "full fetch advances watermark to last row ts");
	ok(r.caught_up == false, "full fetch (rows == limit) means more to pull");

	r = tsdb_agg_apply_fetch(500, 1, 501, 1000);
	ok(r.new_watermark == 501 && r.caught_up == true,
		"single-row fetch advances and completes");

	SQLite3DB db;
	char memory[] = ":memory:";
	db.open(memory, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX);
	db.execute("CREATE TABLE samples(timestamp INTEGER, metric_name TEXT, labels TEXT, value REAL, PRIMARY KEY(timestamp,metric_name,labels)) WITHOUT ROWID");
	db.execute("WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i+1 FROM n WHERE i<1204) INSERT INTO samples SELECT 100,'m''etric',printf('{\"series\":%d}',i),1 FROM n");
	db.execute("INSERT INTO samples VALUES(101,'m''etric','{}',2)");
	auto fetch = [&](long watermark, const Tsdb_Agg_Cursor& cursor) {
		char* error = nullptr;
		int columns = 0, affected = 0;
		SQLite3_result* rows = nullptr;
		db.execute_statement(tsdb_agg_select_query("samples", watermark, cursor, 1000).c_str(), &error, &columns, &affected, &rows);
		ok(!error && rows, "bounded page query succeeds");
		free(error);
		return std::unique_ptr<SQLite3_result>(rows);
	};
	Tsdb_Agg_Cursor cursor;
	auto first = fetch(100, cursor);
	ok(first && first->rows_count == 1000, "first page respects the cap inside a large timestamp group");
	if (first && first->rows_count) {
		const auto* last = first->rows.back();
		cursor = {atol(last->fields[0]), last->fields[1], last->fields[2], true};
	}
	auto second = fetch(100, cursor);
	ok(second && second->rows_count == 206, "full-key resume retrieves the remaining group and the next timestamp");
	ok(second && second->rows_count && std::string(second->rows.back()->fields[0]) == "101", "paging reaches later timestamps");
	// A process restart has only the committed timestamp: it must replay the
	// boundary instead of assuming the whole timestamp group was committed.
	auto replay = fetch(100, {});
	ok(replay && replay->rows_count == 1000 && std::string(replay->rows[0]->fields[2]) == first->rows[0]->fields[2],
		"restart replays the boundary page, including quoted metric names");
	auto caught_up = fetch(101, {});
	ok(caught_up && caught_up->rows_count == 1, "caught-up polling replays the most recent timestamp");

	return exit_status();
}
