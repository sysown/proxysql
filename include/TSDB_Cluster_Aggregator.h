#ifndef __CLASS_TSDB_CLUSTER_AGGREGATOR_H
#define __CLASS_TSDB_CLUSTER_AGGREGATOR_H

#include <string>

// Pure planning logic for TSDB cluster aggregation (leader pulls peers'
// tsdb_metrics with a per-node watermark). Kept dependency-free so it is
// unit-testable in isolation.

struct Tsdb_Agg_Fetch_Result {
	long new_watermark = 0;
	bool caught_up = false;
};

// Start-point for replicating a node: the max timestamp already replicated,
// using the backfill horizon only when no data has been replicated.
// existing_max_ts <= 0 means "nothing replicated yet".
long tsdb_agg_effective_watermark(long existing_max_ts, long now, int backfill_hours);

// A full batch resumes after its last complete primary key. Partial batches
// clear the cursor so the latest timestamp is replayed for late arrivals.
// On restart, MAX(timestamp) from committed rows supplies the boundary.
struct Tsdb_Agg_Cursor {
	long timestamp = 0;
	std::string metric_name;
	std::string labels;
	bool active = false;
};
std::string tsdb_agg_select_query(const std::string& table, long watermark,
	const Tsdb_Agg_Cursor& cursor, int limit);

// Bookkeeping after one fetch of up to `limit` rows ordered by timestamp,
// where `last_row_ts` is the max timestamp among the fetched rows
// (ignored when rows_fetched == 0).
Tsdb_Agg_Fetch_Result tsdb_agg_apply_fetch(long prev_watermark, int rows_fetched, long last_row_ts, int limit);

#endif // __CLASS_TSDB_CLUSTER_AGGREGATOR_H
