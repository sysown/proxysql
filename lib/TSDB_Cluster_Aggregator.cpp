#include "TSDB_Cluster_Aggregator.h"

long tsdb_agg_effective_watermark(long existing_max_ts, long now, int backfill_hours) {
	long horizon = now - (long)backfill_hours * 3600L;
	if (existing_max_ts > 0) {
		return existing_max_ts;
	}
	return horizon;
}

Tsdb_Agg_Fetch_Result tsdb_agg_apply_fetch(long prev_watermark, int rows_fetched, long last_row_ts, int limit) {
	Tsdb_Agg_Fetch_Result r;
	if (rows_fetched == 0) {
		r.new_watermark = prev_watermark;
		r.caught_up = true;
		return r;
	}
	r.new_watermark = last_row_ts;
	r.caught_up = (rows_fetched < limit);
	return r;
}

namespace {
std::string sql_literal(const std::string& value) {
	std::string result = "'";
	for (char c : value) { result += c; if (c == '\'') result += c; }
	return result + "'";
}
}

std::string tsdb_agg_select_query(const std::string& table, long watermark,
	const Tsdb_Agg_Cursor& cursor, int limit) {
	std::string predicate = "timestamp >= " + std::to_string(watermark);
	if (cursor.active && cursor.timestamp == watermark) {
		predicate = "(timestamp, metric_name, labels) > (" + std::to_string(cursor.timestamp)
			+ "," + sql_literal(cursor.metric_name) + "," + sql_literal(cursor.labels) + ")";
	}
	return "SELECT timestamp, metric_name, labels, value FROM " + table + " WHERE " + predicate
		+ " ORDER BY timestamp, metric_name, labels LIMIT " + std::to_string(limit);
}
