/**
 * @file pgsql-native_tracking.h
 * @brief Per-operation coverage recorder for native-vs-libpq differential tests.
 *
 * USAGE
 * -----
 *   CoverageRecorder cov;
 *   cov.record(OpRecord{"BEGIN; INSERT; COMMIT", "TXN_CYCLE", true,
 *                      true, ""});
 *   // ... more records ...
 *   cov.emit_tap();
 *
 * Each record passes when both legs agree (result_match) AND the native leg really ran on the
 * native backend protocol (native_path_used), unless the record names why it cannot
 * (native_exempt: a libpq-only leg, a statement ProxySQL answers without a backend, a route that
 * bypasses the native path by design).
 *
 * The summary line groups by `kind` and reports the native coverage rate per
 * kind, e.g.: "TXN_BEGIN 6/6 native, COPY_IN 0/2 native (2 exempt)".
 */
#ifndef PGSQL_NATIVE_TRACKING_H
#define PGSQL_NATIVE_TRACKING_H

#include <string>
#include <vector>
#include <map>
#include <sstream>
#include "tap.h"

struct OpRecord {
	std::string label;
	std::string kind;        // e.g. "TXN_BEGIN", "COPY_IN", "EXT_PARSE", "PREPARE_SQL"
	bool result_match;       // byte-equal between libpq control and native candidate
	bool native_path_used;   // true iff the native leg was seen on native backend connections
	std::string detail;      // optional diagnostic (e.g. SQLSTATE diff)
	std::string native_exempt {};  // non-empty: why native_path_used is not required for this record
};

class CoverageRecorder {
public:
	void record(const OpRecord& r) { records.push_back(r); }

	// Emits one ok/not-ok per record (asserting result_match, and native_path_used unless the
	// record is exempt) and one final summary ok with the per-kind native coverage rate.
	void emit_tap() const {
		for (size_t i = 0; i < records.size(); i++) {
			const auto& r = records[i];
			const bool native_ok = r.native_path_used || !r.native_exempt.empty();
			const std::string native = r.native_path_used ? "yes"
				: !r.native_exempt.empty() ? "no, exempt: " + r.native_exempt
				: "NO, required";
			ok(r.result_match && native_ok, "%s (native=%s%s)",
			   r.label.c_str(), native.c_str(),
			   r.detail.empty() ? "" : (std::string("; ") + r.detail).c_str());
		}

		// Summary: per-kind native coverage.
		struct Count { int native = 0, total = 0, exempt = 0, missing = 0; };
		std::map<std::string, Count> per_kind;
		for (const auto& r : records) {
			auto& p = per_kind[r.kind];
			p.total++;
			if (r.native_path_used) p.native++;
			else if (!r.native_exempt.empty()) p.exempt++;
			else p.missing++;
		}
		std::stringstream ss;
		ss << "coverage: ";
		bool first = true;
		for (const auto& kv : per_kind) {
			const std::string& kind = kv.first;
			const auto& p = kv.second;
			if (!first) ss << ", ";
			first = false;
			ss << kind << " " << p.native << "/" << p.total << " native";
			if (p.exempt || p.missing) {
				ss << " (" << p.exempt << " exempt";
				if (p.missing) ss << ", " << p.missing << " MISSING required native evidence";
				ss << ")";
			}
		}
		// The summary is informational - it always passes (the per-record
		// ok/not-ok lines already cover the strict assertions).
		ok(true, "%s", ss.str().c_str());
	}

	size_t size() const { return records.size(); }

private:
	std::vector<OpRecord> records;
};

#endif // PGSQL_NATIVE_TRACKING_H
