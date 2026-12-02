/**
 * @file mysql_variables_snapshot.h
 * @brief Saves and restores every mysql- variable of ProxySQL Admin, in runtime and in memory.
 *
 * A test that runs LOAD MYSQL VARIABLES TO RUNTIME loads every variable, not only the ones it
 * set: a change left pending in memory by someone else reaches runtime. Restoring only the
 * variables the test sets does not undo that. These helpers snapshot all mysql- variables in
 * both scopes and put back whatever differs, runtime first, then memory, without another LOAD.
 *
 * Header only, for tests built with libmysqlclient or with the bundled MariaDB connector.
 */
#ifndef MYSQL_VARIABLES_SNAPSHOT_H
#define MYSQL_VARIABLES_SNAPSHOT_H

#include <map>
#include <string>
#include <utility>

#include "mysql.h"
#include "tap.h"

namespace mysql_vars {

/** A variable's value in runtime and in memory. */
struct Value {
	std::string runtime;
	std::string memory;
	bool has_runtime = false;
	bool has_memory = false;
};

using Snapshot = std::map<std::string, Value>;

inline bool exec(MYSQL* admin, const std::string& q) {
	if (mysql_query(admin, q.c_str())) {
		diag("admin query failed: %s: %s", q.c_str(), mysql_error(admin));
		return false;
	}
	MYSQL_RES* res = mysql_store_result(admin);
	if (res) mysql_free_result(res);
	return true;
}

/** Reads name/value rows of @p table for the mysql- variables into @p snap. */
inline bool read_scope(MYSQL* admin, const char* table, Snapshot& snap, bool runtime) {
	const std::string q = std::string("SELECT variable_name, variable_value FROM ") + table
		+ " WHERE variable_name LIKE 'mysql-%'";
	if (mysql_query(admin, q.c_str())) {
		diag("cannot read %s: %s", table, mysql_error(admin));
		return false;
	}
	MYSQL_RES* res = mysql_store_result(admin);
	if (res == nullptr) return false;
	while (MYSQL_ROW row = mysql_fetch_row(res)) {
		if (row[0] == nullptr) continue;
		Value& v = snap[row[0]];
		(runtime ? v.runtime : v.memory) = row[1] ? row[1] : "";
		(runtime ? v.has_runtime : v.has_memory) = true;
	}
	mysql_free_result(res);
	return true;
}

/** Every mysql- variable, in runtime and in memory. Empty when it cannot be read. */
inline Snapshot take(MYSQL* admin) {
	Snapshot snap;
	if (!read_scope(admin, "runtime_global_variables", snap, true)
		|| !read_scope(admin, "global_variables", snap, false)) {
		snap.clear();
	}
	return snap;
}

inline std::string quoted(const std::string& s) {
	std::string out = "'";
	for (char c : s) {
		if (c == '\'') out += '\'';
		out += c;
	}
	return out + "'";
}

inline bool set(MYSQL* admin, const std::string& name, const std::string& value) {
	return exec(admin, "SET " + name + "=" + quoted(value));
}

/**
 * @brief Puts every mysql- variable back to @p before, in runtime and in memory.
 *
 * If a runtime value changed, memory is first set to the runtime values of @p before and
 * loaded: the LOAD copies every memory value to runtime, so all of them must be the old runtime
 * values. Then memory gets its own old values, which may differ from runtime. Only variables
 * that differ are written.
 * @return true when both scopes match @p before afterwards.
 */
inline bool restore(MYSQL* admin, const Snapshot& before) {
	if (before.empty()) return false;
	bool good = true;
	Snapshot now = take(admin);
	bool runtime_changed = false;
	for (const auto& kv : before) {
		const auto it = now.find(kv.first);
		if (kv.second.has_runtime && it != now.end() && it->second.runtime != kv.second.runtime) {
			runtime_changed = true;
		}
	}
	if (runtime_changed) {
		for (const auto& kv : before) {
			const auto it = now.find(kv.first);
			if (kv.second.has_runtime && it != now.end() && it->second.memory != kv.second.runtime) {
				good = set(admin, kv.first, kv.second.runtime) && good;
			}
		}
		good = exec(admin, "LOAD MYSQL VARIABLES TO RUNTIME") && good;
		now = take(admin);
	}
	for (const auto& kv : before) {
		const auto it = now.find(kv.first);
		if (kv.second.has_memory && it != now.end() && it->second.memory != kv.second.memory) {
			good = set(admin, kv.first, kv.second.memory) && good;
		}
	}
	now = take(admin);
	for (const auto& kv : before) {
		const auto it = now.find(kv.first);
		if (it == now.end()) continue;
		if ((kv.second.has_runtime && it->second.runtime != kv.second.runtime)
			|| (kv.second.has_memory && it->second.memory != kv.second.memory)) {
			diag("%s not restored: runtime '%s' (was '%s'), memory '%s' (was '%s')", kv.first.c_str(),
				it->second.runtime.c_str(), kv.second.runtime.c_str(), it->second.memory.c_str(),
				kv.second.memory.c_str());
			good = false;
		}
	}
	return good;
}

/** The runtime value of @p name in @p snap, or "" when the build does not have it. */
inline std::string runtime_of(const Snapshot& snap, const std::string& name) {
	const auto it = snap.find(name);
	return it != snap.end() && it->second.has_runtime ? it->second.runtime : std::string();
}

} // namespace mysql_vars

#endif // MYSQL_VARIABLES_SNAPSHOT_H
