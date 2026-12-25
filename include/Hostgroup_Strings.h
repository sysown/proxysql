#ifndef __CLASS_HOSTGROUP_STRINGS_H
#define __CLASS_HOSTGROUP_STRINGS_H

#include <cstdint>
#include <string>
#include <unordered_map>

enum class PgSQL_Pooling_Mode : uint8_t {
	Normal = 0,
	Transaction = 1,
	TransactionTracked = 2
};

inline PgSQL_Pooling_Mode pgsql_pooling_mode(uint64_t policy) {
	return static_cast<PgSQL_Pooling_Mode>(policy & 3);
}

inline const char* pgsql_pooling_mode_name(PgSQL_Pooling_Mode mode) {
	switch (mode) {
	case PgSQL_Pooling_Mode::Transaction: return "transaction";
	case PgSQL_Pooling_Mode::TransactionTracked: return "transaction_tracked";
	default: return "normal";
	}
}

/**
 * @brief Per-hostgroup attribute strings that worker threads read when they
 *   open backend connections.
 * @details LOAD ... SERVERS TO RUNTIME frees and replaces these strings in the
 *   hostgroup (under the Hostgroup Manager lock). Worker threads never read
 *   them there: each worker keeps its own copy, refreshed when the servers
 *   table version changes (see Base_Thread::refresh_hostgroup_strings()), so
 *   reading them costs neither a lock nor a shared cache line.
 */
struct HostgroupStrings {
	std::string init_connect;
	PgSQL_Pooling_Mode pgsql_pooling { PgSQL_Pooling_Mode::Normal };
#ifdef PROXYSQL40
	std::string aws_iam_region;
#endif // PROXYSQL40
};

/** @brief Hostgroup id -> its attribute strings; hostgroups without any are absent. */
using HostgroupStringsMap = std::unordered_map<unsigned int, HostgroupStrings>;

#endif // __CLASS_HOSTGROUP_STRINGS_H
