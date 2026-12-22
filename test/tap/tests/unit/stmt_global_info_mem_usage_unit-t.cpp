/**
 * @file stmt_global_info_mem_usage_unit-t.cpp
 * @brief The global prepared-statement cache must not charge per-parameter memory.
 * @details MySQL_STMT_Global_info used to allocate one zeroed MYSQL_BIND (plus a
 *   pointer) per placeholder and never read it. An idle cached bulk INSERT with
 *   65,535 placeholders cost ~7.8 MB instead of the size of its SQL text. These
 *   tests compare a statement with N placeholders against one whose SQL text
 *   has the same length but uses literals, so the only difference is the
 *   parameter count.
 */
#include "tap.h"
#include "test_globals.h"
#include "test_init.h"
#include "MySQL_PreparedStatement.h"

#include <cstdint>
#include <cstring>
#include <string>

namespace {

constexpr uint16_t kMaxParams = 65535;

/** @brief "INSERT INTO t (a) VALUES (x),(x),..." with @p rows rows. */
std::string bulk_insert(unsigned int rows, char value) {
	std::string q {"INSERT INTO t (a) VALUES "};
	q.reserve(q.size() + rows * 4);
	for (unsigned int i = 0; i < rows; i++) {
		if (i) q += ',';
		q += '(';
		q += value;
		q += ')';
	}
	return q;
}

struct Usage {
	uint64_t metadata {0};
	uint64_t backend {0};
};

/**
 * @brief Adds one statement to a fresh manager and samples its accounting.
 * @param active Usage while the backend still holds the statement (ref_count_server=1).
 * @param idle Usage after the backend reference is released (ref_count_server=0).
 */
void sample_manager(MYSQL_STMT* stmt, std::string query, Usage& active, Usage& idle) {
	char user[] = "user", schema[] = "schema";
	MySQL_STMT_Manager_v14 manager;
	MySQL_STMT_Global_info* info =
		manager.add_prepared_statement(user, schema, &query[0], query.size(), nullptr, stmt);
	manager.get_memory_usage(active.metadata, active.backend);
	manager.ref_count_server(info->statement_id, -1);
	manager.get_memory_usage(idle.metadata, idle.backend);
}

} // namespace

int main() {
	plan(10);
	test_init_minimal();

	MYSQL* mysql = mysql_init(nullptr);
	MYSQL_STMT* stmt = mysql ? mysql_stmt_init(mysql) : nullptr;
	if (!stmt) {
		BAIL_OUT("could not create a MYSQL_STMT handle");
	}

	char user[] = "user", schema[] = "schema";
	std::string with_params {bulk_insert(kMaxParams, '?')};
	std::string with_literals {bulk_insert(kMaxParams, '1')};

	// Global entry: same SQL length, 0 vs 65,535 parameters.
	stmt->param_count = 0;
	MySQL_STMT_Global_info literals(1, user, schema, &with_literals[0], with_literals.size(), nullptr, stmt, 1);
	stmt->param_count = kMaxParams;
	MySQL_STMT_Global_info params(2, user, schema, &with_params[0], with_params.size(), nullptr, stmt, 2);
	diag("query_length=%u total_mem_usage: literals=%lu params=%lu", params.query_length,
		static_cast<unsigned long>(literals.total_mem_usage), static_cast<unsigned long>(params.total_mem_usage));
	ok(params.num_params == kMaxParams, "global entry still records num_params");
	ok(params.total_mem_usage == literals.total_mem_usage,
		"global entry cost does not depend on the number of placeholders");
	ok(params.total_mem_usage < params.query_length + 4096,
		"65,535-placeholder entry costs about its SQL text (%lu bytes for %u bytes of SQL)",
		static_cast<unsigned long>(params.total_mem_usage), params.query_length);

	// update_metadata() refreshes num_params without per-parameter allocations.
	// A short query keeps its "Updating metadata" warning readable.
	char short_query[] = "INSERT INTO t (a) VALUES (?)";
	stmt->param_count = 1;
	MySQL_STMT_Global_info refreshed(3, user, schema, short_query, strlen(short_query), nullptr, stmt, 3);
	const uint64_t before_update {refreshed.total_mem_usage};
	stmt->param_count = kMaxParams;
	refreshed.update_metadata(stmt);
	ok(refreshed.num_params == kMaxParams && refreshed.total_mem_usage == before_update,
		"update_metadata to 65,535 parameters keeps the entry cost (%lu)",
		static_cast<unsigned long>(refreshed.total_mem_usage));
	stmt->param_count = 1;
	refreshed.update_metadata(stmt);
	ok(refreshed.num_params == 1 && refreshed.total_mem_usage == before_update,
		"update_metadata back to 1 parameter keeps the entry cost (%lu)",
		static_cast<unsigned long>(refreshed.total_mem_usage));

	// Manager accounting: prepare_statement_metadata_memory / prepare_statement_backend_memory.
	Usage lit_active, lit_idle, par_active, par_idle;
	stmt->param_count = 0;
	sample_manager(stmt, with_literals, lit_active, lit_idle);
	stmt->param_count = kMaxParams;
	sample_manager(stmt, with_params, par_active, par_idle);
	diag("active: metadata %lu vs %lu, backend %lu vs %lu (literals vs params)",
		static_cast<unsigned long>(lit_active.metadata), static_cast<unsigned long>(par_active.metadata),
		static_cast<unsigned long>(lit_active.backend), static_cast<unsigned long>(par_active.backend));
	diag("idle:   metadata %lu vs %lu, backend %lu vs %lu (literals vs params)",
		static_cast<unsigned long>(lit_idle.metadata), static_cast<unsigned long>(par_idle.metadata),
		static_cast<unsigned long>(lit_idle.backend), static_cast<unsigned long>(par_idle.backend));
	ok(par_idle.metadata == lit_idle.metadata,
		"idle cached statement: metadata memory does not depend on the number of placeholders");
	ok(par_idle.metadata < with_params.size() + 4096,
		"idle cached statement: metadata memory is about the SQL text (%lu bytes)",
		static_cast<unsigned long>(par_idle.metadata));
	ok(par_idle.backend == 0 && lit_idle.backend == 0, "idle cached statement: no backend memory");
	// The backend MYSQL_STMT (libmariadb) really holds num_params MYSQL_BINDs per
	// backend connection; that per-reference estimate is unchanged.
	ok(par_active.backend - lit_active.backend == kMaxParams * sizeof(MYSQL_BIND),
		"backend statement memory still counts MYSQL_STMT::params per backend reference");
	ok(par_active.metadata > par_idle.metadata, "per-reference metadata estimate is unchanged");

	mysql_stmt_close(stmt);
	mysql_close(mysql);
	test_cleanup_minimal();
	return exit_status();
}
