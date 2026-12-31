#if defined(PROXYSQL40) && defined(PROXYSQL_PIPELINE_BENCHMARK)
// Connector/C 3.4.11 has async wrappers for whole executions, but not for
// sending an encoded execute or reading just its reply. Keep the two uses
// of its private coroutine interface here. No socket or TLS access.
#include <ma_global.h>
#include "MySQL_Pipeline_Connector.h"
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wregister"
#include <ma_common.h>
#pragma GCC diagnostic pop
#include <ma_context.h>

extern "C" int ma_multi_command(MYSQL*, enum enum_multi_status);

namespace mysql_pipeline {
// This enables Connector/C's local NET write buffer. Each inner command
// is still framed independently with sequence zero. Compressed commands
// need a separate outer frame each, and the multi buffer cannot emit the
// MySQL query-attribute prefix. Both cases use ordinary per-command writes.
bool Operation::begin_batch(MYSQL* db) {
	return !db->net.compress && !(db->client_flag & CLIENT_QUERY_ATTRIBUTES) &&
		ma_multi_command(db, COM_MULTI_ENABLED) == 0;
}

void Operation::run(void* arg) {
	auto& op = *static_cast<Operation*>(arg);
	auto* db = op.mysql;
	auto* stmt = op.stmt;
	if (op.payload) {
		op.error = db->methods->db_command(db, stmt ? COM_STMT_EXECUTE : COM_QUERY,
			op.payload, op.size, 1, stmt);
		if (!op.error && op.flush_batch) op.error = ma_multi_command(db, COM_MULTI_END);
		return;
	}
	if (stmt) {
		stmt->state = MYSQL_STMT_PREPARED;
		op.error = db->methods->db_read_execute_response(stmt);
		if (op.error || !mysql_field_count(db)) return;
		op.error = mysql_stmt_store_result(stmt);
		if (!op.error) op.result = mysql_stmt_result_metadata(stmt);
	} else {
		op.error = mysql_read_query_result(db);
		if (op.error || !mysql_field_count(db)) return;
		op.result = mysql_store_result(db);
	}
	if (!op.result) op.error = 1;
}

// Mirror Connector/C's start/cont, using a stable operation as the argument.
int Operation::step(int events) {
	auto* ctx = mysql->options.extension->async_context;
	ctx->events_occurred = events;
	ctx->active = 1;
	const int rc = ctx->suspended ? my_context_continue(&ctx->async_context)
		: my_context_spawn(&ctx->async_context, run, this);
	ctx->active = 0;
	ctx->suspended = rc > 0;
	if (rc < 0) error = 1;
	return rc > 0 ? ctx->events_to_wait_for : 0;
}
}
#endif
