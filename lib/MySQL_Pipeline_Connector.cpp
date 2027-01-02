#ifdef PROXYSQL31
// Connector/C has async wrappers for whole executions, but not for
// sending an encoded execute or reading just its reply. Keep uses
// of its private coroutine interface here. No socket or TLS access.
#include <ma_global.h>
#include "MySQL_Pipeline_Connector.h"
#include "MySQLProtocolUtils.h"
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wregister"
#include <ma_common.h>
#pragma GCC diagnostic pop
extern "C" {
#include <ma_context.h>
}
#include <errmsg.h>
#include <cstring>

extern "C" int ma_read_result_end(MYSQL*, unsigned long);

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

bool Operation::can_write(MYSQL* db) { return !db->net.compress || !db->net.remain_in_buf; }

size_t Operation::buffered() const {
	const MYSQL_DATA* rows = nullptr;
	if (stmt) rows = &stmt->result;
	else if (const auto* res = mysql->options.extension->async_context->pending_store_result) rows = res->data;
	size_t bytes = 0;
	if (!rows) return bytes;
	// The allocator grows its blocks, so these lists stay short.
	for (const auto* block = rows->alloc.used; block; block = block->next) bytes += block->size;
	for (const auto* block = rows->alloc.free; block; block = block->next) bytes += block->size;
	return bytes;
}

void Operation::read_column(void* arg, unsigned fields, unsigned char* data, unsigned long length) {
	auto& op = *static_cast<Operation*>(arg);
	op.encoded_metadata = true;
	op.column(op.receiver, fields, data, length);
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
	// A new command clears the error of the previous one. Here it was sent long ago.
	CLEAR_CLIENT_ERROR(db);
	if (stmt) {
		CLEAR_CLIENT_STMT_ERROR(stmt);
		stmt->state = MYSQL_STMT_PREPARED;
		op.error = db->methods->db_read_execute_response(stmt);
		if (op.error || !mysql_field_count(db)) return;
		op.error = mysql_stmt_store_result(stmt);
		if (!op.error) op.result = mysql_stmt_result_metadata(stmt);
	} else {
		if (op.column) Ordinary::set_column_reader(db, read_column, &op);
		op.error = mysql_read_query_result(db);
		if (op.error || !mysql_field_count(db)) return;
		if (op.encoded_metadata) {
			db->status = MYSQL_STATUS_USE_RESULT;
			op.metadata_done(op.receiver);
			Ordinary reader;
			reader.db = db;
			unsigned long long rows = 0;
			while (const auto length = reader.read_row()) {
				op.row(op.receiver, length);
				++rows;
			}
			db->status = MYSQL_STATUS_READY;
			op.error = reader.error || mysql_errno(db);
			op.encoded_result = !op.error;
			if (op.encoded_result) db->affected_rows = rows;
			return;
		}
		op.result = mysql_store_result(db);
	}
	if (!op.result) op.error = 1;
}

// Mirror Connector/C's start/cont, using a stable operation as the argument.
static int advance(MYSQL* mysql, int events, void (*run)(void*), void* arg, int& error) {
	auto* ctx = mysql->options.extension->async_context;
	ctx->events_occurred = events;
	ctx->active = 1;
	const int rc = ctx->suspended ? my_context_continue(&ctx->async_context)
		: my_context_spawn(&ctx->async_context, run, arg);
	ctx->active = 0;
	ctx->suspended = rc > 0;
	if (rc < 0) error = 1;
	return rc > 0 ? ctx->events_to_wait_for : 0;
}

int Operation::step(int events) {
	return advance(mysql, events, run, this, error);
}

// Connector/C consumes this hook at the start of one text result header.
void Ordinary::set_column_reader(MYSQL* db, void (*read)(void*, unsigned, unsigned char*, unsigned long), void* arg) {
	if (db->extension) {
		db->extension->text_column = read;
		db->extension->text_column_arg = arg;
	}
}

int Ordinary::step(int events, void (*run)(void*), void* arg) {
	const int wait = advance(db, events, run, arg, error);
	if (!wait && error && !mysql_errno(db) && !(stmt && mysql_stmt_errno(stmt)))
		my_set_error(db, CR_SERVER_LOST, SQLSTATE_UNKNOWN, 0);
	return wait;
}

// Split just the submission and header read. Normal result streaming,
// metadata refresh and multi-result processing resume after the header.
void Ordinary::send_pair(void* arg) {
	auto& op = *static_cast<Ordinary*>(arg);
	auto* db = op.db;
	const bool buffered = Operation::begin_batch(db);
	db->options.extension->skip_read_response = 1;
	op.error = op.stmt ? mysql_stmt_execute(op.stmt) : mysql_real_query(db, op.sql, op.length);
	db->options.extension->skip_read_response = 0;
	const unsigned seq = db->net.pkt_nr, compressed = db->net.compress_pkt_nr;
	if (!op.error) op.error = mysql_send_query(db, "SHOW WARNINGS", 13);
	if (buffered) op.error |= ma_multi_command(db, op.error ? COM_MULTI_CANCEL : COM_MULTI_END);
	if (op.error) {
		// No known pair boundary. Never wait for a companion on this connection.
		op.companion = false;
		my_set_error(db, CR_SERVER_LOST, SQLSTATE_UNKNOWN, 0);
		return;
	}
	op.sequence = db->net.pkt_nr;
	op.compressed_sequence = db->net.compress_pkt_nr;
	db->net.pkt_nr = seq;
	db->net.compress_pkt_nr = compressed;
	op.error = op.stmt ? db->methods->db_read_execute_response(op.stmt) : mysql_read_query_result(db);
}

void Ordinary::start_companion() {
	db->net.pkt_nr = sequence;
	db->net.compress_pkt_nr = compressed_sequence;
	CLEAR_CLIENT_ERROR(db);
	db->affected_rows = MYSQL_COUNT_ERROR;
	db->info = nullptr;
}

// Keep Connector/C's NET, TLS, compression, error and EOF/OK handling.
// A text row is already encoded in the format needed by generate_pkt_row3.
unsigned long Ordinary::read_row() {
	my_bool data = 0;
	const auto length = ma_net_safe_read(db, &data);
	if (length == packet_error) return 0;
	if (data) {
		if (mysql_validate_text_row(db->net.read_pos, length, db->field_count)) return length;
		db->net.error = 2;
		my_set_error(db, CR_MALFORMED_PACKET, SQLSTATE_UNKNOWN, 0);
		error = 1;
		return 0;
	}
	error = ma_read_result_end(db, length);
	return 0;
}
}
#endif
