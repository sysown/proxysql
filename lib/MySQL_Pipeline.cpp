#if defined(PROXYSQL40) && defined(PROXYSQL_PIPELINE_BENCHMARK)
// Isolated test driver. Do not expose this path in the normal 4.0 build.
// Function classification is still missing from the parser's digest facts.
#include "MySQL_HostGroups_Manager.h"
#include "MySQL_Thread.h"
#include "proxysql.h"
#include "cpp.h"
#include "MySQL_Data_Stream.h"
#include "MySQL_Query_Processor.h"
#include "MySQL_PreparedStatement.h"
#include "MySQL_Pipeline_Connector.h"
#include "MySQL_Protocol.h"
#include <utility>

extern MySQL_Threads_Handler *GloMTH;

namespace mysql_pipeline {
using backend_pipeline::Capacity;
struct Slot {
	MySQL_Session* recipient;
	MYSQL_STMT* stmt;
	std::string payload;
	unsigned sequence = 0;
	unsigned compressed_sequence = 0;
	uint64_t deadline = 0;
};

// A worker collects a batch during one scheduler pass. Once sealed, write
// all commands, then consume their responses in order. Never interleave a
// read and a write on the connector's single asynchronous context.
struct Lease {
	MySQL_Thread& worker;
	MySQL_Connection* conn;
	MySQL_Data_Stream watch;
	std::vector<Slot> slots;
	unsigned depth;
	bool accounted = false;
	bool collecting = true;
	bool buffered = false;
	bool drained = false;
	uint64_t stall_us = 0;
	uint64_t last_progress = 0;
	uint64_t previous_reply = 0;
	size_t sent = 0;
	size_t head = 0;
	Operation op {};

	Lease(MySQL_Thread& w, MySQL_Connection* c, Capacity capacity)
		: worker(w), conn(c), depth(capacity.depth), stall_us(uint64_t(capacity.stall_ms) * 1000) {
		slots.reserve(depth); // recipient links must remain stable
		watch.myds_type = MYDS_PIPELINE;
	}
	Lease(const Lease&) = delete;
	Lease& operator=(const Lease&) = delete;

	bool enqueue(MySQL_Session& s, MYSQL_STMT* stmt) {
		auto* stream = s.mybe->server_myds;
		Slot slot {&s, stmt, {}};
		if (stmt) {
			// Bind as in stmt_execute_start(). Encode while the frontend
			// buffers exist, before another execution can bind this handle.
			if (mysql_stmt_bind_param(stmt, s.CurrentQuery.stmt_meta->binds)) return false;
			size_t len = 0;
			auto* data = conn->mysql->methods->db_execute_generate_request(stmt, &len, 0);
			if (!data) return false;
			slot.payload.assign(reinterpret_cast<char*>(data), len);
			free(data);
		} else {
			slot.payload.assign(stream->mysql_real_query.QueryPtr, stream->mysql_real_query.QuerySize);
		}
		slots.push_back(std::move(slot));
		s.pipeline_recipient = &slots.back().recipient;
		s.CurrentQuery.mysql_stmt = nullptr;
		slots.back().deadline = stream->wait_until;
		stream->wait_until = stream->max_connect_time = 0;
		return true;
	}

	void take(MySQL_Data_Stream* stream) {
		// Transfer the accounting obligation without publishing a release.
		accounted = std::exchange(stream->backend_attachment_accounted, false);
		stream->detach_connection();
		stream->unplug_backend();
		worker.mypolls.add(0, conn->fd, &watch, worker.curtime);
		conn->apply_local_infile_policy();
	}

	MySQL_Session* resolve(Slot& slot) {
		auto* s = std::exchange(slot.recipient, nullptr);
		if (s) {
			assert(s->pipeline_recipient == &slot.recipient);
			s->pipeline_recipient = nullptr;
			s->to_process = 1;
		} else {
			++worker.status_variables.stvar[st_var_pipeline_orphaned];
		}
		return s;
	}

	void fail(Slot& slot, unsigned code, const char* state, const char* message) {
		auto* s = resolve(slot);
		if (!s) return;
		auto* front = s->client_myds;
		front->myprot.generate_pkt_ERR(true, nullptr, nullptr, front->pkt_sid + 1,
			code, const_cast<char*>(state), const_cast<char*>(message));
		if (slot.stmt) s->cleanup_stmt_execute();
		// RequestEnd applies the same failure accounting and cooldown as
		// an ordinary execution, even after the worker detached the stream.
		s->pipeline_shadow.result(false, worker.status_variables.stvar + st_var_pipeline_evaluated);
		s->mybe->server_myds->wait_until = 0;
		s->RequestEnd(s->mybe->server_myds, code, message);
		s->writeout();
		++worker.status_variables.stvar[st_var_pipeline_aborted];
	}

	bool complete(Slot& slot) {
		auto* db = conn->mysql;
		if (op.error || !op.result || (db->server_status & (SERVER_MORE_RESULTS_EXIST |
		    SERVER_STATUS_IN_TRANS | SERVER_STATUS_IN_TRANS_READONLY | SERVER_STATUS_CURSOR_EXISTS)) ||
		    !(db->server_status & SERVER_STATUS_AUTOCOMMIT)) {
			if (op.result) mysql_free_result(op.result);
			if (mysql_errno(db)) {
				fail(slot, mysql_errno(db), mysql_sqlstate(db), mysql_error(db));
				++head;
			}
			return false;
		}
		// Record every terminal reply, including orphaned slots. This is a
		// proxy-side inter-reply interval, not MySQL's execution time.
		const auto finished = monotonic_time();
		const auto previous = std::exchange(previous_reply, finished);
		auto* s = resolve(slot);
		conn->warning_count = 0; // the benchmark driver implements ignore
		if (slot.stmt) {
			conn->query.stmt = slot.stmt;
			conn->query.stmt_result = op.result;
		} else {
			conn->mysql_result = op.result;
		}
		if (s) {
			// Synchronous, non-yielding view for the existing result encoder,
			// statement metadata, query logging and RequestEnd. No fd transfer.
			auto* stream = s->mybe->server_myds;
			stream->myconn = conn;
			conn->myds = stream;
			auto& sample = s->pipeline_shadow;
			sample.elapsed = finished - sample.started;
			if (previous > sample.started) sample.preceding_us = previous - sample.started;
			auto* result = std::exchange(conn->MyRS_reuse, nullptr);
			if (!result) result = new MySQL_ResultSet();
			conn->MyRS = result;
			result->init(&s->client_myds->myprot, op.result, db, slot.stmt);
			if (slot.stmt) {
				s->CurrentQuery.mysql_stmt = slot.stmt;
				s->handler_rc0_PROCESSING_STMT_EXECUTE(stream);
			} else {
				while (auto row = mysql_fetch_row(op.result)) result->add_row(row);
				result->add_eof();
				s->pipeline_shadow_result(conn, 0);
				s->MySQL_Result_to_MySQL_wire(db, result, 0, stream);
			}
			const auto bytes = result->resultset_size;
			__sync_fetch_and_add(&conn->parent->bytes_recv, bytes);
			conn->bytes_info.bytes_recv += bytes;
			worker.status_variables.stvar[st_var_queries_backends_bytes_recv] += bytes;
			s->RequestEnd(stream);
			conn->myds = nullptr;
			stream->myconn = nullptr;
			++worker.status_variables.stvar[st_var_pipeline_delivered];
		} else {
			conn->async_free_result();
		}
		++head;
		return conn->healthy && conn->reusable && !conn->MultiplexDisabled() && !conn->IsActiveTransaction() && conn->IsAutoCommit();
	}

	uint64_t expires() const {
		if (head == slots.size()) return 0;
		const auto stall = stall_us && last_progress ? last_progress + stall_us : 0;
		return backend_pipeline::earlier_deadline(slots[head].deadline, stall);
	}

	// Return true while the worker still owns this connection.
	bool drive(bool flush) {
		auto& fd = worker.mypolls.fds[watch.poll_fds_idx];
		auto* stats = worker.status_variables.stvar;
		if (flush != collecting) return true;
		if (collecting) backend_pipeline::seal_deadlines(slots);
		const auto deadline = expires();
		if (deadline && monotonic_time() >= deadline) {
			++stats[st_var_pipeline_timeouts];
			return false;
		}
		if (conn->parent->get_status() != MYSQL_SERVER_STATUS_ONLINE) return false;
		int events = 0;
		if (collecting) {
			collecting = false;
			last_progress = monotonic_time();
			buffered = slots.size() > 1 && Operation::begin_batch(conn->mysql);
			++stats[st_var_pipeline_batches];
		} else {
			// A KILL QUERY targets one logical request. Never send a kill
			// against the backend thread shared by the batch.
			for (size_t i = head; i < slots.size(); ++i) {
				auto* s = slots[i].recipient;
				if (s && s->mybe->server_myds->wait_until) return false;
			}
			if (!fd.revents) return true;
			if (fd.revents & (POLLERR | POLLHUP | POLLNVAL)) return false;
			if (fd.revents & POLLIN) events |= MYSQL_WAIT_READ;
			if (fd.revents & POLLOUT) events |= MYSQL_WAIT_WRITE;
		}
		auto* db = conn->mysql;
		while (head < slots.size()) {
			const bool writing = sent < slots.size();
			auto& slot = slots[writing ? sent : head];
			if (!op.mysql) {
				op = {db, slot.stmt, writing ? slot.payload.data() : nullptr, slot.payload.size(), nullptr, 0,
				      buffered && writing && sent + 1 == slots.size()};
				if (!writing) {
					db->net.pkt_nr = slot.sequence;
					db->net.compress_pkt_nr = slot.compressed_sequence;
				}
			}
			const int wait = op.step(events);
			events = 0;
			if (wait) {
				fd.events = ((wait & MYSQL_WAIT_READ) ? POLLIN : 0) |
					((wait & MYSQL_WAIT_WRITE) ? POLLOUT : 0);
				return fd.events != 0;
			}
			if (writing) {
				if (op.error) return false;
				slot.sequence = db->net.pkt_nr;
				slot.compressed_sequence = db->net.compress_pkt_nr;
				++stats[st_var_pipeline_submitted];
				if (sent++) ++stats[st_var_pipeline_followers];
				__sync_fetch_and_add(&conn->parent->queries_sent, 1);
				__sync_fetch_and_add(&conn->parent->bytes_sent, slot.payload.size());
				stats[st_var_queries_backends_bytes_sent] += slot.payload.size();
				conn->bytes_info.bytes_sent += slot.payload.size();
				++conn->statuses.questions;
				conn->largest_query_length = std::max<size_t>(conn->largest_query_length, slot.payload.size());
				if (sent == slots.size()) {
					op = {};
					fd.events = POLLIN;
					return true;
				}
			} else {
				if (!complete(slot)) return false;
				last_progress = monotonic_time();
			}
			op = {};
		}
		drained = true;
		return false;
	}

	void retire(bool shutdown) {
		watch.unplug_backend();
		const bool clean = drained && !shutdown && conn->healthy && conn->reusable &&
			!conn->MultiplexDisabled() &&
			!conn->IsActiveTransaction() && conn->IsAutoCommit() && !conn->is_expired(worker.curtime);
		for (; head < slots.size(); ++head) {
			if (shutdown) resolve(slots[head]);
			else fail(slots[head], 2013, "HY000", "Backend pipeline interrupted");
		}
		auto* server = conn->parent;
		if (accounted) {
			worker.account_backend_detach(server);
			if (!worker.waiter_lists.empty()) worker.waiter_lists.backend_detached(server->myhgc->hid);
		}
		server->pipeline_leases.fetch_sub(1);
		conn->last_time_used = worker.curtime;
		if (clean) worker.push_MyConn_local(conn, nullptr);
		else {
			conn->send_quit = false;
			conn->healthy = false;
			MyHGM->destroy_MyConn_from_pool(conn);
		}
	}
};
}

void MySQL_Session::pipeline_disown() {
	if (pipeline_recipient) {
		*pipeline_recipient = nullptr;
		pipeline_recipient = nullptr;
		if (CurrentQuery.stmt_meta) cleanup_stmt_execute();
	}
}

bool MySQL_Session::pipeline_try_join() {
	for (auto* lease : thread->pipelines) {
		if (!lease->collecting || lease->slots.size() == lease->depth) continue;
		auto* conn = lease->conn;
		auto* hg = conn->parent->myhgc;
		if (hg->hid != static_cast<unsigned>(current_hostgroup)) continue;
		std::string key;
		if (!pipeline_can_join(conn, key)) continue;
		MYSQL_STMT* stmt = nullptr;
		if (CurrentQuery.stmt_info) {
			stmt = conn->local_stmts->find_backend_stmt_by_global_id(CurrentQuery.stmt_global_id);
			if (!stmt) continue;
		}
		SetQueryTimeout(conn);
		if (!lease->enqueue(*this, stmt)) {
			mybe->server_myds->wait_until = 0;
			return false;
		}
		auto* counts = thread->status_variables.stvar + st_var_pipeline_evaluated;
		if (stmt) pipeline_shadow.prepared(true, counts);
		pipeline_shadow.key = std::move(key);
		pipeline_shadow.policy = hg->pipeline_policy.load();
		pipeline_shadow.adaptive_cooldown = hg->pipeline_capacity.load().adaptive_cooldown;
		pipeline_shadow.before_sync(true);
		pipeline_shadow.start(thread->pipeline_history, hg->hid, qpo->pipeline.admission, monotonic_time(), counts);
		return true;
	}
	return false;
}

bool MySQL_Session::pipeline_promote(MySQL_Connection* conn) {
	// Checkout or synchronization can outlast the queue. An empty queue
	// needs no new lease. Already submitted batches finish normally.
	if (thread->waiter_lists.empty(current_hostgroup) ||
	    pipeline_shadow.policy.warnings != backend_pipeline::Warnings::Ignore) return false;
	auto* server = conn->parent;
	const auto capacity = server->myhgc->pipeline_capacity.load();
	if (!backend_pipeline::reserve(server, capacity)) return false;
	auto lease = std::make_unique<mysql_pipeline::Lease>(*thread, conn, capacity);
	if (!lease->enqueue(*this, CurrentQuery.mysql_stmt)) {
		server->pipeline_leases.fetch_sub(1);
		return false;
	}
	lease->take(mybe->server_myds);
	thread->pipelines.push_back(lease.release());
	return true;
}

void MySQL_Thread::drive_pipelines(bool flush) { backend_pipeline::drive(*this, flush, [] { return monotonic_time(); }); }
void MySQL_Thread::shutdown_pipelines() { backend_pipeline::shutdown(*this); }
#endif
