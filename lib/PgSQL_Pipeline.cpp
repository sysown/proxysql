#ifdef PROXYSQL31
// Worker-owned leases use the existing native PostgreSQL transport.
#include "PgSQL_HostGroups_Manager.h"
#include "PgSQL_Thread.h"
#include "proxysql.h"
#include "cpp.h"
#include "PgSQL_Data_Stream.h"
#include "PgSQL_Query_Processor.h"
#include "PgSQL_PreparedStatement.h"
#include "PgSQL_Extended_Query_Message.h"
#include <utility>

namespace pgsql_pipeline {
struct Slot {
	PgSQL_Session* recipient;
	bool prepared;
	bool started = false;
	bool bound = false;
	bool terminal = false;
	bool error = false;
	uint64_t deadline = 0;
};

struct Lease {
	PgSQL_Thread& worker;
	PgSQL_Connection* conn;
	PgSQL_Data_Stream watch;
	std::vector<Slot> slots;
	unsigned depth;
	size_t head = 0;
	size_t wire_size = 0;
	bool accounted = false;
	bool collecting = true;
	bool submitted = false;
	uint64_t stall_us, last_progress = 0, previous_reply = 0;
	std::unique_ptr<PgSQL_Query_Result> response;

	Lease(PgSQL_Thread& w, PgSQL_Connection* c, backend_pipeline::Capacity capacity)
		: worker(w), conn(c), depth(capacity.depth), stall_us(uint64_t(capacity.stall_ms) * 1000) {
		slots.reserve(depth); // recipient links never move
		watch.myds_type = MYDS_PIPELINE;
	}

	bool enqueue(PgSQL_Session& s, unsigned id) {
		auto& out = conn->native_outbuf;
		if (!s.pipeline_encode(out, id)) {
			out.resize(wire_size);
			return false;
		}
		conn->largest_query_length = std::max<size_t>(conn->largest_query_length, out.size() - wire_size);
		wire_size = out.size();
		slots.push_back({&s, id != 0});
		s.pipeline_recipient = &slots.back().recipient;
		auto* stream = s.mybe->server_myds;
		s.SetQueryTimeout(conn);
		slots.back().deadline = stream->wait_until;
		stream->wait_until = stream->max_connect_time = 0;
		return true;
	}

	void take(PgSQL_Data_Stream* stream) {
		accounted = std::exchange(stream->backend_attachment_accounted, false);
		stream->detach_connection();
		stream->unplug_backend();
		worker.mypolls.add(0, conn->fd, &watch, worker.curtime);
	}

	void finish(bool interrupted, bool shutdown = false) {
		auto& slot = slots[head++];
		auto* s = std::exchange(slot.recipient, nullptr);
		auto* stats = worker.status_variables.stvar;
		const auto now = monotonic_time();
		const auto previous = std::exchange(previous_reply, now);
		if (!s) {
			++stats[st_var_pipeline_orphaned];
			response.reset();
			return;
		}
		s->pipeline_recipient = nullptr;
		if (shutdown) return;
		auto* stream = s->mybe->server_myds;
		auto* front = s->client_myds;
		const bool canceled = std::exchange(stream->cancel_query, false);
		if (!interrupted) {
			stream->myconn = conn;
			conn->myds = stream;
		}
		if (interrupted || canceled) {
			front->myprot.generate_error_packet(true, true,
				canceled ? "canceling statement due to user request" : "Backend pipeline interrupted",
				canceled ? PGSQL_ERROR_CODES::ERRCODE_QUERY_CANCELED : PGSQL_ERROR_CODES::ERRCODE_CONNECTION_FAILURE, false);
			++stats[st_var_pipeline_aborted];
		} else {
			// The native result builder and the ordinary completion path
			// preserve query-cache population, row counts, notices and errors.
			conn->query_result = response.release();
			s->PgSQL_Result_to_PgSQL_wire(conn, stream);
			++stats[st_var_pipeline_delivered];
		}
		response.reset();
		auto& obs = s->pipeline_shadow;
		obs.elapsed = now - obs.started;
		if (previous > obs.started) obs.preceding_us = previous - obs.started;
		const bool failed = interrupted || canceled || slot.error;
		obs.result(!failed, stats + st_var_pipeline_evaluated);
		// RequestEnd runs synchronously. The worker keeps the poll entry
		// and the attachment charge across every logical completion.
		s->RequestEnd(stream, failed);
		stream->myconn = nullptr;
		conn->myds = nullptr;
		if (slot.prepared) s->extq_group_end();
		s->to_process = 1;
		s->writeout();
		// The ready-session list was built before this response. Preserve
		// already-buffered frontend requests even without another POLLIN.
		if (front->PSarrayIN && front->PSarrayIN->len)
			worker.queue_session_continuation(s);
	}

	bool consume(const PgSQL_Backend_Msg& msg) {
		auto& slot = slots[head];
		if (!slot.started) {
			slot.started = true;
			conn->reset_error();
			conn->processing_multi_statement = false;
			conn->native_result_had_notification = false;
		}
		switch (msg.type) {
		case '2': // the frontend already received BindComplete at Bind intake
			if (!slot.prepared || slot.bound || slot.terminal || msg.payload_len) return false;
			slot.bound = true;
			return true;
		case 'N': break;
		case 'T': case 'D': case 'n': case 'C': case 's':
			if (slot.terminal || (slot.prepared && !slot.bound)) return false;
			if (msg.type == 's' && !slot.prepared) return false;
			slot.terminal = msg.type == 'C' || msg.type == 's';
			break;
		case 'E':
			if (slot.terminal) return false;
			slot.terminal = slot.error = true;
			break;
		case 'Z':
			if (!slot.terminal || msg.payload_len != 1 || *msg.payload != 'I') return false;
			conn->set_ready_for_query_status('I');
			break;
		default:
			// COPY, a settings change or an asynchronous notification
			// cannot safely be attributed to an independent reader.
			return false;
		}
		if (auto* s = slot.recipient) {
			if (!response) {
				response.reset(std::exchange(conn->query_result_reuse, nullptr));
				if (!response) response = std::make_unique<PgSQL_Query_Result>();
				response->init(&s->client_myds->myprot, s->mybe->server_myds, conn);
			}
			try {
				if (msg.type == 'D') response->add_native_data_rows(msg.payload - 5, msg.payload_len + 5, 1);
				else response->add_native_backend_message(msg.type, msg.payload, msg.payload_len);
			} catch (const PgSQL_Query_Result::AllocationError&) {
				return false;
			}
		}
		if (msg.type == 'Z') {
			finish(false);
			last_progress = monotonic_time();
			if (!conn->healthy || !conn->reusable || conn->MultiplexDisabled()) return false;
		}
		return true;
	}

	uint64_t expires() const {
		if (head == slots.size()) return 0;
		const auto stall = stall_us && last_progress ? last_progress + stall_us : 0;
		return backend_pipeline::earlier_deadline(slots[head].deadline, stall);
	}

	bool drive(bool flush) {
		auto* stats = worker.status_variables.stvar;
		if (flush != collecting) return true;
		if (collecting) backend_pipeline::seal_deadlines(slots);
		const auto deadline = expires();
		if (deadline && monotonic_time() >= deadline) {
			++stats[st_var_pipeline_timeouts];
			return false;
		}
		if (conn->parent->status != MYSQL_SERVER_STATUS_ONLINE) return false;
		auto& fd = worker.mypolls.fds[watch.poll_fds_idx];
		if (collecting) {
			collecting = false;
			last_progress = monotonic_time();
			++stats[st_var_pipeline_batches];
		} else {
			if (!fd.revents) return true;
			if (fd.revents & (POLLERR | POLLHUP | POLLNVAL)) return false;
		}
		// One native write buffer, including a separate Sync for each
		// Execute. A partial write can coexist with incoming rows.
		if (!conn->native_outbuf.empty() || !conn->native_ssl_outbuf.empty()) {
			if (!conn->native_flush_outbuf()) return false;
		}
		const bool pending = !conn->native_outbuf.empty() || !conn->native_ssl_outbuf.empty();
		if (!pending && !submitted) {
			submitted = true;
			stats[st_var_pipeline_submitted] += slots.size();
			stats[st_var_pipeline_followers] += slots.size() - 1;
			stats[st_var_queries_backends_bytes_sent] += wire_size;
			__sync_fetch_and_add(&conn->parent->queries_sent, slots.size());
			__sync_fetch_and_add(&conn->parent->bytes_sent, wire_size);
			conn->bytes_info.bytes_sent += wire_size;
		}
		fd.events = POLLIN | ((pending && conn->native_ssl_block_dir != PG_EVENT_READ) ? POLLOUT : 0);
		if (flush) return true;
		int n = conn->native_recv_into_framer();
		if (n < 0) return false;
		if (conn->native_ssl_block_dir == PG_EVENT_WRITE) fd.events |= POLLOUT;
		uint64_t bytes = 0;
		while (head < slots.size()) {
			PgSQL_Backend_Msg msg;
			auto rc = conn->native_framer.next(msg);
			if (rc == FRAME_NEED_MORE) break;
			if (rc != FRAME_OK) return false;
			const bool forwarded = slots[head].recipient && msg.type != '2';
			if (!consume(msg)) return false;
			if (forwarded) bytes += msg.payload_len + 5;
		}
		stats[st_var_queries_backends_bytes_recv] += bytes;
		__sync_fetch_and_add(&conn->parent->bytes_recv, bytes);
		conn->bytes_info.bytes_recv += bytes;
		return head < slots.size();
	}

	void retire(bool shutdown) {
		watch.unplug_backend();
		bool clean = !shutdown && submitted && head == slots.size() && conn->native_framer.empty() &&
			conn->healthy && conn->reusable && !conn->MultiplexDisabled() && !conn->is_expired(worker.curtime);
		while (head < slots.size()) finish(true, shutdown);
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
			PgHGM->destroy_MyConn_from_pool(conn);
		}
	}
};
}

void PgSQL_Session::pipeline_disown() {
	if (pipeline_recipient) {
		*pipeline_recipient = nullptr;
		pipeline_recipient = nullptr;
	}
}

bool PgSQL_Session::pipeline_try_join() {
	const auto request = status == CONNECTING_SERVER ? previous_status.top() : status;
	if (request != PROCESSING_QUERY && request != PROCESSING_STMT_EXECUTE) return false;
	for (auto* lease : thread->pipelines) {
		if (!lease->collecting || lease->slots.size() == lease->depth) continue;
		auto* conn = lease->conn;
		uint64_t key;
		if (!pipeline_can_join(conn, key)) continue;
		unsigned id = 0;
		if (request == PROCESSING_STMT_EXECUTE) {
			id = conn->local_stmts->find_backend_stmt_id_from_global_id(CurrentQuery.extended_query_info.stmt_global_id);
			if (!id) continue;
		}
		if (!lease->enqueue(*this, id)) return false;
		auto* counts = thread->status_variables.stvar + st_var_pipeline_evaluated;
		if (id) pipeline_shadow.prepared(true, counts);
		pipeline_shadow.key = key;
		pipeline_shadow.policy = conn->parent->myhgc->pipeline_policy.load();
		pipeline_shadow.before_sync();
		pipeline_shadow.start(thread->pipeline_history, current_hostgroup, qpo->pipeline.admission, monotonic_time(), counts);
		return true;
	}
	return false;
}

bool PgSQL_Session::pipeline_promote(PgSQL_Connection* conn) {
	if (!conn->native_mode || thread->waiter_lists.empty(current_hostgroup) ||
	    !conn->native_outbuf.empty() || !conn->native_ssl_outbuf.empty() || !conn->native_framer.empty()) return false;
	auto* server = conn->parent;
	const auto capacity = server->myhgc->pipeline_capacity.load();
	if (!backend_pipeline::reserve(server, capacity)) return false;
	auto lease = std::make_unique<pgsql_pipeline::Lease>(*thread, conn, capacity);
	unsigned id = status == PROCESSING_STMT_EXECUTE ? CurrentQuery.extended_query_info.stmt_backend_id : 0;
	if (!lease->enqueue(*this, id)) {
		server->pipeline_leases.fetch_sub(1);
		return false;
	}
	lease->take(mybe->server_myds);
	thread->pipelines.push_back(lease.release());
	return true;
}

void PgSQL_Thread::drive_pipelines(bool flush) { backend_pipeline::drive(*this, flush, [] { return monotonic_time(); }); }
void PgSQL_Thread::shutdown_pipelines() { backend_pipeline::shutdown(*this); }
#endif
