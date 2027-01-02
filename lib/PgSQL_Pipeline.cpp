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
	bool answered = false; // interrupted while its command was still in the batch
	uint64_t deadline = 0;
	uint64_t timeout = 0;
	int retries = 0;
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
	bool transport_failure = false;
	bool head_failed = false; // the running command broke the batch, never repeat it
	static constexpr const char* default_reason = "unexpected response";
	const char* reason = default_reason;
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
		if (stream->wait_until > worker.curtime) slots.back().timeout = stream->wait_until - worker.curtime;
		slots.back().retries = s.qpo->retries >= 0 ? s.qpo->retries : pgsql_thread___query_retries_on_failure;
		stream->wait_until = stream->max_connect_time = 0;
		return true;
	}

	void take(PgSQL_Data_Stream* stream) {
		accounted = std::exchange(stream->backend_attachment_accounted, false);
		stream->detach_connection();
		stream->unplug_backend();
		worker.mypolls.add(0, conn->fd, &watch, worker.curtime);
	}

	PgSQL_Session* resolve(Slot& slot) {
		auto* s = std::exchange(slot.recipient, nullptr);
		if (s) s->pipeline_recipient = nullptr;
		else if (!slot.answered) ++worker.status_variables.stvar[st_var_pipeline_orphaned];
		return s;
	}

	// RequestEnd runs synchronously. The worker keeps the poll entry and the
	// attachment charge across every logical completion.
	void end(PgSQL_Session& s, const Slot& slot, bool failed) {
		auto* stream = s.mybe->server_myds;
		s.pipeline_shadow.result(!failed, worker.status_variables.stvar + st_var_pipeline_evaluated);
		s.RequestEnd(stream, failed);
		stream->myconn = nullptr;
		conn->myds = nullptr;
		if (slot.prepared) s.extq_group_end();
		s.to_process = 1;
		s.writeout();
		// The ready-session list was built before this response. Preserve
		// already-buffered frontend requests even without another POLLIN.
		auto* front = s.client_myds;
		if (front->PSarrayIN && front->PSarrayIN->len)
			worker.queue_session_continuation(&s);
	}

	// End a request that has no complete response.
	void fail(Slot& slot, PGSQL_ERROR_CODES code, const char* message) {
		auto* s = resolve(slot);
		if (!s) return;
		auto* stream = s->mybe->server_myds;
		auto* front = s->client_myds;
		auto* server = conn->parent;
		const char* state = PgSQL_Error_Helper::get_error_code(code);
		stream->cancel_query = false;
		proxy_warning("Error during query on (%d,%s,%d,%d): [%s] %s\n", server->myhgc->hid, server->address,
			server->port, conn->get_backend_pid(), state, message);
		PgHGM->p_update_pgsql_error_counter(p_pgsql_error_type::pgsql, server->myhgc->hid, server->address, server->port, state);
		PgHGM->add_pgsql_errors(server->myhgc->hid, server->address, server->port, front->myconn->userinfo->username,
			front->addr.addr ? front->addr.addr : "unknown", front->myconn->userinfo->dbname, state, message);
		front->myprot.generate_error_packet(true, true, message, code, false);
		++worker.status_variables.stvar[st_var_pipeline_aborted];
		end(*s, slot, true);
	}

	// The ordinary query retry policy decides whether a statement that may have run can
	// run again. One that was not sent can always go back.
	bool can_retry(const Slot& slot) const {
		const auto* s = slot.recipient;
		return s && !s->killed && !s->mybe->server_myds->cancel_query && !s->extq_group_holds_work &&
			(collecting || slot.retries > 0) && (!slot.deadline || monotonic_time() < slot.deadline);
	}

	// Nothing of this request's response was sent. Return it to an ordinary checkout,
	// never to another pipeline. Only the request that was running when the transport
	// failed uses one of its retries.
	void retry(Slot& slot, bool failed) {
		auto* s = resolve(slot);
		auto* stream = s->mybe->server_myds;
		stream->query_retries_on_failure = slot.retries - failed;
		s->qpo->pipeline.admission = backend_pipeline::Admission::Deny;
		auto* counts = worker.status_variables.stvar + st_var_pipeline_evaluated;
		s->pipeline_shadow.result(false, counts);
		s->pipeline_shadow.finish(worker.pipeline_history, false, false, monotonic_time(), counts);
		s->pipeline_shadow = {};
		s->to_process = 1;
		// A batch is also retired after the sessions of this pass have run.
		worker.queue_session_continuation(s);
	}

	static bool gave_up(const Slot& slot, uint64_t now) {
		return slot.recipient && (slot.recipient->mybe->server_myds->cancel_query ||
			(slot.deadline && now >= slot.deadline));
	}

	// This client's own timeout or cancel request. Ordinary execution cancels the query on
	// the server for both, and the client receives the server's error.
	void interrupt(Slot& slot) {
		fail(slot, PGSQL_ERROR_CODES::ERRCODE_QUERY_CANCELED, "canceling statement due to user request");
	}

	// Answer the waiting clients that gave up. Their commands stay in the batch and their
	// replies are discarded. Returns false when the running command has to be abandoned.
	bool expire(uint64_t now) {
		for (size_t i = head; i < slots.size(); ++i) {
			auto& slot = slots[i];
			const bool expired = slot.deadline && now >= slot.deadline;
			const bool given_up = gave_up(slot, now);
			if (expired && (given_up || i == head)) ++worker.status_variables.stvar[st_var_pipeline_timeouts];
			if (i == head) {
				if (expired || given_up) {
					reason = expired ? "query timeout" : "cancel request";
					return false;
				}
			} else if (given_up) {
				interrupt(slot);
				slot.answered = true;
			}
		}
		return true;
	}

	// The running command is answered. The next one starts now.
	void advance() {
		response.reset();
		conn->reset_error();
		last_progress = monotonic_time();
		if (++head < slots.size()) backend_pipeline::start_deadline(slots[head], last_progress);
	}

	// Deliver the complete response of the running command.
	void finish() {
		auto& slot = slots[head];
		const auto now = monotonic_time();
		const auto previous = std::exchange(previous_reply, now);
		if (slot.error && slot.recipient && slot.prepared) {
			auto* s = slot.recipient;
			const auto& info = s->CurrentQuery.extended_query_info;
			if (s->backend_stmt_is_stale(conn, info.stmt_info)) {
				// The first client gets the error, as without a batch. The statement is then
				// prepared again, also for the rest of this batch.
				const bool erased = conn->local_stmts->find_backend_stmt_id_from_global_id(info.stmt_global_id) == 0;
				if (erased && can_retry(slot)) {
					retry(slot, false);
					return advance();
				}
				if (!erased) conn->local_stmts->backend_erase(info.stmt_global_id, conn->is_stale_stmt_error());
			}
		}
		auto* s = resolve(slot);
		if (!s) return advance();
		auto* stats = worker.status_variables.stvar;
		auto* stream = s->mybe->server_myds;
		stream->myconn = conn;
		conn->myds = stream;
		if (slot.error) {
			auto* server = conn->parent;
			PgHGM->p_update_pgsql_error_counter(p_pgsql_error_type::pgsql, server->myhgc->hid, server->address,
				server->port, conn->get_counter_error_code_str());
			s->handler_minus1_LogErrorDuringQuery(conn);
		}
		// The native result builder and the ordinary completion path
		// preserve query-cache population, row counts, notices and errors.
		conn->query_result = response.release();
		s->PgSQL_Result_to_PgSQL_wire(conn, stream);
		++stats[st_var_pipeline_delivered];
		auto& obs = s->pipeline_shadow;
		obs.elapsed = now - obs.started;
		if (previous > obs.started) obs.preceding_us = previous - obs.started;
		end(*s, slot, slot.error);
		advance();
	}

	// A learned query outgrew a batch before any row was sent to its client. An operator
	// that allows a query explicitly keeps it in the batch.
	bool oversized() const {
		if (!response || response->get_resultset_size() <= backend_pipeline::max_staged_bytes ||
		    slots[head].recipient->pipeline_shadow.admission != backend_pipeline::Admission::Learn) return false;
		for (size_t i = head; i < slots.size(); ++i)
			if (slots[i].recipient && !can_retry(slots[i])) return false;
		return true;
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
			conn->native_fill_error_from_E(msg.payload, msg.payload_len);
			switch (conn->get_error_code()) {
			case PGSQL_ERROR_CODES::ERRCODE_ADMIN_SHUTDOWN:
			case PGSQL_ERROR_CODES::ERRCODE_CRASH_SHUTDOWN:
			case PGSQL_ERROR_CODES::ERRCODE_CANNOT_CONNECT_NOW:
				// The server cannot serve any request. Report it and use another
				// connection, like handler_minus1_HandleErrorCodes().
				conn->parent->connect_error(conn->get_error_code());
				transport_failure = true;
				reason = "server is shutting down";
				return false;
			default: break;
			}
			break;
		case 'S':
			// A reported setting changed on the server. It can arrive at any point.
			if (!slot.recipient || !slot.recipient->relay_backend_parameter_status(msg.payload, msg.payload_len)) {
				conn->native_track_parameter_status(msg.payload, msg.payload_len);
				return true;
			}
			break;
		case 'Z':
			if (!slot.terminal || msg.payload_len != 1 || *msg.payload != 'I') return false;
			conn->set_ready_for_query_status('I');
			break;
		default:
			// COPY or an asynchronous notification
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
				reason = "out of memory";
				return false;
			}
			if (msg.type == 'D' && oversized()) {
				reason = "result too large for a batch";
				return false;
			}
		}
		if (msg.type == 'Z') {
			finish();
			if (!conn->healthy || !conn->reusable || conn->MultiplexDisabled()) return false;
		}
		return true;
	}

	uint64_t stall_deadline() const { return stall_us && last_progress ? last_progress + stall_us : 0; }

	uint64_t expires() const {
		return backend_pipeline::earlier_deadline(backend_pipeline::next_deadline(slots, head), stall_deadline());
	}

	bool lost() {
		transport_failure = true;
		reason = "backend connection lost";
		return false;
	}

	bool drive(bool flush) {
		auto* stats = worker.status_variables.stvar;
		if (flush != collecting) return true;
		const auto now = monotonic_time();
		if (!expire(now)) return false;
		if (const auto stalled = stall_deadline(); stalled && now >= stalled) {
			++stats[st_var_pipeline_timeouts];
			head_failed = true;
			reason = "no progress";
			return false;
		}
		// As in ordinary execution, a server that only stops taking new work lets the
		// running queries finish.
		if (collecting ? conn->parent->status != MYSQL_SERVER_STATUS_ONLINE : conn->IsServerOffline()) {
			transport_failure = true;
			reason = "server is not available";
			return false;
		}
		auto& fd = worker.mypolls.fds[watch.poll_fds_idx];
		if (collecting) {
			collecting = false;
			last_progress = now;
			++stats[st_var_pipeline_batches];
		} else {
			if (!fd.revents) return true;
			// Complete replies can precede a close. The read below finds the end.
			if (fd.revents & POLLNVAL) return lost();
		}
		// One native write buffer, including a separate Sync for each
		// Execute. A partial write can coexist with incoming rows.
		if (!conn->native_outbuf.empty() || !conn->native_ssl_outbuf.empty()) {
			if (!conn->native_flush_outbuf()) return lost();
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
		const bool closed = conn->native_recv_into_framer() < 0;
		if (conn->native_ssl_block_dir == PG_EVENT_WRITE) fd.events |= POLLOUT;
		uint64_t bytes = 0;
		while (head < slots.size()) {
			PgSQL_Backend_Msg msg;
			auto rc = conn->native_framer.next(msg);
			if (rc == FRAME_NEED_MORE) break;
			if (rc != FRAME_OK) {
				head_failed = true;
				return false;
			}
			const bool forwarded = slots[head].recipient && msg.type != '2';
			const auto running = head;
			if (!consume(msg)) {
				// A response that broke the protocol is not repeated. One that only could not
				// be kept in the batch is.
				head_failed = head == running && !transport_failure && reason == default_reason;
				return false;
			}
			if (forwarded) bytes += msg.payload_len + 5;
		}
		stats[st_var_queries_backends_bytes_recv] += bytes;
		__sync_fetch_and_add(&conn->parent->bytes_recv, bytes);
		conn->bytes_info.bytes_recv += bytes;
		if (closed) return lost();
		return head < slots.size();
	}

	void retire(bool shutdown) {
		watch.unplug_backend();
		bool clean = !shutdown && !transport_failure && submitted && head == slots.size() && conn->native_framer.empty() &&
			conn->healthy && conn->reusable && !conn->MultiplexDisabled() && !conn->is_expired(worker.curtime);
		if (!shutdown && head < slots.size()) {
			proxy_warning("Backend pipeline on %s:%d interrupted with %lu unanswered requests: %s\n",
				conn->parent->address, conn->parent->port, (unsigned long)(slots.size() - head), reason);
			// Closing the socket does not stop the query that is running.
			if (!collecting && !transport_failure) PgHGM->kill_backend_connection(conn);
		}
		// The running request may already have the server's own error.
		const bool server_error = head < slots.size() && slots[head].error;
		const auto code = server_error ? conn->get_error_code() : PGSQL_ERROR_CODES::ERRCODE_CONNECTION_FAILURE;
		const std::string message = server_error ? conn->get_error_message() : "Backend pipeline interrupted";
		const auto first = head;
		const auto broken = head_failed ? head : slots.size();
		const auto now = monotonic_time();
		for (; head < slots.size(); ++head) {
			auto& slot = slots[head];
			if (shutdown) resolve(slot);
			else if (gave_up(slot, now)) interrupt(slot);
			else if (head != broken && can_retry(slot)) retry(slot, transport_failure && head == first && !collecting);
			else if (head == first) fail(slot, code, message.c_str());
			else fail(slot, PGSQL_ERROR_CODES::ERRCODE_CONNECTION_FAILURE, "Backend pipeline interrupted");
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
