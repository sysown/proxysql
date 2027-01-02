#ifdef PROXYSQL31
// Worker-owned backend leases use the ordinary connector transport.
#include "MySQL_HostGroups_Manager.h"
#include "MySQL_Thread.h"
#include "proxysql.h"
#include "cpp.h"
#include "MySQL_Data_Stream.h"
#include "MySQL_Query_Processor.h"
#include "MySQL_PreparedStatement.h"
#include "MySQL_Pipeline_Connector.h"
#include "MySQL_Protocol.h"
#include <errmsg.h>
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
	unsigned warning_sequence = 0;
	unsigned warning_compressed_sequence = 0;
	bool primary_complete = false;
	bool primary_error = false;
	bool answered = false; // interrupted while its command was still in the batch
	uint64_t deadline = 0;
	uint64_t timeout = 0;
	int retries = 0;
};

// Connector/C reserves its own error ranges. Anything else came from the server.
static bool client_error(unsigned code) {
	return (code >= CR_MIN_ERROR && code <= CR_MAX_ERROR) ||
		(code >= CER_MIN_ERROR && code <= CR_MARIADB_LAST_ERROR);
}

// A worker collects a batch during one scheduler pass. Once sealed, write
// commands while their unanswered bytes fit the send window, and consume the
// responses in order. A read and a write never overlap on the connector's single
// asynchronous context: the direction changes only between complete commands.
struct Lease {
	MySQL_Thread& worker;
	MySQL_Connection* conn;
	MySQL_Data_Stream watch;
	std::vector<Slot> slots;
	unsigned depth;
	const backend_pipeline::Warnings warnings;
	const bool capture;
	bool companion = false;
	bool writing = true;
	bool accounted = false;
	bool collecting = true;
	bool buffered = false;
	bool drained = false;
	bool transport_failure = false;
	bool head_failed = false; // the running command broke the batch, never repeat it
	bool head_charged = false; // the request that met the transport failure was already handled
	bool after_error = false; // the last reply was an ERR, which has no transaction flags
	const char* reason = "unexpected response";
	uint64_t stall_us = 0;
	uint64_t last_progress = 0;
	uint64_t previous_reply = 0;
	size_t sent = 0;
	size_t head = 0;
	size_t unanswered = 0;
	Operation op {};
	std::unique_ptr<MySQL_ResultSet> staged;

	Lease(MySQL_Thread& w, MySQL_Connection* c, Capacity capacity, backend_pipeline::Warnings mode)
		: worker(w), conn(c), depth(capacity.depth), warnings(mode),
		  capture(mode == backend_pipeline::Warnings::Capture), stall_us(uint64_t(capacity.stall_ms) * 1000) {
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
		if (stream->wait_until > worker.curtime) slots.back().timeout = stream->wait_until - worker.curtime;
		slots.back().retries = s.qpo->retries >= 0 ? s.qpo->retries : mysql_thread___query_retries_on_failure;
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
		} else if (!slot.answered) {
			++worker.status_variables.stvar[st_var_pipeline_orphaned];
		}
		return s;
	}

	void send_error(MySQL_Session& s, unsigned code, const char* state, const char* message) {
		auto* front = s.client_myds;
		front->myprot.generate_pkt_ERR(true, nullptr, nullptr, front->pkt_sid + 1,
			code, state, message);
	}

	// Same counters and log line as ordinary execution.
	void log_error(MySQL_Session& s, unsigned code, const char* message) {
		auto* server = conn->parent;
		MyHGM->p_update_mysql_error_counter(p_mysql_error_type::mysql, server->myhgc->hid,
			server->address, server->port, code);
		s.handler_minus1_LogErrorDuringQuery(conn, code, const_cast<char*>(message));
	}

	// The ordinary query retry policy decides whether a statement that may have run can
	// run again. One that was not sent can always go back.
	bool can_retry(size_t i) const {
		const auto& slot = slots[i];
		const auto* s = slot.recipient;
		return s && !s->killed && !slot.primary_complete && !s->mybe->server_myds->wait_until &&
			(i >= sent || slot.retries > 0) && (!slot.deadline || monotonic_time() < slot.deadline);
	}

	// Nothing of this read-only request's response was sent. Return it to an ordinary
	// checkout, never to another pipeline. Only the request that was running when the
	// transport failed uses one of its retries.
	void retry(size_t i, bool failed) {
		auto& slot = slots[i];
		auto* s = resolve(slot);
		auto* stream = s->mybe->server_myds;
		stream->query_retries_on_failure = slot.retries - failed;
		s->qpo->pipeline.admission = backend_pipeline::Admission::Deny;
		auto* counts = worker.status_variables.stvar + st_var_pipeline_evaluated;
		s->pipeline_shadow.result(false, counts);
		s->pipeline_shadow.finish(worker.pipeline_history, false, false, monotonic_time(), counts);
		s->pipeline_shadow = {};
		s->client_myds->pkt_sid = s->command_last_packet_id;
		// A batch is also retired after the sessions of this pass have run.
		worker.queue_session_continuation(s);
	}

	void fail(Slot& slot, unsigned code, const char* state, const char* message) {
		auto* s = resolve(slot);
		if (!s) return;
		log_error(*s, code, message);
		if (code == CR_SERVER_LOST || code == CR_SERVER_GONE_ERROR) code = 1158;
		else if (client_error(code)) code = 1105;
		send_error(*s, code, state, message);
		if (slot.stmt) s->cleanup_stmt_execute();
		// RequestEnd applies the same failure accounting and cooldown as
		// an ordinary execution, even after the worker detached the stream.
		s->pipeline_shadow.result(false, worker.status_variables.stvar + st_var_pipeline_evaluated);
		s->mybe->server_myds->wait_until = 0;
		s->RequestEnd(s->mybe->server_myds, code, message);
		s->writeout();
		++worker.status_variables.stvar[st_var_pipeline_aborted];
	}

	// KILL QUERY marks the session by setting wait_until, which a batch otherwise keeps at 0.
	static bool gave_up(const Slot& slot, uint64_t now) {
		return slot.recipient && (slot.recipient->mybe->server_myds->wait_until ||
			(slot.deadline && now >= slot.deadline));
	}

	// This client's own timeout or KILL QUERY, with the errors of ordinary execution.
	void interrupt(Slot& slot) {
		if (slot.recipient->mybe->server_myds->wait_until)
			fail(slot, 1317, "70100", "Query execution was interrupted");
		else
			fail(slot, 1907, "70100", "Query execution was interrupted, query_timeout exceeded");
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
					reason = expired ? "query timeout" : "KILL QUERY";
					return false;
				}
			} else if (given_up) {
				interrupt(slot);
				slot.answered = true;
			}
		}
		return true;
	}

	size_t wire_size(const Slot& slot) const {
		return slot.payload.size() + 5 + (capture ? sizeof("SHOW WARNINGS") - 1 + 5 : 0);
	}

	bool can_send(size_t i, size_t pending) const {
		return i < slots.size() && (!pending || pending + wire_size(slots[i]) <= backend_pipeline::send_window);
	}

	// The running command is answered. The next one starts now.
	void advance() {
		unanswered -= wire_size(slots[head]);
		if (++head < slots.size()) backend_pipeline::start_deadline(slots[head], monotonic_time());
	}

	// A learned query outgrew a batch before any row was sent to its client. An operator
	// that allows a query explicitly keeps it in the batch.
	bool oversized() const {
		const auto bytes = op.encoded_metadata ? (staged ? staged->resultset_size : 0) : op.buffered();
		if (bytes <= backend_pipeline::max_staged_bytes) return false;
		const auto* s = slots[head].recipient;
		if (s && s->pipeline_shadow.admission != backend_pipeline::Admission::Learn) return false;
		for (size_t i = head; i < slots.size(); ++i)
			if (slots[i].recipient && !can_retry(i)) return false;
		return true;
	}

	// Use the very same frontend result construction as ordinary direct
	// forwarding. The lease owns the partially constructed result across
	// connector suspension, including if its frontend is disconnected.
	static void stage_column(void* arg, unsigned fields, unsigned char* data, unsigned long length) {
		auto& lease = *static_cast<Lease*>(arg);
		auto* s = lease.slots[lease.head].recipient;
		if (!s) return;
		if (!lease.staged) {
			lease.staged.reset(std::exchange(lease.conn->MyRS_reuse, nullptr));
			if (!lease.staged) lease.staged = std::make_unique<MySQL_ResultSet>();
			lease.staged->start_result(&s->client_myds->myprot, nullptr, lease.conn->mysql, nullptr, fields);
		}
		lease.staged->add_encoded_column(data, length);
	}

	static void stage_metadata_end(void* arg) {
		auto& lease = *static_cast<Lease*>(arg);
		auto* s = lease.slots[lease.head].recipient;
		if (!s) return;
		auto* stream = s->mybe->server_myds;
		const auto stream_type = stream->myds_type;
		const auto sequence = s->client_myds->pkt_sid;
		lease.conn->warning_count = lease.capture ? mysql_warning_count(lease.conn->mysql) : 0;
		stream->myconn = lease.conn;
		stream->myds_type = MYDS_BACKEND;
		lease.staged->finish_metadata();
		stream->myconn = nullptr;
		stream->myds_type = stream_type;
		// Metadata EOF generation may update the frontend sequence.
		// The entire reply is still staged and a later error starts at
		// the original command boundary.
		s->client_myds->pkt_sid = sequence;
	}

	static void stage_row(void* arg, unsigned long length) {
		auto& lease = *static_cast<Lease*>(arg);
		if (!lease.slots[lease.head].recipient) return;
		MYSQL_ROWS raw {};
		raw.data = reinterpret_cast<MYSQL_ROW>(lease.conn->mysql->net.read_pos);
		raw.length = length;
		lease.staged->add_row(&raw);
	}

	bool valid_reply() const {
		return !op.error && (op.result || op.encoded_result) && !(conn->mysql->server_status & (SERVER_MORE_RESULTS_EXIST |
			SERVER_STATUS_IN_TRANS | SERVER_STATUS_IN_TRANS_READONLY | SERVER_STATUS_CURSOR_EXISTS)) &&
			(conn->mysql->server_status & SERVER_STATUS_AUTOCOMMIT);
	}

	bool reusable() const {
		return conn->healthy && conn->reusable && !conn->MultiplexDisabled() && !conn->IsActiveTransaction() && conn->IsAutoCommit();
	}

	// A server ERR terminates the current command, so the already submitted companion
	// can be consumed. Client library failures do not establish a response boundary.
	bool capture_error(Slot& slot, unsigned code, const char* state, const char* message) {
		if (!capture || !op.error || !code || client_error(code)) return false;
		slot.primary_complete = slot.primary_error = true;
		if (auto* s = slot.recipient) {
			log_error(*s, code, message);
			send_error(*s, code, state, message);
			// ERR carries no condition count. The companion supplies the
			// retained diagnostics, or leaves the count unavailable on failure.
			s->captured_warning_count.reset();
			const char* digest = slot.stmt ? s->CurrentQuery.stmt_info->digest_text : s->CurrentQuery.get_digest_text();
			s->CurrentQuery.show_warnings_prev_query_digest = digest ? digest : "";
			s->LogQuery(s->mybe->server_myds, code, message);
			if (slot.stmt) s->cleanup_stmt_execute();
		}
		return true;
	}

	bool complete(Slot& slot) {
		auto* db = conn->mysql;
		if (!valid_reply()) {
			staged.reset();
			if (op.result) mysql_free_result(op.result);
			const bool stmt_error = !mysql_errno(db) && slot.stmt;
			const auto code = stmt_error ? mysql_stmt_errno(slot.stmt) : mysql_errno(db);
			const char* state = stmt_error ? mysql_stmt_sqlstate(slot.stmt) : mysql_sqlstate(db);
			const char* message = stmt_error ? mysql_stmt_error(slot.stmt) : mysql_error(db);
			// The server cannot serve any request. Report it and use another connection,
			// like handler_minus1_HandleErrorCodes().
			if (code == 1047 || code == 1053) {
				conn->parent->connect_error(code);
				transport_failure = true;
			} else if (capture_error(slot, code, state, message)) return true;
			if (!code) {
				head_failed = true;
				return false;
			}
			if (code == CR_SERVER_LOST || code == CR_SERVER_GONE_ERROR) transport_failure = true;
			reason = transport_failure ? "backend connection lost" : "invalid response";
			if (transport_failure && can_retry(head)) retry(head, true);
			else fail(slot, code, state, message);
			head_charged = transport_failure;
			advance();
			after_error = true;
			// A server ERR answers only its own command. The next replies are intact.
			return !transport_failure && !client_error(code) &&
				conn->healthy && conn->reusable && !conn->MultiplexDisabled();
		}
		after_error = false;
		// Record every terminal reply, including orphaned slots. This is a
		// proxy-side inter-reply interval, not MySQL's execution time.
		const auto finished = monotonic_time();
		const auto previous = std::exchange(previous_reply, finished);
		auto* s = capture ? slot.recipient : resolve(slot);
		conn->warning_count = capture ? (slot.stmt ? mysql_stmt_warning_count(slot.stmt) : mysql_warning_count(db)) : 0;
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
			const auto stream_type = stream->myds_type;
			stream->myds_type = MYDS_BACKEND;
			if (capture) s->captured_warning_count = conn->warning_count;
			auto& sample = s->pipeline_shadow;
			sample.elapsed = finished - sample.started;
			if (previous > sample.started) sample.preceding_us = previous - sample.started;
			auto* result = op.encoded_result ? staged.release() : std::exchange(conn->MyRS_reuse, nullptr);
			if (!result) result = new MySQL_ResultSet();
			conn->MyRS = result;
			if (!op.encoded_result) result->init(&s->client_myds->myprot, op.result, db, slot.stmt);
			if (slot.stmt) {
				s->CurrentQuery.mysql_stmt = slot.stmt;
				s->handler_rc0_PROCESSING_STMT_EXECUTE(stream);
			} else {
				if (op.encoded_result) {
					worker.status_variables.stvar[st_var_direct_text_rows] += result->num_rows;
					worker.status_variables.stvar[st_var_direct_text_metadata] += result->num_fields;
				} else {
					while (auto row = mysql_fetch_row(op.result)) result->add_row(row);
				}
				result->add_eof();
				if (!capture) s->pipeline_shadow_result(conn, 0);
				s->MySQL_Result_to_MySQL_wire(db, result, conn->warning_count, stream);
			}
			const auto bytes = result->resultset_size;
			__sync_fetch_and_add(&conn->parent->bytes_recv, bytes);
			conn->bytes_info.bytes_recv += bytes;
			worker.status_variables.stvar[st_var_queries_backends_bytes_recv] += bytes;
			if (capture) {
				if (conn->warning_count) {
					const char* digest = slot.stmt ? s->CurrentQuery.stmt_info->digest_text : s->CurrentQuery.get_digest_text();
					s->CurrentQuery.show_warnings_prev_query_digest = digest ? digest : "";
				}
				if (!slot.stmt) s->LogQuery(stream);
				// Keep the request active until its diagnostics have been drained.
				conn->async_free_result();
			} else {
				s->RequestEnd(stream);
				++worker.status_variables.stvar[st_var_pipeline_delivered];
			}
			stream->myds_type = stream_type;
			conn->myds = nullptr;
			stream->myconn = nullptr;
		} else {
			staged.reset();
			conn->async_free_result();
		}
		conn->warning_count = 0;
		if (capture) slot.primary_complete = true;
		else advance();
		return reusable();
	}

	void finish_capture(Slot& slot, bool success) {
		auto* s = resolve(slot);
		if (!s) return;
		auto* stream = s->mybe->server_myds;
		auto& sample = s->pipeline_shadow;
		sample.elapsed = monotonic_time() - sample.started;
		sample.result(success && !slot.primary_error, worker.status_variables.stvar + st_var_pipeline_evaluated);
		if (success && !slot.primary_error) {
			stream->myconn = conn;
			conn->myds = stream;
		}
		s->RequestEnd(stream);
		conn->myds = nullptr;
		stream->myconn = nullptr;
		++worker.status_variables.stvar[slot.primary_error ? st_var_pipeline_aborted : st_var_pipeline_delivered];
	}

	bool complete_warnings(Slot& slot) {
		if (!valid_reply() || mysql_num_fields(op.result) != 3) {
			const auto code = mysql_errno(conn->mysql);
			transport_failure = code == CR_SERVER_LOST || code == CR_SERVER_GONE_ERROR;
			if (op.result) mysql_free_result(op.result);
			reason = "warning capture failed";
			return false;
		}
		after_error = false;
		// Store the buffered connector result independently of the connection.
		// For ERR, which has no count, use the number of retained conditions.
		auto* s = slot.recipient;
		if (s && slot.primary_error) s->captured_warning_count = mysql_num_rows(op.result);
		conn->account_captured_warnings(op.result, s && s->captured_warning_count != 0 ? s : nullptr,
			worker.status_variables.stvar);
		if (s && (slot.primary_error || s->captured_warning_count != 0)) {
			// account_captured_warnings iterates the result. Rewind it before
			// transferring ownership so SHOW WARNINGS can read all rows.
			mysql_data_seek(op.result, 0);
			s->captured_warnings.reset(op.result);
		}
		else mysql_free_result(op.result);
		previous_reply = monotonic_time();
		finish_capture(slot, true);
		advance();
		// Unlike a primary ERR, this reply carries the transaction status flags.
		return reusable();
	}

	uint64_t stall_deadline() const { return stall_us && last_progress ? last_progress + stall_us : 0; }

	uint64_t expires() const {
		return backend_pipeline::earlier_deadline(backend_pipeline::next_deadline(slots, head), stall_deadline());
	}

	// Return true while the worker still owns this connection.
	bool drive(bool flush) {
		auto& fd = worker.mypolls.fds[watch.poll_fds_idx];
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
		if (collecting ? conn->parent->get_status() != MYSQL_SERVER_STATUS_ONLINE : conn->IsServerOffline()) {
			transport_failure = true;
			reason = "server is not available";
			return false;
		}
		int events = 0;
		if (collecting) {
			collecting = false;
			last_progress = now;
			++stats[st_var_pipeline_batches];
		} else {
			if (!fd.revents) return true;
			if (fd.revents & POLLNVAL) {
				transport_failure = true;
				return false;
			}
			if (fd.revents & POLLIN) events |= MYSQL_WAIT_READ;
			if (fd.revents & POLLOUT) events |= MYSQL_WAIT_WRITE;
			// Complete replies can precede the close. Let the connector find the end.
			if (fd.revents & (POLLERR | POLLHUP)) events |= MYSQL_WAIT_READ | MYSQL_WAIT_WRITE;
		}
		auto* db = conn->mysql;
		while (head < slots.size()) {
			if (!op.mysql && !companion) {
				const bool was_writing = std::exchange(writing, can_send(sent, unanswered) && Operation::can_write(db));
				// Writes of the same run share one buffer, flushed with the last one.
				if (writing && (!was_writing || !buffered))
					buffered = (capture || can_send(sent + 1, unanswered + wire_size(slots[sent]))) &&
						Operation::begin_batch(db);
			}
			if (!writing && head == sent) {
				// Data follows the last expected reply.
				reason = "unexpected data";
				return false;
			}
			auto& slot = slots[writing ? sent : head];
			static constexpr char warning_query[] = "SHOW WARNINGS";
			const auto* payload = companion ? warning_query : slot.payload.data();
			const size_t size = companion ? sizeof(warning_query) - 1 : slot.payload.size();
			if (!op.mysql) {
				op = {db, companion ? nullptr : slot.stmt, writing ? payload : nullptr, size, nullptr, 0,
				      buffered && writing && (!capture || companion) &&
				      !can_send(sent + 1, unanswered + wire_size(slot))};
				if (!writing) {
					db->net.pkt_nr = companion ? slot.warning_sequence : slot.sequence;
					db->net.compress_pkt_nr = companion ? slot.warning_compressed_sequence : slot.compressed_sequence;
					auto* hg = conn->parent->myhgc;
					if (!companion && !slot.stmt && hg->connector_bypass.load()) {
						op.receiver = this;
						op.column = stage_column;
						op.metadata_done = stage_metadata_end;
						op.row = stage_row;
					}
				}
			}
			const int wait = op.step(events);
			events = 0;
			if (wait) {
				if (!writing && !companion && oversized()) {
					reason = "result too large for a batch";
					return false;
				}
				fd.events = ((wait & MYSQL_WAIT_READ) ? POLLIN : 0) |
					((wait & MYSQL_WAIT_WRITE) ? POLLOUT : 0);
				return fd.events != 0;
			}
			if (writing) {
				if (op.error) {
					const auto code = mysql_errno(db);
					transport_failure = code == CR_SERVER_LOST || code == CR_SERVER_GONE_ERROR;
					reason = "send failed";
					return false;
				}
				if (companion) {
					slot.warning_sequence = db->net.pkt_nr;
					slot.warning_compressed_sequence = db->net.compress_pkt_nr;
				} else {
					slot.sequence = db->net.pkt_nr;
					slot.compressed_sequence = db->net.compress_pkt_nr;
					++stats[st_var_pipeline_submitted];
					if (sent) ++stats[st_var_pipeline_followers];
				}
				if (!capture || companion) {
					unanswered += wire_size(slot);
					++sent;
					if (op.flush_batch) buffered = false;
				}
				companion = capture && !companion;
				__sync_fetch_and_add(&conn->parent->queries_sent, 1);
				__sync_fetch_and_add(&conn->parent->bytes_sent, size);
				stats[st_var_queries_backends_bytes_sent] += size;
				conn->bytes_info.bytes_sent += size;
				++conn->statuses.questions;
				conn->largest_query_length = std::max<size_t>(conn->largest_query_length, size);
			} else {
				if (!(companion ? complete_warnings(slot) : complete(slot))) return false;
				companion = capture && !companion;
				last_progress = monotonic_time();
			}
			op = {};
		}
		drained = true;
		return false;
	}

	void retire(bool shutdown) {
		watch.unplug_backend();
		const bool clean = drained && !after_error && !shutdown && conn->healthy && conn->reusable &&
			!conn->MultiplexDisabled() &&
			!conn->IsActiveTransaction() && conn->IsAutoCommit() && !conn->is_expired(worker.curtime);
		if (!shutdown && head < slots.size()) {
			proxy_warning("Backend pipeline on %s:%d interrupted with %lu unanswered requests: %s\n",
				conn->parent->address, conn->parent->port, (unsigned long)(slots.size() - head), reason);
			// Closing the socket does not stop the query that is running.
			if (sent > head && !transport_failure) MyHGM->kill_backend_connection(conn);
		}
		const auto first = head;
		const auto broken = head_failed ? head : slots.size();
		const auto now = monotonic_time();
		for (; head < slots.size(); ++head) {
			auto& slot = slots[head];
			if (shutdown) resolve(slot);
			else if (slot.primary_complete) finish_capture(slot, false);
			else if (gave_up(slot, now)) interrupt(slot);
			else if (head != broken && can_retry(head)) retry(head, transport_failure && !head_charged && head == first && head < sent);
			else fail(slot, 1158, "HY000", "Backend pipeline interrupted");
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
		uint64_t key;
		if (!pipeline_can_join(conn, lease->warnings, key)) continue;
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
		pipeline_shadow.key = key;
		pipeline_shadow.policy = hg->effective_pipeline_policy();
		pipeline_shadow.before_sync();
		pipeline_shadow.start(thread->pipeline_history, hg->hid, qpo->pipeline.admission, monotonic_time(), counts);
		return true;
	}
	return false;
}

bool MySQL_Session::pipeline_promote(MySQL_Connection* conn) {
	if (!CurrentQuery.is_select_NOT_for_update()) return false;
	// Checkout or synchronization can outlast the queue. An empty queue
	// needs no new lease. Already submitted batches finish normally.
	if (thread->waiter_lists.empty(current_hostgroup)) return false;
	auto* server = conn->parent;
	const auto capacity = server->myhgc->pipeline_capacity.load();
	if (!backend_pipeline::reserve(server, capacity)) return false;
	auto lease = std::make_unique<mysql_pipeline::Lease>(*thread, conn, capacity, pipeline_shadow.policy.warnings);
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
