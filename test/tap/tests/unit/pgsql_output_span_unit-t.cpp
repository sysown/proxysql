/**
 * @file pgsql_output_span_unit-t.cpp
 * @brief PostgreSQL output queue: defer, borrow, and protect a borrowed span.
 *
 * @details A PostgreSQL frontend keeps a 1 KiB output ring. A packet that does
 *   not fit is sent directly from its own allocation ("borrowed span"), but only
 *   once the ring is empty. PostgreSQL has no per-connection output compression,
 *   so unlike the MySQL test there is no ring growth: the ring stays 1 KiB for
 *   the life of the stream. This test drives the transitions that make the
 *   borrow safe:
 *
 *   1. A small packet is staged in the owned ring.
 *   2. A large packet queued behind it waits in PSarrayOUT instead of being
 *      interleaved with the staged bytes.
 *   3. Once the ring drains, the large packet becomes the send span (borrowed)
 *      and leaves PSarrayOUT.
 *   4. While the span is borrowed, array2buffer_full() does not touch it and
 *      does not consume the next packet.
 *   5. After send() accepts the whole span, the queue returns to its owned ring
 *      and stages the packet that was waiting.
 *
 *   Coalescing combines already-queued replies up to one TLS fragment.
 *   Packet history retains the original queue entries when enabled.
 *
 *   The logic mirrors mysql_output_span_unit-t.cpp. Keeping a PostgreSQL copy
 *   is intentional: the two data streams have separate implementations of the
 *   same borrow protocol.
 */

#include "tap.h"
#include "test_globals.h"
#include "test_init.h"
#include "proxysql.h"
#include "cpp.h"
#include "PgSQL_Data_Stream.h"

#include <cstring>
#include <vector>
#include <sys/socket.h>
#include <unistd.h>

#ifdef PROXYSQL31
int main() {
	plan(41);

	ok(test_init_minimal() == 0, "initialize test globals");

	int fds[2] = { -1, -1 };
	ok(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0, "create a stream socket");

	{
		PgSQL_Data_Stream stream;
		stream.init(MYDS_FRONTEND, nullptr, fds[0]);
		// No connection is attached: the PostgreSQL staging path does not
		// inspect connection state, and a frontend stream may own none.

		ok(stream.queueOUT.capacity == QUEUE_OUT_DEFAULT_SIZE,
			"PostgreSQL output ring starts at the small default");

		const size_t small_size = 500;
		const size_t large_size = 5000;
		const size_t waiting_size = 100;

		void* small = l_alloc(small_size);
		memset(small, 's', small_size);
		stream.PSarrayOUT->add(small, small_size);
		const int small_staged = stream.array2buffer_full();
		ok(small_staged == static_cast<int>(small_size) &&
			stream.queueOUT.buffer == stream.queueOUT.storage &&
			stream.queueOUT.head == small_size,
			"small packet is staged in the owned ring");

		// Larger than the ring, queued behind the staged bytes. It must stay in
		// PSarrayOUT: the ring and a borrowed span are never mixed in one span.
		void* large = l_alloc(large_size);
		memset(large, 'l', large_size);
		stream.PSarrayOUT->add(large, large_size);
		stream.array2buffer_full();
		ok(stream.PSarrayOUT->len == 1 &&
			stream.queueOUT.buffer == stream.queueOUT.storage &&
			stream.queueOUT.head == small_size,
			"large packet waits in PSarrayOUT while the ring is non-empty");

		ok(stream.write_to_net() == static_cast<int>(small_size),
			"staged bytes are sent");
		ok(stream.queueOUT.head == stream.queueOUT.tail,
			"owned ring is empty after the send");

		const int borrowed = stream.array2buffer_full();
		ok(borrowed == static_cast<int>(large_size), "large packet is published as a span");
		ok(stream.queueOUT.buffer != stream.queueOUT.storage &&
			stream.queueOUT.pkt.ptr == stream.queueOUT.buffer &&
			stream.queueOUT.pkt.size == large_size &&
			stream.queueOUT.head == large_size &&
			stream.queueOUT.tail == 0,
			"large packet is borrowed directly from its own allocation");
		ok(stream.PSarrayOUT->len == 0,
			"borrowed packet left PSarrayOUT exactly once");

		// A packet queued while the span is borrowed must wait: array2buffer()
		// must not write into a span that send() is still reading.
		void* waiting = l_alloc(waiting_size);
		memset(waiting, 'w', waiting_size);
		stream.PSarrayOUT->add(waiting, waiting_size);
		const int while_borrowed = stream.array2buffer_full();
		ok(while_borrowed == 0,
			"array2buffer does nothing while a span is borrowed");
		ok(stream.queueOUT.buffer != stream.queueOUT.storage &&
			stream.queueOUT.head == large_size &&
			stream.PSarrayOUT->len == 1,
			"borrowed span and waiting packet are untouched");

		ok(stream.write_to_net() == static_cast<int>(large_size),
			"the borrowed span is accepted in full");
		ok(stream.queueOUT.buffer == stream.queueOUT.storage &&
			stream.queueOUT.pkt.ptr == NULL &&
			stream.queueOUT.head == stream.queueOUT.tail,
			"queue returns to its owned ring after the span drains");

		const int waiting_staged = stream.array2buffer_full();
		ok(waiting_staged == static_cast<int>(waiting_size) &&
			stream.queueOUT.buffer == stream.queueOUT.storage &&
			stream.queueOUT.head == waiting_size &&
			stream.PSarrayOUT->len == 0,
			"the waiting packet is staged after the release");
	}

	// fds[0] belongs to the data stream; its destructor already closed it.
	if (fds[1] >= 0) close(fds[1]);

	// Exercise both a small coalesced response and the exact coalescing limit.
	const unsigned int limit = PGSQL_TLS_MAX_SEND_FRAGMENT;
	for (bool at_limit : {false, true}) {
		int combined_fds[2] = { -1, -1 };
		ok(socketpair(AF_UNIX, SOCK_STREAM, 0, combined_fds) == 0, "create coalescing socket pair");
		{
			PgSQL_Data_Stream stream;
			stream.init(MYDS_FRONTEND, nullptr, combined_fds[0]);
			const unsigned int ack_size = 5;
			const unsigned int result_size = at_limit ? limit - ack_size : QUEUE_OUT_DEFAULT_SIZE + 64;
			std::vector<char> expected(ack_size + result_size, 'r');
			memset(expected.data(), 'a', ack_size);
			void* ack = l_alloc(ack_size);
			memset(ack, 'a', ack_size);
			void* result = l_alloc(result_size);
			memset(result, 'r', result_size);
			stream.PSarrayOUT->add(ack, ack_size);
			stream.PSarrayOUT->add(result, result_size);
			const unsigned int following_size = 100;
			const unsigned int large_size = limit + 1;
			void* following = nullptr;
			void* large = nullptr;
			if (at_limit) {
				// The next entry would exceed the limit. A larger slab follows it.
				following = l_alloc(following_size);
				memset(following, 'f', following_size);
				stream.PSarrayOUT->add(following, following_size);
				large = l_alloc(large_size);
				memset(large, 'l', large_size);
				stream.PSarrayOUT->add(large, large_size);
			}
			ok(stream.array2buffer_full() == static_cast<int>(expected.size()) &&
				stream.queueOUT.buffer != stream.queueOUT.storage && stream.queueOUT.head == expected.size(),
				"ready entries form one borrowed span (%zu bytes)", expected.size());
			ok(stream.PSarrayOUT->len == (at_limit ? 2 : 0) && stream.pkts_sent == 2,
				"only the original coalesced entries are consumed and counted once");
			ok(stream.write_to_net() == static_cast<int>(expected.size()), "write the coalesced response in one call");
			std::vector<char> received(expected.size());
			ok(recv(combined_fds[1], received.data(), received.size(), MSG_DONTWAIT) ==
				static_cast<ssize_t>(expected.size()) && received == expected,
				"coalesced response keeps every byte in order");
			ok(stream.queueOUT.capacity == QUEUE_OUT_DEFAULT_SIZE &&
				stream.queueOUT.buffer == stream.queueOUT.storage && stream.queueOUT.pkt.ptr == nullptr,
				"coalesced span is released and the ring remains small");

			if (at_limit) {
				ok(stream.PSarrayOUT->len == 2 &&
					stream.PSarrayOUT->index(0)->ptr == following && stream.PSarrayOUT->index(0)->size == following_size &&
					stream.PSarrayOUT->index(1)->ptr == large && stream.PSarrayOUT->index(1)->size == large_size,
					"entries beyond the coalescing limit remain queued in order");
				ok(stream.array2buffer_full() == static_cast<int>(following_size) &&
					stream.queueOUT.buffer == stream.queueOUT.storage && stream.PSarrayOUT->len == 1,
					"stage the first remaining entry before borrowing the large slab");
				ok(stream.write_to_net() == static_cast<int>(following_size), "write the remaining small entry");
				ok(stream.array2buffer_full() == static_cast<int>(large_size) && stream.queueOUT.buffer == large &&
					stream.PSarrayOUT->len == 0 && stream.pkts_sent == 4,
					"large slab is borrowed in place and counted once");
				ok(stream.write_to_net() == static_cast<int>(large_size), "write the remaining large slab");
				expected.assign(following_size, 'f');
				expected.insert(expected.end(), large_size, 'l');
				received.resize(expected.size());
				ok(recv(combined_fds[1], received.data(), received.size(), MSG_DONTWAIT) ==
					static_cast<ssize_t>(expected.size()) && received == expected,
					"remaining entries are sent in order without losing bytes");
			}
		}
		if (combined_fds[1] >= 0) close(combined_fds[1]);
	}

	// With history enabled, preserve ownership and ordering of the original entries.
	int history_fds[2] = { -1, -1 };
	ok(socketpair(AF_UNIX, SOCK_STREAM, 0, history_fds) == 0, "create packet history socket pair");
	const int previous_history_size = GloVars.global.data_packets_history_size;
	{
		PgSQL_Data_Stream stream;
		stream.init(MYDS_FRONTEND, nullptr, history_fds[0]);
		const unsigned int small_size = 5;
		const unsigned int large_size = QUEUE_OUT_DEFAULT_SIZE + 64;
		void* small = l_alloc(small_size);
		memset(small, 's', small_size);
		void* large = l_alloc(large_size);
		memset(large, 'l', large_size);
		stream.PSarrayOUT->add(small, small_size);
		stream.PSarrayOUT->add(large, large_size);
		GloVars.global.data_packets_history_size = 4;
		ok(stream.array2buffer_full() == static_cast<int>(small_size) &&
			stream.queueOUT.buffer == stream.queueOUT.storage && stream.PSarrayOUT->len == 1,
			"history disables coalescing of ready entries");
		const FixedSizeQueue& history = stream.data_packets_history_OUT;
		ok(history.size() == 1 && history.front().data == small && history.front().len == small_size,
			"history retains the original first entry");
		ok(stream.write_to_net() == static_cast<int>(small_size), "write the first history entry");
		ok(stream.array2buffer_full() == static_cast<int>(large_size) && stream.queueOUT.buffer == large,
			"borrow the original second entry");
		ok(stream.write_to_net() == static_cast<int>(large_size), "write the second history entry");
		ok(history.size() == 2 && history.front().data == small && history.front().len == small_size &&
			history.back().data == large && history.back().len == large_size && stream.pkts_sent == 2,
			"history preserves both original entries in order and counted once");
		std::vector<char> expected(small_size, 's');
		expected.insert(expected.end(), large_size, 'l');
		std::vector<char> received(expected.size());
		ok(recv(history_fds[1], received.data(), received.size(), MSG_DONTWAIT) ==
			static_cast<ssize_t>(expected.size()) && received == expected,
			"history-enabled output preserves the wire bytes");
	}
	GloVars.global.data_packets_history_size = previous_history_size;
	if (history_fds[1] >= 0) close(history_fds[1]);
	test_cleanup_minimal();
	return exit_status();
}
#else
int main() {
	// The output-span model is a PROXYSQL31 feature; v3.0 keeps the staging path.
	plan(1);
	skip(1, "PROXYSQL31 is not enabled");
	return exit_status();
}
#endif // PROXYSQL31
