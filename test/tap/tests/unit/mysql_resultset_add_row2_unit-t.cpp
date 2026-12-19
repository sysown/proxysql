/** Regression for #6430: binary rows use payload lengths, not framed lengths. */
#include "tap.h"
#include "test_globals.h"
#include "test_init.h"
#include "proxysql.h"
#include "MySQL_Protocol.h"
#include "MySQL_PreparedStatement.h"
#include "MySQL_Data_Stream.h"
#include "MySQL_Thread.h"

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

namespace {
constexpr size_t packet_limit = 16777215;
constexpr size_t guard_size = 32;
// Literal sizes independently pin every affected size, both controls, and an
// exact multiple needing two full packets plus an empty terminal packet.
const size_t lengths[] = {0, 1, 1000, RESULTSET_BUFLEN - 64, RESULTSET_BUFLEN - 45, RESULTSET_BUFLEN - 44, 12582911, 12582912, 16777214, 16777215, 16777216,
	16777217, 16777218, 16777219, 33554430};

size_t framed_size(size_t length) {
	return length + 4 * (length / packet_limit + 1);
}

std::vector<unsigned char> pattern(size_t length) {
	std::vector<unsigned char> data(length);
	for (size_t i = 0; i < length; ++i) data[i] = 1 + i % 127;
	return data;
}

// Decode bytes rather than mysql_hdr's bitfields. Compare every payload byte
// and require the short terminal packet, including a zero-length terminator.
bool check_row(const unsigned char* wire, size_t available,
	const std::vector<unsigned char>& data, uint8_t first_sid, size_t* consumed) {
	size_t offset = 0, copied = 0;
	unsigned int packet = 0;
	for (;;) {
		if (available - offset < 4) return false;
		const size_t length = wire[offset] | (size_t(wire[offset + 1]) << 8)
			| (size_t(wire[offset + 2]) << 16);
		const size_t expected = std::min(packet_limit, data.size() - copied);
		if (length != expected || wire[offset + 3] != uint8_t(first_sid + packet)) return false;
		offset += 4;
		if (length > available - offset) return false;
		if (length && memcmp(wire + offset, data.data() + copied, length)) return false;
		offset += length;
		copied += length;
		++packet;
		if (length < packet_limit) break;
	}
	*consumed = offset;
	return copied == data.size();
}

void test_add_row2(size_t length) {
	auto data = pattern(length);
	unsigned char empty_payload = 0;
	MYSQL_ROWS row {};
	row.length = length;
	row.data = reinterpret_cast<MYSQL_ROW>(length ? data.data() : &empty_payload);
	const size_t size = framed_size(length);
	std::vector<unsigned char> guarded(size + 2 * guard_size, 0xAA);
	MySQL_ResultSet rs;
	rs.sid = 254; // Multi-packet rows must wrap 255 -> 0.
	rs.num_rows = 0;
	const unsigned int returned = rs.add_row2(&row, guarded.data() + guard_size);
	size_t consumed = 0;
	ok(check_row(guarded.data() + guard_size, size, data, 254, &consumed)
		&& consumed == size, "add_row2 payload=%zu: complete framing, sequence and payload; no unwritten tail", length);
	ok(std::all_of(guarded.begin(), guarded.begin() + guard_size,
		[](unsigned char c) { return c == 0xAA; })
		&& std::all_of(guarded.end() - guard_size, guarded.end(),
		[](unsigned char c) { return c == 0xAA; }),
		"add_row2 payload=%zu: both allocation canaries intact", length);
	ok(returned == length && rs.num_rows == 1
		&& rs.sid == uint8_t(254 + length / packet_limit + 1),
		"add_row2 payload=%zu: returned payload length, row count and next sequence", length);
}

void test_init_with_stmt(size_t length, bool modern_eof = false, bool flush_metadata = false, bool metadata_flags = false, bool remove_eof = false) {
	// Mix small and large rows to exercise allocation and offset calculations in
	// both the aggregate buffer and the large-result batching paths.
	std::vector<std::vector<unsigned char>> data {pattern(3), pattern(length), pattern(7)};
	unsigned char empty_payload = 0;
	MYSQL_ROWS rows[3] {};
	for (size_t i = 0; i < 3; ++i) {
		rows[i].length = data[i].size();
		rows[i].data = reinterpret_cast<MYSQL_ROW>(data[i].empty() ? &empty_payload : data[i].data());
		rows[i].next = i < 2 ? &rows[i + 1] : nullptr;
	}
	MYSQL* mysql = mysql_init(nullptr);
	MYSQL_STMT* stmt = mysql_stmt_init(mysql);
	MYSQL_RES metadata {};
	MySQL_Thread worker;
	worker.atomic_curtime = 0;
	MySQL_Session session;
	session.thread = &worker;
	session.connections_handler = true; // No hostgroup client-counter registration.
	MySQL_Data_Stream stream;
	MySQL_Data_Stream* stream_ptr = &stream;
	stream.sess = &session;
	stream.myds_type = MYDS_FRONTEND;
	stream.com_field_list = false;
	stream.pkt_sid = 250;
	stream.myprot.init(&stream_ptr, nullptr, &session);
	MySQL_Connection client_connection;
	if (modern_eof) {
		client_connection.options.client_flag = CLIENT_DEPRECATE_EOF;
		stream.myconn = &client_connection;
	}
	if (metadata_flags) mysql->server_capabilities |= CLIENT_DEPRECATE_EOF;
	{
		MySQL_ResultSet rs;
		rs.init(&stream.myprot, &metadata, mysql, stmt);
		if (flush_metadata) rs.buffer_to_PSarrayOut();
		const uint8_t first_sid = rs.sid;
		const auto initial_size = rs.resultset_size;
		if (metadata_flags) mysql->server_status |= SERVER_MORE_RESULTS_EXIST | SERVER_PS_OUT_PARAMS;
		stmt->result.data = rows;
		rs.init_with_stmt(nullptr); // errno=0: no backend connection is required.
		stmt->result.data = nullptr; // Stack rows remain owned by this fixture.
		std::vector<unsigned char> wire;
		for (unsigned int i = 0; i < rs.PSarrayOUT.len; ++i) {
			const PtrSize_t* pkt = rs.PSarrayOUT.index(i);
			const auto* p = static_cast<const unsigned char*>(pkt->ptr);
			wire.insert(wire.end(), p, p + pkt->size);
		}
		size_t offset = initial_size;
		uint8_t sid = first_sid;
		bool valid = offset <= wire.size();
		for (const auto& payload : data) {
			size_t consumed = 0;
			if (!valid || !check_row(wire.data() + offset, wire.size() - offset, payload, sid, &consumed)) {
				valid = false;
				break;
			}
			offset += consumed;
			sid += payload.size() / packet_limit + 1;
		}
		const size_t expected = framed_size(3) + framed_size(length) + framed_size(7);
		const unsigned int eof_size = modern_eof ? 11 : 9;
		ok(valid && offset == initial_size + expected && wire.size() == offset + eof_size,
			"init_with_stmt payload=%zu: advertised allocations contain precisely all three framed rows", length);
		const bool fits = initial_size + expected + eof_size <= RESULTSET_BUFLEN;
		const bool coalesced = !fits || flush_metadata || rs.PSarrayOUT.len == 1;
		const unsigned char* terminator = offset <= wire.size() ? wire.data() + offset : nullptr;
		ok(valid && offset + eof_size == wire.size() && terminator[0] == eof_size - 4
			&& terminator[3] == sid && terminator[4] == 0xFE
			&& rs.sid == uint8_t(sid + 1) && rs.num_rows == 3
			&& rs.resultset_completed && rs.resultset_size == initial_size + expected + eof_size && coalesced,
			"init_with_stmt payload=%zu: terminator follows complete rows and small results use one slab", length);
		if (metadata_flags) {
			const unsigned char* eof = initial_size >= 9 && wire.size() >= initial_size ? wire.data() + initial_size - 9 : nullptr;
			const uint16_t flags = SERVER_MORE_RESULTS_EXIST | SERVER_PS_OUT_PARAMS;
			ok(eof && eof[0] == 5 && eof[4] == 0xFE && ((eof[7] | (eof[8] << 8)) & flags) == flags,
				"prepared column EOF flags are updated in the %s slab", flush_metadata ? "queued" : "current");
		}
		if (remove_eof) {
			rs.remove_last_eof();
			ok(rs.PSarrayOUT.len == 1 && rs.PSarrayOUT.index(0)->size == wire.size() - 9
				&& !rs.resultset_completed && rs.resultset_size == wire.size() - 9 && rs.sid == sid,
				"remove_last_eof removes only the terminator from a combined result slab");
		}
		if (length == 33554430) {
			ok(worker.atomic_curtime.load() != 0,
				"init_with_stmt refreshes the worker heartbeat after 32 MiB of output");
		}
	}
	stream.myconn = nullptr;
	mysql_stmt_close(stmt);
	mysql_close(mysql);
}

std::vector<unsigned char> output_bytes(PtrSizeArray& packets) {
	std::vector<unsigned char> wire;
	for (unsigned int i = 0; i < packets.len; ++i) {
		const PtrSize_t* pkt = packets.index(i);
		const auto* data = static_cast<const unsigned char*>(pkt->ptr);
		wire.insert(wire.end(), data, data + pkt->size);
	}
	return wire;
}

void test_stream_text_result(bool modern_eof, bool multi_slab) {
	// Legacy clients have a metadata EOF and a row buffered when the threshold
	// is crossed. Modern clients can reach it with metadata alone, including
	// the case where at most nine bytes remain in the result-set slab. Also
	// exercise wide results with a full metadata slab already queued.
	constexpr unsigned int field_packet_size = 32; // 6-byte name, "def", empty schema/table/original names
	constexpr unsigned int wide_count_size = 7; // 4-byte header, 3-byte column count
	constexpr unsigned int first_slab_size = wide_count_size +
		(RESULTSET_BUFLEN - wide_count_size) / field_packet_size * field_packet_size;
	const unsigned int metadata_target = (multi_slab ? first_slab_size : 0) + RESULTSET_BUFLEN - (modern_eof ? 4 : 16);
	const bool wide_metadata = modern_eof || multi_slab;
	const unsigned int field_count = wide_metadata ? (metadata_target - wide_count_size) / field_packet_size : 1;
	char catalog[] = "def";
	char empty[] = "";
	std::string name = "column";
	std::string last_name = name + std::string((metadata_target - wide_count_size) % field_packet_size, 'x');
	std::vector<MYSQL_FIELD> fields(field_count);
	for (auto& field : fields) {
		field.catalog = catalog;
		field.catalog_length = 3;
		field.db = field.table = field.org_table = field.org_name = empty;
		field.name = name.data();
		field.name_length = name.size();
		field.charsetnr = 33;
		field.type = MYSQL_TYPE_VAR_STRING;
		field.length = 1500;
	}
	if (wide_metadata) {
		fields.back().name = last_name.data();
		fields.back().name_length = last_name.size();
	}
	MYSQL* mysql = mysql_init(nullptr);
	mysql->field_count = field_count;
	MYSQL_RES metadata {};
	metadata.field_count = field_count;
	metadata.fields = fields.data();
	std::string value(wide_metadata ? 1 : 1500, 'v');
	std::vector<char*> row(field_count, value.data());
	std::vector<unsigned long> row_lengths(field_count, value.size());
	metadata.current_row = row.data();
	metadata.lengths = row_lengths.data();

	MySQL_Thread worker;
	MySQL_Session session;
	session.thread = &worker;
	session.connections_handler = true;
	MySQL_Data_Stream stream;
	MySQL_Data_Stream* stream_ptr = &stream;
	stream.sess = &session;
	stream.myds_type = MYDS_FRONTEND;
	stream.com_field_list = false;
	stream.pkt_sid = 0;
	stream.myprot.init(&stream_ptr, nullptr, &session);
	MySQL_Connection client_connection;
	if (modern_eof) {
		client_connection.options.client_flag = CLIENT_DEPRECATE_EOF;
		stream.myconn = &client_connection;
	}
	// Model the session's threshold decision using the same thread-local
	// configuration variable, then exercise the result-set handoff directly.
	const int previous_threshold = mysql_thread___threshold_resultset_size;
	mysql_thread___threshold_resultset_size = 1024;
	const std::string mode = std::string(modern_eof ? "deprecate EOF" : "legacy EOF") +
		(multi_slab ? ", multiple slabs" : ", one slab");
	{
		MySQL_ResultSet rs;
		PtrSizeArray frontend;
		rs.init(&stream.myprot, &metadata, mysql);
		if (!wide_metadata) rs.add_row(row.data());
		const bool threshold_reached = rs.result && rs.resultset_size > static_cast<unsigned int>(mysql_thread___threshold_resultset_size);
		ok(!rs.transfer_started && !rs.resultset_completed && rs.PSarrayOUT.len == (multi_slab ? 1u : 0u) &&
			threshold_reached && rs.resultset_size == rs.PSarrayOUT.total_size() + rs.buffer_used && rs.buffer_used > 0 &&
			(wide_metadata ? rs.resultset_size == metadata_target + (modern_eof ? 0u : 9u) && rs.num_rows == 0 : rs.num_rows == 1),
			"%s: unfinished result exceeds the configured threshold with a buffered prefix", mode.c_str());
		const unsigned int initial_entries = rs.PSarrayOUT.len + 1;
		std::vector<unsigned char> prefix = output_bytes(rs.PSarrayOUT);
		prefix.insert(prefix.end(), rs.buffer, rs.buffer + rs.buffer_used);
		if (threshold_reached) rs.stream_resultset(&frontend, nullptr);
		ok(rs.transfer_started && !rs.resultset_completed && rs.buffer_used == 0 && rs.PSarrayOUT.len == 0 &&
			frontend.len == initial_entries && output_bytes(frontend) == prefix,
			"%s: first streaming handoff publishes every ready slab before marking transfer", mode.c_str());

		const uint8_t row_sid = rs.sid;
		rs.add_row(row.data());
		const std::vector<unsigned char> pending(rs.buffer, rs.buffer + rs.buffer_used);
		rs.stream_resultset(&frontend, nullptr);
		ok(rs.transfer_started && frontend.len == initial_entries && rs.PSarrayOUT.len == 0 &&
			rs.buffer_used == pending.size(),
			"%s: subsequent partial fetch retains the unfinished slab", mode.c_str());
		rs.add_eof();
		const bool completed = rs.get_resultset(&frontend);
		const unsigned int eof_size = modern_eof ? 11 : 9;
		ok(completed && frontend.len == initial_entries + 1 && frontend.index(initial_entries)->size == pending.size() + eof_size &&
			memcmp(frontend.index(initial_entries)->ptr, pending.data(), pending.size()) == 0 &&
			static_cast<unsigned char*>(frontend.index(initial_entries)->ptr)[pending.size() + 3] == uint8_t(row_sid + 1) &&
			static_cast<unsigned char*>(frontend.index(initial_entries)->ptr)[pending.size() + 4] == 0xFE &&
			frontend.total_size() == rs.resultset_size,
			"%s: completion publishes remaining rows and the terminator exactly once", mode.c_str());
		while (frontend.len) {
			PtrSize_t pkt;
			frontend.remove_index_fast(0, &pkt);
			l_free(pkt.size, pkt.ptr);
		}

		// A field-list response with no matching fields has no prefix to publish.
		stream.com_field_list = true;
		mysql->field_count = 0;
		metadata.field_count = 0;
		metadata.current_field = 0;
		rs.init(&stream.myprot, &metadata, mysql);
		rs.stream_resultset(&frontend, nullptr);
		ok(!rs.transfer_started && frontend.len == 0 && rs.buffer_used == 0,
			"%s: an empty handoff leaves transfer unstarted", mode.c_str());
	}
	mysql_thread___threshold_resultset_size = previous_threshold;
	stream.myconn = nullptr;
	mysql_close(mysql);
}
} // namespace

int main() {
	plan(5 * (sizeof(lengths) / sizeof(lengths[0])) + 1 + 8 + 3 + 20);
	test_init_minimal();
	for (size_t length : lengths) {
		test_add_row2(length);
		test_init_with_stmt(length);
	}
	test_init_with_stmt(1000, true); // CLIENT_DEPRECATE_EOF, final OK
	test_init_with_stmt(1000, false, false, true); // EOF flags in the accumulation buffer
	test_init_with_stmt(1000, false, true, true); // EOF flags after flushing the metadata
	test_init_with_stmt(1000, false, false, false, true); // remove a combined EOF
	test_stream_text_result(false, false);
	test_stream_text_result(true, false);
	test_stream_text_result(false, true);
	test_stream_text_result(true, true);
	test_cleanup_minimal();
	return exit_status();
}
