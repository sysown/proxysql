/**
 * @file mysql_query_attributes_unit-t.cpp
 * @brief Unit tests for the query attributes wire helpers (issue #6762, v3.1+):
 *   - mysql_query_attributes_parse(): the parameter block of a COM_QUERY sent with
 *     CLIENT_QUERY_ATTRIBUTES;
 *   - mysql_stmt_execute_to_legacy_layout(): COM_STMT_EXECUTE sent with the capability.
 *
 * Both run on untrusted client bytes, so the tests insist on truncation: every valid
 * input is also fed cut at each possible length, and must be rejected without reading
 * past the buffer (the buffer is copied to an exact-size heap block, so ASAN/valgrind
 * catch an over-read).
 */

#include "tap.h"
#include "test_globals.h"
#include "test_init.h"
#include "proxysql.h"
#define private public
#include "cpp.h"
#undef private
#include "MySQL_Data_Stream.h"
#include "MySQLProtocolUtils.h"
#include "MySQL_Query_Attributes.h"

#include <cstring>
#include <string>
#include <string_view>
#include <vector>

using std::string;
using std::vector;

namespace {

void put_lenenc(string& s, uint64_t v) {
	if (v < 251) {
		s.push_back(static_cast<char>(v));
	} else if (v < 65536) {
		s.push_back('\xfc');
		s.push_back(static_cast<char>(v & 0xff));
		s.push_back(static_cast<char>((v >> 8) & 0xff));
	} else if (v < 16777216) {
		s.push_back('\xfd');
		for (int i = 0; i < 3; i++) s.push_back(static_cast<char>((v >> (8 * i)) & 0xff));
	} else {
		s.push_back('\xfe');
		for (int i = 0; i < 8; i++) s.push_back(static_cast<char>((v >> (8 * i)) & 0xff));
	}
}

struct Attr {
	uint8_t type;
	string name;
	bool is_null;
	string value; // already encoded for the binary protocol
};

string lenenc_str(const string& v) {
	string s;
	put_lenenc(s, v.size());
	return s + v;
}

/** Parameter block of a COM_QUERY: counts, NULL bitmap, bind flag, types and names, values. */
string com_query_block(const vector<Attr>& attrs, uint64_t sets = 1, char bind_flag = 1) {
	string s;
	put_lenenc(s, attrs.size());
	put_lenenc(s, sets);
	if (attrs.empty()) return s;
	string bitmap((attrs.size() + 7) / 8, '\0');
	for (size_t i = 0; i < attrs.size(); i++) {
		if (attrs[i].is_null) bitmap[i / 8] |= static_cast<char>(1 << (i % 8));
	}
	s += bitmap;
	s.push_back(bind_flag);
	for (const Attr& a : attrs) {
		s.push_back(static_cast<char>(a.type));
		s.push_back('\0');
		s += lenenc_str(a.name);
	}
	for (const Attr& a : attrs) {
		if (!a.is_null) s += a.value;
	}
	return s;
}

/** Runs the parser on an exact-size heap copy, so reading past the end is detectable. */
bool parse(const string& payload, uint64_t* count, size_t* block_len) {
	unsigned char* buf = static_cast<unsigned char*>(malloc(payload.size() ? payload.size() : 1));
	memcpy(buf, payload.data(), payload.size());
	const bool rc = mysql_query_attributes_parse(buf, payload.size(), count, block_len);
	free(buf);
	return rc;
}

/** Every strict prefix of a valid block must be rejected (the SQL is empty here). */
bool all_truncations_rejected(const string& block) {
	for (size_t n = 0; n < block.size(); n++) {
		uint64_t c = 0;
		size_t l = 0;
		if (parse(block.substr(0, n), &c, &l)) {
			diag("truncation to %zu of %zu bytes was accepted", n, block.size());
			return false;
		}
	}
	return true;
}

const vector<Attr> SAMPLE = {
	{ 254, "str", false, lenenc_str("hello") },                       // MYSQL_TYPE_STRING
	{ 8, "big", false, string("\x01\x02\x03\x04\x05\x06\x07\x08", 8) }, // MYSQL_TYPE_LONGLONG
	{ 253, "nul", true, "" },                                         // NULL: no value bytes
	{ 1, "tiny", false, string("\x7f", 1) },                          // MYSQL_TYPE_TINY
	{ 5, "dbl", false, string(8, '\x11') },                           // MYSQL_TYPE_DOUBLE
	{ 252, "", false, lenenc_str(string("\x00\xff\x00", 3)) },        // MYSQL_TYPE_BLOB, empty name, binary value
	{ 12, "dt", false, string("\x07\xe8\x07\x01\x02\x03\x04\x05", 8) }, // MYSQL_TYPE_DATETIME, 7 bytes
	{ 253, "empty", false, lenenc_str("") },                          // empty string
	{ 6, "typed_null", false, "" },                                   // MYSQL_TYPE_NULL
};

void test_com_query() {
	uint64_t count = 99;
	size_t len = 99;

	// No attributes: the block is the two counts.
	string block = com_query_block({});
	ok(parse(block + "SELECT 1", &count, &len) && count == 0 && len == 2,
		"zero attributes: count=0, SQL at offset 2 (count=%llu len=%zu)", (unsigned long long)count, len);

	ok(parse(block, &count, &len) && count == 0 && len == 2, "zero attributes and an empty query are accepted");

	block = com_query_block(SAMPLE);
	const string sql = "SELECT mysql_query_attribute_string('str')";
	ok(parse(block + sql, &count, &len) && count == SAMPLE.size() && len == block.size(),
		"mixed types, NULL, empty and binary values: count=%llu, SQL at offset %zu (expected %zu)",
		(unsigned long long)count, len, block.size());

	ok(all_truncations_rejected(block), "every truncation of a valid block is rejected");

	// A string value of 300 bytes uses a 3-byte length; a name of 300 bytes too.
	const vector<Attr> wide = { { 253, string(300, 'n'), false, lenenc_str(string(300, 'v')) } };
	block = com_query_block(wide);
	ok(parse(block + "X", &count, &len) && count == 1 && len == block.size(), "multi-byte lengths for names and values");
	ok(all_truncations_rejected(block), "every truncation of a block with multi-byte lengths is rejected");

	// 9 attributes: the NULL bitmap is 2 bytes, bit 8 is in the second one.
	vector<Attr> nine(9, Attr { 3, "i", false, string(4, '\x01') });
	nine[8].is_null = true;
	block = com_query_block(nine);
	ok(parse(block, &count, &len) && count == 9 && len == block.size(), "NULL bit in the second bitmap byte");

	// Malformed input.
	ok(!parse("", &count, &len), "empty payload is rejected");
	ok(!parse(com_query_block({}, 0), &count, &len), "parameter_set_count 0 is rejected");
	ok(!parse(com_query_block({}, 2), &count, &len), "parameter_set_count 2 is rejected");
	ok(!parse(com_query_block(SAMPLE, 1, 0) + sql, &count, &len), "new_params_bind_flag 0 is rejected");
	ok(!parse(string("\xfb\x01", 2), &count, &len), "0xfb is not a valid count");
	ok(!parse(string("\xff\x01", 2), &count, &len), "0xff is not a valid count");

	// A count far larger than the bytes present must be refused before it is used.
	string huge;
	put_lenenc(huge, 0xFFFFFFFFFFFFFFFFULL);
	put_lenenc(huge, 1);
	huge += string(64, '\0');
	ok(!parse(huge, &count, &len), "a count of 2^64-1 is rejected");
	string big;
	put_lenenc(big, 1000000);
	put_lenenc(big, 1);
	big += string(64, '\x01');
	ok(!parse(big, &count, &len), "a count larger than the payload can hold is rejected");

	// A value length that runs past the end.
	string over = com_query_block({ { 253, "a", false, "" } });
	put_lenenc(over, 1000);
	over += "short";
	ok(!parse(over, &count, &len), "a string value longer than the payload is rejected");
	string over8 = com_query_block({ { 253, "a", false, "" } });
	put_lenenc(over8, 0xFFFFFFFFFFFFFFF0ULL);
	ok(!parse(over8 + "x", &count, &len), "a 64-bit value length is rejected without overflow");

	// Types whose value length is not defined for parameters.
	for (int type : { 17, 18, 19, 20, 100, 243, 244 }) {
		const string b = com_query_block({ { static_cast<uint8_t>(type), "a", false, string(8, '\0') } });
		ok(!parse(b, &count, &len), "parameter type %d is rejected", type);
	}

	// Outputs are left alone on failure.
	count = 7;
	len = 7;
	parse(string("\x01", 1), &count, &len);
	ok(count == 7 && len == 7, "outputs are not set when parsing fails");
}

/** COM_STMT_EXECUTE with the capability. 'flags' and the 4-byte id/iteration are fixed. */
string stmt_execute(unsigned char flags, bool with_count, uint64_t count, const string& bitmap, int bind_flag,
		const vector<Attr>& types, const string& values) {
	string s("\x00\x00\x00\x00", 4);          // header, filled by the caller's size
	s.push_back('\x17');                      // COM_STMT_EXECUTE
	s += string("\x2a\x00\x00\x00", 4);       // statement id
	s.push_back(static_cast<char>(flags));
	s += string("\x01\x00\x00\x00", 4);       // iteration count
	if (with_count) put_lenenc(s, count);
	s += bitmap;
	if (bind_flag >= 0) s.push_back(static_cast<char>(bind_flag));
	for (const Attr& a : types) {
		s.push_back(static_cast<char>(a.type));
		s.push_back('\0');
		s += lenenc_str(a.name);
	}
	s += values;
	return s;
}

/** The same packet as sent without the capability. */
string stmt_execute_legacy(unsigned char flags, const string& bitmap, int bind_flag, const vector<Attr>& types,
		const string& values) {
	string s("\x00\x00\x00\x00", 4);
	s.push_back('\x17');
	s += string("\x2a\x00\x00\x00", 4);
	s.push_back(static_cast<char>(flags));
	s += string("\x01\x00\x00\x00", 4);
	s += bitmap;
	if (bind_flag >= 0) s.push_back(static_cast<char>(bind_flag));
	for (const Attr& a : types) {
		s.push_back(static_cast<char>(a.type));
		s.push_back('\0');
	}
	s += values;
	return s;
}

mysql_stmt_execute_attrs_rc to_legacy(string& pkt, uint64_t num_params) {
	unsigned char* buf = static_cast<unsigned char*>(malloc(pkt.size() ? pkt.size() : 1));
	memcpy(buf, pkt.data(), pkt.size());
	size_t size = pkt.size();
	const mysql_stmt_execute_attrs_rc rc = mysql_stmt_execute_to_legacy_layout(buf, &size, num_params);
	pkt.assign(reinterpret_cast<char*>(buf), size);
	free(buf);
	return rc;
}

void test_stmt_execute() {
	const vector<Attr> two = { { 253, "", false, "" }, { 8, "", false, "" } };
	const string values = lenenc_str("abc") + string(8, '\x09');
	const mysql_stmt_execute_attrs_rc OK = mysql_stmt_execute_attrs_rc::OK;
	const mysql_stmt_execute_attrs_rc MALFORMED = mysql_stmt_execute_attrs_rc::MALFORMED;
	const mysql_stmt_execute_attrs_rc HAS_ATTRIBUTES = mysql_stmt_execute_attrs_rc::HAS_ATTRIBUTES;

	// Two parameters, types sent.
	string pkt = stmt_execute(0x08, true, 2, string(1, '\0'), 1, two, values);
	ok(to_legacy(pkt, 2) == OK && pkt == stmt_execute_legacy(0, string(1, '\0'), 1, two, values),
		"2 parameters with types: count and names removed, flag cleared, the rest kept");

	// Types not sent again (new_params_bind_flag = 0): only the count goes.
	pkt = stmt_execute(0, true, 2, string(1, '\x02'), 0, {}, lenenc_str("abc"));
	ok(to_legacy(pkt, 2) == OK && pkt == stmt_execute_legacy(0, string(1, '\x02'), 0, {}, lenenc_str("abc")),
		"2 parameters without types: only the count is removed");

	// A named parameter is a query attribute for the server even when it fills a placeholder:
	// the name cannot be forwarded, so the execution is refused, not run without it.
	const vector<Attr> named = { { 253, "first", false, "" }, { 8, string(300, 'x'), false, "" } };
	string before = stmt_execute(0x08, true, 2, string(1, '\0'), 1, named, values);
	pkt = before;
	ok(to_legacy(pkt, 2) == HAS_ATTRIBUTES && pkt == before,
		"as many parameters as the statement has, all named: attributes, packet unchanged");
	before = stmt_execute(0x08, true, 2, string(1, '\0'), 1, { two[0], { 8, "n", false, "" } }, values);
	pkt = before;
	ok(to_legacy(pkt, 2) == HAS_ATTRIBUTES && pkt == before,
		"one named parameter among unnamed ones: attributes, packet unchanged");

	// new_params_bind_flag is 0 or 1.
	before = stmt_execute(0x08, true, 2, string(1, '\0'), 2, two, values);
	pkt = before;
	ok(to_legacy(pkt, 2) == MALFORMED && pkt == before, "new_params_bind_flag 2: malformed, packet unchanged");

	// A cursor flag survives; only PARAMETER_COUNT_AVAILABLE is cleared.
	pkt = stmt_execute(0x09, true, 2, string(1, '\0'), 1, two, values);
	ok(to_legacy(pkt, 2) == OK && static_cast<unsigned char>(pkt[9]) == 0x01, "other flags are kept (0x09 -> 0x01)");

	// Statement without parameters.
	pkt = stmt_execute(0, false, 0, "", -1, {}, "");
	ok(to_legacy(pkt, 0) == OK && pkt.size() == MYSQL_STMT_EXECUTE_FIXED_SIZE, "no parameters, no count: unchanged");
	pkt = stmt_execute(0x08, true, 0, "", -1, {}, "");
	ok(to_legacy(pkt, 0) == OK && pkt == stmt_execute_legacy(0, "", -1, {}, ""),
		"no parameters, count 0 announced by the flag: count removed");

	// Query attributes: more parameters than the statement has.
	before = stmt_execute(0x08, true, 3, string(1, '\0'), 1,
		{ two[0], two[1], { 253, "attr", false, "" } }, values + lenenc_str("v"));
	pkt = before;
	ok(to_legacy(pkt, 2) == HAS_ATTRIBUTES && pkt == before, "3 parameters for a 2-parameter statement: attributes, packet unchanged");
	before = stmt_execute(0x08, true, 1, string(1, '\0'), 1, { { 253, "attr", false, "" } }, lenenc_str("v"));
	pkt = before;
	ok(to_legacy(pkt, 0) == HAS_ATTRIBUTES && pkt == before, "attributes on a statement without parameters (flag set)");
	// libmysqlclient omits the flag when the server version is older than 8.0.26.
	before = stmt_execute(0, true, 1, string(1, '\0'), 1, { { 253, "attr", false, "" } }, lenenc_str("v"));
	pkt = before;
	ok(to_legacy(pkt, 0) == HAS_ATTRIBUTES && pkt == before, "attributes on a statement without parameters (flag not set)");

	// Malformed.
	before = stmt_execute(0, true, 1, string(1, '\0'), 1, { two[0] }, lenenc_str("abc"));
	pkt = before;
	ok(to_legacy(pkt, 2) == MALFORMED && pkt == before, "fewer parameters than the statement has: malformed, packet unchanged");
	pkt = string("\x00\x00\x00\x00\x17\x2a\x00\x00\x00\x00\x01\x00\x00", 13);
	ok(to_legacy(pkt, 0) == MALFORMED, "shorter than the fixed part: malformed");
	pkt = stmt_execute(0, false, 0, "", -1, {}, "");
	ok(to_legacy(pkt, 2) == MALFORMED, "parameters expected but no count: malformed");

	// Every truncation inside the count, bitmap, bind flag, types and names is rejected and
	// leaves the packet alone. Values are opaque here: they are validated when decoded.
	const string full = stmt_execute(0x08, true, 2, string(1, '\0'), 1, named, "");
	bool all_rejected = true;
	for (size_t n = MYSQL_STMT_EXECUTE_FIXED_SIZE; n < full.size(); n++) {
		string cut = full.substr(0, n);
		const string copy = cut;
		if (to_legacy(cut, 2) != MALFORMED || cut != copy) {
			diag("truncation to %zu of %zu bytes was not rejected cleanly", n, full.size());
			all_rejected = false;
		}
	}
	ok(all_rejected, "every truncation of the parameter header is malformed and leaves the packet unchanged");

	// 300 parameters: a 3-byte count and a 38-byte bitmap.
	vector<Attr> many(300, Attr { 3, "", false, "" });
	const string many_values(300 * 4, '\x05');
	pkt = stmt_execute(0x08, true, 300, string(38, '\0'), 1, many, many_values);
	ok(to_legacy(pkt, 300) == OK && pkt == stmt_execute_legacy(0, string(38, '\0'), 1, many, many_values),
		"300 parameters: multi-byte count");
}

void test_local_rejection_sequence() {
	MySQL_Thread thread;
	thread.curtime = monotonic_time();
	MySQL_Session session;
	session.thread = &thread;
	session.connections_handler = true;
	session.set_status(WAITING_CLIENT_DATA);
	session.client_myds = new MySQL_Data_Stream();
	MySQL_Data_Stream& stream = *session.client_myds;
	stream.init(MYDS_FRONTEND, &session, -1);
	stream.DSS = STATE_SLEEP;
	stream.attach_connection(new MySQL_Connection());
	stream.myconn->options.client_flag = CLIENT_QUERY_ATTRIBUTES;
	stream.myprot.init(&session.client_myds, stream.myconn->userinfo, &session);

	auto enqueue = [&](std::string_view payload, uint8_t sequence) {
		mysql_hdr header {};
		header.pkt_length = payload.size();
		header.pkt_id = sequence;
		const auto size = sizeof(header) + payload.size();
		auto* packet = static_cast<unsigned char*>(l_alloc(size));
		memcpy(packet, &header, sizeof(header));
		memcpy(packet + sizeof(header), payload.data(), payload.size());
		stream.PSarrayIN->add(packet, size);
		stream.pkt_sid = sequence;
	};
	constexpr size_t full_payload = 0xffffff;
	const string query = string(1, _MYSQL_COM_QUERY) +
		com_query_block({{MYSQL_TYPE_VAR_STRING, "example", false, lenenc_str(string(full_payload, 'v'))}}) +
		"SET autocommit=0";
	const std::string_view payload(query);
	enqueue(payload.substr(0, full_payload), 0);
	enqueue(payload.substr(full_payload), 1);
	// The PING already arrived while the two query frames were queued for processing.
	enqueue(string(1, _MYSQL_COM_PING), 0);
	bool wrong_pass = false;
	PtrSize_t pkt {};
	const int rc = session.get_pkts_from_client(wrong_pass, pkt);

	const PtrSize_t* error = stream.PSarrayOUT->len > 0 ? stream.PSarrayOUT->index(0) : nullptr;
	const auto* error_header = error && error->size >= sizeof(mysql_hdr)
		? static_cast<const mysql_hdr*>(error->ptr) : nullptr;
	uint16_t error_code = 0;
	const char* error_text = nullptr;
	size_t error_text_length = 0;
	const bool parsed = error && error->size > sizeof(mysql_hdr) &&
		mysql_parse_err_packet(static_cast<const unsigned char*>(error->ptr) + sizeof(mysql_hdr),
			error->size - sizeof(mysql_hdr), &error_code, &error_text, &error_text_length);
	ok(parsed && error_code == ER_PROXYSQL_QUERY_ATTRIBUTES_LOCAL && error_header->pkt_id == 2,
		"Attributed local SET returns 9026 with the sequence after its final frame (got %d, sequence %d)",
		error_code, error_header ? static_cast<int>(error_header->pkt_id) : -1);
	const PtrSize_t* ping = stream.PSarrayOUT->len > 1 ? stream.PSarrayOUT->index(1) : nullptr;
	ok(rc == 0 && ping && ping->size > sizeof(mysql_hdr) &&
		static_cast<const mysql_hdr*>(ping->ptr)->pkt_id == 1 &&
		static_cast<const unsigned char*>(ping->ptr)[sizeof(mysql_hdr)] == 0x00 && session.autocommit,
		"Queued PING succeeds and the rejected SET leaves autocommit enabled");
}

} // namespace

int main() {
	plan(18 + 7 + 16 + 2);
	if (test_init_minimal() || test_init_query_processor() || test_init_hostgroups()) {
		BAIL_OUT("failed to initialize test globals");
	}

	test_com_query();     // 18 + 7 (one per rejected type)
	test_stmt_execute();  // 16
	test_local_rejection_sequence(); // 2

	test_cleanup_hostgroups();
	test_cleanup_query_processor();
	test_cleanup_minimal();
	return exit_status();
}
