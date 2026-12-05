#ifdef PROXYSQLFFTO

#include "tap.h"
#include "test_globals.h"
#include "test_init.h"
#include "proxysql.h"
#include "cpp.h"
#include "MySQL_Data_Stream.h"
#include "MySQL_Query_Processor.h"
#include "MySQLFFTO.hpp"
#include "PgSQLFFTO.hpp"

#include <algorithm>
#include <cstring>
#include <vector>
#include <string_view>

extern __thread int mysql_thread___ffto_max_buffer_size;
extern __thread int pgsql_thread___ffto_max_buffer_size;
#ifdef PROXYSQL31
extern MySQL_Query_Processor* GloMyQPro;
#endif

static void test_mysql_ffto_constructor_destructor() {
	MySQLFFTO* ffto = new MySQLFFTO(nullptr);
	ok(ffto != nullptr, "MySQLFFTO: constructor with null session succeeds");
	ok(ffto->get_buffered_size() == 0, "MySQLFFTO: initial buffered size is 0");
	delete ffto;
	ok(1, "MySQLFFTO: destructor with null session succeeds");
}

static void test_mysql_ffto_null_data() {
	MySQLFFTO ffto(nullptr);
	ffto.on_client_data(nullptr, 0);
	ok(1, "MySQLFFTO: on_client_data with null data doesn't crash");
	ffto.on_server_data(nullptr, 0);
	ok(1, "MySQLFFTO: on_server_data with null data doesn't crash");
	ffto.on_client_data("data", 0);
	ok(1, "MySQLFFTO: on_client_data with zero length doesn't crash");
	ffto.on_server_data("data", 0);
	ok(1, "MySQLFFTO: on_server_data with zero length doesn't crash");
}

static void test_mysql_ffto_on_close_idle() {
	MySQLFFTO ffto(nullptr);
	ffto.on_close();
	ok(1, "MySQLFFTO: on_close in IDLE state doesn't crash");
	ok(ffto.get_buffered_size() == 0, "MySQLFFTO: buffered size 0 after close");
}

static void test_mysql_ffto_incomplete_packet() {
	mysql_thread___ffto_max_buffer_size = 16 * 1024 * 1024;
	MySQLFFTO ffto(nullptr);
	unsigned char incomplete_hdr[] = {0x05, 0x00};
	ffto.on_client_data((const char*)incomplete_hdr, 2);
	ok(ffto.get_buffered_size() == 2, "MySQLFFTO: incomplete header is buffered");
}

static void test_mysql_ffto_com_query_packet() {
	mysql_thread___ffto_max_buffer_size = 16 * 1024 * 1024;
	MySQLFFTO ffto(nullptr);
	unsigned char pkt[] = {
		0x09, 0x00, 0x00, 0x00,
		0x03, 'S', 'E', 'L', 'E', 'C', 'T', ' ', '1'
	};
	ffto.on_client_data((const char*)pkt, sizeof(pkt));
	ok(1, "MySQLFFTO: COM_QUERY packet processed without crash");
	ffto.on_close();
	ok(1, "MySQLFFTO: on_close after COM_QUERY doesn't crash");
}

#ifdef PROXYSQL31
static void test_mysql_ffto_com_query_continuation() {
	if (test_init_query_processor() != 0) BAIL_OUT("failed to initialize query processor");
	MySQL_Thread thread;
	thread.curtime = monotonic_time();
	mysql_thread___ffto_max_buffer_size = 32 * 1024 * 1024;
	mysql_thread___query_digests_max_digest_length = 2048;
	mysql_thread___query_digests_max_query_length = 65000;
	MySQL_Session session;
	session.thread = &thread;
	session.connections_handler = true;
	session.client_myds = new MySQL_Data_Stream();
	session.client_myds->init(MYDS_FRONTEND, &session, -1);
	session.client_myds->attach_connection(new MySQL_Connection());
	session.client_myds->myconn->options.client_flag = CLIENT_QUERY_ATTRIBUTES;
	session.client_myds->myconn->userinfo->set((char*)"ffto", (char*)"", (char*)"test", nullptr);
	MySQLFFTO ffto(&session);
	constexpr size_t full_payload = 0xffffff;
	std::vector<char> first_frame(4 + full_payload, 'v');
	const unsigned char query_header[] = {
		0xff, 0xff, 0xff, 0x00, 0x03, // Full packet and COM_QUERY.
		0x01, 0x01, 0x00, 0x01,       // One parameter, one set, non-NULL, new bind.
		0xfd, 0x00, 0x01, 'x',        // MYSQL_TYPE_VAR_STRING named x.
		0xfd, 0xff, 0xff, 0xff        // Value length is 0xffffff bytes.
	};
	memcpy(first_frame.data(), query_header, sizeof(query_header));
	ffto.on_client_data(first_frame.data(), first_frame.size());
	ok(ffto.get_buffered_size() == full_payload,
		"MySQLFFTO: a negotiated COM_QUERY waits for its continuation");

	// The final packet finishes the attribute value and carries all of the SQL.
	constexpr std::string_view sql = "DO CURRENT_USER()";
	constexpr size_t remaining_value = sizeof(query_header) - 4;
	std::vector<char> last_frame(4 + remaining_value + sql.size(), 'v');
	const char continuation_header[] = {static_cast<char>(last_frame.size() - 4), 0x00, 0x00, 0x01};
	memcpy(last_frame.data(), continuation_header, sizeof(continuation_header));
	memcpy(last_frame.data() + 4 + remaining_value, sql.data(), sql.size());
	ffto.on_client_data(last_frame.data(), last_frame.size());
	ok(ffto.get_buffered_size() == 0, "MySQLFFTO: a short frame completes the buffered command");
	const char response[] = {0x07, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00};
	ffto.on_server_data(response, sizeof(response));
	const auto digests = GloMyQPro->get_query_digests_topk({}, query_digest_sort_by_t::count_star, 1, 0, 1);
	ok(digests.matched_count == 1 && !digests.rows.empty() && digests.rows[0].digest_text == sql,
		"MySQLFFTO: the recorded digest contains the SQL after the split attribute value (got %s)",
		digests.rows.empty() ? "no digest" : digests.rows[0].digest_text.c_str());

	std::fill(first_frame.begin(), first_frame.end(), ' ');
	const unsigned char zero_attr_header[] = {0xff, 0xff, 0xff, 0x00, 0x03, 0x00, 0x01};
	memcpy(first_frame.data(), zero_attr_header, sizeof(zero_attr_header));
	ffto.on_client_data(first_frame.data(), first_frame.size());
	const char empty_frame[] = {0x00, 0x00, 0x00, 0x01};
	ffto.on_client_data(empty_frame, sizeof(empty_frame));
	ok(ffto.get_buffered_size() == 0, "MySQLFFTO: an empty frame completes an exact-size command");

	mysql_thread___ffto_max_buffer_size = 17 * 1024 * 1024;
	ffto.on_client_data(first_frame.data(), first_frame.size());
	first_frame[3] = 0x01;
	ffto.on_client_data(first_frame.data(), first_frame.size());
	ok(session.ffto_bypassed, "MySQLFFTO: a continuation exceeding the buffer cap bypasses observation");
}
#endif

static void test_pgsql_ffto_constructor_destructor() {
	PgSQLFFTO* ffto = new PgSQLFFTO(nullptr);
	ok(ffto != nullptr, "PgSQLFFTO: constructor with null session succeeds");
	ok(ffto->get_buffered_size() == 0, "PgSQLFFTO: initial buffered size is 0");
	delete ffto;
	ok(1, "PgSQLFFTO: destructor with null session succeeds");
}

static void test_pgsql_ffto_null_data() {
	PgSQLFFTO ffto(nullptr);
	ffto.on_client_data(nullptr, 0);
	ok(1, "PgSQLFFTO: on_client_data with null data doesn't crash");
	ffto.on_server_data(nullptr, 0);
	ok(1, "PgSQLFFTO: on_server_data with null data doesn't crash");
	ffto.on_client_data("data", 0);
	ok(1, "PgSQLFFTO: on_client_data with zero length doesn't crash");
	ffto.on_server_data("data", 0);
	ok(1, "PgSQLFFTO: on_server_data with zero length doesn't crash");
}

static void test_pgsql_ffto_on_close_idle() {
	PgSQLFFTO ffto(nullptr);
	ffto.on_close();
	ok(1, "PgSQLFFTO: on_close in IDLE state doesn't crash");
	ok(ffto.get_buffered_size() == 0, "PgSQLFFTO: buffered size 0 after close");
}

static void test_pgsql_ffto_simple_query_message() {
	pgsql_thread___ffto_max_buffer_size = 16 * 1024 * 1024;
	PgSQLFFTO ffto(nullptr);
	const char* query = "SELECT 1";
	const size_t qlen = std::string_view(query).size() + 1;
	uint32_t msg_len = htonl((uint32_t)(qlen + 4));
	std::vector<char> msg(1 + 4 + qlen);
	msg[0] = 'Q';
	memcpy(&msg[1], &msg_len, 4);
	memcpy(&msg[5], query, qlen);
	ffto.on_client_data(msg.data(), msg.size());
	ok(1, "PgSQLFFTO: Simple Query message processed without crash");
	ffto.on_close();
	ok(1, "PgSQLFFTO: on_close after Simple Query doesn't crash");
}

static void test_pgsql_ffto_incomplete_message() {
	pgsql_thread___ffto_max_buffer_size = 16 * 1024 * 1024;
	PgSQLFFTO ffto(nullptr);
	char incomplete[] = {'Q', 0x00};
	ffto.on_client_data(incomplete, 2);
	ok(ffto.get_buffered_size() == 2, "PgSQLFFTO: incomplete message is buffered");
}

static void test_pgsql_ffto_parse_message() {
	pgsql_thread___ffto_max_buffer_size = 16 * 1024 * 1024;
	PgSQLFFTO ffto(nullptr);
	/* PostgreSQL Parse ('P'):
	 *   Byte1 'P'
	 *   Int32 length  = 4 + name\0 + query\0 + Int16(num_params)
	 *   String stmt_name (NUL-terminated; empty name is a single NUL)
	 *   String query     (NUL-terminated)
	 *   Int16  num_params
	 */
	const char* query = "SELECT 1";
	const size_t name_len = 1; /* empty name + NUL */
	const size_t query_len = std::string_view(query).size() + 1;
	const size_t payload_len = name_len + query_len + 2;
	const uint32_t wire_len = (uint32_t)(4 + payload_len);
	uint32_t msg_len_be = htonl(wire_len);
	std::vector<char> msg(1 + wire_len, 0);
	msg[0] = 'P';
	memcpy(&msg[1], &msg_len_be, 4);
	msg[5] = '\0'; /* empty statement name */
	memcpy(&msg[5 + name_len], query, query_len);
	/* num_params already 0 from zero-init */
	ffto.on_client_data(msg.data(), msg.size());
	ok(1, "PgSQLFFTO: Parse message processed without crash");
	ffto.on_close();
	ok(1, "PgSQLFFTO: on_close after Parse doesn't crash");
}

int main() {
#ifdef PROXYSQL31
	plan(32);
#else
	plan(27);
#endif
	int rc = test_init_minimal();
	ok(rc == 0, "test_init_minimal() succeeds");

	test_mysql_ffto_constructor_destructor();
	test_mysql_ffto_null_data();
	test_mysql_ffto_on_close_idle();
	test_mysql_ffto_incomplete_packet();
	test_mysql_ffto_com_query_packet();
#ifdef PROXYSQL31
	test_mysql_ffto_com_query_continuation();
	test_cleanup_query_processor();
#endif

	test_pgsql_ffto_constructor_destructor();
	test_pgsql_ffto_null_data();
	test_pgsql_ffto_on_close_idle();
	test_pgsql_ffto_simple_query_message();
	test_pgsql_ffto_incomplete_message();
	test_pgsql_ffto_parse_message();

	test_cleanup_minimal();
	return exit_status();
}

#else

#include "tap.h"
#include "test_globals.h"
#include "test_init.h"

int main() {
	plan(1);
	ok(1, "FFTO state machine tests skipped (PROXYSQLFFTO not enabled)");
	return exit_status();
}

#endif
