/**
 * @file reg_test_6942_show_warnings_lost_backend-t.cpp
 * @brief A backend connection lost while ProxySQL runs its own 'SHOW WARNINGS' is destroyed.
 * @details With 'mysql-log_mysql_warnings_enabled', ProxySQL runs 'SHOW WARNINGS' on the backend
 *  connection after a statement that reported warnings. When that statement failed with a client
 *  library error (the backend closed the connection), the session treated it as a success and
 *  kept the connection, whose socket the library had already closed. poll() then reported
 *  POLLNVAL for its descriptor and ProxySQL stopped on the assertion of check_for_invalid_fd().
 *
 *  A scripted backend that closes the connection on 'SHOW WARNINGS' shows both cases:
 *   - no transaction: the connection is destroyed and the session goes on with a new one;
 *   - prepared statement: the same, and the statement is prepared again on the new connection;
 *   - transaction, or other state held on the connection (a temporary table, an id generated
 *     for LAST_INSERT_ID()): the connection is destroyed and the session, which cannot go on
 *     without that state, is closed.
 */

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <map>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "mysql.h"
#include "errmsg.h"

#include "tap.h"
#include "command_line.h"
#include "utils.h"

using std::string;
using std::vector;

CommandLine cl;

/** A MySQL backend that answers OK to everything and closes the connection on 'SHOW WARNINGS'. */
class closing_backend_t {
public:
	~closing_backend_t() { stop(); }

	bool start() {
		lfd = socket(AF_INET, SOCK_STREAM, 0);
		sockaddr_in sa {};
		sa.sin_family = AF_INET;
		sa.sin_addr.s_addr = htonl(INADDR_ANY);
		sa.sin_port = 0;
		socklen_t len = sizeof(sa);
		if (lfd < 0 || bind(lfd, (sockaddr*)&sa, sizeof(sa)) != 0 || listen(lfd, 128) != 0 ||
			getsockname(lfd, (sockaddr*)&sa, &len) != 0) {
			return false;
		}
		port = ntohs(sa.sin_port);
		acceptor = std::thread([this]() { accept_loop(); });
		return true;
	}

	void stop() {
		if (lfd < 0) return;
		stopping = true;
		shutdown(lfd, SHUT_RDWR);
		{
			std::lock_guard<std::mutex> lock(mtx);
			for (int fd : open_fds) shutdown(fd, SHUT_RDWR);
		}
		if (acceptor.joinable()) acceptor.join();
		for (auto& t : workers) t.join();
		close(lfd);
		lfd = -1;
	}

	int port = 0;
	/** 'SHOW WARNINGS' statements received, each answered by closing the connection. */
	std::atomic<int> show_warnings { 0 };

private:
	static bool read_all(int fd, char* buf, size_t n) {
		for (size_t done = 0; done < n; ) {
			const ssize_t r = recv(fd, buf + done, n - done, 0);
			if (r <= 0) return false;
			done += r;
		}
		return true;
	}

	static bool read_packet(int fd, string& payload) {
		unsigned char hdr[4];
		if (!read_all(fd, (char*)hdr, 4)) return false;
		payload.resize(hdr[0] | (hdr[1] << 8) | (hdr[2] << 16));
		return payload.empty() || read_all(fd, &payload[0], payload.size());
	}

	static bool send_packet(int fd, unsigned char seq, const string& payload) {
		string pkt;
		pkt.push_back(payload.size() & 0xff);
		pkt.push_back((payload.size() >> 8) & 0xff);
		pkt.push_back((payload.size() >> 16) & 0xff);
		pkt.push_back(seq);
		pkt += payload;
		return send(fd, pkt.data(), pkt.size(), MSG_NOSIGNAL) == (ssize_t)pkt.size();
	}

	/**
	 * OK packet; status bit 0x0001 is SERVER_STATUS_IN_TRANS, 0x0002 SERVER_STATUS_AUTOCOMMIT.
	 * With 'generated', one row was affected and INSERT_ID was generated for it.
	 */
	static string ok_packet(bool in_trans, int warnings, bool generated = false) {
		string p(1, '\0'); // header
		p.push_back(generated ? 1 : 0);         // affected rows
		p.push_back(generated ? INSERT_ID : 0); // last insert id
		p.push_back(in_trans ? 0x03 : 0x02);
		p.push_back(0x00);
		p.push_back(warnings);
		p.push_back(0x00);
		return p;
	}

	/** Protocol 10 greeting: mysql_native_password, no TLS, no CLIENT_DEPRECATE_EOF. */
	static string greeting() {
		string p;
		p.push_back(0x0a);
		p += string("8.0.39", 7);            // version and its terminator
		p += string("\x01\x00\x00\x00", 4);  // thread id
		p += string("abcdefgh", 9);          // scramble, first part, and filler
		p += string("\x0d\xa2", 2);          // capabilities, lower: LONG_PASSWORD, LONG_FLAG, CONNECT_WITH_DB, PROTOCOL_41, TRANSACTIONS, SECURE_CONNECTION
		p.push_back(0x21);                   // utf8_general_ci
		p += string("\x02\x00", 2);          // status: autocommit
		p += string("\x0f\x00", 2);          // capabilities, upper: MULTI_STATEMENTS, MULTI_RESULTS, PS_MULTI_RESULTS, PLUGIN_AUTH
		p.push_back(21);                     // scramble length
		p += string(10, '\0');
		p += string("ijklmnopqrst", 13);     // scramble, second part, and terminator
		p += string("mysql_native_password", 22);
		return p;
	}

	void accept_loop() {
		while (!stopping) {
			const int fd = accept(lfd, nullptr, nullptr);
			if (fd < 0) break;
			std::lock_guard<std::mutex> lock(mtx);
			open_fds.push_back(fd);
			workers.emplace_back([this, fd]() { serve(fd); });
		}
	}

	void serve(int fd) {
		string pkt;
		// Any credentials are accepted.
		bool up = send_packet(fd, 0, greeting()) && read_packet(fd, pkt) && send_packet(fd, 2, ok_packet(false, 0));
		bool in_trans = false;
		uint32_t last_stmt_id = 0;
		std::map<uint32_t, bool> stmt_warns; // prepared statement id -> reports a warning
		while (up && read_packet(fd, pkt) && !pkt.empty()) {
			const string query = pkt[0] == 0x03 ? pkt.substr(1) : ""; // COM_QUERY
			if (pkt[0] == 0x01) break; // COM_QUIT
			if (pkt[0] == 0x19) continue; // COM_STMT_CLOSE has no reply
			if (pkt[0] == 0x16) { // COM_STMT_PREPARE: a statement with no parameters and no columns
				stmt_warns[++last_stmt_id] = pkt.find(WARNING_MARK) != string::npos;
				string p(1, '\0');
				for (int i = 0; i < 4; i++) p.push_back((last_stmt_id >> (8 * i)) & 0xff);
				p += string(7, '\0'); // columns, parameters, filler, warnings
				up = send_packet(fd, 1, p);
				continue;
			}
			if (pkt[0] == 0x17 && pkt.size() >= 5) { // COM_STMT_EXECUTE
				uint32_t id = 0;
				for (int i = 0; i < 4; i++) id |= (uint32_t)(unsigned char)pkt[1 + i] << (8 * i);
				up = send_packet(fd, 1, ok_packet(in_trans, stmt_warns[id] ? 1 : 0));
				continue;
			}
			if (query.find("SHOW WARNINGS") != string::npos) {
				show_warnings++;
				break;
			}
			if (query.find("BEGIN") != string::npos) in_trans = true;
			if (query.find("COMMIT") != string::npos || query.find("ROLLBACK") != string::npos) in_trans = false;
			up = send_packet(fd, 1, ok_packet(in_trans, query.find(WARNING_MARK) != string::npos ? 1 : 0,
				query.find(GENERATED_ID_MARK) != string::npos));
		}
		std::lock_guard<std::mutex> lock(mtx);
		for (int& f : open_fds) {
			if (f == fd) { f = open_fds.back(); open_fds.pop_back(); break; }
		}
		close(fd);
	}

public:
	/** A statement that contains this text gets one warning. */
	static constexpr const char* WARNING_MARK = "sw_lost_warn";
	/** A statement that contains this text affects one row and generates INSERT_ID. */
	static constexpr const char* GENERATED_ID_MARK = "sw_lost_warn_id";
	static constexpr int INSERT_ID = 5;

private:
	int lfd = -1;
	std::atomic<bool> stopping { false };
	std::thread acceptor;
	std::mutex mtx;
	vector<int> open_fds;
	vector<std::thread> workers;
};

static const string WARN_STMT  = "UPDATE sw_lost_warn SET a=1";
static const string PLAIN_STMT = "UPDATE sw_lost_plain SET a=1";
static const string TEMP_STMT  = "CREATE TEMPORARY TABLE sw_lost_tmp (a INT)";
// Its table name carries both marks of the scripted backend: one warning, one generated id.
static const string GENERATED_ID_STMT = "INSERT INTO sw_lost_warn_id VALUES (NULL)";
static constexpr uint32_t FAKE_HG = 6941;
static char USER[] = "sw_lost_user";

/** The address of this host on the route to ProxySQL, or "" on error. */
static string local_ip_towards_proxysql() {
	MYSQL* c = init_mysql_conn(cl.host, cl.port, cl.username, cl.password);
	if (!c) return "";
	sockaddr_storage ss {};
	socklen_t len = sizeof(ss);
	char ip[INET6_ADDRSTRLEN] = "";
	if (getsockname(mysql_get_socket(c), (sockaddr*)&ss, &len) == 0 && ss.ss_family == AF_INET) {
		inet_ntop(AF_INET, &((sockaddr_in*)&ss)->sin_addr, ip, sizeof(ip));
	}
	mysql_close(c);
	return ip;
}

static bool admin_exec(MYSQL* admin, const string& q) {
	if (mysql_query(admin, q.c_str()) == 0) return true;
	diag("admin: '%s' failed: %s", q.c_str(), mysql_error(admin));
	return false;
}

/**
 * Waits until no session uses a connection of the scripted backend; the pool state seen last.
 * If the pool cannot be read, the state returned has ConnUsed and ConnFree at UINT32_MAX, which
 * no check accepts: a failed admin query must not read as an empty pool.
 */
static hg_pool_st_t wait_unused(MYSQL* admin, closing_backend_t& backend, int show_warnings) {
	hg_pool_st_t st {};
	const rc_t<int> waited = wait_for_cond<int>([&]() -> rc_t<int> {
		const auto read = get_conn_pool_hg_stats(admin, FAKE_HG);
		if (read.err != 0) return { -1, read.err };
		st = read.val;
		return { backend.show_warnings >= show_warnings && st.conn_used == 0 ? 1 : 0, 0 };
	}, 10 * 1000 * 1000, 50 * 1000);
	if (waited.first != 0) {
		if (waited.second != 0) {
			diag("the pool of hostgroup %d could not be read (error %d)", FAKE_HG, waited.second);
			st.conn_used = UINT32_MAX;
			st.conn_free = UINT32_MAX;
		} else {
			diag("after 10s: %d SHOW WARNINGS (%d expected), ConnUsed %u, ConnFree %u",
				backend.show_warnings.load(), show_warnings, st.conn_used, st.conn_free);
		}
	}
	return st;
}

int main(int argc, char** argv) {
	plan(15);

	if (cl.getEnv()) {
		BAIL_OUT("failed to get the required environmental variables");
	}
	MYSQL* admin = init_mysql_conn(cl.host, cl.admin_port, cl.admin_username, cl.admin_password);
	if (!admin) {
		BAIL_OUT("cannot connect to the admin interface");
	}
	closing_backend_t backend;
	const string ip = local_ip_towards_proxysql();
	if (ip.empty() || !backend.start()) {
		BAIL_OUT("cannot start the scripted backend");
	}

	// The scripted backend is alone in its own hostgroup, and the user's default hostgroup routes
	// there: the infra's rules are off so that no statement goes elsewhere.
	const string hg = std::to_string(FAKE_HG);
	const bool configured =
		admin_exec(admin, "SET mysql-log_mysql_warnings_enabled='true'")
		&& admin_exec(admin, "SET mysql-multiplexing='true'")
		&& admin_exec(admin, "SET mysql-connection_delay_multiplex_ms=0")
		// After a generated id the session keeps the connection for the next 5 statements.
		&& admin_exec(admin, "SET mysql-auto_increment_delay_multiplex=5")
		// Nothing but the session may find out that a pooled connection is dead.
		&& admin_exec(admin, "SET mysql-ping_interval_server_msec=3600000")
		&& admin_exec(admin, "LOAD MYSQL VARIABLES TO RUNTIME")
		&& admin_exec(admin, "DELETE FROM mysql_servers WHERE hostgroup_id=" + hg)
		&& admin_exec(admin, "INSERT INTO mysql_servers (hostgroup_id, hostname, port, max_connections, use_ssl) VALUES (" +
			hg + ", '" + ip + "', " + std::to_string(backend.port) + ", 500, 0)")
		&& admin_exec(admin, "LOAD MYSQL SERVERS TO RUNTIME")
		&& admin_exec(admin, string("INSERT OR REPLACE INTO mysql_users (username, password, default_hostgroup, transaction_persistent) VALUES ('") +
			USER + "', '" + USER + "', " + hg + ", 1)")
		&& admin_exec(admin, "LOAD MYSQL USERS TO RUNTIME")
		&& admin_exec(admin, "UPDATE mysql_query_rules SET active=0")
		&& admin_exec(admin, "LOAD MYSQL QUERY RULES TO RUNTIME");
	if (!configured) {
		BAIL_OUT("cannot configure ProxySQL");
	}

	constexpr int CLIENTS = 8;
	vector<MYSQL*> conns;
	auto open_clients = [&](int n) {
		for (int i = 0; i < n; i++) {
			MYSQL* c = init_mysql_conn(cl.host, cl.port, USER, USER);
			if (!c) BAIL_OUT("cannot connect to ProxySQL as the test user");
			conns.push_back(c);
		}
	};

	// No transaction: the statement is answered, then ProxySQL's SHOW WARNINGS loses the backend.
	open_clients(CLIENTS);
	int answered = 0;
	for (MYSQL* c : conns) {
		if (mysql_query(c, WARN_STMT.c_str()) == 0) answered++;
		else diag("statement with a warning failed: (%d) %s", mysql_errno(c), mysql_error(c));
	}
	ok(answered == 8, "8 statements that report a warning are answered (%d)", answered);

	hg_pool_st_t st = wait_unused(admin, backend, 8);
	ok(backend.show_warnings == 8 && st.conn_used == 0 && st.conn_free == 0,
		"no connection that lost its backend during SHOW WARNINGS is kept: 8 SHOW WARNINGS (%d), ConnUsed 0 (%u), ConnFree 0 (%u)",
		backend.show_warnings.load(), st.conn_used, st.conn_free);

	// New clients take the descriptor numbers those connections had; every client is served.
	open_clients(CLIENTS);
	int served = 0;
	for (MYSQL* c : conns) {
		if (mysql_query(c, PLAIN_STMT.c_str()) == 0) served++;
		else diag("statement failed: (%d) %s", mysql_errno(c), mysql_error(c));
	}
	ok(served == 16, "16 clients are served by new backend connections afterwards (%d)", served);
	for (MYSQL* c : conns) mysql_close(c);
	conns.clear();

	// Transaction: the session cannot go on without the connection that held its transaction.
	open_clients(1);
	MYSQL* trx = conns[0];
	const bool in_trx = mysql_query(trx, "BEGIN") == 0 && mysql_query(trx, WARN_STMT.c_str()) == 0;
	if (!in_trx) diag("transaction: (%d) %s", mysql_errno(trx), mysql_error(trx));
	st = wait_unused(admin, backend, 9);
	ok(in_trx && backend.show_warnings == 9 && st.conn_used == 0,
		"transaction: the connection leaves the session: 9 SHOW WARNINGS (%d), ConnUsed 0 (%u)", backend.show_warnings.load(), st.conn_used);
	const int rc = mysql_query(trx, PLAIN_STMT.c_str());
	const unsigned int err = mysql_errno(trx);
	ok(rc != 0 && (err == CR_SERVER_LOST || err == CR_SERVER_GONE_ERROR),
		"transaction: the session is closed: the next statement fails with 2013 or 2006 (rc %d, errno %u)", rc, err);
	mysql_close(trx);
	conns.clear();

	// State that disables multiplexing: the session cannot go on without the connection that held it.
	open_clients(1);
	MYSQL* tmp = conns[0];
	const bool has_tmp = mysql_query(tmp, TEMP_STMT.c_str()) == 0;
	if (!has_tmp) diag("temporary table: (%d) %s", mysql_errno(tmp), mysql_error(tmp));
	// The backend has not been asked for SHOW WARNINGS: the session holds its connection.
	const hg_pool_st_t held = get_conn_pool_hg_stats(admin, FAKE_HG).val;
	const bool warned = has_tmp && mysql_query(tmp, WARN_STMT.c_str()) == 0;
	st = wait_unused(admin, backend, 10);
	ok(warned && held.conn_used == 1 && backend.show_warnings == 10 && st.conn_used == 0,
		"temporary table: the session held its connection (ConnUsed %u), which leaves it: 10 SHOW WARNINGS (%d), ConnUsed 0 (%u)",
		held.conn_used, backend.show_warnings.load(), st.conn_used);
	const int tmp_rc = mysql_query(tmp, PLAIN_STMT.c_str());
	const unsigned int tmp_err = mysql_errno(tmp);
	ok(tmp_rc != 0 && (tmp_err == CR_SERVER_LOST || tmp_err == CR_SERVER_GONE_ERROR),
		"temporary table: the session is closed: the next statement fails with 2013 or 2006 (rc %d, errno %u)", tmp_rc, tmp_err);
	mysql_close(tmp);
	conns.clear();

	// Multiplexing disabled for all sessions: every session keeps its connection, so this one cannot
	// go on without it either. Nothing ProxySQL tracks says so: no transaction, no session state.
	const bool mux_off = admin_exec(admin, "SET mysql-multiplexing='false'") && admin_exec(admin, "LOAD MYSQL VARIABLES TO RUNTIME");
	open_clients(1);
	MYSQL* nomux = conns[0];
	const bool nomux_warned = mux_off && mysql_query(nomux, WARN_STMT.c_str()) == 0;
	if (!nomux_warned) diag("multiplexing disabled: (%d) %s", mysql_errno(nomux), mysql_error(nomux));
	st = wait_unused(admin, backend, 11);
	ok(nomux_warned && backend.show_warnings == 11 && st.conn_used == 0,
		"multiplexing disabled: the connection leaves the session: 11 SHOW WARNINGS (%d), ConnUsed 0 (%u)",
		backend.show_warnings.load(), st.conn_used);
	const int nomux_rc = mysql_query(nomux, PLAIN_STMT.c_str());
	const unsigned int nomux_err = mysql_errno(nomux);
	ok(nomux_rc != 0 && (nomux_err == CR_SERVER_LOST || nomux_err == CR_SERVER_GONE_ERROR),
		"multiplexing disabled: the session is closed: the next statement fails with 2013 or 2006 (rc %d, errno %u)", nomux_rc, nomux_err);
	mysql_close(nomux);
	conns.clear();
	if (!(admin_exec(admin, "SET mysql-multiplexing='true'") && admin_exec(admin, "LOAD MYSQL VARIABLES TO RUNTIME"))) {
		BAIL_OUT("cannot enable multiplexing again");
	}

	// A generated id: the session keeps the connection for the statements that follow, so that
	// LAST_INSERT_ID() is asked where the id was generated. Without the connection, a statement
	// such as SELECT LAST_INSERT_ID()+0 would be answered by another one: the session is closed.
	open_clients(1);
	MYSQL* gen = conns[0];
	const bool generated = mysql_query(gen, GENERATED_ID_STMT.c_str()) == 0;
	const unsigned long long gen_id = mysql_insert_id(gen);
	if (!generated) diag("generated id: (%d) %s", mysql_errno(gen), mysql_error(gen));
	st = wait_unused(admin, backend, 12);
	ok(generated && gen_id == (unsigned long long)closing_backend_t::INSERT_ID && backend.show_warnings == 12 && st.conn_used == 0,
		"generated id: the client gets its id (%llu), and the connection leaves the session: 12 SHOW WARNINGS (%d), ConnUsed 0 (%u)",
		gen_id, backend.show_warnings.load(), st.conn_used);
	const int gen_rc = mysql_query(gen, PLAIN_STMT.c_str());
	const unsigned int gen_err = mysql_errno(gen);
	ok(gen_rc != 0 && (gen_err == CR_SERVER_LOST || gen_err == CR_SERVER_GONE_ERROR),
		"generated id: the session is closed: the next statement fails with 2013 or 2006 (rc %d, errno %u)", gen_rc, gen_err);
	mysql_close(gen);
	conns.clear();

	// Prepared statement: the session goes on, and the statement is prepared again on the new connection.
	open_clients(1);
	MYSQL* psc = conns[0];
	MYSQL_STMT* stmt = mysql_stmt_init(psc);
	const bool prepared = stmt && mysql_stmt_prepare(stmt, WARN_STMT.c_str(), WARN_STMT.size()) == 0;
	const bool executed = prepared && mysql_stmt_execute(stmt) == 0;
	if (!executed) diag("prepared statement: (%d) %s", stmt ? mysql_stmt_errno(stmt) : mysql_errno(psc), stmt ? mysql_stmt_error(stmt) : mysql_error(psc));
	st = wait_unused(admin, backend, 13);
	ok(executed && backend.show_warnings == 13 && st.conn_used == 0 && st.conn_free == 0,
		"prepared statement: the execution is answered and the connection is not kept: 13 SHOW WARNINGS (%d), ConnUsed 0 (%u), ConnFree 0 (%u)",
		backend.show_warnings.load(), st.conn_used, st.conn_free);
	const bool executed_again = prepared && mysql_stmt_execute(stmt) == 0;
	if (!executed_again) diag("prepared statement, second execution: (%d) %s", stmt ? mysql_stmt_errno(stmt) : 0, stmt ? mysql_stmt_error(stmt) : "");
	st = wait_unused(admin, backend, 14);
	ok(executed_again && backend.show_warnings == 14 && st.conn_used == 0,
		"prepared statement: the second execution is answered on a new connection: 14 SHOW WARNINGS (%d), ConnUsed 0 (%u)",
		backend.show_warnings.load(), st.conn_used);
	const int plain_rc = mysql_query(psc, PLAIN_STMT.c_str());
	ok(plain_rc == 0, "prepared statement: the session is still open: a statement is answered (rc %d, errno %u)", plain_rc, mysql_errno(psc));
	if (stmt) mysql_stmt_close(stmt);
	mysql_close(psc);
	conns.clear();

	// ProxySQL is alive and serves the real backend.
	MYSQL* fresh = init_mysql_conn(cl.host, cl.port, cl.username, cl.password);
	const auto one = fresh ? mysql_query_ext_val(fresh, "SELECT 1", string("")) : ext_val_t<string> { -1, "", "" };
	ok(one.err == 0 && one.val == "1", "a new client gets 1 from SELECT 1 on the real backend ('%s')", one.val.c_str());
	if (fresh) mysql_close(fresh);

	mysql_close(admin);
	backend.stop();
	return exit_status();
}
