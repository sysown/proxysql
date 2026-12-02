/**
 * @file pgsql-proxy_protocol-t.cpp
 * @brief PROXY protocol v1 on the PgSQL frontend: pgsql-proxy_protocol_networks (issue #6751, v3.1+).
 *
 * libpq cannot send a PROXY header, so the test runs a one-connection TCP relay: it connects to
 * ProxySQL, writes the PROXY header, then forwards bytes both ways. libpq connects to the relay, so
 * the startup packet, the SSLRequest and TLS all follow a real header, as behind a load balancer.
 *
 * The client address ProxySQL assigns is read from PROXYSQL INTERNAL SESSION (client.client_addr,
 * client.PROXY_V1) and from stats_pgsql_processlist (cli_host). The real TCP peer address is taken
 * from a connection without a header, so the test does not depend on how the runner reaches ProxySQL.
 *
 * Checked:
 *   - invalid subnet lists are rejected and the runtime value is kept: garbage, prefixes out
 *     of range for the address family (including one that would wrap to /0), an oversized token;
 *   - with the variable empty a header is skipped: the session uses the real peer, no PROXY_V1;
 *   - from a trusted peer the header's source address and port replace the client address,
 *     over plaintext and over TLS (sslmode=require after the header);
 *   - from a peer outside the listed subnets the header is skipped;
 *   - PROXY UNKNOWN never overrides the address (GHSA-gw94-85m2-x8v2);
 *   - a header split by the network (within its first 5 bytes, and between CR and LF) is
 *     completed on the next reads, from a trusted and from an untrusted peer;
 *   - a header with no CRLF within the PROXY v1 maximum length closes the connection, on the
 *     proxy and on the Admin listener, and so does a peer that stops sending within a header;
 *   - a complete but malformed header closes the connection when the peer is trusted, on the
 *     proxy listener and on the Admin one, and is skipped like any other header when it is not;
 *   - clients that send no header are not affected.
 *
 * The variable is restored at the end in both scopes the test touches, runtime and memory,
 * each to the value it had: a pending, not yet loaded, admin change survives the test.
 * Nothing is saved to disk.
 */

#include <atomic>
#include <chrono>
#include <cstring>
#include <memory>
#include <sstream>
#include <string>
#include <thread>

#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include "libpq-fe.h"
#include "json.hpp"
#include "command_line.h"
#include "tap.h"
#include "utils.h"

using std::string;
using nlohmann::json;
using PGConnPtr = std::unique_ptr<PGconn, decltype(&PQfinish)>;

CommandLine cl;

namespace {

const char* const SRC_ADDR = "192.0.2.10"; // TEST-NET-1, never a real peer
const int SRC_PORT = 45678;
const string TCP4_HEADER = string("PROXY TCP4 ") + SRC_ADDR + " 192.0.2.20 " + std::to_string(SRC_PORT) + " 6133\r\n";
const string UNKNOWN_HEADER = "PROXY UNKNOWN 203.0.113.66 192.0.2.20 1111 6133\r\n";

int connect_tcp(const char* host, int port) {
	struct addrinfo hints {};
	hints.ai_family = AF_UNSPEC;
	hints.ai_socktype = SOCK_STREAM;
	struct addrinfo* res = nullptr;
	if (getaddrinfo(host, std::to_string(port).c_str(), &hints, &res) != 0) return -1;
	int fd = -1;
	for (struct addrinfo* ai = res; ai; ai = ai->ai_next) {
		fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
		if (fd < 0) continue;
		if (connect(fd, ai->ai_addr, ai->ai_addrlen) == 0) break;
		close(fd);
		fd = -1;
	}
	freeaddrinfo(res);
	return fd;
}

bool write_all(int fd, const char* buf, size_t len) {
	while (len > 0) {
		const ssize_t n = send(fd, buf, len, MSG_NOSIGNAL);
		if (n <= 0) return false;
		buf += n;
		len -= (size_t)n;
	}
	return true;
}

/**
 * One-connection relay on 127.0.0.1: on accept it connects to ProxySQL, sends @p header in one
 * write (as a load balancer does), then forwards bytes both ways until either side closes.
 * With @p split the header is sent in three writes 200ms apart, as a network may deliver it:
 * the first 3 bytes, the rest up to and including CR, then LF.
 */
class ProxyHeaderRelay {
public:
	explicit ProxyHeaderRelay(string header, bool split = false) : header_(std::move(header)), split_(split) {
		listen_fd_ = socket(AF_INET, SOCK_STREAM, 0);
		struct sockaddr_in sa {};
		sa.sin_family = AF_INET;
		sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
		sa.sin_port = 0;
		socklen_t sl = sizeof(sa);
		if (listen_fd_ < 0 || bind(listen_fd_, (struct sockaddr*)&sa, sizeof(sa)) != 0 || listen(listen_fd_, 1) != 0
			|| getsockname(listen_fd_, (struct sockaddr*)&sa, &sl) != 0) {
			return;
		}
		port_ = ntohs(sa.sin_port);
		thread_ = std::thread([this]() { run(); });
	}
	~ProxyHeaderRelay() {
		stop_ = true;
		if (thread_.joinable()) thread_.join();
		if (listen_fd_ >= 0) close(listen_fd_);
	}
	int port() const { return port_; }

private:
	void run() {
		struct pollfd lp { listen_fd_, POLLIN, 0 };
		while (!stop_ && poll(&lp, 1, 100) == 0) {}
		if (stop_) return;
		const int client = accept(listen_fd_, nullptr, nullptr);
		if (client < 0) return;
		const int server = connect_tcp(cl.pgsql_host, cl.pgsql_port);
		bool sent = server >= 0;
		if (sent && split_ && header_.size() > 4) {
			const size_t cuts[] = { 0, 3, header_.size() - 1, header_.size() };
			for (int i = 0; i < 3 && sent; i++) {
				if (i > 0) std::this_thread::sleep_for(std::chrono::milliseconds(200));
				sent = write_all(server, header_.data() + cuts[i], cuts[i + 1] - cuts[i]);
			}
		} else if (sent) {
			sent = write_all(server, header_.data(), header_.size());
		}
		if (!sent) {
			if (server >= 0) close(server);
			close(client);
			return;
		}
		struct pollfd fds[2] = { { client, POLLIN, 0 }, { server, POLLIN, 0 } };
		char buf[16384];
		while (!stop_) {
			const int pr = poll(fds, 2, 100);
			if (pr < 0) break;
			if (pr == 0) continue;
			bool done = false;
			for (int i = 0; i < 2 && !done; i++) {
				if (fds[i].revents & (POLLIN | POLLHUP | POLLERR)) {
					const ssize_t n = recv(fds[i].fd, buf, sizeof(buf), 0);
					if (n <= 0 || !write_all(fds[1 - i].fd, buf, (size_t)n)) done = true;
				}
			}
			if (done) break;
		}
		close(server);
		close(client);
	}

	string header_;
	bool split_ = false;
	int listen_fd_ = -1;
	int port_ = 0;
	std::atomic<bool> stop_ { false };
	std::thread thread_;
};

PGConnPtr open_conn(const char* host, int port, const char* user, const char* pass, const char* db, const char* sslmode) {
	std::stringstream ss;
	ss << "host=" << host << " port=" << port << " user=" << user << " password=" << pass;
	if (db && *db) ss << " dbname=" << db;
	ss << " sslmode=" << sslmode << " connect_timeout=10";
	return PGConnPtr(PQconnectdb(ss.str().c_str()), &PQfinish);
}

PGConnPtr open_admin() {
	return open_conn(cl.pgsql_admin_host, cl.pgsql_admin_port, cl.admin_username, cl.admin_password, nullptr, "disable");
}

PGConnPtr open_client(const char* host, int port, const char* sslmode) {
	return open_conn(host, port, cl.pgsql_username, cl.pgsql_password, cl.pgsql_username, sslmode);
}

bool exec_admin(PGconn* admin, const string& q) {
	PGresult* r = PQexec(admin, q.c_str());
	const ExecStatusType st = PQresultStatus(r);
	const bool good = (st == PGRES_COMMAND_OK || st == PGRES_TUPLES_OK);
	if (!good) diag("admin failed: %s -- %s", q.c_str(), PQerrorMessage(admin));
	PQclear(r);
	return good;
}

string query_one(PGconn* conn, const string& q) {
	PGresult* r = PQexec(conn, q.c_str());
	string v = "<none>";
	if (PQresultStatus(r) == PGRES_TUPLES_OK && PQntuples(r) > 0 && !PQgetisnull(r, 0, 0)) {
		v = PQgetvalue(r, 0, 0);
	}
	PQclear(r);
	return v;
}

string memory_networks(PGconn* admin) {
	return query_one(admin,
		"SELECT variable_value FROM global_variables WHERE variable_name='pgsql-proxy_protocol_networks'");
}

string runtime_networks(PGconn* admin) {
	return query_one(admin,
		"SELECT variable_value FROM runtime_global_variables WHERE variable_name='pgsql-proxy_protocol_networks'");
}

bool set_networks(PGconn* admin, const string& value) {
	return exec_admin(admin, "SET pgsql-proxy_protocol_networks='" + value + "'")
		&& exec_admin(admin, "LOAD PGSQL VARIABLES TO RUNTIME");
}

json internal_session(PGconn* conn) {
	const string s = query_one(conn, "PROXYSQL INTERNAL SESSION");
	try {
		return json::parse(s);
	} catch (...) {
		diag("cannot parse PROXYSQL INTERNAL SESSION: %s", s.c_str());
		return json {};
	}
}

string client_addr_of(const json& j) {
	try { return j.at("client").at("client_addr").at("address").get<string>(); } catch (...) { return "<missing>"; }
}

int client_port_of(const json& j) {
	try { return j.at("client").at("client_addr").at("port").get<int>(); } catch (...) { return -1; }
}

bool has_proxy_v1(const json& j) {
	return j.contains("client") && j["client"].contains("PROXY_V1");
}

struct Observed {
	bool connected = false;
	string addr;
	int port = -1;
	bool proxy_v1 = false;
	json session;
};

Observed connect_via_relay(const string& header, const char* sslmode, bool split = false) {
	ProxyHeaderRelay relay(header, split);
	Observed o;
	if (relay.port() == 0) {
		diag("relay setup failed");
		return o;
	}
	PGConnPtr c = open_client("127.0.0.1", relay.port(), sslmode);
	if (PQstatus(c.get()) != CONNECTION_OK) {
		diag("connection through relay failed: %s", PQerrorMessage(c.get()));
		return o;
	}
	o.connected = true;
	o.session = internal_session(c.get());
	o.addr = client_addr_of(o.session);
	o.port = client_port_of(o.session);
	o.proxy_v1 = has_proxy_v1(o.session);
	return o;
}

/**
 * Sends @p payload on a raw socket and reports whether ProxySQL closed the connection.
 * @param admin_listener Connect to the PgSQL Admin listener instead of the proxy one.
 * @param half_close Close the sending side after the payload, as a peer that stops there.
 */
bool raw_payload_is_closed(const string& payload, bool admin_listener = false, bool half_close = false) {
	const int fd = admin_listener ? connect_tcp(cl.pgsql_admin_host, cl.pgsql_admin_port)
		: connect_tcp(cl.pgsql_host, cl.pgsql_port);
	if (fd < 0) return false;
	write_all(fd, payload.data(), payload.size());
	if (half_close) shutdown(fd, SHUT_WR);
	struct pollfd p { fd, POLLIN, 0 };
	bool closed = false;
	if (poll(&p, 1, 5000) > 0) {
		char b[64];
		closed = (recv(fd, b, sizeof(b), 0) == 0);
	}
	close(fd);
	return closed;
}

} // namespace

int main(int argc, char** argv) {
	if (cl.getEnv()) {
		diag("Failed to get the required environmental variables.");
		return EXIT_FAILURE;
	}

	plan(41);

	PGConnPtr admin = open_admin();
	if (PQstatus(admin.get()) != CONNECTION_OK) {
		BAIL_OUT("cannot connect to PgSQL admin: %s", PQerrorMessage(admin.get()));
	}
	const string original = runtime_networks(admin.get());
	const string original_memory = memory_networks(admin.get());
	ok(original != "<none>", "pgsql-proxy_protocol_networks exists in runtime_global_variables (value '%s')", original.c_str());

	// Real TCP peer, as ProxySQL sees it without a header.
	string real_peer;
	{
		PGConnPtr c = open_client(cl.pgsql_host, cl.pgsql_port, "disable");
		const bool conn_ok = PQstatus(c.get()) == CONNECTION_OK;
		json j = conn_ok ? internal_session(c.get()) : json {};
		real_peer = client_addr_of(j);
		ok(conn_ok && !has_proxy_v1(j), "connection without a PROXY header has no PROXY_V1 (peer %s)", real_peer.c_str());
	}

	// Validation: an invalid subnet list is rejected, the runtime value is kept.
	set_networks(admin.get(), "");
	const std::pair<const char*, string> invalid_values[] = {
		{ "garbage", "not-a-subnet/99" },
		{ "IPv6 prefix that would wrap to /0", "::1/256" },
		{ "IPv4 prefix above 32", "192.0.2.0/33" },
		{ "IPv4 prefix valid only for IPv6", "192.0.2.0/64" },
		{ "characters after the prefix", "192.0.2.0/24x" },
		{ "an 80-character address", string(80, '1') + "/32" },
	};
	for (const auto& iv : invalid_values) {
		set_networks(admin.get(), "198.51.100.0/24," + iv.second);
		ok(runtime_networks(admin.get()) == "", "%s rejected, runtime keeps '' (got '%s')", iv.first,
			runtime_networks(admin.get()).c_str());
	}

	// Empty: PROXY protocol disabled, the header is skipped and the connection still works.
	{
		Observed o = connect_via_relay(TCP4_HEADER, "disable");
		ok(o.connected, "networks='': connection with a PROXY header succeeds");
		ok(o.addr == real_peer, "networks='': client_addr is the real peer (got %s, expected %s)", o.addr.c_str(), real_peer.c_str());
		ok(!o.proxy_v1, "networks='': no PROXY_V1 in the session");
	}

	// Trusted ('*'): the header's source address and port become the client address.
	ok(set_networks(admin.get(), "*") && runtime_networks(admin.get()) == "*", "networks set to '*'");
	{
		Observed o = connect_via_relay(TCP4_HEADER, "disable");
		ok(o.connected, "networks='*': plaintext connection succeeds");
		ok(o.addr == SRC_ADDR && o.port == SRC_PORT, "networks='*': client_addr is %s:%d (got %s:%d)", SRC_ADDR, SRC_PORT, o.addr.c_str(), o.port);
		ok(o.proxy_v1, "networks='*': PROXY_V1 present in the session");
		string proxy_address = "<missing>";
		bool unknown = true;
		try {
			proxy_address = o.session.at("client").at("PROXY_V1").at("proxy_address").get<string>();
			unknown = o.session.at("client").at("PROXY_V1").at("header_was_unknown").get<bool>();
		} catch (...) {}
		ok(proxy_address == real_peer && !unknown, "PROXY_V1.proxy_address keeps the real peer %s (got %s)", real_peer.c_str(), proxy_address.c_str());
	}
	{
		// A header split by the network, inside its first 5 bytes and between CR and LF.
		Observed o = connect_via_relay(TCP4_HEADER, "disable", true);
		ok(o.connected && o.proxy_v1 && o.addr == SRC_ADDR && o.port == SRC_PORT,
			"networks='*': header delivered in three parts is accepted, client_addr is %s:%d (got %s:%d)",
			SRC_ADDR, SRC_PORT, o.addr.c_str(), o.port);
	}
	{
		// The processlist reports the original client while the session is open.
		ProxyHeaderRelay relay(TCP4_HEADER);
		PGConnPtr c = open_client("127.0.0.1", relay.port(), "disable");
		const string cli_host = query_one(admin.get(),
			"SELECT cli_host FROM stats_pgsql_processlist WHERE cli_host='" + string(SRC_ADDR) + "'");
		ok(PQstatus(c.get()) == CONNECTION_OK && cli_host == SRC_ADDR, "stats_pgsql_processlist.cli_host is %s (got %s)", SRC_ADDR, cli_host.c_str());
	}
	{
		// TLS negotiated after the header (SSLRequest, then the handshake).
		Observed o = connect_via_relay(TCP4_HEADER, "require");
		bool encrypted = false;
		try { encrypted = o.session.at("client").at("encrypted").get<bool>(); } catch (...) {}
		ok(o.connected && encrypted, "networks='*': TLS connection after the header succeeds and is encrypted");
		ok(o.addr == SRC_ADDR && o.port == SRC_PORT, "networks='*' over TLS: client_addr is %s:%d (got %s:%d)", SRC_ADDR, SRC_PORT, o.addr.c_str(), o.port);
	}
	{
		// PROXY UNKNOWN: the addresses that follow must be ignored.
		Observed o = connect_via_relay(UNKNOWN_HEADER, "disable");
		bool unknown = false;
		try { unknown = o.session.at("client").at("PROXY_V1").at("header_was_unknown").get<bool>(); } catch (...) {}
		ok(o.connected, "PROXY UNKNOWN: connection succeeds");
		ok(o.addr == real_peer, "PROXY UNKNOWN: client_addr stays the real peer (got %s)", o.addr.c_str());
		ok(unknown, "PROXY UNKNOWN: PROXY_V1.header_was_unknown is true");
	}
	{
		// Clients without a header are unaffected when PROXY protocol is enabled.
		PGConnPtr c = open_client(cl.pgsql_host, cl.pgsql_port, "disable");
		const bool conn_ok = PQstatus(c.get()) == CONNECTION_OK;
		json j = conn_ok ? internal_session(c.get()) : json {};
		ok(conn_ok && client_addr_of(j) == real_peer && !has_proxy_v1(j), "networks='*': connection without a header is unaffected");
	}
	// Malformed headers close the connection; they are never read as a packet.
	ok(raw_payload_is_closed("PROXY TCP4 " + string(120, '1')), "header with no CRLF within 107 bytes: connection closed");
	ok(raw_payload_is_closed("PROXY ", false, true), "truncated header, then the peer stops sending: connection closed");
	ok(raw_payload_is_closed("PROXY TCP4 " + string(120, '1'), true), "Admin listener, no CRLF within 107 bytes: connection closed");
	// A complete line that is not a valid header, from a trusted peer: the client is unknown.
	ok(raw_payload_is_closed("PROXY TCP4 not-an-ip 192.0.2.20 5555 6133\r\n"),
		"trusted peer, source address that is not an IP address: connection closed");
	ok(raw_payload_is_closed("PROXY TCP4 192.0.2.10 192.0.2.20 5555\r\n"),
		"trusted peer, missing destination port: connection closed");
	ok(raw_payload_is_closed("PROXY TCP5 192.0.2.10 192.0.2.20 5555 6133\r\n"),
		"trusted peer, unknown protocol token: connection closed");
	ok(raw_payload_is_closed("PROXY TCP4 192.0.2.10 192.0.2.20 05555 6133\r\n"),
		"trusted peer, port with a leading zero: connection closed");
	ok(raw_payload_is_closed(string("PROXY TCP4 192.0.2.10") + string(1, '\0') + "junk 192.0.2.20 5555 6133\r\n"),
		"trusted peer, NUL byte inside the source address: connection closed");
	// The Admin listener reads the header the same way.
	ok(raw_payload_is_closed("PROXY TCP4 not-an-ip 192.0.2.20 5555 6133\r\n", true),
		"Admin listener, trusted peer, malformed header: connection closed");

	// A subnet list that does not contain the peer: the header is skipped.
	ok(set_networks(admin.get(), "198.51.100.0/24,2001:db8::/32"), "networks set to a list not containing the peer");
	{
		Observed o = connect_via_relay(TCP4_HEADER, "disable");
		ok(o.connected, "untrusted peer: connection succeeds");
		ok(o.addr == real_peer && !o.proxy_v1, "untrusted peer: header skipped, client_addr is the real peer (got %s)", o.addr.c_str());
		// A malformed header from an untrusted peer is skipped like any other.
		Observed m = connect_via_relay("PROXY TCP4 not-an-ip 192.0.2.20 5555 6133\r\n", "disable");
		ok(m.connected && m.addr == real_peer && !m.proxy_v1,
			"untrusted peer: malformed header skipped, client_addr is the real peer (got %s)", m.addr.c_str());
		Observed sp = connect_via_relay(TCP4_HEADER, "disable", true);
		ok(sp.connected && sp.addr == real_peer && !sp.proxy_v1,
			"untrusted peer: header delivered in three parts is skipped, client_addr is the real peer (got %s)", sp.addr.c_str());
	}

	// A subnet list that contains the peer (IPv4 only, as the runner reaches ProxySQL over IPv4).
	{
		const bool ipv4_peer = real_peer.find(':') == string::npos;
		const string subnet = ipv4_peer ? real_peer + "/32" : real_peer + "/128";
		ok(set_networks(admin.get(), "198.51.100.0/24," + subnet), "networks set to a list containing %s", subnet.c_str());
		Observed o = connect_via_relay(TCP4_HEADER, "disable");
		ok(o.connected && o.addr == SRC_ADDR, "trusted subnet: client_addr is %s (got %s)", SRC_ADDR, o.addr.c_str());
	}

	// Runtime first, then the memory value, which may have differed from it (no LOAD after it).
	const bool runtime_restored = set_networks(admin.get(), original == "<none>" ? "" : original);
	const bool memory_restored = exec_admin(admin.get(),
		"SET pgsql-proxy_protocol_networks='" + (original_memory == "<none>" ? string("") : original_memory) + "'");
	ok(runtime_restored && memory_restored && runtime_networks(admin.get()) == original
		&& memory_networks(admin.get()) == original_memory,
		"pgsql-proxy_protocol_networks restored in runtime ('%s') and in memory ('%s')", original.c_str(), original_memory.c_str());

	return exit_status();
}
