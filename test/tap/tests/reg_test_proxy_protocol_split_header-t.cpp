/**
 * @file reg_test_proxy_protocol_split_header-t.cpp
 * @brief A PROXY protocol v1 header split by the network is completed, not rejected.
 *
 * A load balancer writes the header at once, but nothing guarantees it arrives in one read.
 * The MySQL and Admin listeners used to close a connection whose first read held an
 * incomplete header, and read a first read of 4 to 7 bytes starting with "PROX" as a MySQL
 * packet header. This test relays connections through a local socket that sends the header in
 * three writes, 200ms apart, and checks that:
 *   - split inside its first 5 bytes, or right after them, and between CR and LF, the header
 *     is applied from a trusted peer (the session reports the header's source address), on the
 *     MySQL listener and on the Admin one;
 *   - from an untrusted peer the split header is skipped and the connection works;
 *   - a header with no CRLF within the PROXY v1 maximum length, 107 bytes, still closes the
 *     connection, and so does a peer that stops sending within a header.
 *
 * mysql-proxy_protocol_networks is restored at the end, and before the test gives up, in both
 * scopes it touches, runtime and memory, each to the value it had.
 */

#include <atomic>
#include <chrono>
#include <string>
#include <thread>
#include <vector>

#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include "mysql.h"

#include "tap.h"
#include "command_line.h"
#include "utils.h"
#include "json.hpp"

using std::string;
using std::vector;
using nlohmann::json;

namespace {

CommandLine cl;

const char* const SRC_ADDR = "192.0.2.10";
const string TCP4_HEADER = string("PROXY TCP4 ") + SRC_ADDR + " 192.0.2.20 5555 6033\r\n";

int connect_tcp(const char* host, int port) {
	struct addrinfo hints {};
	hints.ai_family = AF_UNSPEC;
	hints.ai_socktype = SOCK_STREAM;
	struct addrinfo* res = nullptr;
	if (getaddrinfo(host, std::to_string(port).c_str(), &hints, &res) != 0 || res == nullptr) return -1;
	int fd = -1;
	for (struct addrinfo* a = res; a != nullptr && fd < 0; a = a->ai_next) {
		fd = socket(a->ai_family, a->ai_socktype, a->ai_protocol);
		if (fd >= 0 && connect(fd, a->ai_addr, a->ai_addrlen) != 0) {
			close(fd);
			fd = -1;
		}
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
 * One-connection relay on 127.0.0.1: on accept it connects to @p port on @p host, sends the
 * header in parts, cut at @p cuts, with 200ms between writes, then forwards bytes both ways
 * until either side closes.
 */
class SplitHeaderRelay {
public:
	SplitHeaderRelay(const char* host, int port, string header, vector<size_t> cuts)
		: host_(host), port_to_(port), header_(std::move(header)), cuts_(std::move(cuts)) {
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
	~SplitHeaderRelay() {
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
		const int server = connect_tcp(host_.c_str(), port_to_);
		bool sent = server >= 0;
		size_t from = 0;
		vector<size_t> ends = cuts_;
		ends.push_back(header_.size());
		for (size_t i = 0; i < ends.size() && sent; i++) {
			if (i > 0) std::this_thread::sleep_for(std::chrono::milliseconds(200));
			sent = write_all(server, header_.data() + from, ends[i] - from);
			from = ends[i];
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

	string host_;
	int port_to_;
	string header_;
	vector<size_t> cuts_;
	int listen_fd_ = -1;
	int port_ = 0;
	std::atomic<bool> stop_ { false };
	std::thread thread_;
};

MYSQL* connect_to(int port, const char* user, const char* pass) {
	MYSQL* m = mysql_init(nullptr);
	if (m == nullptr) return nullptr;
	unsigned int timeout = 10;
	mysql_options(m, MYSQL_OPT_CONNECT_TIMEOUT, &timeout);
	if (!mysql_real_connect(m, "127.0.0.1", user, pass, nullptr, port, nullptr, 0)) {
		diag("connection through the relay failed: %s", mysql_error(m));
		mysql_close(m);
		return nullptr;
	}
	return m;
}

string value_of(MYSQL* m, const string& query) {
	string value = "<error>";
	if (mysql_query(m, query.c_str())) {
		diag("'%s' failed: %s", query.c_str(), mysql_error(m));
		return value;
	}
	MYSQL_RES* result = mysql_store_result(m);
	if (result) {
		MYSQL_ROW row = mysql_fetch_row(result);
		if (row && row[0]) value = row[0];
		mysql_free_result(result);
	}
	return value;
}

bool admin_exec(MYSQL* admin, const string& query) {
	if (mysql_query(admin, query.c_str())) {
		diag("'%s' failed: %s", query.c_str(), mysql_error(admin));
		return false;
	}
	return true;
}

string runtime_networks(MYSQL* admin) {
	return value_of(admin, "SELECT variable_value FROM runtime_global_variables WHERE variable_name='mysql-proxy_protocol_networks'");
}

string memory_networks(MYSQL* admin) {
	return value_of(admin, "SELECT variable_value FROM global_variables WHERE variable_name='mysql-proxy_protocol_networks'");
}

bool set_networks(MYSQL* admin, const string& value) {
	return admin_exec(admin, "SET mysql-proxy_protocol_networks='" + value + "'")
		&& admin_exec(admin, "LOAD MYSQL VARIABLES TO RUNTIME");
}

struct Observed {
	bool connected = false;
	string addr = "<none>";
	bool proxy_v1 = false;
};

/** A client session through a relay that splits the header at @p cuts. */
Observed via_proxy(const string& header, const vector<size_t>& cuts) {
	SplitHeaderRelay relay(cl.host, cl.port, header, cuts);
	Observed o;
	if (relay.port() == 0) return o;
	MYSQL* m = connect_to(relay.port(), cl.username, cl.password);
	if (m == nullptr) return o;
	const json session = fetch_internal_session(m, false);
	o.connected = true;
	try {
		o.addr = session.at("client").at("client_addr").at("address").get<string>();
	} catch (...) {}
	o.proxy_v1 = session.contains("client") && session["client"].contains("PROXY_V1");
	mysql_close(m);
	return o;
}

/** An Admin session through a relay that splits the header at @p cuts: does a query work? */
bool via_admin(const string& header, const vector<size_t>& cuts) {
	SplitHeaderRelay relay(cl.admin_host, cl.admin_port, header, cuts);
	if (relay.port() == 0) return false;
	MYSQL* m = connect_to(relay.port(), cl.admin_username, cl.admin_password);
	if (m == nullptr) return false;
	const bool good = value_of(m, "SELECT 1") == "1";
	mysql_close(m);
	return good;
}

/** Sends @p payload on a raw socket and reports whether ProxySQL closed the connection. */
bool raw_payload_is_closed(const string& payload, bool half_close) {
	const int fd = connect_tcp(cl.host, cl.port);
	if (fd < 0) return false;
	write_all(fd, payload.data(), payload.size());
	if (half_close) shutdown(fd, SHUT_WR);
	bool closed = false;
	char b[256];
	// The greeting arrives first; read until EOF, an error, or 5s without data.
	for (;;) {
		struct pollfd p { fd, POLLIN, 0 };
		if (poll(&p, 1, 5000) <= 0) break;
		const ssize_t n = recv(fd, b, sizeof(b), 0);
		if (n <= 0) {
			closed = true;
			break;
		}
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

	plan(9);

	MYSQL* admin = mysql_init(nullptr);
	if (!mysql_real_connect(admin, cl.admin_host, cl.admin_username, cl.admin_password, nullptr, cl.admin_port, nullptr, 0)) {
		BAIL_OUT("cannot connect to Admin: %s", mysql_error(admin));
	}
	const string orig_runtime = runtime_networks(admin);
	const string orig_memory = memory_networks(admin);
	if (orig_runtime == "<error>" || orig_memory == "<error>") {
		BAIL_OUT("cannot read mysql-proxy_protocol_networks");
	}
	// Runtime first, then the memory value, which may have differed from it (no LOAD after it).
	auto restore = [&]() -> bool {
		const bool restored = set_networks(admin, orig_runtime)
			&& admin_exec(admin, "SET mysql-proxy_protocol_networks='" + orig_memory + "'");
		return restored && runtime_networks(admin) == orig_runtime && memory_networks(admin) == orig_memory;
	};

	const size_t len = TCP4_HEADER.size();
	// "PRO" | ... CR | LF: fewer than 4 bytes first, then a line without its LF.
	const vector<size_t> cut_early { 3, len - 1 };
	// "PROXY" | ... CR | LF: a first read of 4 to 7 bytes, which used to be read as a MySQL header.
	const vector<size_t> cut_5 { 5, len - 1 };

	if (!set_networks(admin, "*")) {
		restore();
		BAIL_OUT("cannot set mysql-proxy_protocol_networks");
	}
	Observed o = via_proxy(TCP4_HEADER, cut_early);
	ok(o.connected && o.proxy_v1 && o.addr == SRC_ADDR,
		"trusted peer, header split after 3 bytes and before LF: accepted, client address %s (got %s)", SRC_ADDR, o.addr.c_str());
	o = via_proxy(TCP4_HEADER, cut_5);
	ok(o.connected && o.proxy_v1 && o.addr == SRC_ADDR,
		"trusted peer, header split after 5 bytes and before LF: accepted, client address %s (got %s)", SRC_ADDR, o.addr.c_str());
	ok(via_admin(TCP4_HEADER, cut_early), "Admin listener, trusted peer, split header: the connection works");
	ok(via_admin(TCP4_HEADER, cut_5), "Admin listener, trusted peer, header split after 5 bytes: the connection works");
	ok(raw_payload_is_closed("PROXY TCP4 " + string(120, '1'), false), "no CRLF within 107 bytes: connection closed");
	ok(raw_payload_is_closed("PROXY ", true), "the peer stops sending within a header: connection closed");

	// Untrusted peer: the split header is skipped, the client address is the real peer's.
	if (!set_networks(admin, "198.51.100.0/24")) {
		restore();
		BAIL_OUT("cannot set mysql-proxy_protocol_networks");
	}
	o = via_proxy(TCP4_HEADER, cut_early);
	ok(o.connected && !o.proxy_v1 && o.addr != SRC_ADDR,
		"untrusted peer, split header: skipped, the connection works (client address %s)", o.addr.c_str());
	o = via_proxy(TCP4_HEADER, cut_5);
	ok(o.connected && !o.proxy_v1 && o.addr != SRC_ADDR,
		"untrusted peer, header split after 5 bytes: skipped, the connection works (client address %s)", o.addr.c_str());

	ok(restore(), "mysql-proxy_protocol_networks restored in runtime ('%s') and in memory ('%s')",
		orig_runtime.c_str(), orig_memory.c_str());
	mysql_close(admin);
	return exit_status();
}
