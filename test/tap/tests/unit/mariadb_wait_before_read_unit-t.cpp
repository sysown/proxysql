/**
 * @file mariadb_wait_before_read_unit-t.cpp
 * @brief Verify Connector/C waits for the socket before the first read of a reply, when asked to.
 *
 * A scripted server puts the reply on the socket before the client sends its query. A connector
 * that reads right after sending finds it there and completes at once; one that waits first
 * returns MYSQL_WAIT_READ, and completes when it is resumed.
 */

#include "tap.h"

#include <mysql.h>

#include <arpa/inet.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <string>
#include <thread>

static bool send_packet(int fd, unsigned char seq, const std::string& body) {
	std::string p;
	p += static_cast<char>(body.size());
	p += '\0';
	p += '\0';
	p += static_cast<char>(seq);
	p += body;
	return send(fd, p.data(), p.size(), 0) == static_cast<ssize_t>(p.size());
}

static bool read_packet(int fd) {
	unsigned char h[4];
	if (recv(fd, h, sizeof(h), MSG_WAITALL) != sizeof(h)) return false;
	std::string body(h[0] | h[1] << 8 | h[2] << 16, '\0');
	return recv(fd, &body[0], body.size(), MSG_WAITALL) == static_cast<ssize_t>(body.size());
}

static const std::string OK_PACKET("\0\0\0\2\0\0\0", 7);

// Accepts one client without checking its credentials. Returns the server side of the connection.
static int accept_client(int listener) {
	int fd = accept(listener, nullptr, nullptr);
	std::string greeting("\x0a" "8.0.30\0" "\1\0\0\0" "abcdefgh\0", 21);
	greeting += std::string("\xff\xf7\x21\2\0\x08\0\x15", 8);   // capabilities, charset, status, salt length
	greeting += std::string(10, '\0');
	greeting += std::string("ijklmnopqrst\0mysql_native_password\0", 35);
	if (fd < 0 || !send_packet(fd, 0, greeting) || !read_packet(fd) || !send_packet(fd, 2, OK_PACKET)) return -1;
	return fd;
}

static void run_case(int listener, int port, bool enable) {
	const char* mode = enable ? "enabled" : "default";
	int server = -1;
	std::thread t([&] { server = accept_client(listener); });
	MYSQL* mysql = mysql_init(nullptr);
	mysql_options(mysql, MYSQL_OPT_NONBLOCK, 0);
	if (enable) mariadb_set_wait_before_read(mysql, 1);
	const bool connected = mysql_real_connect(mysql, "127.0.0.1", "u", "p", nullptr, port, nullptr, 0) != nullptr;
	if (!connected) shutdown(listener, SHUT_RDWR);
	t.join();
	if (!connected || server < 0) BAIL_OUT("connect: %s", mysql_error(mysql));
	const int fd = mysql_get_socket(mysql);
	fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK);

	for (int i = 1; i <= 2; i++) {
		int err = -1;
		if (!send_packet(server, 1, OK_PACKET)) BAIL_OUT("cannot send the reply");
		pollfd p { fd, POLLIN, 0 };
		if (poll(&p, 1, 5000) != 1) BAIL_OUT("the reply did not arrive");
		int status = mysql_real_query_start(&err, mysql, "DO 1", 4);
		ok(status == (enable ? MYSQL_WAIT_READ : 0), "[%s] query %d: the first call returns %d", mode, i, status);
		if (status) status = mysql_real_query_cont(&err, mysql, status);
		ok(status == 0 && err == 0, "[%s] query %d completes: %s", mode, i, mysql_error(mysql));
		if (!read_packet(server)) BAIL_OUT("the server did not get the query");
	}

	// The server goes away: the wait must end with an error, not hang.
	close(server);
	int err = 0;
	int status = mysql_real_query_start(&err, mysql, "DO 1", 4);
	for (int i = 0; status && i < 10; i++) {
		pollfd p { fd, POLLIN, 0 };
		if (poll(&p, 1, 5000) != 1) break;
		status = mysql_real_query_cont(&err, mysql, MYSQL_WAIT_READ);
	}
	ok(status == 0 && err != 0, "[%s] a closed connection fails the query: errno %u", mode, mysql_errno(mysql));
	mysql_close(mysql);
}

int main() {
	plan(10);
	sockaddr_in addr {};
	addr.sin_family = AF_INET;
	addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	socklen_t len = sizeof(addr);
	const int listener = socket(AF_INET, SOCK_STREAM, 0);
	if (listener < 0 || bind(listener, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) || listen(listener, 1) ||
		getsockname(listener, reinterpret_cast<sockaddr*>(&addr), &len))
		BAIL_OUT("cannot listen");
	run_case(listener, ntohs(addr.sin_port), false);
	run_case(listener, ntohs(addr.sin_port), true);
	close(listener);
	return exit_status();
}
