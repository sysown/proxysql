/**
 * @file mysql_close_no_command_compression_unit-t.cpp
 * @brief mysql_close_no_command() releases the compression context of the connection (#6965).
 *
 * @details ProxySQL closes its backend connections with mysql_close_no_command(), a function
 *   that deps/mariadb-client-library/mariadb_lib.c.patch adds to MariaDB Connector/C. With a
 *   compressed connection the library keeps a context of the compression plugin in
 *   mysql->net.extension. mysql_close() releases it with the plugin's free_ctx() before it
 *   frees the extension; mysql_close_no_command() only freed the extension, so every closed
 *   backend connection with compression leaked its context: 32 bytes with zlib, about 100 KB
 *   with zstd.
 *
 *   The test counts the calls to init_ctx() and free_ctx() of the zlib plugin, the one that
 *   is built into the library. A compressed connection needs a server that offers
 *   CLIENT_COMPRESS in its handshake: a thread plays that part with a fixed greeting and an
 *   OK packet, so no backend is needed.
 */

#include "tap.h"
#include "test_globals.h"
#include "test_init.h"

#include "proxysql.h"
#include "mysql.h"

#include <arpa/inet.h>
#include <cstring>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <string>
#include <sys/socket.h>
#include <sys/time.h>
#include <thread>
#include <unistd.h>

// MARIADB_COMPRESSION_PLUGIN. The header needs the library's own basic types first, and those
// come with macros: keep the two after every other include.
#include "ma_global.h"
#include "mysql/client_plugin.h"

static int init_calls = 0;
static int free_calls = 0;
static ma_compress_ctx* (*zlib_init_ctx)(int) = nullptr;
static void (*zlib_free_ctx)(ma_compress_ctx*) = nullptr;

static ma_compress_ctx* counting_init_ctx(int compression_level) {
	init_calls++;
	return zlib_init_ctx(compression_level);
}

static void counting_free_ctx(ma_compress_ctx* ctx) {
	free_calls++;
	zlib_free_ctx(ctx);
}

/** @brief Sends all the bytes; false if the peer went away. */
static bool send_all(int fd, const std::string& bytes) {
#ifdef MSG_NOSIGNAL
	constexpr int send_flags = MSG_NOSIGNAL;
#else
	constexpr int send_flags = 0;
#endif
	size_t sent = 0;
	while (sent < bytes.size()) {
		const ssize_t rc = send(fd, bytes.data() + sent, bytes.size() - sent, send_flags);
		if (rc <= 0) return false;
		sent += rc;
	}
	return true;
}

/** @brief Reads exactly 'len' bytes; false on end of stream, error or timeout. */
static bool recv_all(int fd, char* buf, size_t len) {
	size_t got = 0;
	while (got < len) {
		const ssize_t rc = recv(fd, buf + got, len - got, 0);
		if (rc <= 0) return false;
		got += rc;
	}
	return true;
}

/** @brief A packet: 3 bytes of payload length, the sequence id, the payload. */
static std::string packet(unsigned char sequence_id, const std::string& payload) {
	std::string pkt;
	pkt += static_cast<char>(payload.size() & 0xFF);
	pkt += static_cast<char>((payload.size() >> 8) & 0xFF);
	pkt += static_cast<char>((payload.size() >> 16) & 0xFF);
	pkt += static_cast<char>(sequence_id);
	return pkt + payload;
}

/**
 * @brief Serves one client: the initial handshake, an OK for whatever it answers, and then
 *   reads until the client closes.
 */
static void serve_one_client(int listen_fd) {
	// The client may fail before connecting. Bound the wait and use a nonblocking
	// listener so a connection disappearing after poll() cannot block accept().
	struct pollfd ready = { listen_fd, POLLIN, 0 };
	if (poll(&ready, 1, 10000) <= 0 || !(ready.revents & POLLIN)) return;
	const int fd = accept(listen_fd, nullptr, nullptr);
	if (fd < 0) return;

	// Some platforms inherit the listener's nonblocking flag on accept().
	const int flags = fcntl(fd, F_GETFL);
	if (flags < 0 || fcntl(fd, F_SETFL, flags & ~O_NONBLOCK) < 0) {
		close(fd);
		return;
	}
#ifdef SO_NOSIGPIPE
	const int no_sigpipe = 1;
	if (setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &no_sigpipe, sizeof(no_sigpipe)) != 0) {
		close(fd);
		return;
	}
#endif
	const struct timeval timeout = { 10, 0 };
	if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) != 0 ||
	    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) != 0) {
		close(fd);
		return;
	}

	// Protocol 10. Capabilities: 0xF7FF has CLIENT_PROTOCOL_41, CLIENT_SECURE_CONNECTION and
	// CLIENT_COMPRESS and leaves out CLIENT_SSL; 0x0008 in the upper half is CLIENT_PLUGIN_AUTH.
	std::string greeting;
	greeting += '\x0a';
	greeting += std::string("8.0.0-test") + '\0';
	greeting += std::string("\x01\x00\x00\x00", 4);          // connection id
	greeting += std::string("abcdefgh") + '\0';              // scramble, first 8 bytes
	greeting += std::string("\xff\xf7", 2);                  // capabilities, lower half
	greeting += '\x21';                                      // utf8
	greeting += std::string("\x02\x00", 2);                  // status: autocommit
	greeting += std::string("\x08\x00", 2);                  // capabilities, upper half
	greeting += '\x15';                                      // length of the scramble: 20 + 1
	greeting += std::string(10, '\0');
	greeting += std::string("ijklmnopqrst") + '\0';          // scramble, last 12 bytes
	greeting += std::string("mysql_native_password") + '\0';

	char header[4];
	if (send_all(fd, packet(0, greeting)) && recv_all(fd, header, sizeof(header))) {
		const size_t len = static_cast<unsigned char>(header[0]) |
			(static_cast<unsigned char>(header[1]) << 8) | (static_cast<unsigned char>(header[2]) << 16);
		std::string response(len, '\0');
		if (recv_all(fd, &response[0], len)) {
			// OK: no affected rows, no insert id, status autocommit, no warnings
			send_all(fd, packet(static_cast<unsigned char>(header[3]) + 1, std::string("\x00\x00\x00\x02\x00\x00\x00", 7)));
			char discard[256];
			while (recv(fd, discard, sizeof(discard), 0) > 0) {}
		}
	}
	close(fd);
}

/**
 * @brief Opens a compressed connection to a server of its own and closes it.
 * @param no_command Close with mysql_close_no_command(), as ProxySQL does for its backend
 *   connections; otherwise with mysql_close().
 * @param name The name of the close function, for the messages.
 */
static void test_close(bool no_command, const char* name) {
	const int listen_fd = socket(AF_INET, SOCK_STREAM, 0);
	struct sockaddr_in addr {};
	addr.sin_family = AF_INET;
	addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	addr.sin_port = 0;
	socklen_t addr_len = sizeof(addr);
	if (
		listen_fd < 0 || bind(listen_fd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) != 0
		|| listen(listen_fd, 1) != 0
		|| getsockname(listen_fd, reinterpret_cast<struct sockaddr*>(&addr), &addr_len) != 0
	) {
		BAIL_OUT("%s: cannot listen on a local port: %s", name, strerror(errno));
	}
	const int flags = fcntl(listen_fd, F_GETFL);
	if (flags < 0 || fcntl(listen_fd, F_SETFL, flags | O_NONBLOCK) < 0) {
		close(listen_fd);
		BAIL_OUT("%s: cannot make listener nonblocking: %s", name, strerror(errno));
	}

	init_calls = 0;
	free_calls = 0;
	MYSQL* mysql = mysql_init(nullptr);
	if (mysql == nullptr) {
		close(listen_fd);
		BAIL_OUT("%s: mysql_init() failed", name);
	}
	std::thread server(serve_one_client, listen_fd);
	unsigned int timeout = 10;
	mysql_options(mysql, MYSQL_OPT_CONNECT_TIMEOUT, &timeout);
	mysql_options(mysql, MYSQL_OPT_READ_TIMEOUT, &timeout);
	const bool connected = mysql_real_connect(
		mysql, "127.0.0.1", "user", "", nullptr, ntohs(addr.sin_port), nullptr, CLIENT_COMPRESS) != nullptr;
	ok(connected && mysql->net.compress, "%s: the connection uses compression%s%s",
		name, connected ? "" : ", connect error: ", connected ? "" : mysql_error(mysql));
	ok(init_calls == 1, "%s: the connection has one compression context, init_ctx() calls: %d", name, init_calls);

	if (no_command) {
		mysql_close_no_command(mysql);
	} else {
		mysql_close(mysql);
	}
	ok(free_calls == 1, "%s: closing releases the compression context, free_ctx() calls: %d", name, free_calls);

	// Wake the accept wait on connection failure; poll() bounds the wait even
	// where shutdown() on a listening socket is unsupported.
	if (!connected) shutdown(listen_fd, SHUT_RDWR);
	server.join();
	close(listen_fd);
}

int main() {
	plan(6);
	test_init_minimal();

	MYSQL* lookup = mysql_init(nullptr);
	MARIADB_COMPRESSION_PLUGIN* zlib = reinterpret_cast<MARIADB_COMPRESSION_PLUGIN*>(
		mysql_client_find_plugin(lookup, "zlib", MARIADB_CLIENT_COMPRESSION_PLUGIN));
	if (zlib == nullptr) {
		BAIL_OUT("the zlib compression plugin is not in the client library: %s", mysql_error(lookup));
	}
	mysql_close(lookup);
	zlib_init_ctx = zlib->init_ctx;
	zlib_free_ctx = zlib->free_ctx;
	zlib->init_ctx = counting_init_ctx;
	zlib->free_ctx = counting_free_ctx;

	test_close(false, "mysql_close()");
	test_close(true, "mysql_close_no_command()");

	zlib->init_ctx = zlib_init_ctx;
	zlib->free_ctx = zlib_free_ctx;

	test_cleanup_minimal();
	return exit_status();
}
