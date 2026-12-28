/**
 * @file gtid_reader_keepalive_unit-t.cpp
 * @brief The connection to a binlog reader has TCP keepalive, so that a dead
 *   stream ends in a read error instead of a frozen GTID set.
 */

#include <arpa/inet.h>
#include <cerrno>
#include <cstring>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <unistd.h>

#include "tap.h"
#include "test_globals.h"
#include "test_init.h"

#include "GTID_Server_Data.h"
#include "MySQL_HostGroups_Manager.h"
#include "proxysql_utils.h"

extern struct ev_io * new_connect_watcher(char *address, uint16_t gtid_port, uint16_t mysql_port);

/**
 * @brief Read an integer socket option.
 * @return The value, or -1 on error.
 */
static int int_sockopt(int fd, int level, int name) {
	int value = -1;
	socklen_t len = sizeof(value);
	return getsockopt(fd, level, name, &value, &len) == 0 ? value : -1;
}

/**
 * @brief Check that an integer socket option has the expected value.
 * @param what Option description, unique per check.
 */
static void check_sockopt(int fd, int level, int name, int expected, const char *what) {
	const int value = int_sockopt(fd, level, name);
	ok(value == expected, "reader connection: %s", what);
	if (value != expected) {
		diag("%s: expected %d, got %d%s", what, expected, value,
		     value == -1 ? " (getsockopt() failed)" : "");
	}
}

static void test_reader_socket_has_keepalive() {
	// A local listener, so that the connection attempt is real.
	int listener = socket(AF_INET, SOCK_STREAM, 0);
	struct sockaddr_in addr {};
	addr.sin_family = AF_INET;
	addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	addr.sin_port = 0;
	socklen_t addr_len = sizeof(addr);
	if (listener < 0 || bind(listener, (struct sockaddr *)&addr, sizeof(addr)) != 0
	    || listen(listener, 1) != 0
	    || getsockname(listener, (struct sockaddr *)&addr, &addr_len) != 0) {
		BAIL_OUT("cannot open a local listener: %s", strerror(errno));
	}

	char loopback[] = "127.0.0.1";
	mf_unique_ptr<ev_io> watcher(new_connect_watcher(loopback, ntohs(addr.sin_port), 3306));
	if (watcher == nullptr) {
		BAIL_OUT("new_connect_watcher() failed on a local listener");
	}
	const int fd = watcher->fd;
	// Any non-zero value means on (macOS does not return 1).
	const int keepalive = int_sockopt(fd, SOL_SOCKET, SO_KEEPALIVE);
	ok(keepalive > 0, "reader connection: SO_KEEPALIVE is on");
	if (keepalive <= 0) {
		diag("SO_KEEPALIVE: expected non-zero, got %d%s", keepalive,
		     keepalive == -1 ? " (getsockopt() failed)" : "");
	}
#if defined(TCP_KEEPIDLE)
	check_sockopt(fd, IPPROTO_TCP, TCP_KEEPIDLE, 10, "first probe after 10 s idle");
#elif defined(TCP_KEEPALIVE)
	check_sockopt(fd, IPPROTO_TCP, TCP_KEEPALIVE, 10, "first probe after 10 s idle");
#else
	skip(1, "no keepalive idle time option on this platform");
#endif
#ifdef TCP_KEEPINTVL
	check_sockopt(fd, IPPROTO_TCP, TCP_KEEPINTVL, 5, "a probe every 5 s");
#else
	skip(1, "TCP_KEEPINTVL not available on this platform");
#endif
#ifdef TCP_KEEPCNT
	check_sockopt(fd, IPPROTO_TCP, TCP_KEEPCNT, 3, "3 probes");
#else
	skip(1, "TCP_KEEPCNT not available on this platform");
#endif
#ifdef TCP_USER_TIMEOUT
	check_sockopt(fd, IPPROTO_TCP, TCP_USER_TIMEOUT, 30000, "TCP_USER_TIMEOUT 30 s");
#else
	skip(1, "TCP_USER_TIMEOUT not available on this platform");
#endif
	close(fd);
	close(listener);
}

int main() {
	plan(5);
	test_init_minimal();

	test_reader_socket_has_keepalive();

	test_cleanup_minimal();
	return exit_status();
}
