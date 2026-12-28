/**
 * @file gtid_reader_keepalive_unit-t.cpp
 * @brief The connection to a binlog reader has TCP keepalive, so that a dead
 *   stream ends in a read error instead of a frozen GTID set.
 */

#include <arpa/inet.h>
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
		skip(2, "cannot open a local listener");
		if (listener >= 0) close(listener);
		return;
	}

	char loopback[] = "127.0.0.1";
	mf_unique_ptr<ev_io> watcher(new_connect_watcher(loopback, ntohs(addr.sin_port), 3306));
	ok(watcher != nullptr && int_sockopt(watcher->fd, SOL_SOCKET, SO_KEEPALIVE) == 1,
	   "reader connection: SO_KEEPALIVE is on");
#ifdef TCP_KEEPIDLE
	ok(watcher != nullptr && int_sockopt(watcher->fd, IPPROTO_TCP, TCP_KEEPIDLE) == 10,
	   "reader connection: first probe after 10 s idle");
#else
	skip(1, "TCP_KEEPIDLE not available on this platform");
#endif
	if (watcher != nullptr) {
		close(watcher->fd);
	}
	close(listener);
}

int main() {
	plan(2);
	test_init_minimal();

	test_reader_socket_has_keepalive();

	test_cleanup_minimal();
	return exit_status();
}
