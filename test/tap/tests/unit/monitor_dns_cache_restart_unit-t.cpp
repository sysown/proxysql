/**
 * @file monitor_dns_cache_restart_unit-t.cpp
 * @brief A thread that survives PROXYSQL RESTART must use the DNS cache of the current Monitor.
 *
 * PROXYSQL RESTART deletes GloMyMon and GloPgMon and creates new ones, while the main thread stays the same.
 * dns_lookup() and the direct cache update used to keep, per thread, the DNS cache of the first Monitor. After
 * a restart the main thread wrote in the counters of the deleted Monitor (heap corruption, the crash appeared
 * later in unrelated code), and resolved names with a cache that nobody refreshes.
 *
 * The old Monitor is not deleted here, so that a failure is a wrong result and not a crash.
 */
#include "tap.h"
#include "test_globals.h"
#include "test_init.h"
#include "proxysql.h"
#include "cpp.h"
#include "DNS_Cache.hpp"
#include "MySQL_Monitor.hpp"
#include "PgSQL_Monitor.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <string>
#include <sys/socket.h>
#include <unistd.h>

extern MySQL_Monitor* GloMyMon;
extern PgSQL_Monitor* GloPgMon;

// Connects to a listener on 127.0.0.1. The update of the cache takes the IP from the connected socket.
// The listener stays open: closing it resets a connection not accepted yet.
static int connect_to_loopback() {
	const int listener = socket(AF_INET, SOCK_STREAM, 0);
	sockaddr_in addr {};
	addr.sin_family = AF_INET;
	addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	socklen_t len = sizeof(addr);
	if (bind(listener, reinterpret_cast<sockaddr*>(&addr), len) != 0 || listen(listener, 1) != 0 ||
		getsockname(listener, reinterpret_cast<sockaddr*>(&addr), &len) != 0) {
		BAIL_OUT("Failed to create the listener: %s", strerror(errno));
	}
	const int fd = socket(AF_INET, SOCK_STREAM, 0);
	if (connect(fd, reinterpret_cast<sockaddr*>(&addr), len) != 0) {
		BAIL_OUT("Failed to connect to the listener: %s", strerror(errno));
	}
	return fd;
}

int main() {
	plan(6);
	test_init_minimal();
	test_init_hostgroups();

	GloMyMon = new MySQL_Monitor();
	GloPgMon = new PgSQL_Monitor();
	GloMyMon->dns_cache->add("db.example", { "10.0.0.1" });
	GloPgMon->dns_cache->add("db.example", { "10.0.0.1" });
	ok(MySQL_Monitor::dns_lookup("db.example", false) == "10.0.0.1", "MySQL: lookup in the first Monitor");
	ok(PgSQL_Monitor::dns_lookup("db.example", false) == "10.0.0.1", "PgSQL: lookup in the first Monitor");

	const int fd = connect_to_loopback();
	MYSQL conn {};
	conn.host = const_cast<char*>("first.example");
	conn.port = 3306;
	conn.net.fd = fd;
	MySQL_Monitor::update_dns_cache_from_mysql_conn(&conn);
	PgSQL_Monitor::update_dns_cache_from_socket("first.example", fd);

	// Same as PROXYSQL RESTART
	GloMyMon = new MySQL_Monitor();
	GloPgMon = new PgSQL_Monitor();
	GloMyMon->dns_cache->add("db.example", { "10.0.0.2" });
	GloPgMon->dns_cache->add("db.example", { "10.0.0.2" });
	std::string ip = MySQL_Monitor::dns_lookup("db.example", false);
	ok(ip == "10.0.0.2", "MySQL: after the restart the lookup uses the new Monitor. Found: '%s'", ip.c_str());
	ip = PgSQL_Monitor::dns_lookup("db.example", false);
	ok(ip == "10.0.0.2", "PgSQL: after the restart the lookup uses the new Monitor. Found: '%s'", ip.c_str());

	conn.host = const_cast<char*>("second.example");
	MySQL_Monitor::update_dns_cache_from_mysql_conn(&conn);
	PgSQL_Monitor::update_dns_cache_from_socket("second.example", fd);
	close(fd);
	ip = GloMyMon->dns_cache->lookup("second.example", nullptr);
	ok(ip == "127.0.0.1", "MySQL: after the restart the update goes to the new Monitor. Found: '%s'", ip.c_str());
	ip = GloPgMon->dns_cache->lookup("second.example", nullptr);
	ok(ip == "127.0.0.1", "PgSQL: after the restart the update goes to the new Monitor. Found: '%s'", ip.c_str());

	return exit_status();
}
