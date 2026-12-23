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
#include <memory>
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
	plan(7);
	test_init_minimal();
	test_init_hostgroups();

	const std::string old_ip { "10.0.0.1" };
	const std::string new_ip { "10.0.0.2" };
	const std::string loopback { "127.0.0.1" };

	const auto my_old = std::make_unique<MySQL_Monitor>();
	const auto pg_old = std::make_unique<PgSQL_Monitor>();
	GloMyMon = my_old.get();
	GloPgMon = pg_old.get();
	GloMyMon->dns_cache->add("db.example", { old_ip });
	GloPgMon->dns_cache->add("db.example", { old_ip });
	ok(MySQL_Monitor::dns_lookup("db.example", false) == old_ip, "MySQL: lookup in the first Monitor");
	ok(PgSQL_Monitor::dns_lookup("db.example", false) == old_ip, "PgSQL: lookup in the first Monitor");

	const int fd = connect_to_loopback();
	char first_host[] = "first.example";
	char second_host[] = "second.example";
	MYSQL conn {};
	conn.host = first_host;
	conn.port = 3306;
	conn.net.fd = fd;
	MySQL_Monitor::update_dns_cache_from_mysql_conn(&conn);
	PgSQL_Monitor::update_dns_cache_from_socket(first_host, fd);

	// Same as PROXYSQL RESTART
	auto my_new = std::make_unique<MySQL_Monitor>();
	const auto pg_new = std::make_unique<PgSQL_Monitor>();
	GloMyMon = my_new.get();
	GloPgMon = pg_new.get();
	GloMyMon->dns_cache->add("db.example", { new_ip });
	GloPgMon->dns_cache->add("db.example", { new_ip });
	std::string ip = MySQL_Monitor::dns_lookup("db.example", false);
	ok(ip == new_ip, "MySQL: after the restart the lookup uses the new Monitor. Found: '%s'", ip.c_str());
	ip = PgSQL_Monitor::dns_lookup("db.example", false);
	ok(ip == new_ip, "PgSQL: after the restart the lookup uses the new Monitor. Found: '%s'", ip.c_str());

	conn.host = second_host;
	MySQL_Monitor::update_dns_cache_from_mysql_conn(&conn);
	PgSQL_Monitor::update_dns_cache_from_socket(second_host, fd);
	close(fd);
	ip = GloMyMon->dns_cache->lookup(second_host, nullptr);
	ok(ip == loopback, "MySQL: after the restart the update goes to the new Monitor. Found: '%s'", ip.c_str());
	ip = GloPgMon->dns_cache->lookup(second_host, nullptr);
	ok(ip == loopback, "PgSQL: after the restart the update goes to the new Monitor. Found: '%s'", ip.c_str());

	// During a restart there is no Monitor between the old one and the new one
	GloMyMon = nullptr;
	GloPgMon = nullptr;
	my_new.reset();
	ip = MySQL_Monitor::dns_lookup("db.example", false);
	ok(ip.empty(), "MySQL: no lookup in a deleted Monitor. Found: '%s'", ip.c_str());

	return exit_status();
}
