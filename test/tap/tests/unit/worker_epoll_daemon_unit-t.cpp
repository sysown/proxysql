#include "tap.h"
#include "private_daemon_probe.h"

int main(int argc, char** argv) {
	plan(1);
#if defined(PROXYSQL31) && defined(__linux__)
	const int result = run_private_daemon_probe(argv[0], argc > 1 ? argv[1] : nullptr, "test_worker_epoll_daemon.py");
	if (result == 77)
		skip(1, "private frontend epoll probe requires Python clients and libpq");
	else
		ok(result == 0, "both protocol workers activate frontend epoll and enforce parked session expiry");
#else
	skip(1, "frontend epoll requires Linux and ProxySQL 3.1 or later");
#endif
	return exit_status();
}
