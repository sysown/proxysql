#include "tap.h"

#include "PgSQL_Waiter_List.h"

// poll_timeout_ms() rounds a session pause up to whole milliseconds, so pool waiters
// with connect_retries_delay=1 do not turn every poll into poll(0), and keeps a zero
// timeout only while a waited pool is handing out connections.
int main() {
	plan(10);

	PgSQL_Waiter_Lists waiters;
	ok(poll_timeout_ms(1, waiters, 0) == 1, "no waiters: a 1 us pause sleeps 1 ms");
	ok(poll_timeout_ms(999, waiters, 0) == 1, "no waiters: a 999 us pause sleeps 1 ms");
	ok(poll_timeout_ms(1000, waiters, 0) == 1, "no waiters: a 1000 us pause sleeps 1 ms");
	ok(poll_timeout_ms(1001, waiters, 0) == 2, "no waiters: a 1001 us pause sleeps 2 ms");

	constexpr unsigned hid = 7;
	constexpr unsigned long long t0 = 10000000;
	HostgroupPoolStats stats;
	HostgroupPoolWait wait;
	wait.observe(&stats, t0, false, hid);
	PgSQL_Waiter_Node node;
	node.hid = hid;
	waiters.push_back(node, &wait);

	ok(poll_timeout_ms(500, waiters, t0) == 1,
		"waiter on a pool that hands out nothing: sleeps instead of poll(0)");
	stats.record_acquisition();
	ok(poll_timeout_ms(500, waiters, t0 + 100) == 0,
		"waiter on a pool that just handed out a connection: polls without sleeping");
	ok(poll_timeout_ms(500, waiters, t0 + 900) == 0,
		"still within 1 ms of the last checkout: polls without sleeping");
	ok(poll_timeout_ms(500, waiters, t0 + 1200) == 1,
		"no checkout for more than 1 ms: sleeps again");
	stats.record_acquisition();
	ok(poll_timeout_ms(1500, waiters, t0 + 1300) == 2,
		"a pause of 1 ms or more is never shortened, even on a busy pool");

	waiters.unlink(node, t0 + 2000);
	wait.finish(t0 + 2000);
	ok(waiters.empty() && poll_timeout_ms(500, waiters, t0 + 2100) == 1,
		"after the last waiter leaves, a short pause sleeps 1 ms");
	return exit_status();
}
