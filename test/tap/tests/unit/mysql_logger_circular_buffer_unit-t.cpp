/**
 * @file mysql_logger_circular_buffer_unit-t.cpp
 * @brief Unit tests for MySQL_Logger_CircularBuffer, the in-memory event buffer
 *        behind mysql-eventslog_buffer_history_size and DUMP EVENTSLOG.
 *
 * The buffer used to drop one event only when its fill was exactly equal to the
 * limit. After mysql-eventslog_buffer_history_size was lowered below the current
 * fill, that never happened again, and the buffer grew without bound until
 * DUMP EVENTSLOG emptied it. Inserting with a limit of 0 on an empty buffer
 * also called front() on an empty deque.
 *
 * Tests cover:
 *   - a new buffer holds no events, whatever its limit
 *   - lowering the limit trims the oldest events and counts them as dropped
 *   - after lowering, the buffer never holds more than the new limit
 *   - the events kept are the newest ones, oldest first
 *   - a limit of 0 drops the inserted event, also on an empty buffer
 */

#include "tap.h"
#include "test_globals.h"
#include "test_init.h"

#include "proxysql.h"
#include "cpp.h"
#include "MySQL_Logger.hpp"

#include <memory>
#include <vector>

namespace {

char tmpl_user[] = "user";
char tmpl_schema[] = "schema";
char tmpl_client[] = "127.0.0.1:3306";

/**
 * @brief Builds an event the buffer owns.
 *
 * The copy constructor duplicates the strings and sets free_on_delete, like the
 * events log_request() inserts, so an event the buffer leaks is a real leak.
 */
std::unique_ptr<MySQL_Event> new_event() {
	MySQL_Event tmpl(PROXYSQL_COM_QUERY, 1, tmpl_user, tmpl_schema, 1, 2, 0,
		tmpl_client, sizeof(tmpl_client) - 1);
	return std::make_unique<MySQL_Event>(tmpl);
}

/** @brief Inserts @p count events and appends their addresses to @p inserted. */
void insert_n(MySQL_Logger_CircularBuffer& cb, size_t count, std::vector<MySQL_Event*>* inserted = nullptr) {
	for (size_t i = 0; i < count; i++) {
		auto ev = new_event();
		if (inserted) {
			inserted->push_back(ev.get());
		}
		cb.insert(ev.release());
	}
}

/** @brief Frees the events get_all_events() handed over. */
void free_events(std::vector<MySQL_Event*>& events) {
	for (MySQL_Event* ev : events) {
		std::unique_ptr<MySQL_Event> owner(ev);
	}
	events.clear();
}

void test_new_buffer_is_empty() {
	MySQL_Logger_CircularBuffer cb(5);
	ok(cb.size() == 0, "a new buffer with limit 5 holds no events (size=%zu)", cb.size());
	std::vector<MySQL_Event*> drained {};
	cb.get_all_events(drained);
	ok(drained.empty(), "draining a new buffer returns no events (got %zu)", drained.size());
	free_events(drained);
}

void test_lowered_limit() {
	MySQL_Logger_CircularBuffer cb(0);
	std::vector<MySQL_Event*> inserted {};
	cb.setBufferSize(200);
	insert_n(cb, 200, &inserted);
	ok(cb.size() == 200 && cb.getEventsDroppedCount() == 0,
		"200 events fit a limit of 200 (size=%zu dropped=%llu)",
		cb.size(), cb.getEventsDroppedCount());

	cb.setBufferSize(100);
	ok(cb.size() == 100, "lowering the limit to 100 trims the buffer to 100 (size=%zu)", cb.size());
	ok(cb.getEventsDroppedCount() == 100,
		"the 100 trimmed events count as dropped (dropped=%llu)", cb.getEventsDroppedCount());

	insert_n(cb, 50, &inserted);
	ok(cb.size() == 100, "50 more inserts keep the buffer at the limit of 100 (size=%zu)", cb.size());
	ok(cb.getEventsAddedCount() == 250 && cb.getEventsDroppedCount() == 150,
		"added=250 dropped=150 after the extra inserts (added=%llu dropped=%llu)",
		cb.getEventsAddedCount(), cb.getEventsDroppedCount());

	// The 100 events still buffered are alive, so their addresses are unique.
	std::vector<MySQL_Event*> kept(inserted.begin() + 150, inserted.end());
	std::vector<MySQL_Event*> drained {};
	cb.get_all_events(drained);
	ok(drained == kept, "the buffer kept the newest 100 events, oldest first (drained %zu)",
		drained.size());
	free_events(drained);
}

void test_zero_limit() {
	MySQL_Logger_CircularBuffer cb(0);
	cb.setBufferSize(10);
	insert_n(cb, 10);
	cb.setBufferSize(0);
	ok(cb.size() == 0 && cb.getEventsDroppedCount() == 10,
		"a limit of 0 empties a full buffer (size=%zu dropped=%llu)",
		cb.size(), cb.getEventsDroppedCount());

	insert_n(cb, 3);
	ok(cb.size() == 0 && cb.getEventsAddedCount() == 13 && cb.getEventsDroppedCount() == 13,
		"with a limit of 0 every insert is dropped (size=%zu added=%llu dropped=%llu)",
		cb.size(), cb.getEventsAddedCount(), cb.getEventsDroppedCount());

	// log_request() reads the limit before insert() takes the lock, so insert()
	// can run on an empty buffer whose limit just became 0.
	MySQL_Logger_CircularBuffer empty_cb(0);
	insert_n(empty_cb, 1);
	ok(empty_cb.size() == 0 && empty_cb.getEventsDroppedCount() == 1,
		"an insert into an empty buffer with limit 0 is dropped (size=%zu dropped=%llu)",
		empty_cb.size(), empty_cb.getEventsDroppedCount());
}

} // namespace

int main() {
	plan(11);
	test_init_minimal();

	test_new_buffer_is_empty();
	test_lowered_limit();
	// Last: without the fix it calls front() on an empty deque.
	test_zero_limit();

	test_cleanup_minimal();
	return exit_status();
}
