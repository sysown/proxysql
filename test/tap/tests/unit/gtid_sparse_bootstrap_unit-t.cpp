/**
 * @file gtid_sparse_bootstrap_unit-t.cpp
 * @brief A binlog reader bootstrap (ST=) may carry several intervals per id,
 *   as @@gtid_executed does for a set with gaps (#6723).
 *
 * read_next_gtid() used to read the tokens of an entry as alternating id and
 * interval, so 'uuid:1-3:7' was rejected and a partial set was left behind.
 */

#include <cstring>
#include <string>

#include "tap.h"
#include "test_globals.h"
#include "test_init.h"

#include "GTID_Server_Data.h"
#include "MySQL_HostGroups_Manager.h"

static const char *UUID_A = "aaaaaaaa-0000-1111-2222-aaaaaaaaaaaa";
static char UUID_A_STRIPPED[] = "aaaaaaaa000011112222aaaaaaaaaaaa";
static const char *UUID_B = "bbbbbbbb-3333-4444-5555-bbbbbbbbbbbb";
static char UUID_B_STRIPPED[] = "bbbbbbbb333344445555bbbbbbbbbbbb";
static char LOOPBACK_ADDRESS[] = "127.0.0.1";

/**
 * @brief Replace the buffer of @p sd with @p msg, as if read from the reader.
 * @param sd The server data under test.
 * @param msg One or more newline-terminated messages.
 */
static void stuff_buffer(GTID_Server_Data &sd, const std::string &msg) {
	if (msg.size() > sd.size) {
		sd.resize(msg.size());
	}
	memcpy(sd.data, msg.c_str(), msg.size());
	sd.len = msg.size();
	sd.pos = 0;
}

/**
 * @brief Every interval of a sparse UUID is kept, and its gaps stay absent.
 */
static void test_sparse_uuid_set() {
	GTID_Server_Data sd(nullptr, LOOPBACK_ADDRESS, 0, 3306);
	stuff_buffer(sd, std::string("ST=") + UUID_A + ":1-3:7:10-12," + UUID_B + ":5\n");

	ok(sd.read_next_gtid() == true && sd.active == true, "sparse ST: accepted");
	ok(sd.gtid_exists(UUID_A_STRIPPED, 3) && sd.gtid_exists(UUID_A_STRIPPED, 7)
	       && sd.gtid_exists(UUID_A_STRIPPED, 10) && sd.gtid_exists(UUID_A_STRIPPED, 12),
	   "sparse ST: every interval of UUID_A is present");
	ok(!sd.gtid_exists(UUID_A_STRIPPED, 4) && !sd.gtid_exists(UUID_A_STRIPPED, 6)
	       && !sd.gtid_exists(UUID_A_STRIPPED, 8) && !sd.gtid_exists(UUID_A_STRIPPED, 13),
	   "sparse ST: the gaps stay absent");
	ok(sd.gtid_exists(UUID_B_STRIPPED, 5) && !sd.gtid_exists(UUID_B_STRIPPED, 6),
	   "sparse ST: the next entry starts with its own id");
	ok(sd.gtid_executed_to_string().find(std::string(UUID_A) + ":1-3:7:10-12") != std::string::npos,
	   "sparse ST: rendered as @@gtid_executed");
	ok(sd.events_read == 1, "sparse ST: events_read incremented once");
}

/**
 * @brief A sparse MariaDB domain keeps its gaps too.
 */
static void test_sparse_domain_set() {
	GTID_Server_Data sd(nullptr, LOOPBACK_ADDRESS, 0, 3306);
	stuff_buffer(sd, "ST=0:1-77:80\n");
	char domain[] = "0";

	ok(sd.read_next_gtid() == true && sd.gtid_flavor == GTID_ID_FLAVOR_DOMAIN
	       && sd.gtid_exists(domain, 77) && !sd.gtid_exists(domain, 78)
	       && sd.gtid_exists(domain, 80),
	   "sparse domain ST: 0:1-77:80 keeps its gap");
}

/**
 * @brief A rejected line leaves no partial set behind.
 */
static void test_rejected_line_leaves_nothing() {
	GTID_Server_Data sd(nullptr, LOOPBACK_ADDRESS, 0, 3306);
	// The second entry has an id and no interval.
	stuff_buffer(sd, std::string("ST=") + UUID_A + ":1-3," + UUID_B + "\n");

	ok(sd.read_next_gtid() == false && sd.active == false,
	   "rejected ST: an id without interval disconnects");
	ok(!sd.gtid_exists(UUID_A_STRIPPED, 1) && sd.gtid_executed_to_string().empty(),
	   "rejected ST: the entries before the bad one are not kept");
}

/**
 * @brief A second id inside an entry is not an interval.
 */
static void test_id_in_interval_position_rejected() {
	GTID_Server_Data sd(nullptr, LOOPBACK_ADDRESS, 0, 3306);
	stuff_buffer(sd, std::string("ST=") + UUID_A + ":1-3:" + UUID_B + ":5\n");

	ok(sd.read_next_gtid() == false && sd.active == false
	       && sd.gtid_executed_to_string().empty(),
	   "rejected ST: 'uuidA:1-3:uuidB:5' disconnects and keeps nothing");
}

/**
 * @brief An empty interval field is rejected, as before sparse sets were accepted.
 */
static void test_empty_interval_rejected() {
	const char *cases[] = { "1-3::7", "1-3:7:" };
	for (const char *intervals : cases) {
		GTID_Server_Data sd(nullptr, LOOPBACK_ADDRESS, 0, 3306);
		stuff_buffer(sd, std::string("ST=") + UUID_A + ":" + intervals + "\n");
		ok(sd.read_next_gtid() == false && sd.active == false
		       && sd.gtid_executed_to_string().empty(),
		   "rejected ST: 'uuid:%s' (empty field) disconnects and keeps nothing", intervals);
	}
}

static void test_empty_entries() {
	const std::string entry = std::string(UUID_A) + ":1-3";
	for (const std::string& payload : { "," + entry, entry + ",", entry + ",," + entry }) {
		GTID_Server_Data sd(nullptr, LOOPBACK_ADDRESS, 0, 3306);
		stuff_buffer(sd, "ST=" + payload + "\n");
		const bool accepted = sd.read_next_gtid();
		const std::string executed = sd.gtid_executed_to_string();
		ok(!accepted && !sd.active && executed.empty(),
			"An empty bootstrap entry in '%s' is rejected (accepted=%d active=%d executed='%s')",
			payload.c_str(), accepted, sd.active, executed.c_str());
	}
	GTID_Server_Data empty(nullptr, LOOPBACK_ADDRESS, 0, 3306);
	stuff_buffer(empty, "ST=\n");
	ok(empty.read_next_gtid() && empty.active && empty.gtid_executed_to_string().empty(),
		"An entirely empty bootstrap is valid");
}

static void test_sparse_merge() {
	GTID_Server_Data sd(nullptr, LOOPBACK_ADDRESS, 0, 3306);
	stuff_buffer(sd, std::string("ST=") + UUID_A + ":1:5:9\n");
	ok(sd.read_next_gtid(), "Initial executed intervals accepted");
	stuff_buffer(sd, std::string("ST=") + UUID_A + ":10:6-8:3:2:5:4," + UUID_A + ":20:18-19\n");
	ok(sd.read_next_gtid() && sd.gtid_executed_to_string() == std::string(UUID_A) + ":1-10:18-20",
		"Repeated and unordered intervals bridge existing ranges while retaining gaps");
	stuff_buffer(sd, std::string("ST=") + UUID_A + ":7:2-4:18-19\n");
	ok(sd.read_next_gtid() && sd.events_read == 2, "Duplicate bootstrap does not count as a new event");
}

int main() {
	plan(19);
	test_init_minimal();

	test_sparse_uuid_set();             // 6 assertions
	test_sparse_domain_set();           // 1 assertion
	test_rejected_line_leaves_nothing(); // 2 assertions
	test_id_in_interval_position_rejected(); // 1 assertion
	test_empty_interval_rejected();     // 2 assertions

	test_empty_entries();
	test_sparse_merge();

	test_cleanup_minimal();
	return exit_status();
}
