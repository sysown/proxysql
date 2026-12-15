/**
 * @file reg_test_proxy_protocol_oversized_address-t.cpp
 * @brief Verify oversized PROXY protocol v1 address fields do not corrupt ProxySQL.
 *
 * A header with an oversized address is not a valid PROXY header. From a peer that is not in
 * mysql-proxy_protocol_networks it is skipped and the connection works with the real client
 * address. From a trusted peer the connection is closed, on the MySQL listener and on the Admin
 * one. Either way ProxySQL keeps serving.
 *
 * Also covered: an address with an embedded NUL byte and a port with a leading zero are
 * malformed, and an invalid subnet list is rejected by the variable and leaves the previous
 * one in effect.
 *
 * mysql-proxy_protocol_networks is restored at the end, and before the test gives up, in both
 * scopes it touches, runtime and memory, each to the value it had.
 */

#include <string>
#include <stdio.h>
#include <arpa/inet.h>

#include "mysql.h"

#include "tap.h"
#include "command_line.h"
#include "utils.h"
#include "json.hpp"

using std::string;
using nlohmann::json;

static MYSQL* connect_admin(const CommandLine& cl) {
	MYSQL* admin = mysql_init(nullptr);
	if (!admin) {
		return nullptr;
	}

	if (!mysql_real_connect(admin, cl.host, cl.admin_username, cl.admin_password, nullptr, cl.admin_port, nullptr, 0)) {
		diag("Admin connection failed: %s", mysql_error(admin));
		mysql_close(admin);
		return nullptr;
	}

	return admin;
}

static MYSQL* connect_mysql_with_proxy_header(const CommandLine& cl, const string& header) {
	MYSQL* proxy = mysql_init(nullptr);
	if (!proxy) {
		return nullptr;
	}

	mysql_optionsv(proxy, MARIADB_OPT_PROXY_HEADER, header.c_str(), header.size());
	if (!mysql_real_connect(proxy, cl.host, cl.username, cl.password, nullptr, cl.port, nullptr, 0)) {
		diag("Connection with PROXY header failed: %s", mysql_error(proxy));
		mysql_close(proxy);
		return nullptr;
	}

	return proxy;
}

static MYSQL* connect_mysql(const CommandLine& cl) {
	MYSQL* proxy = mysql_init(nullptr);
	if (!proxy) {
		return nullptr;
	}

	if (!mysql_real_connect(proxy, cl.host, cl.username, cl.password, nullptr, cl.port, nullptr, 0)) {
		diag("Regular client connection failed: %s", mysql_error(proxy));
		mysql_close(proxy);
		return nullptr;
	}

	return proxy;
}

static MYSQL* connect_admin_with_proxy_header(const CommandLine& cl, const string& header) {
	MYSQL* admin = mysql_init(nullptr);
	if (!admin) {
		return nullptr;
	}

	mysql_optionsv(admin, MARIADB_OPT_PROXY_HEADER, header.c_str(), header.size());
	if (!mysql_real_connect(admin, cl.host, cl.admin_username, cl.admin_password, nullptr, cl.admin_port, nullptr, 0)) {
		diag("Admin connection with PROXY header failed: %s", mysql_error(admin));
		mysql_close(admin);
		return nullptr;
	}

	return admin;
}

/** First column of the first row of @p query, or "<error>". */
static string admin_value(MYSQL* admin, const string& query) {
	string value = "<error>";
	if (mysql_query(admin, query.c_str())) {
		diag("'%s' failed: %s", query.c_str(), mysql_error(admin));
		return value;
	}
	MYSQL_RES* result = mysql_store_result(admin);
	if (result) {
		MYSQL_ROW row = mysql_fetch_row(result);
		if (row && row[0]) value = row[0];
		mysql_free_result(result);
	}
	return value;
}

static bool admin_exec(MYSQL* admin, const string& query) {
	if (mysql_query(admin, query.c_str())) {
		diag("'%s' failed: %s", query.c_str(), mysql_error(admin));
		return false;
	}
	return true;
}

static string runtime_networks(MYSQL* admin) {
	return admin_value(admin, "SELECT variable_value FROM runtime_global_variables WHERE variable_name='mysql-proxy_protocol_networks'");
}

static string memory_networks(MYSQL* admin) {
	return admin_value(admin, "SELECT variable_value FROM global_variables WHERE variable_name='mysql-proxy_protocol_networks'");
}

/** Sets the variable and loads it to runtime. */
static bool set_networks(MYSQL* admin, const string& value) {
	return admin_exec(admin, "SET mysql-proxy_protocol_networks='" + value + "'")
		&& admin_exec(admin, "LOAD MYSQL VARIABLES TO RUNTIME");
}

/** Address ProxySQL recorded for the client of this session. */
static string session_client_address(MYSQL* proxy) {
	json session = fetch_internal_session(proxy, false);
	try {
		return session.at("client").at("client_addr").at("address").get<string>();
	} catch (const std::exception& e) {
		diag("no client address in the session: %s", e.what());
		return "<none>";
	}
}

static bool session_has_proxy_v1(MYSQL* proxy) {
	json session = fetch_internal_session(proxy, false);
	json::iterator client = session.find("client");

	if (client == session.end()) {
		return false;
	}

	return client->find("PROXY_V1") != client->end();
}

static bool run_select_one(MYSQL* proxy) {
	if (mysql_query(proxy, "SELECT 1")) {
		diag("'SELECT 1' failed: %s", mysql_error(proxy));
		return false;
	}

	MYSQL_RES* result = mysql_store_result(proxy);
	if (!result) {
		diag("'SELECT 1' returned no result: %s", mysql_error(proxy));
		return false;
	}

	mysql_free_result(result);
	return true;
}

int main(int argc, char** argv) {
	CommandLine cl;
	if (cl.getEnv()) {
		diag("Failed to get the required environmental variables.");
		return EXIT_FAILURE;
	}

	plan(14);

	MYSQL* admin = connect_admin(cl);
	if (!admin) {
		return exit_status();
	}
	const string orig_runtime = runtime_networks(admin);
	const string orig_memory = memory_networks(admin);
	if (orig_runtime == "<error>" || orig_memory == "<error>") {
		mysql_close(admin);
		return exit_status();
	}
	// Runtime first, then the memory value, which may have differed from it (no LOAD after it).
	auto restore = [&]() -> bool {
		const bool restored = set_networks(admin, orig_runtime)
			&& admin_exec(admin, "SET mysql-proxy_protocol_networks='" + orig_memory + "'");
		return restored && runtime_networks(admin) == orig_runtime && memory_networks(admin) == orig_memory;
	};

	string oversized_source(INET6_ADDRSTRLEN + 64, 'A');
	string header = "PROXY TCP4 " + oversized_source + " 192.168.0.11 56324 443\r\n";

	// Untrusted peer: the header is skipped whatever it contains.
	if (!set_networks(admin, "")) {
		restore();
		mysql_close(admin);
		return exit_status();
	}

	MYSQL* plain = connect_mysql(cl);
	const string real_address = plain ? session_client_address(plain) : "<none>";
	if (plain) {
		mysql_close(plain);
	}

	MYSQL* skipped = connect_mysql_with_proxy_header(cl, header);
	ok(skipped != nullptr, "Untrusted peer: oversized PROXY header does not abort the client connection");
	ok(skipped != nullptr && session_has_proxy_v1(skipped) == false, "Untrusted peer: oversized PROXY header is ignored");
	const string skipped_address = skipped ? session_client_address(skipped) : "<none>";
	ok(real_address != "<none>" && skipped_address == real_address,
		"Untrusted peer: the client address is the one of a connection without a header (%s, without header %s)",
		skipped_address.c_str(), real_address.c_str());
	ok(skipped != nullptr && run_select_one(skipped), "Untrusted peer: connection remains usable after oversized PROXY header");

	if (skipped) {
		mysql_close(skipped);
	}

	// An invalid subnet list is refused, and reported as refused: the list in effect does not
	// change, and Admin puts it back in memory instead of keeping the invalid value there.
	const bool valid_set = set_networks(admin, "198.51.100.0/24");
	set_networks(admin, "198.51.100.0/24,192.0.2.0/33");
	ok(valid_set && runtime_networks(admin) == "198.51.100.0/24" && memory_networks(admin) == "198.51.100.0/24",
		"A subnet list with an IPv4 prefix above 32 is rejected: the previous list stays in effect and in memory"
		" (runtime '%s', memory '%s')", runtime_networks(admin).c_str(), memory_networks(admin).c_str());

	// Trusted peer: a malformed header closes the connection.
	if (!set_networks(admin, "*")) {
		restore();
		mysql_close(admin);
		return exit_status();
	}

	MYSQL* malformed = connect_mysql_with_proxy_header(cl, header);
	ok(malformed == nullptr, "Trusted peer: oversized PROXY header closes the client connection");

	if (malformed) {
		mysql_close(malformed);
	}

	MYSQL* numeric = connect_mysql_with_proxy_header(cl, "PROXY TCP4 not-an-ip 192.168.0.11 56324 443\r\n");
	ok(numeric == nullptr, "Trusted peer: a source address that is not an IP address closes the client connection");

	if (numeric) {
		mysql_close(numeric);
	}

	const string nul_header = string("PROXY TCP4 192.168.0.10") + string(1, '\0') + "junk 192.168.0.11 56324 443\r\n";
	MYSQL* nul = connect_mysql_with_proxy_header(cl, nul_header);
	ok(nul == nullptr, "Trusted peer: a NUL byte inside the source address closes the client connection");

	if (nul) {
		mysql_close(nul);
	}

	MYSQL* zero = connect_mysql_with_proxy_header(cl, "PROXY TCP4 192.168.0.10 192.168.0.11 056324 443\r\n");
	ok(zero == nullptr, "Trusted peer: a port with a leading zero closes the client connection");

	if (zero) {
		mysql_close(zero);
	}

	// The Admin listener reads the same header: a valid one is accepted, a malformed one closes.
	MYSQL* admin_valid = connect_admin_with_proxy_header(cl, "PROXY TCP4 192.168.0.10 192.168.0.11 56324 443\r\n");
	ok(admin_valid != nullptr, "Admin, trusted peer: a valid PROXY header is accepted");

	if (admin_valid) {
		mysql_close(admin_valid);
	}

	MYSQL* admin_malformed = connect_admin_with_proxy_header(cl, "PROXY TCP4 not-an-ip 192.168.0.11 56324 443\r\n");
	ok(admin_malformed == nullptr, "Admin, trusted peer: a malformed PROXY header closes the connection");

	if (admin_malformed) {
		mysql_close(admin_malformed);
	}

	MYSQL* clean = connect_mysql(cl);
	ok(clean != nullptr, "Fresh client connection succeeds after malformed PROXY header");
	ok(clean != nullptr && run_select_one(clean), "Fresh client connection remains usable");

	if (clean) {
		mysql_close(clean);
	}

	ok(restore(), "mysql-proxy_protocol_networks restored in runtime ('%s') and in memory ('%s')",
		orig_runtime.c_str(), orig_memory.c_str());
	mysql_close(admin);

	return exit_status();
}
