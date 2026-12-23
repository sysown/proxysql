/**
 * @file proxysql_restart-t.cpp
 * @brief PROXYSQL RESTART several times in a row: no crash, and no Cluster thread survives a restart.
 *
 * The threads monitoring the Cluster peers were not waited for at shutdown. A thread sleeping during the
 * restart used modules already destroyed (crash), or continued next to the thread started by the restart.
 * The heap corruption caused by the DNS cache of the previous Monitor needed at least two restarts.
 *
 * Launches its own ProxySQL: the test harness holds an Admin connection to the shared one for the whole run.
 * Nothing listens on the port of the peers, so their threads are always sleeping before the next attempt. The
 * peers have a hostname, not an IP, to use the DNS cache.
 */
#include <cstring>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include "mysql.h"
#include "proxysql_utils.h"
#include "tap.h"
#include "command_line.h"
#include "utils.h"

using std::string;
namespace fs = std::filesystem;

static const char* HOST = "127.0.0.1";
static const int ADMIN_PORT = 26420;
static const int RESTARTS = 4;

static const char* CONFIG =
	"admin_variables=\n{\n\tadmin_credentials=\"admin:admin;radmin:radmin\"\n\tmysql_ifaces=\"127.0.0.1:26420\"\n"
	"\tpgsql_ifaces=\"\"\n\tcluster_username=\"radmin\"\n\tcluster_password=\"radmin\"\n}\n"
	"mysql_variables=\n{\n\tthreads=2\n\tinterfaces=\"127.0.0.1:26421\"\n}\n"
	"pgsql_variables=\n{\n\tthreads=2\n\tinterfaces=\"127.0.0.1:26422\"\n}\n"
	"proxysql_servers=\n(\n\t{ hostname=\"localhost\" port=26423 },\n\t{ hostname=\"localhost\" port=26424 },\n"
	"\t{ hostname=\"localhost\" port=26425 }\n)\n";

// Runs a command once the three peers are loaded. The result is not checked: ProxySQL can close the connection
// before replying. The log tells if the command was executed.
static bool run_when_ready(const char* command) {
	conn_opts_t opts { HOST, "radmin", "radmin", ADMIN_PORT, 0 };
	MYSQL* admin = wait_for_proxysql(opts, 30);
	if (admin == nullptr) return false;
	const int rc = wait_for_cond(admin, "SELECT COUNT(*)=3 FROM runtime_proxysql_servers", 10);
	if (rc == EXIT_SUCCESS) mysql_query(admin, command);
	mysql_close(admin);
	return rc == EXIT_SUCCESS;
}

int main(int, char**) {
	CommandLine cl;
	const char* workspace = getenv("WORKSPACE");
	if (cl.getEnv() || workspace == nullptr) {
		diag("Failed to get the required environmental variables.");
		return EXIT_FAILURE;
	}

	plan(3);

	string datadir { string { cl.workdir } + "proxysql_restart_XXXXXX" };
	if (mkdtemp(&datadir[0]) == nullptr) BAIL_OUT("Failed to create '%s': %s", datadir.c_str(), strerror(errno));
	const fs::path dir { datadir };
	const string cfg { (dir / "proxysql.cfg").string() };
	std::ofstream { cfg } << "datadir=\"" << datadir << "\"\n" << CONFIG;

	to_opts_t opts {};
	opts.poll_to_us = 100 * 1000;
	opts.waitpid_delay_us = 500 * 1000;
	opts.timeout_us = 180 * 1000 * 1000;
	opts.sigkill_to_us = 3000 * 1000;
	int rc = -1;
	string out, log;
	std::thread proxysql([&rc, &out, &log, &opts, &cfg, &datadir, workspace] {
		rc = wexecvp(string(workspace) + "/src/proxysql", { "-f", "-M", "-c", cfg.c_str(), "-D", datadir.c_str() },
			opts, out, log);
	});
	bool sent = true;
	for (int i = 0; sent && i < RESTARTS; i++) sent = run_when_ready("PROXYSQL RESTART");
	sent = sent && run_when_ready("PROXYSQL SHUTDOWN SLOW");
	proxysql.join();

	// Running Cluster threads at the end of each shutdown
	std::vector<int> survivors;
	int running = 0;
	std::istringstream lines { log };
	for (string line; std::getline(lines, line); ) {
		if (line.find("Cluster: starting thread for peer") != string::npos) running++;
		if (line.find("Cluster: closing thread for peer") != string::npos) running--;
		if (line.find("Shutdown completed!") != string::npos) survivors.push_back(running);
	}

	ok(sent && rc == 0, "ProxySQL restarts %d times and exits with code 0 (rc=%d)", RESTARTS, rc);
	ok(survivors.size() == 5, "The log has 5 complete shutdowns. Found: %zu", survivors.size());
	ok(survivors == std::vector<int>({ 0, 0, 0, 0, 0 }), "No Cluster thread survives a shutdown");
	if (tests_failed()) {
		for (size_t i = 0; i < survivors.size(); i++) diag("Shutdown %zu: %d threads still running", i+1, survivors[i]);
		diag("End of the ProxySQL log:\n%s", log.substr(log.size() > 6000 ? log.size() - 6000 : 0).c_str());
	}

	fs::remove_all(dir);
	return exit_status();
}
