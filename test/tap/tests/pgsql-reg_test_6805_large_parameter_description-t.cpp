// Regression for #6805: a valid 56,006-byte backend ParameterDescription
// must preserve synchronization during a bulk insert in a transaction.
#include <cstring>
#include <memory>
#include <string>
#include <vector>
#include <unistd.h>

#include "command_line.h"
#include "json.hpp"
#include "pgsql_native_tier.h"

using PGConnPtr = std::unique_ptr<PGconn, decltype(&PQfinish)>;
using PGResultPtr = std::unique_ptr<PGresult, decltype(&PQclear)>;

static constexpr int ROWS = 1000;
static constexpr int COLUMNS = 14;
static constexpr int PARAMS = ROWS * COLUMNS;
static constexpr Oid INT4_OID = 23;
static constexpr Oid TEXT_OID = 25;

static PGConnPtr connect(const char* host, int port, const char* user, const char* password) {
	const std::string port_str = std::to_string(port);
	const char* keys[] = {"host", "port", "user", "password", "sslmode", "connect_timeout", nullptr};
	const char* values[] = {host, port_str.c_str(), user, password, "disable", "5", nullptr};
	return PGConnPtr(PQconnectdbParams(keys, values, 0), &PQfinish);
}

static bool expect_status(PGconn* conn, const PGResultPtr& result, ExecStatusType expected, const char* step) {
	const ExecStatusType actual = PQresultStatus(result.get());
	if (actual == expected) return true;
	diag("%s: expected %s, got %s: %s", step, PQresStatus(expected), PQresStatus(actual), PQerrorMessage(conn));
	return false;
}

static bool command(PGconn* conn, const std::string& sql, const char* tag = nullptr) {
	PGResultPtr result(PQexec(conn, sql.c_str()), &PQclear);
	if (!expect_status(conn, result, PGRES_COMMAND_OK, sql.c_str())) return false;
	if (!tag || strcmp(PQcmdStatus(result.get()), tag) == 0) return true;
	diag("%s: expected command tag %s, got %s", sql.c_str(), tag, PQcmdStatus(result.get()));
	return false;
}

static bool configure_native_mode(PGconn* admin, bool native) {
	return command(admin, native ? "SET pgsql-use_native_backend_protocol='true'"
			     : "SET pgsql-use_native_backend_protocol='false'");
}

static bool set_native_mode(PGconn* admin, bool native) {
	return configure_native_mode(admin, native) && command(admin, "LOAD PGSQL VARIABLES TO RUNTIME");
}

static bool configured_native_mode(PGconn* admin) {
	PGResultPtr result(PQexec(admin, "SELECT variable_value FROM global_variables "
		"WHERE variable_name='pgsql-use_native_backend_protocol'"), &PQclear);
	if (!expect_status(admin, result, PGRES_TUPLES_OK, "read configured backend mode") ||
		PQntuples(result.get()) != 1) {
		BAIL_OUT("could not read configured backend mode");
	}
	return strcmp(PQgetvalue(result.get(), 0, 0), "true") == 0;
}

static bool check_backend(PGconn* conn, bool native) {
	PGResultPtr result(PQexec(conn, "PROXYSQL INTERNAL SESSION"), &PQclear);
	if (!expect_status(conn, result, PGRES_TUPLES_OK, "read attached backend")) return false;
	if (PQntuples(result.get()) != 1) return false;

	try {
		const auto session = nlohmann::json::parse(PQgetvalue(result.get(), 0, 0));
		const auto& pgsql = session.at("backends").at(0).at("conn").at("pgsql");
		const auto address = pgsql.at("address").get<std::string>();
		// The address is the libpq PGconn pointer. Native connections have none.
		const bool no_pgconn = address == "(nil)" || address == "0x0" || address == "0";
		if (pgsql.at("backend_pid").get<int>() > 0 && !address.empty() && no_pgconn == native) return true;
		diag("attached backend PGconn address is %s in %s mode", address.c_str(), native ? "native" : "libpq");
	} catch (const nlohmann::json::exception& e) {
		diag("could not read attached backend: %s", e.what());
	}
	return false;
}

static bool run_bulk_insert(const CommandLine& cl, bool native) {
	const auto client = connect(cl.pgsql_host, cl.pgsql_port, cl.pgsql_username, cl.pgsql_password);
	PGconn* conn = client.get();
	if (PQstatus(conn) != CONNECTION_OK) {
		diag("client connection failed: %s", PQerrorMessage(conn));
		return false;
	}

	// Establish a backend using the current mode, then keep it attached with BEGIN.
	if (!command(conn, "/* create_new_connection=1 */ BEGIN", "BEGIN")) return false;

	// Use distinct statement text for each leg to force a backend Describe.
	const std::string table = "reg6805_" + std::to_string(getpid()) + (native ? "_native" : "_libpq");
	std::string ddl = "CREATE TEMP TABLE " + table + " (";
	for (int col = 0; col < COLUMNS; ++col) {
		if (col != 0) ddl += ',';
		ddl += 'c' + std::to_string(col) + (col % 2 == 0 ? " int4" : " text");
	}
	if (!command(conn, ddl + ") ON COMMIT DROP")) return false;

	std::string insert = "INSERT INTO " + table + " VALUES ";
	std::vector<const char*> values;
	values.reserve(PARAMS);
	for (int row = 0; row < ROWS; ++row) {
		if (row != 0) insert += ',';
		insert += '(';
		for (int col = 0; col < COLUMNS; ++col) {
			if (col != 0) insert += ',';
			insert += '$' + std::to_string(row * COLUMNS + col + 1);
			values.push_back(col % 2 == 0 ? "1" : "text");
		}
		insert += ')';
	}

	constexpr char STMT[] = "bulk_insert";
	PGResultPtr result(PQprepare(conn, STMT, insert.c_str(), 0, nullptr), &PQclear);
	if (!expect_status(conn, result, PGRES_COMMAND_OK, "prepare bulk INSERT")) return false;

	// ParameterDescription length = 4-byte length + 2-byte count + 4 bytes per OID.
	result.reset(PQdescribePrepared(conn, STMT));
	if (!expect_status(conn, result, PGRES_COMMAND_OK, "describe 14,000 parameters")) return false;
	if (PQnparams(result.get()) != PARAMS || PQnfields(result.get()) != 0) {
		diag("Describe returned %d parameters and %d result columns", PQnparams(result.get()), PQnfields(result.get()));
		return false;
	}
	for (int param = 0; param < PARAMS; ++param) {
		const Oid expected = param % 2 == 0 ? INT4_OID : TEXT_OID;
		const Oid actual = PQparamtype(result.get(), param);
		if (actual != expected) {
			diag("parameter %d has type OID %u, expected %u", param + 1, actual, expected);
			return false;
		}
	}
	if (PQtransactionStatus(conn) != PQTRANS_INTRANS) {
		diag("Describe did not leave the transaction in progress");
		return false;
	}
	if (!check_backend(conn, native)) return false;

	result.reset(PQexecPrepared(conn, STMT, PARAMS, values.data(), nullptr, nullptr, 0));
	if (!expect_status(conn, result, PGRES_COMMAND_OK, "execute bulk INSERT")) return false;
	if (std::to_string(ROWS) != PQcmdTuples(result.get())) {
		diag("INSERT returned %s affected rows, expected %d", PQcmdTuples(result.get()), ROWS);
		return false;
	}
	if (!command(conn, "COMMIT", "COMMIT") || PQtransactionStatus(conn) != PQTRANS_IDLE) {
		diag("the insert transaction did not commit cleanly");
		return false;
	}

	result.reset(PQexec(conn, "SELECT 42 FROM pg_catalog.pg_database WHERE datname=current_database()"));
	if (!expect_status(conn, result, PGRES_TUPLES_OK, "post-commit SELECT")) return false;
	return PQntuples(result.get()) == 1 && strcmp(PQgetvalue(result.get(), 0, 0), "42") == 0;
}

int main() {
	plan(3);
	CommandLine cl;
	if (cl.getEnv()) return exit_status();

	const auto admin = connect(cl.pgsql_admin_host, cl.pgsql_admin_port, cl.admin_username, cl.admin_password);
	if (PQstatus(admin.get()) != CONNECTION_OK) BAIL_OUT("admin connection failed: %s", PQerrorMessage(admin.get()));
	const bool native_supported = pgsql_native_supported(admin.get());
	const bool original_runtime_mode = pgsql_native_active(admin.get());
	const bool original_config_mode = native_supported && configured_native_mode(admin.get());

	ok((!native_supported || set_native_mode(admin.get(), false)) && run_bulk_insert(cl, false),
		"libpq backend describes and executes INSERT with 14,000 parameters in a transaction");
	if (native_supported) {
		ok(set_native_mode(admin.get(), true) && run_bulk_insert(cl, true),
			"native backend describes and executes INSERT with 14,000 parameters in a transaction");
		const bool runtime_restored = set_native_mode(admin.get(), original_runtime_mode);
		const bool config_restored = configure_native_mode(admin.get(), original_config_mode);
		ok(runtime_restored && config_restored, "restore runtime and configured backend protocol mode");
	} else {
		skip(2, "native backend protocol is unavailable on Stable");
	}
	return exit_status();
}
