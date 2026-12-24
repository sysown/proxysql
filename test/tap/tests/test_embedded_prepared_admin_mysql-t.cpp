#include "prepared_owned_fixture.h"
#include <mysql.h>
#include <mysqld_error.h>
#include "tap.h"
#include <cstdlib>
#include <cstring>
#include <string>
#include <unistd.h>
#include <stdexcept>
#include <vector>

static const char* required(const char* name) {
 const char* value = std::getenv(name);
 if (!value || !*value) BAIL_OUT("%s is required", name);
 return value;
}
static bool query(MYSQL* c, const std::string& sql) {
 if (mysql_query(c, sql.c_str())) { diag("query failed: %s: %s", sql.c_str(), mysql_error(c)); return false; }
 MYSQL_RES* r = mysql_store_result(c); if (r) mysql_free_result(r);
 return true;
}
static MYSQL_STMT* prepare(MYSQL* c, const std::string& sql) {
 MYSQL_STMT* s = mysql_stmt_init(c);
 if (!s) return nullptr;
 if (mysql_stmt_prepare(s, sql.data(), sql.size())) { diag("prepare failed: %s: %s", sql.c_str(), mysql_stmt_error(s)); mysql_stmt_close(s); return nullptr; }
 return s;
}

static bool admin_login_denied(const char* host, int port, const char* user, const char* password) {
 MYSQL* connection = mysql_init(nullptr);
 if (!connection) BAIL_OUT("cannot allocate a MySQL authentication test connection");
 unsigned int timeout = 3;
 mysql_options(connection, MYSQL_OPT_CONNECT_TIMEOUT, &timeout);
 const bool connected = mysql_real_connect(connection, host, user, password, nullptr, port, nullptr, 0);
 const bool denied = !connected && mysql_errno(connection) == ER_ACCESS_DENIED_ERROR;
 mysql_close(connection);
 return denied;
}

static void check_wire_statement_ids(MYSQL* connection) {
 const char unknown_id[4]{};
 const bool reset_failed =
     ma_simple_command(connection, COM_STMT_RESET, unknown_id, sizeof(unknown_id), 0, nullptr);
 ok(reset_failed && mysql_errno(connection) == ER_UNKNOWN_STMT_HANDLER,
    "COM_STMT_RESET returns 1243 for an unknown statement id");
 const bool close_sent =
     !ma_simple_command(connection, COM_STMT_CLOSE, unknown_id, sizeof(unknown_id), 1, nullptr);
 ok(close_sent && duckdb_replica_test::cell(connection, "SELECT 17") == "17",
    "COM_STMT_CLOSE for an unknown statement id sends no response before the next query");
}

static void check_legacy_transaction(MYSQL* legacy, MYSQL* admin, MYSQL* stats) {
 constexpr char sql[] = "SELECT 17";
 MYSQL_STMT* admin_read = prepare(admin, sql);
 MYSQL_STMT* stats_read = prepare(stats, sql);
 if (!admin_read || !stats_read) BAIL_OUT("cannot prepare the Admin transaction checks");
 if (!query(legacy, "SAVEPOINT mysql_admin_prepared_test"))
  BAIL_OUT("cannot open an owned Admin savepoint");
 MYSQL_STMT* during = prepare(admin, sql);
 ok(!during, "MySQL Admin refuses to prepare while another Admin client owns a savepoint");
 if (during) mysql_stmt_close(during);
 ok(mysql_stmt_execute(admin_read) != 0 &&
    !strcmp(mysql_stmt_error(admin_read), "Admin connection is in a transaction"),
    "a previously prepared MySQL Admin read refuses to join the legacy transaction");
 ok(!mysql_stmt_execute(stats_read) && !mysql_stmt_store_result(stats_read) &&
    mysql_stmt_num_rows(stats_read) == 1,
    "prepared STATS execution on the separate SQLite connection stays available");
 mysql_stmt_close(stats_read);
 if (!query(legacy, "RELEASE SAVEPOINT mysql_admin_prepared_test"))
  BAIL_OUT("cannot release the owned Admin savepoint");
 ok(!mysql_stmt_execute(admin_read) && !mysql_stmt_store_result(admin_read) &&
    mysql_stmt_num_rows(admin_read) == 1,
    "the prepared MySQL Admin read succeeds after the legacy savepoint is released");
 mysql_stmt_close(admin_read);
}

static void check_lockout_stats_refresh(MYSQL* admin) {
 const std::string table = "stats_mysql_passthrough_auth_lockouts";
 const std::string subject = "prepared_lockout_refresh_" + std::to_string(getpid());
 const std::string filter = " WHERE subject='" + subject + "'";
 for (const std::string qualifier : {"stats.", ""}) {
  const std::string sql = "SELECT subject FROM " + qualifier + table + filter;
  MYSQL_STMT* stmt = prepare(admin, sql);
  // Seed the materialized table without adding anything to the runtime failure map.
  const bool seeded = query(admin, "INSERT INTO stats." + table +
      " (scope,subject,failure_count,remaining_us) VALUES ('USER','" + subject + "',1,1000000)");
  ok(seeded && stmt && !mysql_stmt_execute(stmt) && !mysql_stmt_store_result(stmt) &&
      mysql_stmt_num_rows(stmt) == 0, "prepared Admin read refreshes %s%s", qualifier.c_str(), table.c_str());
  if (stmt) mysql_stmt_close(stmt);
  query(admin, "DELETE FROM stats." + table + filter);
 }
}

static void check_statement_limit(MYSQL* c) {
 std::vector<MYSQL_STMT*> handles;
 for (int i=0; i<128; ++i) {
  MYSQL_STMT* s=prepare(c, "SELECT 1");
  if (!s) break;
  handles.push_back(s);
 }
 ok(handles.size()==128, "Admin accepts the per-session limit of 128 prepared handles");
 MYSQL_STMT* overflow=mysql_stmt_init(c);
 const bool refused=overflow && mysql_stmt_prepare(overflow, "SELECT 1", 8)!=0;
 ok(refused, "Admin rejects a prepare above the statement limit");
 if (overflow) mysql_stmt_close(overflow);
 if (!handles.empty()) {
  mysql_stmt_close(handles.back());
  handles.pop_back();
 }
 MYSQL_STMT* recovered=prepare(c,"SELECT 1");
 ok(recovered!=nullptr, "closing a statement frees capacity");
 if (recovered) mysql_stmt_close(recovered);
 for (auto* s : handles) mysql_stmt_close(s);
}
static void check_schema_change(MYSQL* c) {
 const std::string name="admin_prepared_shape_"+std::to_string(getpid());
 if (!query(c,"CREATE TABLE "+name+" (id INTEGER)"))
  BAIL_OUT("cannot create the owned Admin schema fixture");
 MYSQL_STMT* old=prepare(c,"SELECT * FROM "+name);
 ok(old!=nullptr,"prepare against an owned Admin table");
 const bool changed=query(c,"ALTER TABLE "+name+" ADD COLUMN note TEXT");
 ok(changed && old && mysql_stmt_execute(old)!=0 && mysql_stmt_errno(old)==1615,
    "schema change requests reprepare before returning rows");
 if (old) mysql_stmt_close(old);
 MYSQL_STMT* fresh=prepare(c,"SELECT * FROM "+name);
 MYSQL_RES* fields=fresh ? mysql_stmt_result_metadata(fresh) : nullptr;
 ok(fields && mysql_num_fields(fields)==2,"reprepare reports the new Admin schema");
 if (fields) mysql_free_result(fields);
 if (fresh) mysql_stmt_close(fresh);
 ok(query(c,"DROP TABLE "+name),"drop the owned Admin schema fixture");
}
struct Cleanup {
 MYSQL* admin;
 std::string where;
 ~Cleanup() {
  query(admin, "PROXYSQL READWRITE");
  query(admin, "DELETE FROM mysql_servers WHERE " + where);
  query(admin, "LOAD MYSQL SERVERS TO RUNTIME");
 }
};
int main(int argc, char** argv) {
    prepared_owned_fixture::Fixture fixture("native", false);
 plan(NO_PLAN);
 const char* host = required("TAP_HOST");
 int port = std::atoi(required("TAP_ADMINPORT"));
 const char* au = required("TAP_ADMINUSERNAME"), *ap = required("TAP_ADMINPASSWORD");
 const char* su = required("TAP_STATSUSERNAME"), *sp = required("TAP_STATSPASSWORD");
 MYSQL* a = mysql_init(nullptr); MYSQL* st = mysql_init(nullptr);
 if (!a || !st || !mysql_real_connect(a, host, au, ap, nullptr, port, nullptr, 0) ||
     !mysql_real_connect(st, host, su, sp, nullptr, port, nullptr, 0)) BAIL_OUT("Admin/STATS connection failed");
 if (argc == 2 && !strcmp(argv[1], "--expect-legacy")) {
  for (MYSQL* connection : {a, st}) {
   MYSQL_STMT* stmt = mysql_stmt_init(connection);
   if (!stmt) BAIL_OUT("cannot allocate a MySQL prepared statement");
   const char sql[] = "SELECT ?";
   ok(mysql_stmt_prepare(stmt, sql, sizeof(sql) - 1) != 0,
      "legacy MySQL Admin/STATS rejects parameterized prepare");
   mysql_stmt_close(stmt);
   ok(duckdb_replica_test::cell(connection, "SELECT 17") == "17",
      "legacy MySQL Admin/STATS still accepts simple queries");
  }
  mysql_close(st);
  mysql_close(a);
  return exit_status();
 }
 if (fixture.admin) {
  MYSQL* frontend = duckdb_replica_test::connect(host, fixture.m, "fixture_client", "fixture_client");
  ok(frontend && admin_login_denied(host, port, "fixture_client", "fixture_client"),
     "ordinary MySQL credentials work on the frontend and are denied on the Admin listener");
  if (frontend) mysql_close(frontend);
  ok(admin_login_denied(host, port, au, "incorrect_fixture_password"),
     "MySQL Admin authentication rejects an incorrect password");
  check_legacy_transaction(fixture.admin, a, st);
 }
 check_wire_statement_ids(a);
 check_wire_statement_ids(st);
 const char role_query[] = "SELECT hostgroup_id FROM mysql_servers LIMIT 0";
 MYSQL_STMT* admin_read = prepare(a, role_query);
 MYSQL_STMT* stats_read = prepare(st, role_query);
 ok(admin_read && !stats_read, "Admin can prepare a configuration read that STATS cannot");
 if (admin_read) mysql_stmt_close(admin_read);
 if (stats_read) mysql_stmt_close(stats_read);
 // The fixture requires read-only initially disabled. Check the live Admin
 // setting before creating the cleanup guard or changing runtime state.
 if (mysql_query(a, "SHOW GLOBAL VARIABLES LIKE 'read_only'")) BAIL_OUT("cannot inspect admin read-only: %s", mysql_error(a));
 MYSQL_RES* ro_result = mysql_store_result(a);
 MYSQL_ROW ro_row = ro_result ? mysql_fetch_row(ro_result) : nullptr;
 bool initially_off = ro_row && ro_row[1] && (!strcasecmp(ro_row[1], "OFF") || !strcmp(ro_row[1], "0") || !strcasecmp(ro_row[1], "false"));
 if (ro_result) mysql_free_result(ro_result);
 if (!initially_off) BAIL_OUT("fixture requires admin read-only initially false");
 const int hg = 1900000000 + (getpid() % 1000000);
 const std::string where = "hostgroup_id=" + std::to_string(hg) + " AND hostname='127.0.0.1' AND port=1";
 try {
 Cleanup cleanup{a, where};
 MYSQL_STMT* s = prepare(a, "SELECT ?, ?, ?");
 ok(s != nullptr, "prepare parameterized SELECT");
 if (!s) throw std::runtime_error("SELECT prepare failed");
 MYSQL_RES* meta = mysql_stmt_result_metadata(s);
 ok(meta && mysql_num_fields(meta) == 3 && mysql_stmt_param_count(s) == 3, "metadata and parameter count");
 if (meta) mysql_free_result(meta);
 long long number = 42; char blob[] = {'a', '\0', 'b'}; unsigned long len = sizeof(blob); my_bool null_value = 1;
 MYSQL_BIND in[3]{}; in[0].buffer_type=MYSQL_TYPE_LONGLONG; in[0].buffer=&number;
 in[1].buffer_type=MYSQL_TYPE_NULL; in[1].is_null=&null_value;
 in[2].buffer_type=MYSQL_TYPE_BLOB; in[2].buffer=blob; in[2].buffer_length=len; in[2].length=&len;
 ok(!mysql_stmt_bind_param(s,in) && !mysql_stmt_execute(s), "execute integer, NULL and binary parameters");
 long long out_number=0; char out_blob[8]{}; unsigned long out_len=0; my_bool out_null=0;
 MYSQL_BIND out[3]{}; out[0].buffer_type=MYSQL_TYPE_LONGLONG; out[0].buffer=&out_number;
 out[1].buffer_type=MYSQL_TYPE_STRING; out[1].is_null=&out_null;
 out[2].buffer_type=MYSQL_TYPE_BLOB; out[2].buffer=out_blob; out[2].buffer_length=sizeof(out_blob); out[2].length=&out_len;
 ok(!mysql_stmt_bind_result(s,out) && !mysql_stmt_fetch(s) && out_number==42 && out_null && out_len==3 && !memcmp(blob,out_blob,3), "dynamic result preserves values");
 ok(!mysql_stmt_reset(s) && !mysql_stmt_execute(s), "reset and reexecute");
 mysql_stmt_free_result(s);
 const char chunks[] = {'x', '\0', 'y'};
 ok(!mysql_stmt_send_long_data(s, 2, chunks, 1) &&
    !mysql_stmt_send_long_data(s, 2, chunks+1, 2) &&
    !mysql_stmt_execute(s) && !mysql_stmt_bind_result(s,out) &&
    !mysql_stmt_fetch(s) && out_len==3 && !memcmp(chunks,out_blob,3),
    "prepared reads accept bounded native long data with a NUL byte");
 mysql_stmt_free_result(s);
 ok(query(a, "PROXYSQL READONLY"), "enable legacy Admin read-only mode");
 ok(!mysql_stmt_execute(s), "existing prepared SELECT remains readable in read-only mode");
 mysql_stmt_free_result(s);
 ok(query(a, "PROXYSQL READWRITE"), "restore legacy Admin read-write mode");
 mysql_stmt_close(s);
 // A SQLite CTE with VALUES exercises syntax that need not be classified by ParserSQL.
 MYSQL_STMT* cte = prepare(a, "WITH sample(x) AS (VALUES (?)) SELECT x FROM sample");
 long long cte_value = 19;
 MYSQL_BIND cte_in[1]{}; cte_in[0].buffer_type=MYSQL_TYPE_LONGLONG; cte_in[0].buffer=&cte_value;
 ok(cte && !mysql_stmt_bind_param(cte, cte_in) && !mysql_stmt_execute(cte) &&
    !mysql_stmt_store_result(cte) && mysql_stmt_num_rows(cte)==1,
    "SQLite CTE with bound VALUES prepares and executes");
 if (cte) mysql_stmt_close(cte);
 MYSQL_STMT* insert = prepare(a, "INSERT INTO mysql_servers(hostgroup_id,hostname,port) VALUES(?,?,?)");
 long long hostgroup = hg, port_value = 1;
 char hostname[] = "127.0.0.1"; unsigned long hostname_len = strlen(hostname);
 MYSQL_BIND insert_in[3]{};
 insert_in[0].buffer_type=MYSQL_TYPE_LONGLONG; insert_in[0].buffer=&hostgroup;
 insert_in[1].buffer_type=MYSQL_TYPE_STRING; insert_in[1].buffer=hostname;
 insert_in[1].buffer_length=hostname_len; insert_in[1].length=&hostname_len;
 insert_in[2].buffer_type=MYSQL_TYPE_LONGLONG; insert_in[2].buffer=&port_value;
 ok(insert && !mysql_stmt_bind_param(insert,insert_in), "prepare and bind Admin INSERT");
 ok(query(a, "PROXYSQL READONLY"), "enable read-only after preparing INSERT");
 ok(insert && mysql_stmt_execute(insert)!=0, "read-only mode denies an already prepared INSERT");
 ok(!query(a, "INSERT INTO mysql_servers(hostgroup_id,hostname,port) VALUES (" +
              std::to_string(hg) + ",'127.0.0.1',1)"), "read-only mode also denies ordinary INSERT");
 ok(query(a, "PROXYSQL READWRITE"), "restore read-write before executing INSERT");
 ok(insert && !mysql_stmt_execute(insert) && mysql_stmt_affected_rows(insert)==1 &&
    duckdb_replica_test::cell(a,"SELECT COUNT(*) FROM mysql_servers WHERE "+where)=="1",
    "bound Admin INSERT persists the row after read-write is restored");
 if (insert) mysql_stmt_close(insert);
 MYSQL_STMT* update = prepare(a, "UPDATE mysql_servers SET comment=? WHERE hostgroup_id=?");
 char comment[] = "prepared update"; unsigned long comment_len = strlen(comment);
 MYSQL_BIND update_in[2]{}; update_in[0].buffer_type=MYSQL_TYPE_STRING;
 update_in[0].buffer=comment; update_in[0].buffer_length=comment_len; update_in[0].length=&comment_len;
 update_in[1].buffer_type=MYSQL_TYPE_LONGLONG; update_in[1].buffer=&hostgroup;
 ok(update && !mysql_stmt_bind_param(update,update_in) && !mysql_stmt_execute(update) &&
    mysql_stmt_affected_rows(update)==1 &&
    duckdb_replica_test::cell(a,"SELECT comment FROM mysql_servers WHERE "+where)==comment,
    "bound Admin UPDATE changes the row");
 if (update) mysql_stmt_close(update);
 MYSQL_STMT* remove = prepare(a, "DELETE FROM mysql_servers WHERE hostgroup_id=?");
 MYSQL_BIND delete_in[1]{}; delete_in[0].buffer_type=MYSQL_TYPE_LONGLONG; delete_in[0].buffer=&hostgroup;
 ok(remove && !mysql_stmt_bind_param(remove,delete_in) && !mysql_stmt_execute(remove) &&
    mysql_stmt_affected_rows(remove)==1 &&
    duckdb_replica_test::cell(a,"SELECT COUNT(*) FROM mysql_servers WHERE "+where)=="0",
    "bound Admin DELETE removes the row");
 if (remove) mysql_stmt_close(remove);
 MYSQL_STMT* returning = prepare(a, "INSERT INTO mysql_servers(hostgroup_id,hostname,port) "
                                    "VALUES (?,'127.0.0.1',1) RETURNING hostgroup_id");
 ok(returning && !mysql_stmt_bind_param(returning, delete_in) && !mysql_stmt_execute(returning) &&
    !mysql_stmt_store_result(returning) && mysql_stmt_num_rows(returning)==1 &&
    duckdb_replica_test::cell(a,"SELECT COUNT(*) FROM mysql_servers WHERE "+where)=="1",
    "bound Admin INSERT RETURNING sends a row and commits once");
 if (returning) mysql_stmt_close(returning);
 ok(query(a,"DELETE FROM mysql_servers WHERE "+where), "clean up INSERT RETURNING row");
 MYSQL_STMT* quota_write = prepare(a, "INSERT INTO mysql_servers(hostgroup_id,hostname,port) "
                                      "VALUES (?,'127.0.0.1',1) RETURNING zeroblob(68157440)");
 ok(quota_write && !mysql_stmt_bind_param(quota_write, delete_in) && mysql_stmt_execute(quota_write) &&
    duckdb_replica_test::cell(a,"SELECT COUNT(*) FROM mysql_servers WHERE "+where)=="0",
    "Admin INSERT RETURNING rolls back on result quota failure");
 if (quota_write) mysql_stmt_close(quota_write);
 std::string stats_sql = "SELECT hostgroup FROM STATS_MYSQL_CONNECTION_POOL WHERE hostgroup=" + std::to_string(hg);
 MYSQL_STMT* stats = prepare(st,stats_sql);
 ok(stats != nullptr, "prepare STATS pool query");
 if (!stats) throw std::runtime_error("STATS prepare failed");
 ok(!mysql_stmt_execute(stats) && !mysql_stmt_store_result(stats) && mysql_stmt_num_rows(stats)==0, "pool initially empty");
 ok(query(a, "INSERT INTO mysql_servers(hostgroup_id,hostname,port) VALUES (" +
             std::to_string(hg) + ",'127.0.0.1',1)"), "legacy Admin insert still works");
 ok(query(a,"LOAD MYSQL SERVERS TO RUNTIME"), "load test server");
 ok(!mysql_stmt_execute(stats) && !mysql_stmt_store_result(stats) && mysql_stmt_num_rows(stats)==1, "STATS refreshes on each execute");
 const char* stats_write = "DELETE FROM stats_mysql_connection_pool WHERE hostgroup=?";
 MYSQL_STMT* denied=prepare(st,stats_write);
 ok(denied && !mysql_stmt_bind_param(denied, delete_in) && mysql_stmt_execute(denied)!=0,
    "SQLite denies a bound write to the STATS role");
 ok(!query(st, "DELETE FROM stats_mysql_connection_pool WHERE hostgroup="+std::to_string(hg)),
    "ordinary STATS SQL denies the same write");
 MYSQL_STMT* pragma=prepare(st,"PRAGMA query_only=OFF");
 ok(!pragma, "STATS cannot change its connection permissions with a prepared PRAGMA");
 if (pragma) mysql_stmt_close(pragma);
 // PRAGMA is not allowed on the Admin interface at all, for the admin role either.
 // Not through prepare(): it closes the statement, and the error is read from it.
 const std::string admin_pragma_sql="PRAGMA query_only=ON";
 MYSQL_STMT* admin_pragma=mysql_stmt_init(a);
 const bool admin_pragma_failed=admin_pragma && mysql_stmt_prepare(admin_pragma,admin_pragma_sql.data(),admin_pragma_sql.size())!=0;
 ok(admin_pragma_failed && mysql_stmt_errno(admin_pragma)==ER_NOT_SUPPORTED_YET && strstr(mysql_stmt_error(admin_pragma),"PRAGMA is not allowed"),
    "ADMIN cannot prepare a PRAGMA either (errno %u, '%s')",
    admin_pragma ? mysql_stmt_errno(admin_pragma) : 0, admin_pragma ? mysql_stmt_error(admin_pragma) : "no statement");
 if (admin_pragma) mysql_stmt_close(admin_pragma);
 MYSQL* after_pragma=mysql_init(nullptr);
 ok(after_pragma && mysql_real_connect(after_pragma, host, au, ap, nullptr, port, nullptr, 0) &&
    duckdb_replica_test::cell(after_pragma, "SELECT 1") == "1",
    "a new ADMIN connection runs SELECT 1 after the refused PRAGMA");
 if (after_pragma) mysql_close(after_pragma);
 if (denied) mysql_stmt_close(denied);
 mysql_stmt_close(stats);
 check_lockout_stats_refresh(a);
 check_schema_change(a);
 check_statement_limit(a);
 } catch (const std::exception& e) {
  diag("test aborted after fixture setup: %s", e.what());
  ok(false, "fixture completed");
 }
 mysql_close(st); mysql_close(a);
 return exit_status();
}
