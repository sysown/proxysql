"""Integration probe for a local ProxySQL binary. Uses private Unix sockets only."""
import json
import secrets
import struct
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path

import pymysql
from probe import Wire, check, server, READER_PASSWORD


@contextmanager
def proxy(binary, pgsql=False, workers=1):
    with tempfile.TemporaryDirectory(prefix="pipeline-proxy-") as workdir:
        path = Path(workdir)
        admin, frontend = str(path / "admin.sock"), str(path / "mysql.sock")
        pg_socket = path / (".s.PGSQL.5432" if pgsql else "pgsql.sock")
        config = path / "proxy.cnf"
        admin_password = secrets.token_hex(16)
        config.write_text(f'''datadir="{workdir}"
admin_variables={{ admin_credentials="admin:{admin_password}"; mysql_ifaces="{admin}" }}
mysql_variables={{ threads={workers}; interfaces="{frontend}"; monitor_enabled=false }}
pgsql_variables={{ threads=1; interfaces="{pg_socket}"; monitor_enabled=false }}
''')
        with (path / "log").open("w+") as log:
            child = subprocess.Popen([binary, "-f", "-c", str(config)], cwd=workdir, stdout=log, stderr=log)
            try:
                for _ in range(150):
                    if child.poll() is not None:
                        raise RuntimeError("ProxySQL exited")
                    if Path(admin).exists() and Path(frontend).exists() and (not pgsql or pg_socket.exists()):
                        break
                    time.sleep(0.1)
                else:
                    raise TimeoutError("ProxySQL startup")
                with pymysql.connect(unix_socket=admin, user="admin", password=admin_password, autocommit=True) as db:
                    yield db.cursor(), workdir if pgsql else frontend
                # A sanitizer can fail during shutdown after the last assertion.
                child.terminate()
                check(child.wait(timeout=10) == 0, ('ProxySQL exit', child.returncode))
            except Exception:
                log.seek(0)
                print(log.read()[-12000:], file=sys.stderr)
                raise
            finally:
                if child.poll() is None:
                    child.kill()
                    child.wait()


def counters(admin, pgsql=False):
    table = "stats_pgsql_global" if pgsql else "stats_mysql_global"
    admin.execute(f"SELECT Variable_Name,Variable_Value FROM {table} "
                  "WHERE Variable_Name LIKE 'Backend_pipeline_shadow_%'")
    return {k[len("Backend_pipeline_shadow_"):]: int(v) for k, v in admin.fetchall()}


def binary_client(db, expected_status=2):
    # PyMySQL completed authentication without CLIENT_DEPRECATE_EOF.
    wire = Wire(db._sock, expected_status)
    wire.modern = False
    return wire


def execute_number(wire, stmt, value, kind=8):
    # One parameter, an explicit integer or string type, or a repeated bind.
    types = b"" if kind is None else struct.pack("<H", kind)
    data = struct.pack("<q", value)
    if kind == 253:
        encoded = str(value).encode()
        data = bytes([len(encoded)]) + encoded
    wire.send([b"\x17" + stmt + struct.pack("<BIBB", 0, 1, 0, bool(types)) + types + data])
    rows, warnings = wire.result(1)
    check(rows == [b"\0\0" + struct.pack("<q", value)] and not warnings, (rows, warnings))


def prepared_checks(admin, frontend, db, mode, expect):
    # Hold the only backend with this statement. The second client's
    # PREPARE is served from global metadata, but its backend must miss.
    db.begin()
    first = binary_client(db, expected_status=3)
    before = counters(admin)
    stmt = first.prepare()
    execute_number(first, stmt, 10)
    expect(before, evaluated=0, ps_hits=0, ps_misses=0)
    with pymysql.connect(unix_socket=frontend, user="reader", password=READER_PASSWORD,
                         database="fixture", autocommit=True, read_timeout=8) as other:
        second = binary_client(other)
        before = counters(admin)
        shared = second.prepare()
        expect(before, evaluated=0, ps_hits=0, ps_misses=0)
        execute_number(second, shared, 11)
        before = expect(before, evaluated=1, ps_misses=1, ps_hits=0, ready=0,
                        eligible=0, completed=0, failed=0, learn_samples=0)
        execute_number(second, shared, 12, None)
        execute_number(second, shared, 13, 253)
        before = expect(before, evaluated=2, ps_hits=2, ps_misses=0, ready=2,
                        eligible=0, completed=2, learn_samples=2)
        execute_number(second, shared, 14)
        before = expect(before, ps_hits=1, ps_misses=0, eligible=1, completed=1)
        print("PASS pinned PS bypass, one miss, normal prepare, warm hits and bind type changes")

        locked = second.prepare(b"SELECT CAST(? AS SIGNED) FROM fixture.fast FOR SHARE")
        execute_number(second, locked, 15)
        expect(before, evaluated=1, reject_sql=1, ps_hits=0, ps_misses=0, eligible=0)
        mode("off")
        before = counters(admin)
        execute_number(second, shared, 16)
        expect(before, evaluated=0, ps_hits=0, ps_misses=0, eligible=0)
        print("PASS locking PS excluded and shadow off")
        mode("shadow")
        # A backend PREPARE containing @ can itself pin the session. Prepare
        # on the already pinned first session so the second uses global metadata.
        sql = b"SELECT CAST(? AS SIGNED) FROM fixture.fast WHERE @@session.autocommit=1"
        first.prepare(sql)
        variable = second.prepare(sql)
        before = counters(admin)
        execute_number(second, variable, 17)
        expect(before, evaluated=1, reject_sql=1, ps_hits=0, ps_misses=0, eligible=0)
        print("PASS prepared variable read excluded using statement digest facts")
        mode("off")
    db.rollback()


def check_31(binary):
    with proxy(binary) as (admin, _):
        admin.execute("SELECT variable_name FROM global_variables WHERE variable_name LIKE 'mysql-backend_pipeline%'")
        check(not admin.fetchall() and not counters(admin), "pipeline visible on 3.1")
        admin.execute("SELECT variable_name FROM global_variables WHERE variable_name LIKE 'pgsql-backend_pipeline%'")
        check(not admin.fetchall() and not counters(admin, pgsql=True), "PostgreSQL pipeline visible on 3.1")
        print("PASS no MySQL or PostgreSQL pipeline controls or counters on 3.1")


def run(binary):
    with proxy(binary) as (admin, frontend):
        admin.execute("SELECT variable_value FROM global_variables WHERE variable_name='mysql-backend_pipeline_mode'")
        check(admin.fetchall() == (("off",),), "default off")
        admin.execute("SELECT Variable_Name FROM stats_mysql_global WHERE Variable_Name LIKE 'Backend_pipeline_bench_%'")
        if not admin.fetchall():
            for value in ('benchmark', 'on'):
                try:
                    admin.execute("SET mysql-backend_pipeline_mode=%s", (value,))
                    admin.execute("LOAD MYSQL VARIABLES TO RUNTIME")
                except pymysql.MySQLError:
                    pass
                admin.execute("SELECT variable_value FROM runtime_global_variables "
                              "WHERE variable_name='mysql-backend_pipeline_mode'")
                check(admin.fetchone() == ("off",), 'driver enabled in normal build')
            print("PASS normal build refuses benchmark and on")
        with server() as (sock, _), pymysql.connect(unix_socket=sock, user="root", autocommit=True) as root:
            setup = root.cursor()
            setup.execute("CREATE DATABASE fixture")
            setup.execute("CREATE TABLE fixture.fast(id INT PRIMARY KEY, n INT)")
            setup.execute("INSERT INTO fixture.fast VALUES(1,12)")
            setup.execute("CREATE USER 'reader'@'localhost' IDENTIFIED WITH mysql_native_password BY %s REQUIRE SSL", (READER_PASSWORD,))
            setup.execute("GRANT SELECT ON fixture.* TO 'reader'@'localhost'")
            admin.execute("INSERT INTO mysql_servers(hostgroup_id,hostname,port,use_ssl) VALUES(17,%s,0,1)", (sock,))
            settings = {"handle_warnings": 1, "backend_pipeline": {
                "depth": 2, "warnings": "capture", "max_connections_pct": 40,
                "samples": 2, "fast_us": 1000000}}
            admin.execute("INSERT INTO mysql_hostgroup_attributes(hostgroup_id,hostgroup_settings) VALUES(17,%s)",
                          (json.dumps(settings),))
            admin.execute("LOAD MYSQL SERVERS TO RUNTIME")
            admin.execute("INSERT INTO mysql_users(username,password,default_hostgroup,default_schema) "
                          "VALUES('reader',%s,17,'fixture')", (READER_PASSWORD,))
            admin.execute("LOAD MYSQL USERS TO RUNTIME")
            rule = {"backend_pipeline": {"admission": "allow"}}
            admin.execute("INSERT INTO mysql_query_rules(rule_id,active,username,destination_hostgroup,retries,attributes,apply)"
                          " VALUES(10,1,'reader',17,0,%s,1)", (json.dumps(rule),))
            admin.execute("LOAD MYSQL QUERY RULES TO RUNTIME")
            with pymysql.connect(unix_socket=frontend, user="reader", password=READER_PASSWORD,
                                 database="fixture", autocommit=True, read_timeout=8) as db:
                cur = db.cursor()
                def lookup():
                    cur.execute("SELECT n FROM fixture.fast WHERE id=1")
                    check(cur.fetchall() == ((12,),), "lookup")
                lookup()
                initial = counters(admin)
                check(initial and not any(initial.values()), initial)
                cur.execute("SHOW SESSION STATUS LIKE 'Ssl_cipher'")
                cipher = cur.fetchone()[1]
                check(cipher, "backend TLS")
                print("PASS disabled by default, backend TLS", cipher)

                def mode(value):
                    admin.execute("SET mysql-backend_pipeline_mode=%s", (value,))
                    admin.execute("LOAD MYSQL VARIABLES TO RUNTIME")
                    admin.execute("SELECT variable_value FROM runtime_global_variables "
                                  "WHERE variable_name='mysql-backend_pipeline_mode'")
                    check(admin.fetchone() == (value,), value)

                def expect(before, **expected):
                    after = counters(admin)
                    delta = {k: v - before[k] for k, v in after.items()}
                    check(all(delta[k] == n for k, n in expected.items()), (delta, expected))
                    return after

                setup.execute("SET GLOBAL log_output='TABLE'")
                setup.execute("SET GLOBAL general_log=ON")
                mode("shadow")
                for _ in range(4):
                    lookup()
                before = expect(initial, evaluated=4, ready=4, as_is=4, completed=4, eligible=4, failed=0)
                setup.execute("SET GLOBAL general_log=OFF")
                setup.execute("SELECT argument FROM mysql.general_log WHERE command_type='Query' "
                              "AND user_host LIKE 'reader%%'")
                sent = [row[0] for row in setup.fetchall()]
                check(sent == [b"SELECT n FROM fixture.fast WHERE id=1"] * 4, sent)
                print("PASS four immediate matches, exactly four backend commands")

                cur.execute("SELECT n FROM fixture.fast WHERE id=1 /* extra */")
                check(cur.fetchall() == ((12,),), "lookup with trailing comment")
                before = expect(before, eligible=1, completed=1)
                for sql, expected in [
                    ("select  id, n  from fast where id in (1, 2) limit 1", ((1, 12),)),
                    ("SELECT * FROM fast WHERE n = '12'", ((1, 12),)),
                    ("SELECT count(*), max(n) FROM fast", ((1, 12),)),
                    # Function filtering is deferred until the parser reports calls.
                    ("SELECT ABS(-n), CONCAT('value=', n) FROM fast", ((12, "value=12"),)),
                    ("SELECT a.n FROM fast a JOIN fast b ON a.id=b.id WHERE a.id > -1", ((12,),)),
                    ("SELECT n FROM fast WHERE id=4294967296", ()),
                ]:
                    cur.execute(sql)
                    check(cur.fetchall() == expected, sql)
                before = expect(before, ready=6, eligible=6, completed=6, reject_sql=0)
                for _ in range(2):
                    cur.execute("SELECT n FROM fast UNION ALL SELECT n FROM fast")
                    check(cur.fetchall() == ((12,), (12,)), "multirow result")
                    cur.execute("SELECT REPEAT('x', 70000) FROM fast")
                    check(cur.fetchall() == (("x" * 70000,),), "large result")
                before = expect(before, eligible=4, completed=4, failed=0)
                print("PASS multirow and >64 KiB reads remain eligible")
                cur.execute("SELECT n FROM fast WHERE id=1 FOR SHARE")
                check(cur.fetchall() == ((12,),), "locking read")
                before = expect(before, reject_sql=1, ready=0)
                print("PASS varied SELECTs including ABS and CONCAT, locking read excluded")
                # Use a separate session since a variable reference can pin it.
                with pymysql.connect(unix_socket=frontend, user="reader", password=READER_PASSWORD,
                                     database="fixture", autocommit=True) as other:
                    before = counters(admin)
                    with other.cursor() as variable:
                        variable.execute("SELECT n, @@session.autocommit FROM fast")
                        check(variable.fetchall() == ((12, 1),), "session variable read")
                    expect(before, reject_sql=1, ready=0)
                print("PASS variable read excluded")
                cur.execute("START TRANSACTION")
                before = counters(admin)
                lookup()
                expect(before, evaluated=0, ready=0)
                cur.execute("ROLLBACK")
                cur.execute("SET autocommit=0")
                before = counters(admin)
                lookup()
                expect(before, ready=0)
                cur.execute("SET autocommit=1")
                print("PASS pinned transaction and autocommit off")

                cur.execute("SET SESSION sql_select_limit=0")
                before = counters(admin)
                for _ in range(2):
                    cur.execute("SELECT n FROM fixture.fast WHERE id=1")
                    check(cur.fetchall() == (), "session limit")
                expect(before, setup=1, as_is=1, completed=2)
                cur.execute("SET SESSION sql_select_limit=DEFAULT")
                lookup()
                print("PASS setup distinguished from matching nondefault state")

                # Same unqualified SQL and user, different data and learning history.
                setup.execute("CREATE DATABASE otherdb")
                setup.execute("CREATE TABLE otherdb.fast(id INT PRIMARY KEY, n VARCHAR(20))")
                setup.execute("INSERT INTO otherdb.fast VALUES(1,'other value')")
                setup.execute("GRANT SELECT ON otherdb.* TO 'reader'@'localhost'")
                unqualified = "SELECT n FROM fast WHERE id="
                before = counters(admin)
                cur.execute(unqualified + "1")
                check(cur.fetchall() == ((12,),), "default schema")
                expect(before, eligible=1, completed=1)
                rule["backend_pipeline"]["admission"] = "learn"
                admin.execute("UPDATE mysql_query_rules SET attributes=%s WHERE rule_id=10", (json.dumps(rule),))
                admin.execute("LOAD MYSQL QUERY RULES TO RUNTIME")
                before = counters(admin)
                for key in ("1", "2", "1"):
                    cur.execute(unqualified + key)
                    check(cur.fetchall() == (((12,),) if key == "1" else ()), "fixture.fast")
                before = expect(before, ready=3, eligible=1, completed=3)
                cur.execute("SELECT id, n FROM fast WHERE id=1")
                check(cur.fetchall() == ((1, 12),), "second digest")
                expect(before, ready=1, eligible=0, learn_samples=1)
                print("PASS different literals share learning, different digests do not")
                cur.execute("USE otherdb")
                before = counters(admin)
                cur.execute(unqualified + "1")
                check(cur.fetchall() == (("other value",),), "otherdb.fast")
                expect(before, ready=1, eligible=0, learn_samples=1, completed=1)
                cur.execute("USE fixture")
                before = counters(admin)
                cur.execute(unqualified + "1")
                check(cur.fetchall() == ((12,),), "fixture.fast again")
                expect(before, ready=1, eligible=1, completed=1)
                print("PASS unqualified SQL, separate schema history and string result")

                admin.execute("UPDATE mysql_query_rules SET retries=NULL WHERE rule_id=10")
                admin.execute("LOAD MYSQL QUERY RULES TO RUNTIME")
                before = counters(admin)
                cur.execute(unqualified + "1")
                check(cur.fetchall() == ((12,),), "ordinary lookup with default retries")
                expect(before, reject_policy=1, ready=0)
                print("PASS default query retries veto unqualified shadow lookup")

                admin.execute("UPDATE mysql_query_rules SET retries=0 WHERE rule_id=10")
                admin.execute("LOAD MYSQL QUERY RULES TO RUNTIME")
                before = counters(admin)
                lookup()
                lookup()
                before = expect(before, eligible=0, learn_samples=2)
                lookup()
                before = expect(before, eligible=1, completed=1)
                admin.execute("LOAD MYSQL QUERY RULES TO RUNTIME")
                lookup()
                before = expect(before, eligible=0, learn_samples=1)
                print("PASS learning, promotion and cold start after rule reload")

                # A backend error must reach the client once and reset learning.
                lookup()
                before = counters(admin)
                setup.execute("RENAME TABLE fixture.fast TO fixture.missing")
                try:
                    lookup()
                except pymysql.MySQLError as err:
                    check(err.args[0] == 1146, err)
                else:
                    raise AssertionError("missing table unexpectedly succeeded")
                setup.execute("RENAME TABLE fixture.missing TO fixture.fast")
                before = expect(before, eligible=1, failed=1, completed=0, post_pin=1)
                # The ERR left transaction status uncertain. Normal processing
                # keeps the connection attached through the next success.
                lookup()
                before = expect(before, evaluated=0, completed=0)
                lookup()
                before = expect(before, eligible=0, completed=1)
                print("PASS backend error preserved, pinned recovery bypassed, cooldown honored")

                admin.execute("INSERT INTO mysql_query_rules(rule_id,active,username,attributes,apply)"
                              " VALUES(1,1,'reader',%s,0)", (json.dumps({"backend_pipeline": {"admission": "deny"}}),))
                admin.execute("LOAD MYSQL QUERY RULES TO RUNTIME")
                lookup()
                before = expect(before, reject_policy=1, ready=0)
                admin.execute("DELETE FROM mysql_query_rules WHERE rule_id=1")
                admin.execute("LOAD MYSQL QUERY RULES TO RUNTIME")
                admin.execute("UPDATE mysql_hostgroup_attributes SET hostgroup_settings='{}' WHERE hostgroup_id=17")
                admin.execute("LOAD MYSQL SERVERS TO RUNTIME")
                lookup()
                before = expect(before, reject_policy=1, ready=0)
                settings["backend_pipeline"]["warnings"] = "ignore"

                def reload_settings():
                    admin.execute("UPDATE mysql_hostgroup_attributes SET hostgroup_settings=%s WHERE hostgroup_id=17",
                                  (json.dumps(settings),))
                    admin.execute("LOAD MYSQL SERVERS TO RUNTIME")

                reload_settings()
                lookup()
                before = expect(before, reject_policy=1, ready=0)
                settings["handle_warnings"] = 0
                reload_settings()
                lookup()
                before = expect(before, ready=1, completed=1)
                for pct in (0, 101, 2.5):
                    settings["backend_pipeline"]["max_connections_pct"] = pct
                    reload_settings()
                    lookup()
                    before = expect(before, reject_policy=1, ready=0)
                settings["backend_pipeline"]["max_connections_pct"] = 40
                reload_settings()
                lookup()
                before = expect(before, ready=1, completed=1)
                print("PASS whole-number cap from 1 through 100 required")
                settings["backend_pipeline"]["warnings"] = "preserve"
                reload_settings()
                lookup()
                before = expect(before, reject_policy=1, ready=0)
                print("PASS warning policy requires compatible explicit capture or ignore")
                mode("off")
                lookup()
                expect(before, evaluated=0, ready=0)
                print("PASS deny precedence, hostgroup opt-out and runtime off")

                settings["backend_pipeline"]["warnings"] = "capture"
                settings["handle_warnings"] = 1
                reload_settings()
                mode("shadow")
                prepared_checks(admin, frontend, db, mode, expect)

                # Shadow eligibility is independent of the live lease cap.
                # Start a new backend in a different hostgroup, so its
                # ordinary init-connect and session synchronization run first.
                admin.execute("INSERT INTO mysql_servers(hostgroup_id,hostname,port,use_ssl,max_connections) "
                              "VALUES(18,%s,0,1,1)", (sock,))
                admin.execute("INSERT INTO mysql_hostgroup_attributes(hostgroup_id,init_connect,hostgroup_settings) "
                              "VALUES(18,'DO 1',%s)", (json.dumps(settings),))
                admin.execute("LOAD MYSQL SERVERS TO RUNTIME")
                rule["backend_pipeline"]["admission"] = "allow"
                admin.execute("UPDATE mysql_query_rules SET destination_hostgroup=18,attributes=%s WHERE rule_id=10",
                              (json.dumps(rule),))
                admin.execute("LOAD MYSQL QUERY RULES TO RUNTIME")
                mode("shadow")
                with pymysql.connect(unix_socket=frontend, user="reader", password=READER_PASSWORD,
                                     database="fixture", autocommit=True, read_timeout=8) as other:
                    c = other.cursor()
                    before = counters(admin)
                    for _ in range(2):
                        c.execute("SELECT n FROM fast WHERE id=1")
                        check(c.fetchall() == ((12,),), "initialized backend read")
                    expect(before, ready=2, completed=2, setup=1, as_is=1, eligible=2)
                    print("PASS ordinary init-connect setup and shadow eligibility with one backend")

                admin.execute("SET mysql-user_variable_tracking=1")
                admin.execute("SET mysql-set_parser_algorithm=3")
                admin.execute("SET mysql-query_processor_parser=0")
                admin.execute("SET mysql-set_query_lock_on_hostgroup=1")
                admin.execute("LOAD MYSQL VARIABLES TO RUNTIME")
                with pymysql.connect(unix_socket=frontend, user="reader", password=READER_PASSWORD,
                                     database="fixture", autocommit=True, read_timeout=8) as other:
                    c = other.cursor()
                    c.execute("SET @pipeline_fixture=7")
                    before = counters(admin)
                    for _ in range(2):
                        c.execute("SELECT n FROM fast WHERE id=1")
                        check(c.fetchall() == ((12,),), "tracked user variable remains unused")
                    expect(before, ready=2, completed=2, setup=1, as_is=1, eligible=2)
                    c.execute("SELECT @pipeline_fixture")
                    check(c.fetchall() == ((7,),), "tracked user variable preserved")
                    print("PASS ordinary user-variable synchronization and independent reads")


if __name__ == "__main__":
    run(str(Path(sys.argv[1]).resolve()))
    if len(sys.argv) > 2:
        check_31(str(Path(sys.argv[2]).resolve()))
