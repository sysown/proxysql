"""PostgreSQL shadow integration on disposable servers. Run as an unprivileged user."""
import ctypes as ct
import json
import secrets
import socket
import subprocess
import sys
import tempfile
from contextlib import contextmanager, closing
from pathlib import Path

import psycopg2
import pymysql
from shadow_probe import check, counters, proxy, default_mode


@contextmanager
def postgres(control=False, tls=False):
    bindir = Path(subprocess.check_output(["pg_config", "--bindir"], text=True).strip())
    with tempfile.TemporaryDirectory(prefix="pipeline-pg-") as workdir:
        data = Path(workdir) / "data"
        subprocess.run([bindir / "initdb", "-D", data, "-U", "postgres", "--no-locale",
                        "-E", "UTF8", "--auth-local=trust", "--auth-host=scram-sha-256"],
                       check=True, stdout=subprocess.DEVNULL)
        ctl = [bindir / "pg_ctl", "-D", data, "-w"]
        if tls:
            subprocess.run(["openssl", "req", "-new", "-x509", "-nodes", "-newkey", "rsa:2048",
                            "-subj", "/CN=localhost", "-days", "1", "-keyout", data / "server.key",
                            "-out", data / "server.crt"], check=True, stderr=subprocess.DEVNULL)
            (data / "server.key").chmod(0o600)
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        subprocess.run(ctl + ["-l", data / "log", "-o", f"-k {workdir} -p {port} -h 127.0.0.1 -c ssl={'on' if tls else 'off'}",
                              "start"], check=True)
        try:
            password = secrets.token_hex(16)
            with closing(psycopg2.connect(host=workdir, port=port, dbname="postgres", user="postgres")) as db:
                db.autocommit = True
                with db.cursor() as cur:
                    cur.execute("CREATE ROLE reader LOGIN PASSWORD %s", (password,))
                    cur.execute("CREATE TABLE sample(id int PRIMARY KEY, label text)")
                    cur.execute("INSERT INTO sample VALUES (1,'one'), (2,'two')")
                    cur.execute("GRANT SELECT, UPDATE ON sample TO reader")
            yield (port, password, workdir) if control else (port, password)
        finally:
            subprocess.run(ctl + ["-m", "immediate", "stop"], check=True)


# Use the same libpq that owns psycopg2's connection. PQprepare and
# PQexecPrepared exercise Parse and Bind/Execute, unlike SQL PREPARE.
def prepared(db, name, query=None, value=b"2"):
    pq = ct.CDLL(psycopg2._psycopg.__file__)
    conn = ct.c_void_p(db.pgconn_ptr)
    pq.PQprepare.restype = pq.PQexecPrepared.restype = ct.c_void_p
    pq.PQgetvalue.restype = pq.PQresultErrorMessage.restype = ct.c_char_p
    if query:
        res = ct.c_void_p(pq.PQprepare(conn, name, query, 1, None))
    else:
        values = (ct.c_char_p * 1)(value)
        res = ct.c_void_p(pq.PQexecPrepared(conn, name, 1, values, None, None, 0))
    check(res.value, "missing libpq result")
    try:
        check(pq.PQresultStatus(res) == (1 if query else 2), pq.PQresultErrorMessage(res))
        if not query:
            check(pq.PQntuples(res) == 1 and pq.PQgetvalue(res, 0, 0) == (b"two" if value == b"2" else b"one"),
                  "incorrect prepared result")
    finally:
        pq.PQclear(res)


def run(binary, native):
    with postgres() as (port, password), proxy(binary, pgsql=True) as (admin, frontend):
        def mode(value):
            admin.execute("SET pgsql-backend_pipeline_mode=%s", (value,))
            admin.execute("LOAD PGSQL VARIABLES TO RUNTIME")
            admin.execute("SELECT variable_value FROM runtime_global_variables "
                          "WHERE variable_name='pgsql-backend_pipeline_mode'")
            check(admin.fetchone() == (str(value),), value)

        admin.execute("SELECT variable_value FROM global_variables WHERE variable_name='pgsql-backend_pipeline_mode'")
        check(admin.fetchone() == (default_mode(binary),), "tier default")
        mode(0)
        print("PASS", native, "tier default and runtime off")
        admin.execute("SET pgsql-use_native_backend_protocol=%s", ("true" if native else "false",))
        mode(0)
        admin.execute("SELECT variable_value FROM runtime_global_variables "
                      "WHERE variable_name='pgsql-use_native_backend_protocol'")
        check(admin.fetchone() == ("true" if native else "false",), "backend selection")
        admin.execute("INSERT INTO pgsql_servers(hostgroup_id,hostname,port,max_connections) "
                      "VALUES(17,'127.0.0.1',%s,4)", (port,))
        settings = {"backend_pipeline": {"depth": 8, "max_connections_pct": 50, "samples": 2}}
        admin.execute("INSERT INTO pgsql_hostgroup_attributes(hostgroup_id,hostgroup_settings) VALUES(17,%s)",
                      (json.dumps(settings),))
        admin.execute("LOAD PGSQL SERVERS TO RUNTIME")
        admin.execute("INSERT INTO pgsql_users(username,password,default_hostgroup) VALUES('reader',%s,17)",
                      (password,))
        admin.execute("LOAD PGSQL USERS TO RUNTIME")
        admin.execute("INSERT INTO pgsql_query_rules(rule_id,active,username,destination_hostgroup,attributes,apply)"
                      " VALUES(10,1,'reader',17,%s,1)", (json.dumps({"backend_pipeline": {"admission": "allow"}}),))
        admin.execute("LOAD PGSQL QUERY RULES TO RUNTIME")
        with closing(psycopg2.connect(host=frontend, port=5432, user="reader", dbname="postgres",
                                      password=password, connect_timeout=5)) as db:
            db.autocommit = True
            cur = db.cursor()
            def lookup():
                cur.execute("SELECT label FROM sample WHERE id=1")
                check(cur.fetchall() == [("one",)], "lookup")
            lookup()
            before = counters(admin, pgsql=True)
            check(before and not any(before.values()), before)
            print("PASS", native, "off", flush=True)
            mode(2)
            lookup()
            def expect(label, **expected):
                nonlocal before
                now = counters(admin, pgsql=True)
                delta = {k: v - before[k] for k, v in now.items() if v != before[k]}
                check(all(delta.get(k, 0) == v for k, v in expected.items()), (label, expected, delta))
                if expected.get("eligible") or expected.get("completed"):
                    for key in ("failed", "reject_state", "reject_sql", "reject_policy", "post_pin", "ps_misses"):
                        check(delta.get(key, 0) == expected.get(key, 0), (label, key, delta))
                print("PASS", native, label, flush=True)
                before = now

            expect("ordinary read", evaluated=1, eligible=1, as_is=1, completed=1)
            cur.execute("SELECT label FROM sample ORDER BY id")
            check(cur.fetchall() == [("one",), ("two",)], "multirow result")
            expect("multirow", eligible=1, completed=1)
            for lock in ("UPDATE", "SHARE", "NO KEY UPDATE", "KEY SHARE"):
                cur.execute("SELECT label FROM sample WHERE id=1 FOR " + lock)
                expect(lock, reject_sql=1, eligible=0)
            cur.execute("SELECT count(*), max(id) FROM sample")
            check(cur.fetchone() == (2, 2), "known aggregates")
            expect("unqualified aggregates", eligible=1, completed=1)
            cur.execute("SELECT pg_catalog.count(*), pg_catalog.max(id) FROM sample")
            check(cur.fetchone() == (2, 2), "catalog aggregates")
            expect("known aggregates", eligible=1, completed=1)
            cur.execute("SELECT COALESCE(NULL, 42)")
            check(cur.fetchone() == (42,), "SQL grammar construct")
            expect("grammar construct", eligible=1, completed=1)
            for sql in ("SELECT pg_sleep(0)", "SELECT pg_catalog.pg_sleep(0)", "SELECT random()"):
                cur.execute(sql)
                cur.fetchall()
                expect("function filtering deferred", eligible=1, completed=1)
            cur.execute("SELECT 1; SELECT 2")
            expect("multiple statements", reject_sql=1, eligible=0)
            cur.execute("BEGIN")
            before = counters(admin, pgsql=True)
            lookup()
            expect("active transaction", eligible=0)
            cur.execute("ROLLBACK")
            before = counters(admin, pgsql=True)
            try:
                cur.execute("SELECT 1/0")
                raise AssertionError("missing division error")
            except psycopg2.errors.DivisionByZero:
                pass
            expect("server error", failed=1, cooldown_starts=1)
            lookup()
            expect("next read", eligible=1)
            prepared(db, b"by_id", b"SELECT label FROM sample WHERE id=$1")
            expect("Parse", evaluated=0)
            prepared(db, b"by_id")
            expect("prepared execution", eligible=1, ps_hits=1, as_is=1, setup=0)
            for status in ("OFFLINE_SOFT", "ONLINE"):
                admin.execute("UPDATE pgsql_servers SET status=%s WHERE hostgroup_id=17", (status,))
                admin.execute("LOAD PGSQL SERVERS TO RUNTIME")
            prepared(db, b"by_id", value=b"1")
            expect("reprepare", ps_misses=1, eligible=0)
            prepared(db, b"by_id")
            expect("prepared after miss", ps_hits=1, eligible=1, completed=1)
            prepared(db, b"locked", b"SELECT label FROM sample WHERE id=$1 FOR SHARE")
            prepared(db, b"locked")
            expect("prepared lock", reject_sql=1, ps_hits=0, eligible=0)
            def rule(admission):
                attr = json.dumps({"backend_pipeline": {"admission": admission}})
                admin.execute("UPDATE pgsql_query_rules SET attributes=%s WHERE rule_id=10", (attr,))
                admin.execute("LOAD PGSQL QUERY RULES TO RUNTIME")

            rule("learn")
            lookup()
            lookup()
            expect("learn warmup", ready=2, eligible=0, learn_samples=2)
            lookup()
            expect("learn promotion", ready=1, eligible=1, learn_samples=1)
            rule("deny")
            lookup()
            expect("deny", reject_policy=1, eligible=0)
            rule("allow")
            lookup()
            expect("allow", eligible=1)
            for disable in ({"depth": 0}, {"max_connections_pct": 0}, {"enabled": False}):
                admin.execute("UPDATE pgsql_hostgroup_attributes SET hostgroup_settings=%s WHERE hostgroup_id=17",
                              (json.dumps({"backend_pipeline": disable}),))
                admin.execute("LOAD PGSQL SERVERS TO RUNTIME")
                lookup()
                expect(f"hostgroup opt-out {disable}", eligible=0, reject_policy=1)
            mode(0)
            settings["backend_pipeline"]["mode"] = 2
            admin.execute("UPDATE pgsql_hostgroup_attributes SET hostgroup_settings=%s WHERE hostgroup_id=17",
                          (json.dumps(settings),))
            admin.execute("LOAD PGSQL SERVERS TO RUNTIME")
            lookup()
            expect("hostgroup shadow overrides global off", ready=1, eligible=1)
            mode(2)
            settings["backend_pipeline"]["mode"] = 0
            admin.execute("UPDATE pgsql_hostgroup_attributes SET hostgroup_settings=%s WHERE hostgroup_id=17",
                          (json.dumps(settings),))
            admin.execute("LOAD PGSQL SERVERS TO RUNTIME")
            lookup()
            expect("hostgroup off overrides global shadow", evaluated=0, ready=0)
            settings["backend_pipeline"].pop("mode")
            cap = settings["backend_pipeline"].pop("max_connections_pct")
            admin.execute("UPDATE pgsql_hostgroup_attributes SET hostgroup_settings=%s WHERE hostgroup_id=17",
                          (json.dumps(settings),))
            admin.execute("LOAD PGSQL SERVERS TO RUNTIME")
            admin.execute("SET pgsql-backend_pipeline_max_connections_pct=0")
            admin.execute("LOAD PGSQL VARIABLES TO RUNTIME")
            lookup()
            expect("live global percentage inherited", eligible=0, reject_policy=1)
            settings["backend_pipeline"]["max_connections_pct"] = cap
            admin.execute("UPDATE pgsql_hostgroup_attributes SET hostgroup_settings=%s WHERE hostgroup_id=17",
                          (json.dumps(settings),))
            admin.execute("LOAD PGSQL SERVERS TO RUNTIME")
            lookup()
            expect("hostgroup percentage overrides global zero", ready=1, eligible=1)
            admin.execute("SET pgsql-backend_pipeline_max_connections_pct=40")
            admin.execute("LOAD PGSQL VARIABLES TO RUNTIME")
            cur.execute("SET search_path TO public")
            before = counters(admin, pgsql=True)
            lookup()
            expect("sync search_path", ready=1, setup=1, as_is=0)
            lookup()
            expect("same search_path", ready=1, as_is=1)
            mode(0)
            lookup()
            expect("off after reload", evaluated=0)


if __name__ == "__main__":
    for native in (True, False):
        run(str(Path(sys.argv[1]).resolve()), native)
