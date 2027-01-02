"""Cross-session in-flight and routing checks on a private PostgreSQL server."""
import ctypes as ct
import json
import select
import sys
import time
from contextlib import ExitStack, closing, contextmanager
from pathlib import Path
import psycopg2
from pgsql_shadow_probe import postgres, prepared
from shadow_probe import proxy, check, counters

pq = ct.CDLL(psycopg2._psycopg.__file__)
pq.PQgetResult.restype = ct.c_void_p
pq.PQresultErrorField.restype = pq.PQgetvalue.restype = pq.PQresultErrorMessage.restype = ct.c_char_p
sql = "SELECT 10000 / $1::integer FROM sample WHERE id=1"

def send(db, i, ps):
    conn = ct.c_void_p(db.pgconn_ptr)
    if ps:
        values = (ct.c_char_p * 1)(str(i).encode())
        ok = pq.PQsendQueryPrepared(conn, b"lookup", 1, values, None, None, 0)
    else:
        ok = pq.PQsendQuery(conn, sql.replace("$1", str(i)).encode())
    check(ok, "send")

def receive(db, i, error=None, allow_timeout=False, expected=None):
    conn = ct.c_void_p(db.pgconn_ptr)
    res = ct.c_void_p(pq.PQgetResult(conn))
    check(res.value, "missing response")
    try:
        if allow_timeout and pq.PQresultStatus(res) == 7:
            error = b"08006"
        if error:
            check(pq.PQresultStatus(res) == 7 and pq.PQresultErrorField(res, ord("C")) == error,
                  (i, error, pq.PQresultErrorMessage(res)))
        else:
            check(pq.PQresultStatus(res) == 2, pq.PQresultErrorMessage(res))
            want = str(10000 // i).encode() if expected is None else expected
            check(pq.PQntuples(res) == 1 and pq.PQgetvalue(res, 0, 0) == want, (i, want))
    finally:
        pq.PQclear(res)
    check(not pq.PQgetResult(conn), "extra result")
    return error

def run(binary, tls):
    with postgres(True, tls) as (port, password, directory), proxy(binary, pgsql=True) as (admin, frontend), ExitStack() as stack:
        admin.execute("SET pgsql-use_native_backend_protocol='true'")
        admin.execute("SET pgsql-backend_pipeline_mode=1")
        admin.execute("LOAD PGSQL VARIABLES TO RUNTIME")
        admin.execute("INSERT INTO pgsql_servers(hostgroup_id,hostname,port,max_connections,use_ssl) VALUES(17,'127.0.0.1',%s,4,%s)", (port, int(tls)))
        admin.execute("LOAD PGSQL SERVERS TO RUNTIME")
        admin.execute("INSERT INTO pgsql_users(username,password,default_hostgroup) VALUES('reader',%s,17)", (password,))
        admin.execute("LOAD PGSQL USERS TO RUNTIME")


        def stats():
            admin.execute("SELECT Variable_Name,Variable_Value FROM stats_pgsql_global WHERE Variable_Name LIKE 'Backend_pipeline_bench_%'")
            return {k.split('_bench_')[1]: int(v) for k,v in admin.fetchall()}

        def connect(host, port, user):
            db = stack.enter_context(closing(psycopg2.connect(host=host, port=port, user=user, dbname="postgres",
                                                             password=password, connect_timeout=5)))
            db.autocommit = True
            return db
        lock = connect(directory, port, "postgres").cursor()
        clients = [connect(frontend, 5432, "reader") for _ in range(26)]
        # No explicit configuration beyond the mode and backend selection.
        # The default timing history needs 32 successful samples.
        for _ in range(12):
            for db in clients:
                check(pq.PQsendQuery(ct.c_void_p(db.pgconn_ptr),
                                     b"SELECT label FROM sample WHERE id=1"), "send default")
            for db in clients:
                receive(db, 1, expected=b"one")
            if stats()["followers"]:
                break
        check(stats()["followers"] > 0, stats())
        print("PASS PostgreSQL default learned policy without hostgroup or rule opt-in", flush=True)
        admin.execute("UPDATE pgsql_servers SET max_connections=2 WHERE hostgroup_id=17")
        settings = {"backend_pipeline": {"depth": 16, "max_connections_pct": 50, "stall_ms": 750}}
        admin.execute("INSERT INTO pgsql_hostgroup_attributes(hostgroup_id,hostgroup_settings) VALUES(17,%s)",
                      (json.dumps(settings),))
        admin.execute("LOAD PGSQL SERVERS TO RUNTIME")
        admin.execute("INSERT INTO pgsql_query_rules(rule_id,active,username,destination_hostgroup,attributes,apply)"
                      " VALUES(10,1,'reader',17,%s,1)", (json.dumps({"backend_pipeline": {"admission": "allow"}}),))
        admin.execute("LOAD PGSQL QUERY RULES TO RUNTIME")
        lock.execute("CREATE SCHEMA other")
        lock.execute("CREATE TABLE other.sample(id int PRIMARY KEY, label text)")
        lock.execute("INSERT INTO other.sample VALUES(1,'other')")
        lock.execute("GRANT USAGE ON SCHEMA other TO reader")
        lock.execute("GRANT SELECT ON other.sample TO reader")
        for i, db in enumerate(clients):
            db.cursor().execute("SET search_path=other" if i % 2 else "SET search_path=public")
        before = stats()
        for _ in range(5):
            for db in clients:
                check(pq.PQsendQuery(ct.c_void_p(db.pgconn_ptr),
                                     b"SELECT label FROM sample WHERE id=1"), "send mixed search_path")
            for i, db in enumerate(clients):
                receive(db, i, expected=b"other" if i % 2 else b"one")
        check(stats()['followers'] > before['followers'], "no followers in mixed search_path workload")
        for db in clients:
            db.cursor().execute("SET search_path TO DEFAULT")
        print("PASS mixed search_path sessions retain their own schema")
        for db in clients:
            prepared(db, b"lookup", sql.encode())
        # Warm the statement on both backends and keep both occupied
        # while independent requests queue. The SELECT 1 holders have
        # no lock on sample and cannot conflict with the control lock.
        def cache_hits():
            admin.execute("SELECT Variable_Value FROM stats_pgsql_global WHERE Variable_Name='Query_Cache_count_GET_OK'")
            return int(admin.fetchone()[0])

        def cache_sets():
            admin.execute("SELECT Variable_Value FROM stats_pgsql_global WHERE Variable_Name='Query_Cache_count_SET'")
            return int(admin.fetchone()[0])

        for mode in ("simple", "prepared", "mixed", "timeout"):
            cached = mode in ("simple", "prepared")
            admin.execute("UPDATE pgsql_query_rules SET cache_ttl=%s WHERE rule_id=10", (10000 if cached else None,))
            admin.execute("LOAD PGSQL QUERY RULES TO RUNTIME")
            sets = cache_sets()
            mixed = mode == "mixed"
            timeout = mode == "timeout"
            # Locked responses can cool either digest. Start each independent
            # scenario after that cooldown, including the mixed-error case.
            if mode != "simple":
                time.sleep(1.05)
            if timeout:
                clients = [db for db in clients if not db.closed]
            for db in clients[:2]:
                db.cursor().execute("BEGIN")
                send(db, 100, True)
                receive(db, 100)
                db.cursor().execute("ROLLBACK")
                db.cursor().execute("BEGIN")
                db.cursor().execute("SELECT 1")
            lock.execute("BEGIN")
            lock.execute("LOCK TABLE sample IN ACCESS EXCLUSIVE MODE")
            before = stats()
            evaluated = counters(admin, pgsql=True)['evaluated']
            for i, db in enumerate(clients[2:]):
                send(db, 0 if mixed and i in (3, 6) else i+1, mode == "prepared" or (mixed and i % 2))
            # Both backends are held. Even the request that establishes
            # checkout pressure must go through admission, exactly once.
            until = time.monotonic() + 2
            while counters(admin, pgsql=True)['evaluated'] < evaluated + len(clients) - 2 and time.monotonic() < until:
                time.sleep(.005)
            observed = counters(admin, pgsql=True)['evaluated'] - evaluated
            check(observed == len(clients) - 2, ("waiter admission", observed, len(clients) - 2))
            clients[0].cursor().execute("ROLLBACK")
            clients[1].cursor().execute("ROLLBACK")
            until = time.monotonic() + 1
            while True:
                blocked = {k:v-before[k] for k,v in stats().items()}
                if blocked['followers'] or time.monotonic() >= until:
                    break
                time.sleep(.01)
            check(blocked['followers'] > 0 and blocked['delivered'] == 0, (blocked, counters(admin, pgsql=True)))
            lock.execute("SELECT count(*) FROM pg_stat_activity a JOIN pg_stat_ssl s USING(pid) "
                         "WHERE usename='reader' AND wait_event_type='Lock' AND s.ssl=%s", (tls,))
            check(lock.fetchone()[0] > 0, "backend lock and transport")
            if mixed:
                clients[10].cancel()
                clients[12].close()
                time.sleep(.05)
            if timeout:
                until = time.monotonic() + 2
                while stats()['timeouts'] == before['timeouts'] and time.monotonic() < until:
                    time.sleep(.02)
                check(stats()['timeouts'] > before['timeouts'], "stall watchdog did not retire the lease")
            lock.execute("ROLLBACK")
            failures = 0
            for i, db in enumerate(clients[2:]):
                if db.closed:
                    continue
                error = None
                if mixed:
                    error = {3:b"22012", 6:b"22012", 8:b"57014"}.get(i)
                failures += receive(db, i+1, error, timeout) == b"08006"
            end = {k:v-before[k] for k,v in stats().items()}
            # The stalled query fails. The queries waiting behind it run again on an
            # ordinary checkout, which these counters do not include.
            redispatched = end['submitted'] - end['delivered'] - end['aborted'] - end['orphaned']
            check(redispatched > 0 if timeout else redispatched == 0, end)
            check(end['aborted'] == int(mixed) + failures and end['orphaned'] == int(mixed), end)
            if cached:
                check(cache_sets() > sets, ("pipeline cache population", mode, cache_sets(), sets))
                hits = cache_hits()
                for i, db in enumerate(clients[2:4], 1):
                    send(db, i, mode == "prepared")
                    receive(db, i)
                check(cache_hits() == hits + 2, ("pipeline cache reuse", mode, cache_hits(), hits))
                print("PASS pipelined", mode, "cache insertion and reuse", flush=True)
            if timeout:
                check(failures == end['timeouts'], end)
                for db in clients:
                    cur = db.cursor()
                    cur.execute("SELECT id FROM sample WHERE id=2")
                    check(cur.fetchall() == [(2,)], "reuse after timeout")
            print("PASS", "TLS" if tls else "plain", mode, "blocked", blocked, "done", end)

def isolation(binary):
    """Each client keeps its own outcome, whatever happens to the others in its batch."""
    with postgres(True, False) as (port, password, directory), proxy(binary, pgsql=True) as (admin, frontend), ExitStack() as stack:
        admin.execute("SET pgsql-use_native_backend_protocol='true'")
        admin.execute("SET pgsql-backend_pipeline_mode=0")
        admin.execute("LOAD PGSQL VARIABLES TO RUNTIME")
        admin.execute("INSERT INTO pgsql_servers(hostgroup_id,hostname,port,max_connections) VALUES(17,'127.0.0.1',%s,2)", (port,))
        admin.execute("INSERT INTO pgsql_hostgroup_attributes(hostgroup_id,hostgroup_settings) VALUES(17,%s)",
                      (json.dumps({"backend_pipeline": {"mode": 1, "depth": 16, "max_connections_pct": 50}}),))
        admin.execute("LOAD PGSQL SERVERS TO RUNTIME")
        admin.execute("INSERT INTO pgsql_users(username,password,default_hostgroup) VALUES('reader',%s,17)", (password,))
        admin.execute("LOAD PGSQL USERS TO RUNTIME")
        # Only a lost connection needs a retry budget, which is raised for that case below.
        admin.execute("INSERT INTO pgsql_query_rules(rule_id,active,username,destination_hostgroup,retries,attributes,apply)"
                      " VALUES(10,1,'reader',17,0,%s,1)", (json.dumps({"backend_pipeline": {"admission": "allow"}}),))
        admin.execute("LOAD PGSQL QUERY RULES TO RUNTIME")

        def connect(host, port, user):
            db = stack.enter_context(closing(psycopg2.connect(host=host, port=port, user=user, dbname="postgres",
                                                             password=password, connect_timeout=5)))
            db.autocommit = True
            return db
        lock, control = connect(directory, port, "postgres").cursor(), connect(directory, port, "postgres").cursor()
        clients = [connect(frontend, 5432, "reader") for _ in range(10)]
        pins, readers = clients[:2], clients[2:]

        def stats():
            admin.execute("SELECT Variable_Name,Variable_Value FROM stats_pgsql_global WHERE Variable_Name LIKE 'Backend_pipeline_bench_%'")
            return {k.split('_bench_')[1]: int(v) for k, v in admin.fetchall()}

        def ready(db):
            check(select.select([db.fileno()], [], [], 3)[0], "no answer")

        def execute(db, name=None):
            conn, text = ct.c_void_p(db.pgconn_ptr), b"SELECT label FROM sample WHERE id=1"
            values = (ct.c_char_p * 1)(b"1")
            check(pq.PQsendQueryPrepared(conn, name, 1, values, None, None, 0) if name else pq.PQsendQuery(conn, text), "send")

        @contextmanager
        def running(name=None, locked=True):
            # The first query waits for a table lock, with the others behind it.
            time.sleep(1.05)  # expire the cooldown of an earlier failure
            for db in pins:
                db.cursor().execute("BEGIN")
                db.cursor().execute("SELECT 1")
            if locked:
                lock.execute("BEGIN")
                lock.execute("LOCK TABLE sample IN ACCESS EXCLUSIVE MODE")
            before, evaluated = stats(), counters(admin, pgsql=True)['evaluated']
            try:
                for i, db in enumerate(readers, 1):
                    execute(db, name)
                    until = time.monotonic() + 2
                    while counters(admin, pgsql=True)['evaluated'] < evaluated + i and time.monotonic() < until:
                        time.sleep(.005)
                pins[0].cursor().execute("ROLLBACK")
                until = time.monotonic() + 2
                while stats()['submitted'] < before['submitted'] + len(readers) and time.monotonic() < until:
                    time.sleep(.01)
                check(stats()['submitted'] == before['submitted'] + len(readers), (before, stats()))
                pins[1].cursor().execute("ROLLBACK")
                yield
            finally:
                if locked:
                    lock.execute("ROLLBACK")

        def answers(dbs):
            for db in dbs:
                ready(db)
                receive(db, 1, expected=b"one")

        for victim, name in ((3, "waiting"), (0, "running")):
            with running():
                readers[victim].cancel()
                ready(readers[victim])
                receive(readers[victim], 1, b"57014")
                if not victim:
                    control.execute("SELECT count(*) FROM pg_stat_activity WHERE usename='reader' AND wait_event_type='Lock'")
                    check(control.fetchone()[0] <= 2, "the cancelled query still runs on the server")
            answers([db for i, db in enumerate(readers) if i != victim])
            print("PASS cancel of a", name, "client", flush=True)

        with running():
            admin.execute("UPDATE pgsql_servers SET status='OFFLINE_SOFT'")
            admin.execute("LOAD PGSQL SERVERS TO RUNTIME")
            time.sleep(.3)
        answers(readers)
        admin.execute("UPDATE pgsql_servers SET status='ONLINE'")
        admin.execute("LOAD PGSQL SERVERS TO RUNTIME")
        print("PASS OFFLINE_SOFT lets the batch finish", flush=True)

        with running():
            control.execute("ALTER SYSTEM SET default_transaction_read_only=on")
            control.execute("SELECT pg_reload_conf()")
            time.sleep(.3)
        answers(readers)
        control.execute("SET default_transaction_read_only=off")
        control.execute("ALTER SYSTEM RESET default_transaction_read_only")
        control.execute("SELECT pg_reload_conf()")
        print("PASS a setting reported by the server", flush=True)

        admin.execute("UPDATE pgsql_query_rules SET retries=1")
        admin.execute("LOAD PGSQL QUERY RULES TO RUNTIME")
        with running():
            control.execute("SELECT count(pg_terminate_backend(pid)) FROM pg_stat_activity "
                            "WHERE usename='reader' AND wait_event_type='Lock'")
            check(control.fetchone()[0] == 1, "one backend serves the batch")
            time.sleep(.3)
        answers(readers)
        print("PASS the batch is retried after its backend is terminated", flush=True)
        admin.execute("UPDATE pgsql_query_rules SET retries=0")
        admin.execute("LOAD PGSQL QUERY RULES TO RUNTIME")

        # The plan of a prepared statement can go stale on each backend once. The client
        # that meets it gets the error, like without a batch, and nobody else does.
        for db in clients:
            prepared(db, b"every", b"SELECT * FROM sample WHERE id=$1::integer")
        for db in pins:
            db.cursor().execute("BEGIN")
            execute(db, b"every")
            conn = ct.c_void_p(db.pgconn_ptr)
            while res := pq.PQgetResult(conn):
                pq.PQclear(ct.c_void_p(res))
        for db in pins:
            db.cursor().execute("ROLLBACK")
        control.execute("ALTER TABLE sample ADD COLUMN extra int")

        def outcomes():
            codes = []
            for db in readers:
                ready(db)
                conn = ct.c_void_p(db.pgconn_ptr)
                while res := pq.PQgetResult(conn):
                    res = ct.c_void_p(res)
                    codes.append(pq.PQresultErrorField(res, ord("C")))
                    pq.PQclear(res)
            return codes
        with running(b"every", locked=False):
            codes = outcomes()
        check(len(codes) == len(readers) and 1 <= len(codes) - codes.count(None) <= 2, codes)
        for _ in range(4):
            for db in readers:
                execute(db, b"every")
            codes += outcomes()
        check(len(codes) == 5 * len(readers) and len(codes) - codes.count(None) <= 2, codes)
        print("PASS a stale prepared statement is prepared again", flush=True)

        admin.execute("SELECT sqlstate,SUM(count_star) FROM stats_pgsql_errors GROUP BY sqlstate")
        recorded = {k: int(v) for k, v in admin.fetchall()}
        check(recorded.get('57014') == 2 and recorded.get('0A000', 0) >= 1, recorded)
        print("PASS errors of a batch are recorded", flush=True)


if __name__ == "__main__":
    isolation(str(Path(sys.argv[1]).resolve()))
    for tls in (False, True):
        run(str(Path(sys.argv[1]).resolve()), tls)
