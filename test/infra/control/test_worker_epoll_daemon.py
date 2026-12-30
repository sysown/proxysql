"""Exercise the adaptive frontend watcher on a private daemon."""
import ctypes
import ctypes.util
import os
from pathlib import Path
import shutil
import subprocess
import sys
import threading
import time
import unittest

from test_module_lifecycle import IsolatedDaemonTest
from test_module_startup import thread_names

try:
    import pymysql
except ImportError:
    pymysql = None


# The worker updates its clock once per loop, so its time can trail the test's by this much.
CLOCK_SLACK_MS = 100
# A queued query's time must reach this while it waits; it would stay at 0 with no start recorded.
QUEUED_MIN_MS = 300
PGRES_TUPLES_OK = 2
# Homebrew does not install libpq where find_library() looks.
LIBPQ = os.environ.get("PROXYSQL_TEST_LIBPQ") or ctypes.util.find_library("pq")


def wait_for(predicate, description, seconds=15):
    until = time.monotonic() + seconds
    while time.monotonic() < until:
        if predicate():
            return
        time.sleep(0.05)
    raise AssertionError(description)


class WorkerEpoll(IsolatedDaemonTest):
    def watched_frontends(self, daemon):
        # The private daemon has one worker per protocol. Both engine mode
        # and the number of registered frontend FDs are observable on Linux.
        if sys.platform != "linux":
            # lsof shows the worker's kqueue but not what it watches: with it, assume every client.
            return sys.maxsize if self.kqueues(daemon) > self.other_kqueues else 0
        fdinfo = Path(f"/proc/{daemon.process.pid}/fdinfo")
        counts = []
        for entry in fdinfo.iterdir():
            try:
                if os.readlink(entry.parent.parent / "fd" / entry.name) == "anon_inode:[eventpoll]":
                    counts.append(entry.read_text().count("tfd:"))
            except FileNotFoundError:
                pass
        return max(counts, default=0)

    def kqueues(self, daemon):
        listing = subprocess.run(["lsof", "-n", "-P", "-p", str(daemon.process.pid)],
                                 capture_output=True, text=True, timeout=10).stdout
        return sum("KQUEUE" in line.split() for line in listing.splitlines())

    def clients(self, daemon, protocol):
        sql = f"SELECT count(*) FROM stats_{protocol}_processlist WHERE user='worker_epoll'"
        return int(daemon.query(sql).stdout.strip())

    def non_idle(self, daemon, protocol):
        return int(daemon.query(f"SELECT Variable_Value FROM stats_{protocol}_global "
                                "WHERE Variable_Name='Client_Connections_non_idle'").stdout.strip())

    def expect_non_idle(self, daemon, protocol, count, description):
        # Workers update the counter once per second: don't accept a value from before the last change.
        time.sleep(2.2)
        wait_for(lambda: self.non_idle(daemon, protocol) == count, description)

    def configure(self, daemon, protocol):
        if sys.platform != "linux":
            self.other_kqueues = self.kqueues(daemon)
        daemon.query(
            f"INSERT INTO {protocol}_users (username,password,default_hostgroup) "
            "VALUES ('worker_epoll','worker_epoll',0)")
        daemon.query(f"LOAD {protocol.upper()} USERS TO RUNTIME")
        daemon.query(f"SET {protocol}-wait_timeout=60000")
        daemon.query(f"SET {protocol}-session_idle_ms=1")
        daemon.query(f"SET {protocol}-session_idle_show_processlist=true")
        daemon.query(f"LOAD {protocol.upper()} VARIABLES TO RUNTIME")

    def test_mysql(self):
        daemon = self.daemon()
        self.configure(daemon, "mysql")
        clients = []
        try:
            for _ in range(150):
                clients.append(pymysql.connect(host="127.0.0.1", port=daemon.mysql,
                                               user="worker_epoll", password="worker_epoll",
                                               connect_timeout=3, read_timeout=3, autocommit=True))
            wait_for(lambda: self.watched_frontends(daemon) >= 150,
                     "worker did not enter frontend epoll mode")
            wait_for(lambda: self.clients(daemon, "mysql") == 150, "clients missing from processlist")
            with clients[0].cursor() as cur:
                cur.execute("SET SESSION wait_timeout=1")
            wait_for(lambda: self.clients(daemon, "mysql") == 149, "session timeout did not expire")
            with self.assertRaises(pymysql.Error):
                clients[0].ping(reconnect=False)
            for client in clients[1:]:
                client.ping(reconnect=False)
            daemon.query("SET mysql-wait_timeout=1000")
            daemon.query("LOAD MYSQL VARIABLES TO RUNTIME")
            wait_for(lambda: self.clients(daemon, "mysql") == 0, "parked MySQL clients did not expire")
        finally:
            for client in clients:
                if client.open:
                    client.close()

    def libpq(self):
        libpq = ctypes.CDLL(LIBPQ)
        for name, args, res in (("PQconnectdb", [ctypes.c_char_p], ctypes.c_void_p),
                                ("PQstatus", [ctypes.c_void_p], ctypes.c_int),
                                ("PQfinish", [ctypes.c_void_p], None),
                                ("PQexec", [ctypes.c_void_p, ctypes.c_char_p], ctypes.c_void_p),
                                ("PQgetvalue", [ctypes.c_void_p, ctypes.c_int, ctypes.c_int], ctypes.c_char_p),
                                ("PQclear", [ctypes.c_void_p], None),
                                ("PQresultStatus", [ctypes.c_void_p], ctypes.c_int),
                                ("PQsendQuery", [ctypes.c_void_p, ctypes.c_char_p], ctypes.c_int),
                                ("PQsendQueryParams", [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_int,
                                                       ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
                                                       ctypes.c_void_p, ctypes.c_int], ctypes.c_int)):
            getattr(libpq, name).argtypes = args
            getattr(libpq, name).restype = res
        return libpq

    def pgsql_epoll_clients(self, daemon, libpq, clients):
        # 150 PostgreSQL clients put the daemon's one PostgreSQL worker in frontend epoll mode.
        conninfo = (f"host=127.0.0.1 port={daemon.pgsql} user=worker_epoll password=worker_epoll "
                    "dbname=worker_epoll sslmode=disable connect_timeout=3").encode()
        for _ in range(150):
            conn = libpq.PQconnectdb(conninfo)
            if conn:
                clients.append(conn)
            self.assertTrue(conn and libpq.PQstatus(conn) == 0, "PostgreSQL connection failed")
            if len(clients) == 1:
                self.expect_non_idle(daemon, "pgsql", 0, "idle client counted as non idle")
        wait_for(lambda: self.watched_frontends(daemon) >= 150,
                 "worker did not enter frontend epoll mode")

    def test_idle_threads_option_is_ignored(self):
        def threads(daemon):
            return sorted(thread_names(Path(f"/proc/{daemon.process.pid}/task")))

        plain = self.daemon()
        self.assertNotIn("--idle-threads", plain.output())
        daemon = self.daemon(extra_args=["--idle-threads"])
        wait_for(lambda: threads(daemon) == threads(plain), "--idle-threads started more threads")
        self.configure(daemon, "mysql")
        daemon.query("SET mysql-session_idle_show_processlist=false")
        daemon.query("SET mysql-connect_timeout_server_max=60000")
        daemon.query("LOAD MYSQL VARIABLES TO RUNTIME")
        clients = []
        try:
            def connect(total):
                while len(clients) < total:
                    clients.append(pymysql.connect(host="127.0.0.1", port=daemon.mysql,
                                                   user="worker_epoll", password="worker_epoll",
                                                   connect_timeout=3, read_timeout=60, autocommit=True))
            # Below the epoll threshold the worker keeps polling, idle clients are hidden all the same.
            connect(1)
            wait_for(lambda: self.clients(daemon, "mysql") == 0, "idle client still visible")
            self.expect_non_idle(daemon, "mysql", 0, "idle client counted as non idle")
            clients[0].ping(reconnect=False)
            # No server is configured, so the query waits for one until it is killed: its client is not idle.
            outcome = []
            def run_query():
                try:
                    outcome.append(clients[0].query("SELECT 1"))
                except pymysql.Error as error:
                    outcome.append(error)
            query = threading.Thread(target=run_query)
            query.start()
            self.expect_non_idle(daemon, "mysql", 1, "client with a running query not counted")
            connect(20)
            wait_for(lambda: self.watched_frontends(daemon) >= 20, "worker did not enter frontend epoll mode")
            self.expect_non_idle(daemon, "mysql", 1, "only the running query should be counted")
            self.assertEqual(outcome, [], "the query ended too early")
            daemon.query(f"KILL CONNECTION {clients[0].thread_id()}")
            query.join()
            self.assertIsInstance(outcome[0], pymysql.Error)
            wait_for(lambda: self.clients(daemon, "mysql") == 0, "parked clients still visible")
            self.expect_non_idle(daemon, "mysql", 0, "parked clients counted as non idle")
        finally:
            for client in clients:
                client.close()

    def test_pgsql(self):
        daemon = self.daemon()
        self.configure(daemon, "pgsql")
        libpq = self.libpq()
        clients = []
        try:
            self.pgsql_epoll_clients(daemon, libpq, clients)
            wait_for(lambda: self.clients(daemon, "pgsql") == 150, "clients missing from processlist")
            self.expect_non_idle(daemon, "pgsql", 0, "parked clients counted as non idle")
            daemon.query("SET pgsql-session_idle_show_processlist=false")
            daemon.query("LOAD PGSQL VARIABLES TO RUNTIME")
            wait_for(lambda: self.clients(daemon, "pgsql") == 0, "parked clients still visible")
            daemon.query("SET pgsql-session_idle_show_processlist=true")
            daemon.query("LOAD PGSQL VARIABLES TO RUNTIME")
            wait_for(lambda: self.clients(daemon, "pgsql") == 150, "parked clients missing")
            daemon.query("SET pgsql-wait_timeout=1000")
            daemon.query("LOAD PGSQL VARIABLES TO RUNTIME")
            wait_for(lambda: self.clients(daemon, "pgsql") == 0, "parked PostgreSQL clients did not expire")
        finally:
            for conn in clients:
                libpq.PQfinish(conn)

    def test_pgsql_queued_time(self):
        # A client queued for a backend connection is outside poll() in frontend epoll mode. Its
        # stats_pgsql_processlist time must count from the query it waits for, not from the start of
        # its session. The daemon has no PostgreSQL server, so the query waits.
        daemon = self.daemon()
        self.configure(daemon, "pgsql")
        libpq = self.libpq()
        clients = []
        try:
            self.pgsql_epoll_clients(daemon, libpq, clients)
            # One simple and one extended-protocol query, each from a client idle since it connected.
            senders = (("simple", clients[0], lambda c: libpq.PQsendQuery(c, b"SELECT 1")),
                       ("extended", clients[1],
                        lambda c: libpq.PQsendQueryParams(c, b"SELECT 1", 0, None, None, None, None, 0)))
            sessions = {}
            for name, conn, _ in senders:
                # ProxySQL answers SELECT pg_backend_pid() itself, with the processlist SessionID.
                res = libpq.PQexec(conn, b"SELECT pg_backend_pid()")
                status = libpq.PQresultStatus(res)
                value = libpq.PQgetvalue(res, 0, 0) if status == PGRES_TUPLES_OK else None
                libpq.PQclear(res)
                self.assertIsNotNone(value, f"{name}: SELECT pg_backend_pid() failed (status {status})")
                sessions[name] = value.decode()
            time.sleep(1.5)  # not a wait for a condition: the sessions must be older than their queries
            for name, conn, send in senders:
                sent = time.monotonic()
                self.assertEqual(send(conn), 1, f"{name} query not sent")
                sql = ("SELECT time_ms FROM stats_pgsql_processlist "
                       f"WHERE SessionID={sessions[name]} AND command='Connect'")
                wait_for(lambda: daemon.query(sql).stdout.strip() != "", f"the {name} query did not queue")
                queued_ms = int(daemon.query(sql).stdout.strip())
                elapsed_ms = (time.monotonic() - sent) * 1000
                # The worker's clock can lag, never lead: no more than the time since the query.
                self.assertLessEqual(queued_ms, elapsed_ms + CLOCK_SLACK_MS,
                                     f"{name}: queued time_ms={queued_ms} {elapsed_ms:.0f} ms after the "
                                     "query: it counts the session's age")
                # And it advances: a time that stays at 0, with no start recorded, passes the bound above.
                last = {"ms": queued_ms}
                def advanced():
                    last["ms"] = int(daemon.query(sql).stdout.strip() or 0)
                    return last["ms"] >= QUEUED_MIN_MS
                try:
                    wait_for(advanced, "", seconds=5)
                except AssertionError:
                    self.fail(f"{name}: queued time_ms stayed at {last['ms']} for 5 s, below {QUEUED_MIN_MS}")
                elapsed_ms = (time.monotonic() - sent) * 1000
                self.assertLessEqual(last["ms"], elapsed_ms + CLOCK_SLACK_MS,
                                     f"{name}: queued time_ms={last['ms']} {elapsed_ms:.0f} ms after the query")
        finally:
            for conn in clients:
                libpq.PQfinish(conn)


if __name__ == "__main__":
    if (sys.platform not in ("linux", "darwin") or pymysql is None or not LIBPQ
            or not shutil.which("mysql")):
        print("SKIP: frontend epoll daemon probe requires Linux or macOS, pymysql, libpq and mysql", file=sys.stderr)
        raise SystemExit(77)
    unittest.main(verbosity=2)
