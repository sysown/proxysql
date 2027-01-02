"""Backend controls for warnings and head-of-line blocking, using probe.py's private MySQL.

The three connections in the lock test belong to this temporary instance.
No command-line parameters or existing servers are used.
"""

import itertools
import select
import shutil
import socket
import time
from contextlib import contextmanager

from probe import Wire, check, server


class MeasuredWire(Wire):
    received = 0

    def raw(self, size):
        data = super().raw(size)
        self.received += len(data)
        return data


@contextmanager
def connection(instance, tls=False, codec=None, modern=True):
    wire = MeasuredWire(socket.socket(socket.AF_UNIX))
    try:
        wire.connect(*instance, tls, codec, modern)
        yield wire
    finally:
        wire.sock.close()


def query(sql):
    return b"\x03" + sql.encode("ascii")


def execute(wire, sql):
    wire.send([query(sql)])
    wire.start_response()
    reply = wire.next_packet()
    check(reply[:1] == b"\x00", (sql, reply))
    # These fixture commands have small affected-row counts and insert IDs.
    check(len(reply) >= 7 and reply[1] < 251 and reply[2] < 251, reply)
    return int.from_bytes(reply[3:5], "little")


def field(data):
    # All fields in these fixtures are non-NULL and shorter than 251 bytes.
    check(data and data[0] < 251 and len(data) > data[0], data)
    return data[1:1 + data[0]], data[1 + data[0]:]


def scalar_result(wire):
    rows, warnings = wire.result(1)
    check(len(rows) == 1, rows)
    value, rest = field(rows[0])
    check(not rest, rest)
    return int(value), warnings


def scalar(wire, sql):
    wire.send([query(sql)])
    return scalar_result(wire)[0]


def diagnostics(wire):
    rows, _ = wire.result(3)
    result = []
    for row in rows:
        level, rest = field(row)
        code, rest = field(rest)
        message, rest = field(rest)
        check(not rest, rest)
        result.append((level, int(code), message))
    return tuple(result)


def paired(wire):
    # Two logical sessions. B must not overwrite A's pending diagnostics.
    show = query("SHOW WARNINGS")
    a = query("SELECT CAST('client_A' AS UNSIGNED)")
    b = query("SELECT CAST('client_B' AS UNSIGNED)")
    clean = query("SELECT 1 FROM mysql.user LIMIT 1")
    wire.send([a, show, b, show, clean, show])
    snapshots = {}
    for name in (b"client_A", b"client_B"):
        value, count = scalar_result(wire)
        messages = diagnostics(wire)
        check((value, count, len(messages)) == (0, 1, 1), (name, value, count, messages))
        check(messages[0][:2] == (b"Warning", 1292), messages)
        snapshots[name] = messages
    check(scalar_result(wire) == (1, 0) and diagnostics(wire) == (), "clean pair")
    for name, messages in snapshots.items():
        check(name in messages[0][2], snapshots)

    # A primary ERR has no warning-count field. Still consume its companion.
    wire.send([query("SELECT FROM"), show, clean, show])
    wire.start_response()
    err = wire.next_packet()
    check(err[:3] == b"\xff\x28\x04", err)  # 1064
    messages = diagnostics(wire)
    check(len(messages) == 1 and messages[0][:2] == (b"Error", 1064), messages)
    check(scalar_result(wire) == (1, 0) and diagnostics(wire) == (), "post-error pair")

    # A companion can return fewer rows than the count in the primary reply.
    execute(wire, "SET SESSION max_error_count=1")
    two = query("SELECT CAST('bad1' AS UNSIGNED), CAST('bad2' AS UNSIGNED)")
    wire.send([two, show, query("SHOW COUNT(*) WARNINGS"), show, query("SHOW WARNINGS LIMIT 1,1")])
    rows, count = wire.result(2)
    messages = diagnostics(wire)
    total, _ = scalar_result(wire)
    check(len(rows) == 1 and count == total == 2 and len(messages) == 1, (rows, count, total, messages))
    check(diagnostics(wire) == messages and diagnostics(wire) == (), "repeated SHOW and LIMIT")
    check(not wire.buffer, "trailing bytes")


def admission_controls(instance):
    """Same bytes and backend, with different session state."""
    with connection(instance) as wire:
        lookup = "SELECT n FROM fixture.fast WHERE id=1"
        for projection, value in (("n", 12), ("COUNT(*)", 1), ("COUNT(n)", 1),
                                  ("SUM(n)", 12), ("MIN(n)", 12), ("MAX(n)", 12)):
            check(scalar(wire, f"SELECT {projection} FROM fixture.fast WHERE id=1") == value, projection)

        # AUTOCOMMIT=2 and IN_TRANS=1 are independent status bits.
        check(execute(wire, "START TRANSACTION READ ONLY") & 3 == 3, "explicit transaction")
        check(execute(wire, "ROLLBACK") & 3 == 2, "rollback")
        check(execute(wire, "SET autocommit=0") & 3 == 0, "idle with autocommit off")
        check(execute(wire, "SET autocommit=1") & 3 == 2, "autocommit restored")
        print("PASS six approved projections and independent AUTOCOMMIT / IN_TRANS flags")

        execute(wire, "SET SESSION sql_select_limit=0")
        wire.send([query(lookup)])
        check(wire.result(1) == ([], 0), "implicit limit")
        execute(wire, "SET SESSION sql_select_limit=DEFAULT")
        check(scalar(wire, lookup) == 12, "default limit")

        execute(wire, "CREATE TEMPORARY TABLE fixture.fast(id INT PRIMARY KEY, n INT)")
        execute(wire, "INSERT INTO fixture.fast VALUES (1,99)")
        check(scalar(wire, lookup) == 99, "temporary table")
        execute(wire, "DROP TEMPORARY TABLE fixture.fast")
        check(scalar(wire, lookup) == 12, "permanent table")
        print("PASS identical SQL returns 12, no row with sql_select_limit=0, 99 with temporary table")

        # A later state-dependent read may already have lost the value it needs.
        follower = "SELECT n FROM fixture.fast WHERE id=2"
        for intervening, columns, expected in ((None, 0, 1), (follower, 1, 0), ("SHOW WARNINGS", 3, 1)):
            commands = [query(lookup)]
            if intervening:
                commands.append(query(intervening))
            wire.send(commands + [query("SELECT FOUND_ROWS()")])
            check(scalar_result(wire) == (12, 0), "initial lookup")
            if intervening:
                check(wire.result(columns) == ([], 0), "intervening command")
            count, _ = scalar_result(wire)
            check(count == expected, (intervening, count))
        print("PASS FOUND_ROWS() is 1 after the lookup or SHOW WARNINGS, 0 after a missing-key follower")


def compare_modes(instance, modern):
    """Measure response bytes, independent of CPU speed and scheduling."""
    with connection(instance, modern=modern) as wire:
        clean = query("SELECT n FROM fixture.fast WHERE id=1")
        warning = query("SELECT CAST('bad' AS UNSIGNED)")
        show = query("SHOW WARNINGS")
        for capture in (False, True):
            wire.send([warning, show, clean, show] if capture else [warning, clean])
            snapshots = []
            for value, count in ((0, 1), (12, 0)):
                check(scalar_result(wire) == (value, count), "primary result")
                snapshots.append((count, diagnostics(wire)) if capture else (0, ()))
            check(snapshots[1] == (0, ()), "clean response must clear previous warnings")
            check(snapshots[0][0] == len(snapshots[0][1]) == int(capture), "warning visibility")

            depth = 8
            commands = [clean, show] if capture else [clean]
            start = wire.received
            wire.send(commands * depth)
            for _ in range(depth):
                check(scalar_result(wire) == (12, 0), "lookup")
                if capture:
                    check(diagnostics(wire) == (), "unexpected warning")
            sent = sum(4 + len(command) for command in commands)
            received = (wire.received - start) / depth
            print(f"PASS clean lookup deprecate_eof={int(modern)} capture={int(capture)} "
                  f"request_bytes={sent} response_bytes={received:g}")


def wait_for(observer, sql, expected):
    until = time.monotonic() + 3
    while time.monotonic() < until:
        if scalar(observer, sql) == expected:
            return
        time.sleep(0.005)
    raise TimeoutError(sql)


def blocking(instance):
    with connection(instance) as locker, connection(instance) as ordinary:
        execute(locker, "CREATE DATABASE fixture")
        for table, value in (("slow", 7), ("fast", 11)):
            execute(locker, f"CREATE TABLE fixture.{table}(id INT PRIMARY KEY, n INT)")
            execute(locker, f"INSERT INTO fixture.{table} VALUES (1,{value})")
        slow = "SELECT n FROM fixture.slow WHERE id=1"
        fast = "SELECT n FROM fixture.fast WHERE id=1"
        for abort in (False, True):
            with connection(instance) as pipe:
                connection_id = scalar(pipe, "SELECT CONNECTION_ID()")
                process = f"SELECT COUNT(*) FROM information_schema.processlist WHERE id={connection_id}"
                execute(locker, "LOCK TABLES fixture.slow WRITE")
                try:
                    pipe.send([query(slow), query(fast)])
                    wait_for(ordinary, process + " AND state LIKE 'Waiting for%lock%'", 1)
                    check(scalar(ordinary, fast) == 11, "independent lookup blocked")
                    check(not select.select([pipe.sock], [], [], 0.025)[0], "early pipeline data")
                    if abort:
                        # Only the connection created by this fixture is targeted.
                        execute(ordinary, f"KILL CONNECTION {connection_id}")
                        wait_for(ordinary, process, 0)
                finally:
                    execute(locker, "UNLOCK TABLES")
                if not abort:
                    check([scalar_result(pipe), scalar_result(pipe)] == [(7, 0), (11, 0)], "FIFO")
                else:
                    check(scalar(ordinary, slow) == 7 and scalar(ordinary, fast) == 11, "ordinary retry")
        print("PASS lock blocks follower, separate connection progresses, release and abort controls")

        # A caller that has not consumed a result cannot assume the read did not run.
        with connection(instance) as pipe:
            pipe.send([query(fast)])
            check(select.select([pipe.sock], [], [], 2)[0], "missing first read")
            execute(locker, "UPDATE fixture.fast SET n=12 WHERE id=1")
            first = scalar_result(pipe)
            retry = scalar(ordinary, fast)
            check(first == (11, 0) and retry == 12, (first, retry))
            print("PASS unread original returned 11, later execution returned 12")


if __name__ == "__main__":
    with server() as instance:
        codecs = [None, "zlib"]
        if shutil.which("zstd"):
            codecs.append("zstd")
        else:
            print("SKIP zstd (CLI not installed)")
        for mode in itertools.product((False, True), codecs, (False, True)):
            with connection(instance, *mode) as client:
                paired(client)
                print("PASS paired warnings tls=%d codec=%s deprecate_eof=%d" % mode, flush=True)
        blocking(instance)
        admission_controls(instance)
        for modern in (False, True):
            compare_modes(instance, modern)
