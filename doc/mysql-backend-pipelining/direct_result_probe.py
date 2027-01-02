"""Integration failures while forwarding ordinary MySQL text results."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from pathlib import Path
import json
import socket
import sys

import pymysql

from ordinary_warning_probe import configure, counter, fixture, wait_pool
from probe import check, READER_PASSWORD
from shadow_probe import binary_client, proxy
from warning_failure_probe import relay


def connect(stack, frontend):
    return stack.enter_context(pymysql.connect(unix_socket=frontend, user='reader', password=READER_PASSWORD,
                                              database='fixture', autocommit=True, read_timeout=6))


def query(last, count=301):
    return (f'WITH RECURSIVE seq(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM seq WHERE i<{count}) '
            f"SELECT RPAD(IF(i={count},{last},i),4096,'x') FROM seq")


def row(i):
    # A single length-encoded 4096-byte field.
    return b'\xfc\x00\x10' + str(i).encode().ljust(4096, b'x')


def start(wire):
    wire.start_response()
    check(wire.next_packet() == b'\x01', 'column count')
    wire.definitions(1)


def expect_row(wire, i):
    data = wire.next_packet()
    check(data == row(i), ('row', i, data[:48]))


def recover(admin, db):
    with db.cursor() as c:
        c.execute('SELECT id,n FROM fast')
        check(c.fetchall() == ((1, 12),), 'clean response after failed result')
    wait_pool(admin, 0)


def disconnects(binary, port, fault, direct, metadata):
    with proxy(binary) as (admin, frontend), ExitStack() as stack:
        configure(admin, port, False)
        configure_direct(admin, metadata, direct)
        admin.execute("INSERT INTO mysql_query_rules(rule_id,active,retries,apply) VALUES(1,1,1,1)")
        admin.execute('LOAD MYSQL QUERY RULES TO RUNTIME')
        db = connect(stack, frontend)
        other = connect(stack, frontend)
        recover(admin, db)
        wire = binary_client(db)
        before = wait_pool(admin, 0)
        rows_before = counter(admin, "direct_text_rows")
        fault.pause_row(row(2))
        wire.send([b'\x03' + query('i', 3).encode()])
        check(fault.paused.wait(4), 'partial second row')
        fault.resume.set()
        check(wire.result(1) == ([row(1), row(2), row(3)], 0), 'retry response')
        check(wait_pool(admin, 0) == before + 2, 'one retry of buffered result')
        check(counter(admin, 'direct_text_rows') == rows_before + (4 if direct else 0), 'one complete row before retry and three after')
        recover(admin, other)
        print('PASS partial row before streaming retries once', 'direct', direct, 'metadata', metadata, flush=True)

        before = wait_pool(admin, 0)
        fault.pause_row(row(301))
        wire.send([b'\x03' + query('i').encode()])
        try:
            # Synchronize on real frontend output before allowing the relay
            # to drop the backend connection. A replay would duplicate rows.
            start(wire)
            expect_row(wire, 1)
            check(fault.paused.wait(4), 'partial last row')
        finally:
            fault.resume.set()
        try:
            for i in range(2, 302):
                expect_row(wire, i)
            raise AssertionError('truncated row delivered')
        except (EOFError, ConnectionResetError):
            pass
        check(wait_pool(admin, 0) == before + 1, 'no replay after streaming')
        recover(admin, other)
        print('PASS lost backend after streaming with no replay', 'direct', direct, 'metadata', metadata, flush=True)

        # Close the frontend during an outstanding row. The subsequent
        # checkout must not see the abandoned response.
        abandoned = connect(stack, frontend)
        abandoned_wire = binary_client(abandoned)
        before = wait_pool(admin, 0)
        fault.pause_row(row(301))
        abandoned_wire.send([b'\x03' + query('i').encode()])
        try:
            start(abandoned_wire)
            expect_row(abandoned_wire, 1)
            check(fault.paused.wait(4), 'partial row before client disconnect')
            abandoned_wire.sock.shutdown(socket.SHUT_RDWR)
        finally:
            fault.resume.set()
        wait_pool(admin, 0)
        recover(admin, other)
        check(wait_pool(admin, 0) == before + 2, 'abandoned query and one recovery query')
        print('PASS client disconnect during streaming', 'direct', direct, 'metadata', metadata, flush=True)


def malformed_rows(binary, port, fault):
    with proxy(binary) as (admin, frontend), ExitStack() as stack:
        configure(admin, port, False)
        configure_direct(admin)
        admin.execute("INSERT INTO mysql_query_rules(rule_id,active,retries,apply) VALUES(1,1,1,1)")
        admin.execute("LOAD MYSQL QUERY RULES TO RUNTIME")
        db = connect(stack, frontend)
        wire = binary_client(db)
        recover(admin, db)
        # Each replacement is a complete wire packet with an invalid field
        # encoding, length, column count or trailing bytes. No invalid row
        # may be forwarded. The normal single-query retry recovers once.
        valid = b'\x0242'
        for invalid in (b'\xfc', b'\xfd\x01', b'\xfe\xff\xff\xff\xff\xff\xff\xff\x7f',
                        b'\x0342', b'\x0242\x00', b'\x00\x00'):
            before = wait_pool(admin, 0)
            fault.malformed_row(valid, invalid)
            wire.send([b'\x03SELECT 42'])
            check(wire.result(1) == ([valid], 0), ("malformed row recovery", invalid))
            check(wait_pool(admin, 0) == before + 2, ("one retry", invalid))
        print("PASS malformed raw rows rejected, connection retired and query retried", flush=True)


def configure_direct(admin, metadata=True, direct=True):
    policy = dict(handle_warnings=0, direct_text_rows=direct, direct_text_metadata=metadata)
    admin.execute("INSERT OR REPLACE INTO mysql_hostgroup_attributes(hostgroup_id,hostgroup_settings) "
                  "VALUES(17,%s)", (json.dumps(policy),))
    admin.execute('LOAD MYSQL SERVERS TO RUNTIME')
    admin.execute('SET mysql-threshold_resultset_size=16384')
    admin.execute('LOAD MYSQL VARIABLES TO RUNTIME')


def interrupted(binary, port, compression):
    with proxy(binary) as (admin, frontend), ExitStack() as stack:
        configure(admin, port, True, compression)
        db = connect(stack, frontend)
        other = connect(stack, frontend)
        c = db.cursor()
        c.execute('SELECT CONNECTION_ID()')
        target = int(c.fetchone()[0])
        wire = binary_client(db)
        for metadata in (False, True):
            configure_direct(admin, metadata)
            locked = '(SELECT n FROM fast WHERE id=i-300 FOR UPDATE)'
            for name, last, code in [('signal', 'fail_row()', 1644), ('kill', locked, 1317),
                                     ('timeout', locked, 1907)]:
                timeout = 1000 if name == 'timeout' else 5000
                admin.execute("INSERT OR REPLACE INTO mysql_query_rules(rule_id,active,timeout,retries,apply) "
                              "VALUES(1,1,%s,0,1)", (timeout,))
                admin.execute('LOAD MYSQL QUERY RULES TO RUNTIME')
                before = counter(admin, 'direct_text_rows')
                cols = counter(admin, 'direct_text_metadata')
                wire.send([b'\x03' + query(last).encode()])
                start(wire)
                expect_row(wire, 1)
                if name == 'kill':
                    other.cursor().execute(f'KILL QUERY {target}')
                for i in range(2, 301):
                    expect_row(wire, i)
                err = wire.next_packet()
                check(err[0] == 255 and int.from_bytes(err[1:3], 'little') == code, (name, err[:80]))
                if name == 'signal':
                    check(err[3:] == b'#45000row failed', err)
                check(counter(admin, 'direct_text_rows') == before + 300, 'complete row count')
                check(counter(admin, 'direct_text_metadata') == cols + int(metadata), 'column count')
                # A server ERR can pin a backend until a successful command
                # gives ProxySQL a definitive transaction status.
                recover(admin, db)
                recover(admin, other)
                print('PASS', name, 'after 300 rows, TLS compression', compression, 'metadata', metadata, flush=True)


def shared_results(binary, port):
    # Exercise result buffers belonging to different sessions and workers.
    with proxy(binary, workers=4) as (admin, frontend), ExitStack() as stack:
        configure(admin, port, True)
        admin.execute('UPDATE mysql_servers SET max_connections=4 WHERE hostgroup_id=17')
        admin.execute('LOAD MYSQL SERVERS TO RUNTIME')
        configure_direct(admin)
        clients = [connect(stack, frontend) for _ in range(8)]
        wires = [binary_client(db) for db in clients]
        for db in clients:
            recover(admin, db)
        before = counter(admin, 'direct_text_rows')
        for repeat in range(3):
            commands = [query(str(10000 * repeat + i), 1000).encode() for i in range(len(wires))]
            for wire, command in zip(wires, commands):
                wire.send([b'\x03' + command])
            # Read all frontends concurrently. A slow frontend can keep
            # one of the four physical connections checked out.
            with ThreadPoolExecutor(max_workers=len(wires)) as threads:
                replies = list(threads.map(lambda wire: wire.result(1), wires))
            for i, (rows, warnings) in enumerate(replies):
                expected = [row(n) for n in range(1, 1000)] + [row(10000 * repeat + i)]
                check(rows == expected and warnings == 0, ('shared result', repeat, i, len(rows), warnings))
        wait_pool(admin, 0)
        check(counter(admin, 'direct_text_rows') == before + 3 * len(wires) * 1000, 'all forwarded rows')
        print('PASS 24 concurrent 1000-row responses across four workers', flush=True)


def cached_results(binary, port):
    with proxy(binary) as (admin, frontend), ExitStack() as stack:
        configure(admin, port, True, True)
        configure_direct(admin)
        # Keep the 100-row response below the resultset streaming threshold.
        admin.execute('SET mysql-threshold_resultset_size=1048576')
        admin.execute('LOAD MYSQL VARIABLES TO RUNTIME')
        admin.execute("INSERT INTO mysql_query_rules(rule_id,active,cache_ttl,apply) VALUES(1,1,10000,1)")
        admin.execute('LOAD MYSQL QUERY RULES TO RUNTIME')
        wires = [binary_client(connect(stack, frontend)) for _ in range(2)]
        sql = query('i', 100)
        before = wait_pool(admin, 0)
        expected = [row(i) for i in range(1, 101)]
        for wire in wires:
            wire.send([b'\x03' + sql.encode()])
            check(wire.result(1) == (expected, 0), 'complete cached result')
        check(wait_pool(admin, 0) == before + 1, 'one backend query for two clients')
        print('PASS buffered 100-row result served from query cache', flush=True)


def compressed_split_rows(binary, port, root):
    root.execute('SET GLOBAL max_allowed_packet=67108864')
    with proxy(binary) as (admin, frontend), ExitStack() as stack:
        configure(admin, port, False, True)
        configure_direct(admin)
        db = connect(stack, frontend)
        cur = db.cursor()
        before = counter(admin, 'direct_text_rows')
        # A length-encoded field and its prefix fill exactly one or two
        # maximum-size protocol packets. An empty packet terminates the row.
        for size in (0xffffff - 4, 2 * 0xffffff - 9):
            cur.execute(f"SELECT CAST(REPEAT('x',{size}) AS BINARY)")
            check(cur.fetchone() == (b'x' * size,), ('compressed split row', size))
        recover(admin, db)
        check(counter(admin, 'direct_text_rows') == before + 3, 'all split and recovery rows forwarded')
        print('PASS compressed exact-multiple text rows and following response', flush=True)


def main():
    binary = Path(sys.argv[1]).resolve()
    with fixture() as (port, root):
        root.execute("CREATE FUNCTION fixture.fail_row() RETURNS INT NO SQL "
                     "BEGIN SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='row failed'; RETURN 0; END")
        root.execute("GRANT EXECUTE ON FUNCTION fixture.fail_row TO 'reader'@'127.0.0.1'")
        compressed_split_rows(binary, port, root)
        with relay(port) as (backend_port, fault):
            for direct, metadata in ((False, False), (True, False), (True, True)):
                disconnects(binary, backend_port, fault, direct, metadata)
            malformed_rows(binary, backend_port, fault)
        shared_results(binary, port)
        cached_results(binary, port)
        # Only the last row needs the lock. The initial 300 rows can stream
        # while the backend waits, without a race against a fixed sleep.
        root.execute("GRANT UPDATE ON fixture.fast TO 'reader'@'127.0.0.1'")
        root.execute('START TRANSACTION')
        root.execute('SELECT id FROM fixture.fast FOR UPDATE')
        root.fetchall()
        try:
            for compression in (False, True):
                interrupted(binary, port, compression)
        finally:
            root.execute('ROLLBACK')


if __name__ == '__main__':
    main()
