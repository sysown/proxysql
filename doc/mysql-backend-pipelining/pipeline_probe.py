"""Worker pipeline integration checks for normal production builds."""
from contextlib import ExitStack, contextmanager
import json
from pathlib import Path
import socket
import struct
import sys
import time

import pymysql
from probe import check, tcp_server, READER_PASSWORD
from shadow_probe import proxy, binary_client, counters, default_mode


def stats(admin):
    admin.execute("SELECT Variable_Name,Variable_Value FROM stats_mysql_global "
                  "WHERE Variable_Name LIKE 'Backend_pipeline_bench_%'")
    return {k.removeprefix('Backend_pipeline_bench_'): int(v) for k, v in admin.fetchall()}


@contextmanager
def under_pressure(admin, clients, recipients, sql, limit=8):
    # Pin the physical capacity, enqueue the reads, then return one
    # connection. This forces the real checkout queue to be used.
    pins = clients[-limit:]
    for db in pins:
        db.begin()
    try:
        before = counters(admin)['evaluated']
        # Ensure queue order across independent TCP sessions. The
        # error and disconnect cases require a specific batch head.
        for i, (w, query) in enumerate(zip(recipients, sql, strict=True), 1):
            w.send([b'\x03' + query.encode() if isinstance(query, str) else query])
            for _ in range(150):
                if counters(admin)['evaluated'] >= before + i:
                    break
                time.sleep(.005)
            else:
                raise AssertionError(('missing checkout pressure', limit, before, counters(admin)))
        time.sleep(.005)
        pins[0].rollback()
        yield
    finally:
        for db in pins[1:]:
            db.rollback()


def exercise(binary, port, compression, modern, root, total_clock):
    with proxy(binary) as (admin, frontend), ExitStack() as stack:
        admin.execute("INSERT INTO mysql_servers(hostgroup_id,hostname,port,use_ssl,compression,max_connections) "
                      "VALUES(17,'127.0.0.1',%s,1,%s,8)", (port, compression))
        settings = {"handle_warnings": 0, "capture_warnings": 0, "connector_bypass": 1, "backend_pipeline": {
            "depth": 32, "warnings": "ignore", "max_connections_pct": 50}}
        hostgroup_mode = compression == 0 and modern
        if hostgroup_mode:
            settings['backend_pipeline']['mode'] = 1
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
        admin.execute("SET mysql-enable_server_deprecate_eof=%s", ('true' if modern else 'false',))
        admin.execute("SET mysql-backend_pipeline_mode=%s", (0 if hostgroup_mode else 1,))
        admin.execute("LOAD MYSQL VARIABLES TO RUNTIME")
        clients = [stack.enter_context(pymysql.connect(unix_socket=frontend, user="reader",
                   password=READER_PASSWORD, database="fixture", autocommit=True, read_timeout=4)) for _ in range(24)]
        cur = clients[0].cursor()
        cur.execute("SHOW SESSION STATUS LIKE 'Ssl_cipher'")
        check(cur.fetchone()[1], 'TLS')
        cur.execute("SHOW SESSION STATUS LIKE 'Compression'")
        check(cur.fetchone()[1] == ('ON' if compression else 'OFF'), 'compression')
        cur.execute("SELECT n FROM fast WHERE id=1")
        check(cur.fetchone() == (12,), 'ordinary execution')
        check(not counters(admin)['evaluated'] and not stats(admin)['submitted'], 'idle bypass')
        wires = [binary_client(db) for db in clients]
        stmts = [w.prepare() for w in wires]
        for prepared in (False, True):
            before = stats(admin)
            for rep in range(15):
                for i, w in enumerate(wires):
                    value = 1000 * (rep + 1) + i
                    if prepared:
                        # Neighboring clients use different types. Reuse the
                        # type on subsequent executes, as a real client can.
                        text = str(value).encode()
                        kind = 253 if i % 2 else 8
                        param = bytes([len(text)]) + text if i % 2 else struct.pack('<q', value)
                        types = b'' if rep else struct.pack('<H', kind)
                        w.send([b'\x17' + stmts[i] + struct.pack('<BIBB', 0, 1, 0, bool(types)) + types + param])
                    else:
                        w.send([f'\x03SELECT {value} FROM fast WHERE id=1'.encode()])
                for i, w in enumerate(wires):
                    value = 1000 * (rep + 1) + i
                    text = str(value).encode()
                    want = b'\0\0' + struct.pack('<q', value) if prepared else bytes([len(text)]) + text
                    rows, warnings = w.result(1)
                    check(rows == [want] and not warnings, (value, rows, warnings))
            after = stats(admin)
            check(after['followers'] > before['followers'], (after, counters(admin)))
            check(after['submitted'] == after['delivered'] and not after['aborted'], after)
            print('PASS TLS compression', compression, 'modern backend', modern, 'PS', prepared, after, flush=True)

        # A collecting lease must match the new client's effective limit.
        for i, db in enumerate(clients):
            db.cursor().execute("SET SESSION sql_select_limit=1" if i % 2 else
                                "SET SESSION sql_select_limit=DEFAULT")
        before = stats(admin)
        for _ in range(5):
            for w in wires:
                w.send([b'\x03SELECT n FROM fast ORDER BY id'])
            for i, w in enumerate(wires):
                want = [b'\x0212'] if i % 2 else [b'\x0212', b'\x0234']
                check(w.result(1) == (want, 0), ('sql_select_limit', i))
        check(stats(admin)['followers'] > before['followers'], 'no followers in mixed-state workload')
        for db in clients:
            db.cursor().execute("SET SESSION sql_select_limit=DEFAULT")
        print('PASS mixed sql_select_limit sessions retain their own result boundaries')

        def error(w):
            w.start_response()
            pkt = w.next_packet()
            check(pkt[0] == 255, pkt)
            return int.from_bytes(pkt[1:3], 'little')

        # Let any cooldown from the concurrent load test expire.
        time.sleep(1.05)
        before = stats(admin)
        with under_pressure(admin, clients, wires[:2], ['SELECT n FROM fast ORDER BY id', 'SELECT 1 / 0']):
            check(wires[0].result(1) == ([b'\x0212', b'\x0234'], 0), 'multiple rows')
            check(wires[1].result(1) == ([b'\xfb'], 0), 'warning suppression')
        check(stats(admin)['submitted'] == before['submitted'] + 2, stats(admin))
        with under_pressure(admin, clients, wires[:2], ['SELECT missing FROM fast', 'SELECT 19']):
            check(error(wires[0]) == 1054, 'missing server error')
            check(stats(admin)['submitted'] == before['submitted'] + 4, (stats(admin), counters(admin)))
            check(wires[1].result(1) == ([b'\x0219'], 0), 'follower after a server error')
        cur.execute('SELECT 19')
        check(cur.fetchone() == (19,), 'recovery after server error')
        print('PASS multiple rows, warnings and server error', stats(admin))

        # A large first result is staged in its own frontend packet buffer.
        # Leave that frontend unread until the second response completes.
        time.sleep(1.05)
        before = stats(admin)
        large = "SELECT RPAD(id,4096,'x') FROM big_reads ORDER BY id"
        with under_pressure(admin, clients, wires[:2], [large, 'SELECT 42']):
            check(wires[1].result(1) == ([b'\x0242'], 0), 'fast follower with slow reader')
            rows, warning_count = wires[0].result(1)
            check(len(rows) == 1000 and not warning_count, 'large primary result')
            for i, row in enumerate(rows, 1):
                check(row == b'\xfc\x00\x10' + str(i).encode().ljust(4096, b'x'), ('large row', i))
        check(stats(admin)['submitted'] == before['submitted'] + 2, stats(admin))
        print('PASS large direct pipeline result and independent slow frontend', flush=True)


        # Force one collecting lease to contain distinct warnings and a clean
        # query. Check the original terminal, session snapshots and repetition.
        settings['handle_warnings'] = 1
        settings['backend_pipeline']['warnings'] = 'capture'
        admin.execute("UPDATE mysql_hostgroup_attributes SET hostgroup_settings=%s WHERE hostgroup_id=17",
                      (json.dumps(settings),))
        admin.execute("LOAD MYSQL SERVERS TO RUNTIME")
        admin.execute("SET mysql-log_mysql_warnings_enabled='true'")
        admin.execute("LOAD MYSQL VARIABLES TO RUNTIME")
        def diagnostics(i, marker):
            c = clients[i].cursor()
            c.execute('SHOW COUNT(*) WARNINGS')
            check(int(c.fetchone()[0]) == bool(marker), ('warning count', i))
            for _ in range(2):
                c.execute('SHOW WARNINGS')
                rows = c.fetchall()
                if marker:
                    check(len(rows) == 1 and rows[0][0] == 'Warning' and rows[0][1] == 1292
                          and marker in rows[0][2], (i, rows, marker))
                else:
                    check(not rows, (i, rows))
            c.execute("SHOW SESSION STATUS LIKE 'Ssl_cipher'" if i == 0 else 'SELECT 42')
            c.execute('SHOW WARNINGS')
            check(not c.fetchall(), ('stale warnings', i))

        before = stats(admin)
        markers = ['pipeline-alpha', None, 'pipeline-omega']
        with under_pressure(admin, clients, wires[:3], [f"SELECT CAST('{m}' AS UNSIGNED) FROM fast WHERE id=1" if m else
                                        'SELECT 0 FROM fast WHERE id=1' for m in markers]):
            for w, marker in zip(wires, markers):
                check(w.result(1) == ([b'\x010'], int(bool(marker))), ('primary warning count', marker))
        check(stats(admin)['followers'] == before['followers'] + 2, stats(admin))
        for i, marker in enumerate(markers):
            diagnostics(i, marker)
        print('PASS captured text warnings, per-session snapshots, clear and repeat', flush=True)

        # Ensure the statement is present on every backend before forcing
        # prepared executes onto one of them.
        warning_sql = b'SELECT CAST(? AS UNSIGNED) FROM fast WHERE id=1'
        for db in clients[-8:]:
            db.begin()
        for db, w in zip(clients[-8:], wires[-8:]):
            w.expected_status = 3
            stmt = w.prepare(warning_sql)
            w.send([b'\x17' + stmt + struct.pack('<BIBBH', 0, 1, 0, 1, 253) + b'\x011'])
            check(w.result(1) == ([b'\0\0' + struct.pack('<Q', 1)], 0), 'warm PS')
            w.expected_status = 2
        for db in clients[-8:]:
            db.rollback()
        warning_stmts = [w.prepare(warning_sql) for w in wires[:3]]
        packets = []
        for stmt, marker in zip(warning_stmts, markers):
            param = (marker or '0').encode()
            packets.append(b'\x17' + stmt + struct.pack('<BIBBH', 0, 1, 0, 1, 253) + bytes([len(param)]) + param)
        before = stats(admin)
        with under_pressure(admin, clients, wires[:3], packets):
            for w, marker in zip(wires, markers):
                check(w.result(1) == ([b'\0' * 10], int(bool(marker))), ('prepared warning count', marker))
        check(stats(admin)['followers'] == before['followers'] + 2, stats(admin))
        for i, marker in enumerate(markers):
            diagnostics(i, marker)
        log_text = (Path(frontend).parent / 'log').read_text()
        for marker in filter(None, markers):
            check(log_text.count("message 'Truncated incorrect INTEGER value: '" + marker) == 2,
                  ('captured warning logging', marker))
        print('PASS captured prepared warnings, per-session snapshots, clear, repeat and logging', flush=True)
        # Negotiate deprecated EOF on the frontend too. PyMySQL authenticates
        # and initializes the session; the raw client reads its result packets.
        with ExitStack() as modern_stack:
            modern_pair = []
            for _ in range(2):
                db = modern_stack.enter_context(pymysql.connect(unix_socket=frontend, user='reader',
                    password=READER_PASSWORD, database='fixture', autocommit=True, read_timeout=4, client_flag=1 << 24))
                # Use the same tracked variables as the pool warmed above.
                db.cursor().execute('SET SESSION sql_select_limit=DEFAULT')
                w = binary_client(db)
                w.modern = True
                w.send([b'\x03SELECT 0 FROM fast WHERE id=1'])
                check(w.result(1) == ([b'\x010'], 0), 'warm modern frontend')
                modern_pair.append(w)
            before = stats(admin)
            with under_pressure(admin, clients, modern_pair, [
                    "SELECT CAST('modern-warning' AS UNSIGNED) FROM fast WHERE id=1",
                    'SELECT 0 FROM fast WHERE id=1']):
                check(modern_pair[0].result(1) == ([b'\x010'], 1), 'modern primary warning')
                check(modern_pair[1].result(1) == ([b'\x010'], 0), 'modern clean follower')
            check(stats(admin)['followers'] == before['followers'] + 1, (before, stats(admin)))
            modern_wire = modern_pair[0]
            modern_wire.send([b'\x03SHOW COUNT(*) WARNINGS'])
            check(modern_wire.result(1) == ([b'\x011'], 0), 'modern count')
            modern_wire.send([b'\x03SHOW WARNINGS'])
            rows, warnings = modern_wire.result(3)
            check(len(rows) == 1 and b'modern-warning' in rows[0] and not warnings, ('modern rows', rows))
        print('PASS capture with deprecated frontend EOF', flush=True)

        before = stats(admin)
        root.execute('LOCK TABLES fixture.fast WRITE')
        try:
            queries = [f'SELECT {200 + i} FROM fast WHERE id=1' for i in range(16)]
            queries[0] = "SELECT CAST('orphan-warning' AS UNSIGNED) FROM fast WHERE id=1"
            with under_pressure(admin, clients, wires[:16], queries):
                for _ in range(100):
                    if stats(admin)['followers'] >= before['followers'] + 15:
                        break
                    time.sleep(.01)
                check(stats(admin)['followers'] >= before['followers'] + 15, 'no followers behind lock')
                clients[0]._sock.shutdown(socket.SHUT_RDWR)
                time.sleep(.05)
        finally:
            root.execute('UNLOCK TABLES')
        for i, w in enumerate(wires[1:16], 1):
            rows, warnings = w.result(1)
            check(rows == [b'\x03' + str(200 + i).encode()] and not warnings, ('disconnect', i, rows))
        after = stats(admin)
        check(after['orphaned'] > before['orphaned'], (before, after))
        print('PASS disconnected capture recipient, surviving replies', after)

        def error_diagnostics(db, code, message):
            c = db.cursor()
            c.execute('SHOW COUNT(*) WARNINGS')
            check(int(c.fetchone()[0]) == 1, ('error condition count', code))
            for _ in range(2):
                c.execute('SHOW WARNINGS')
                rows = c.fetchall()
                check(len(rows) == 1 and rows[0][0:2] == ('Error', code)
                      and message in rows[0][2], (code, rows))
            c.execute('SELECT 42')
            c.execute('SHOW WARNINGS')
            check(not c.fetchall(), 'stale error diagnostics')

        before = stats(admin)
        with under_pressure(admin, clients, wires[1:3], ['SELECT missing FROM fast', 'SELECT 19']):
            check(error(wires[1]) == 1054, 'capture primary error')
            check(wires[2].result(1) == ([b'\x0219'], 0), 'follower after a captured error')
        check(stats(admin)['submitted'] == before['submitted'] + 2, stats(admin))
        error_diagnostics(clients[1], 1054, 'missing')
        print('PASS captured text primary error and intact follower', flush=True)

        error_sql = b'SELECT (SELECT n FROM fast WHERE id <= ?)'
        def execute_limit(stmt, value):
            return b'\x17' + stmt + struct.pack('<BIBBHq', 0, 1, 0, 1, 8, value)
        # Warm the statement on every physical backend, including the one
        # that replaced the lease retired by the preceding error.
        for db in clients[-8:]:
            db.begin()
        for w in wires[-8:]:
            w.expected_status = 3
            stmt = w.prepare(error_sql)
            w.send([execute_limit(stmt, 1)])
            check(w.result(1) == ([b'\0\0' + struct.pack('<i', 12)], 0), 'warm error PS')
            w.expected_status = 2
        for db in clients[-8:]:
            db.rollback()
        error_stmts = [w.prepare(error_sql) for w in wires[1:3]]
        before = stats(admin)
        with under_pressure(admin, clients, wires[1:3], [execute_limit(error_stmts[0], 2), execute_limit(error_stmts[1], 1)]):
            check(error(wires[1]) == 1242, 'prepared primary error')
            check(wires[2].result(1) == ([b'\0\0' + struct.pack('<i', 12)], 0), 'prepared follower after a captured error')
        check(stats(admin)['submitted'] == before['submitted'] + 2, stats(admin))
        error_diagnostics(clients[1], 1242, 'more than 1 row')
        print('PASS captured prepared primary error and intact follower', flush=True)

        # Existing result encoders populate the query cache on actual misses.
        cache_rule = {'backend_pipeline': {'admission': 'allow'}}
        admin.execute('INSERT INTO mysql_query_rules(rule_id,active,username,match_pattern,destination_hostgroup,retries,cache_ttl,attributes,apply) '
                      "VALUES(5,1,'reader','^SELECT 9876',17,0,10000,%s,1)", (json.dumps(cache_rule),))
        admin.execute('LOAD MYSQL QUERY RULES TO RUNTIME')
        cache_queries = ['SELECT 98765 FROM fast WHERE id=1', 'SELECT 98766 FROM fast WHERE id=1']
        before = stats(admin)
        with under_pressure(admin, clients, wires[1:3], cache_queries):
            for i, w in enumerate(wires[1:3]):
                check(w.result(1) == ([b'\x05' + str(98765 + i).encode()], 0), 'pipeline cache miss')
        check(stats(admin)['followers'] == before['followers'] + 1, (before, stats(admin)))
        admin.execute('SELECT Queries FROM stats_mysql_connection_pool WHERE hostgroup=17')
        backend_count = int(admin.fetchone()[0])
        for i, (w, query) in enumerate(zip(wires[1:3], cache_queries)):
            w.send([b'\x03' + query.encode()])
            check(w.result(1) == ([b'\x05' + str(98765 + i).encode()], 0), 'pipeline-populated cache hit')
        admin.execute('SELECT Queries FROM stats_mysql_connection_pool WHERE hostgroup=17')
        check(int(admin.fetchone()[0]) == backend_count, 'cache hits must avoid backend execution')
        admin.execute('DELETE FROM mysql_query_rules WHERE rule_id=5')
        admin.execute('LOAD MYSQL QUERY RULES TO RUNTIME')
        print('PASS cache misses pipelined and subsequent text cache hits', flush=True)
        admin.execute("SET mysql-query_cache_handle_warnings=1")
        admin.execute('LOAD MYSQL VARIABLES TO RUNTIME')
        admin.execute('INSERT INTO mysql_query_rules(rule_id,active,username,match_pattern,destination_hostgroup,retries,cache_ttl,attributes,apply) '
                      "VALUES(5,1,'reader','^SELECT CAST',17,0,10000,%s,1)", (json.dumps(cache_rule),))
        admin.execute('LOAD MYSQL QUERY RULES TO RUNTIME')
        cache_queries = [f"SELECT CAST('cache-warning-{i}' AS UNSIGNED) FROM fast WHERE id=1" for i in range(2)]
        before = stats(admin)
        with under_pressure(admin, clients, wires[1:3], cache_queries):
            for w in wires[1:3]:
                check(w.result(1) == ([b'\x010'], 1), 'warning-bearing cache miss')
        check(stats(admin)['followers'] == before['followers'] + 1, (before, stats(admin)))
        admin.execute('SELECT Queries FROM stats_mysql_connection_pool WHERE hostgroup=17')
        backend_count = int(admin.fetchone()[0])
        for i, (w, query) in enumerate(zip(wires[1:3], cache_queries)):
            w.send([b'\x03' + query.encode()])
            check(w.result(1) == ([b'\x010'], 0), 'cached result warning count cleared')
            w.send([b'\x03SHOW WARNINGS'])
            check(w.result(3) == ([], 0), 'cached result clears old diagnostics')
        admin.execute('SELECT Queries FROM stats_mysql_connection_pool WHERE hostgroup=17')
        check(int(admin.fetchone()[0]) == backend_count, 'warning-bearing cache hits avoid the backend')
        admin.execute('DELETE FROM mysql_query_rules WHERE rule_id=5')
        admin.execute('LOAD MYSQL QUERY RULES TO RUNTIME')
        admin.execute('SET mysql-query_cache_handle_warnings=0')
        admin.execute('LOAD MYSQL VARIABLES TO RUNTIME')
        print('PASS explicitly cached warning results clear terminal count and diagnostics', flush=True)


        # All physical handles have the old metadata at prepare time.
        metadata_sql = b'SELECT n FROM fast WHERE id=?'
        for db in clients[-8:]:
            db.begin()
        for w in wires[-8:]:
            w.expected_status = 3
            stmt = w.prepare(metadata_sql)
            w.send([execute_limit(stmt, 1)])
            check(w.result(1) == ([b'\0\0' + struct.pack('<i', 12)], 0), 'old prepared metadata')
            w.expected_status = 2
        for db in clients[-8:]:
            db.rollback()
        metadata_stmts = [w.prepare(metadata_sql) for w in wires[1:3]]
        root.execute('ALTER TABLE fixture.fast MODIFY n BIGINT')
        try:
            before = stats(admin)
            with under_pressure(admin, clients, wires[1:3], [execute_limit(stmt, 1) for stmt in metadata_stmts]):
                for w in wires[1:3]:
                    check(w.result(1) == ([b'\0\0' + struct.pack('<q', 12)], 0), 'new prepared metadata')
            check(stats(admin)['followers'] == before['followers'] + 1, (before, stats(admin)))
            admin.execute('SELECT Queries FROM stats_mysql_connection_pool WHERE hostgroup=17')
            backend_count = int(admin.fetchone()[0])
            wires[3].prepare(metadata_sql, column_type=8)  # MYSQL_TYPE_LONGLONG
            admin.execute('SELECT Queries FROM stats_mysql_connection_pool WHERE hostgroup=17')
            check(int(admin.fetchone()[0]) == backend_count, 'refreshed global statement metadata cache hit')
            print('PASS prepared metadata refreshed inside pipeline after ALTER TABLE', flush=True)
            admin.execute('INSERT INTO mysql_query_rules(rule_id,active,username,match_digest,destination_hostgroup,retries,cache_ttl,attributes,apply) '
                          "VALUES(5,1,'reader','^SELECT n FROM fast WHERE id=',17,0,10000,%s,1)", (json.dumps(cache_rule),))
            admin.execute('LOAD MYSQL QUERY RULES TO RUNTIME')
            executions = [execute_limit(stmt, i + 1) for i, stmt in enumerate(metadata_stmts)]
            before = stats(admin)
            with under_pressure(admin, clients, wires[1:3], executions):
                for i, w in enumerate(wires[1:3]):
                    check(w.result(1) == ([b'\0\0' + struct.pack('<q', (12, 34)[i])], 0), 'prepared cache miss')
            check(stats(admin)['followers'] == before['followers'] + 1, (before, stats(admin)))
            admin.execute('SELECT Queries FROM stats_mysql_connection_pool WHERE hostgroup=17')
            backend_count = int(admin.fetchone()[0])
            for i, (w, packet) in enumerate(zip(wires[1:3], executions)):
                w.send([packet])
                check(w.result(1) == ([b'\0\0' + struct.pack('<q', (12, 34)[i])], 0), 'prepared cache hit')
            admin.execute('SELECT Queries FROM stats_mysql_connection_pool WHERE hostgroup=17')
            check(int(admin.fetchone()[0]) == backend_count, 'prepared cache hit must avoid backend execution')
            admin.execute('DELETE FROM mysql_query_rules WHERE rule_id=5')
            admin.execute('LOAD MYSQL QUERY RULES TO RUNTIME')
            print('PASS pipeline populates and reuses prepared execution cache', flush=True)

        finally:
            root.execute('ALTER TABLE fixture.fast MODIFY n INT')

        admin.execute("SET mysql-log_mysql_warnings_enabled='false'")
        admin.execute("LOAD MYSQL VARIABLES TO RUNTIME")
        settings['handle_warnings'] = 0
        settings['backend_pipeline']['warnings'] = 'ignore'
        admin.execute("UPDATE mysql_hostgroup_attributes SET hostgroup_settings=%s WHERE hostgroup_id=17",
                      (json.dumps(settings),))
        admin.execute("LOAD MYSQL SERVERS TO RUNTIME")

        settings['backend_pipeline']['max_connections_pct'] = 40
        admin.execute("UPDATE mysql_hostgroup_attributes SET hostgroup_settings=%s WHERE hostgroup_id=17",
                      (json.dumps(settings),))
        surviving = clients[1].cursor()
        for limit, allowed in ((2, False), (3, True), (2, False), (8, True)):
            admin.execute("UPDATE mysql_servers SET max_connections=%s WHERE hostgroup_id=17", (limit,))
            admin.execute("LOAD MYSQL SERVERS TO RUNTIME")
            start = stats(admin)['submitted']
            with under_pressure(admin, clients, wires[1:3], ['SELECT 55 FROM fast WHERE id=1'] * 2, limit):
                for w in wires[1:3]:
                    check(w.result(1) == ([b'\x0255'], 0), 'ordinary fallback')
            check((stats(admin)['submitted'] > start) == allowed, (limit, stats(admin)))
        print('PASS 40% follows runtime server limits 2 -> 3 -> 2 -> 8')

        for key in ('depth', 'max_connections_pct'):
            original = settings['backend_pipeline'][key]
            settings['backend_pipeline'][key] = 0
            admin.execute("UPDATE mysql_hostgroup_attributes SET hostgroup_settings=%s WHERE hostgroup_id=17",
                          (json.dumps(settings),))
            admin.execute("LOAD MYSQL SERVERS TO RUNTIME")
            before = stats(admin)['submitted']
            with under_pressure(admin, clients, wires[1:3], ['SELECT 55 FROM fast WHERE id=1'] * 2):
                for w in wires[1:3]:
                    check(w.result(1) == ([b'\x0255'], 0), 'zero capacity uses ordinary execution')
            check(stats(admin)['submitted'] == before, f'zero {key} disables pipeline')
            settings['backend_pipeline'][key] = original
            print(f'PASS zero {key} disables live admission')

        settings['backend_pipeline']['stall_ms'] = 100
        admin.execute("UPDATE mysql_hostgroup_attributes SET hostgroup_settings=%s WHERE hostgroup_id=17",
                      (json.dumps(settings),))
        admin.execute("LOAD MYSQL SERVERS TO RUNTIME")
        before_stall = counters(admin)
        root.execute('LOCK TABLES fixture.fast WRITE')
        try:
            start = time.monotonic()
            with under_pressure(admin, clients, wires[1:3], ['SELECT n FROM fast WHERE id=2'] * 2):
                check(error(wires[1]) == 1158 and time.monotonic() - start < 2, 'stall timeout')
        finally:
            root.execute('UNLOCK TABLES')
        check(wires[2].result(1) == ([b'\x0234'], 0), 'the stalled query does not fail the one behind it')
        check(stats(admin)['timeouts'] == 1, stats(admin))
        before = counters(admin)
        # The failed and the displaced request share one digest. Only one cooldown starts.
        check(before['cooldown_starts'] == before_stall['cooldown_starts'] + 1,
              (before_stall, before))
        surviving.execute('SELECT 31')
        check(surviving.fetchone() == (31,), 'recovery after stall')
        check(before == counters(admin), 'admission continued after pressure cleared')
        print('PASS stalled backend retired, frontend usable, idle bypass', stats(admin))

        # Block only the first digest. Both dispatch-to-reply intervals
        # exceed the checkout wait, but the follower replies immediately
        # after the head. A lower hard ceiling must still catch both.
        settings['backend_pipeline'].pop('stall_ms')
        pair = wires[1:3]
        queries = ['SELECT n FROM fast WHERE id=1', 'SELECT 12']
        scenarios = [(500000, 2 if total_clock else 1, 1000),
                     (500000, 1, 0), (1000, 2, 1000)]
        for ceiling, expected_slow, cooldown in scenarios:
            settings['backend_pipeline']['cooldown_ms'] = cooldown
            settings['backend_pipeline']['fast_us'] = ceiling
            admin.execute("UPDATE mysql_hostgroup_attributes SET hostgroup_settings=%s WHERE hostgroup_id=17",
                          (json.dumps(settings),))
            admin.execute("LOAD MYSQL SERVERS TO RUNTIME")
            time.sleep(1.05)  # expire earlier checkout estimates and cooldowns
            before = counters(admin)
            initial = stats(admin)
            root.execute('LOCK TABLES fixture.fast WRITE')
            try:
                with under_pressure(admin, clients, pair, queries):
                    for _ in range(100):
                        if stats(admin)['submitted'] >= initial['submitted'] + 2:
                            break
                        time.sleep(.005)
                    check(stats(admin)['followers'] == initial['followers'] + 1, 'missing follower')
                    time.sleep(.08)
            finally:
                root.execute('UNLOCK TABLES')
            for w in pair:
                check(w.result(1) == ([b'\x0212'], 0), 'slow reply')
            after = counters(admin)
            budget = after['threshold_us'] - before['threshold_us']
            check(2000 < budget < 160000 if ceiling == 500000 else budget == 2000, (before, after))
            check(after['slow'] - before['slow'] == expected_slow, (before, after))
            starts = expected_slow if cooldown else 0
            check(after['cooldown_starts'] - before['cooldown_starts'] == starts, (before, after))
            print('PASS blocked head and fast follower, ceiling', ceiling, 'mean threshold', budget/2,
                  'slow', expected_slow, 'cooldown', cooldown, flush=True)
            if ceiling == 500000:
                # The total-time control cools both digests. With inter-reply
                # timing the head alone should be in cooldown.
                with under_pressure(admin, clients, pair, queries):
                    for w in pair:
                        check(w.result(1) == ([b'\x0212'], 0), 'post-lock reply')
                current = counters(admin)
                eligible = current['eligible'] - after['eligible']
                check(eligible == 2 - starts, (after, current))
                print('PASS eligible digests after slow head', eligible)
        for delay, expected in ((0, 0), (1.05, 2)):
            time.sleep(delay)
            sent = stats(admin)['submitted']
            with under_pressure(admin, clients, pair, queries):
                for w in pair:
                    check(w.result(1) == ([b'\x0212'], 0), 'cooldown reply')
            check(stats(admin)['submitted'] == sent + expected, (delay, stats(admin), counters(admin)))
        print('PASS configured ceiling, ordinary fallback and automatic return after one second')

        # Only the head has a short query-rule timeout. Hold the follower
        # past it, proving completion retired the head's deadline.
        admin.execute("INSERT INTO mysql_query_rules(rule_id,active,username,match_pattern,timeout,apply)"
                      " VALUES(1,1,'reader','^SELECT 777$',150,0)")
        admin.execute("LOAD MYSQL QUERY RULES TO RUNTIME")
        initial = stats(admin)
        root.execute('LOCK TABLES fixture.fast WRITE')
        try:
            with under_pressure(admin, clients, pair, ['SELECT 777', 'SELECT n FROM fast WHERE id=2']):
                check(pair[0].result(1) == ([b'\x03777'], 0), 'short-deadline head')
                check(stats(admin)['followers'] == initial['followers'] + 1, 'missing timed batch')
                time.sleep(.25)
        finally:
            root.execute('UNLOCK TABLES')
        check(pair[1].result(1) == ([b'\x0234'], 0), 'expired head interrupted its follower')
        check(stats(admin)['timeouts'] == initial['timeouts'], 'stale batch deadline')
        print('PASS completed request no longer times out a waiting follower')


def production_defaults(binary, port):
    # No hostgroup attributes or query rules. Prove that the normal runtime
    # defaults train a digest and form batches when physical capacity is busy.
    with proxy(binary) as (admin, frontend), ExitStack() as stack:
        admin.execute("INSERT INTO mysql_servers(hostgroup_id,hostname,port,use_ssl,max_connections) "
                      "VALUES(17,'127.0.0.1',%s,1,8)", (port,))
        admin.execute("LOAD MYSQL SERVERS TO RUNTIME")
        admin.execute("INSERT INTO mysql_users(username,password,default_hostgroup,default_schema) "
                      "VALUES('reader',%s,17,'fixture')", (READER_PASSWORD,))
        admin.execute("LOAD MYSQL USERS TO RUNTIME")
        clients = [stack.enter_context(pymysql.connect(unix_socket=frontend, user="reader",
                   password=READER_PASSWORD, database="fixture", autocommit=True, read_timeout=8)) for _ in range(24)]
        cur = clients[0].cursor()
        cur.execute("SELECT n FROM fast WHERE id=1")
        check(cur.fetchone() == (12,), "default lookup")
        admin.execute("SELECT Variable_Name,Variable_Value FROM stats_mysql_global WHERE Variable_Name IN "
                      "('Backend_direct_text_rows','Backend_direct_text_metadata')")
        direct = {name:int(value) for name,value in admin.fetchall()}
        enabled = default_mode(binary) == "1"
        check(all(value > 0 if enabled else value == 0 for value in direct.values()), direct)
        # Ordinary warning capture and learning are independent of sharing.
        if enabled:
            for _ in range(2):
                cur.execute("SELECT CAST('default-warning' AS UNSIGNED)")
                cur.fetchall()
                cur.execute("SHOW WARNINGS")
                check(len(cur.fetchall()) == 1, "default warning snapshot")
            admin.execute("SELECT Variable_Value FROM stats_mysql_global "
                          "WHERE Variable_Name='Backend_warning_predictions'")
            check(int(admin.fetchone()[0]) > 0, "default predictor")
        else:
            admin.execute("SET mysql-backend_pipeline_mode=1")
            admin.execute("LOAD MYSQL VARIABLES TO RUNTIME")
        invalid = {'capture_warnings': False, 'connector_bypass': 'false'}
        admin.execute("INSERT INTO mysql_hostgroup_attributes(hostgroup_id,hostgroup_settings) VALUES(17,%s)",
                      (json.dumps(invalid),))
        admin.execute('LOAD MYSQL SERVERS TO RUNTIME')
        def direct_counts():
            admin.execute("SELECT Variable_Name,Variable_Value FROM stats_mysql_global WHERE Variable_Name IN "
                          "('Backend_direct_text_rows','Backend_direct_text_metadata')")
            return {name: int(value) for name, value in admin.fetchall()}
        before = direct_counts()
        cur.execute("SELECT n FROM fast WHERE id=1")
        check(cur.fetchone() == (12,), 'lookup with invalid numeric settings')
        after = direct_counts()
        check(all(after[key] - before[key] == int(enabled) for key in before), (before, after))
        log = (Path(frontend).parent / 'log').read_text()
        check(all(f'hostgroup_settings.{key}' in log for key in invalid), 'invalid settings logged')
        admin.execute('DELETE FROM mysql_hostgroup_attributes WHERE hostgroup_id=17')
        admin.execute('LOAD MYSQL SERVERS TO RUNTIME')
        print('PASS invalid numeric settings preserve tier defaults', flush=True)
        # The existing hostgroup inherits changes to the global variables without a servers reload.
        admin.execute("SET mysql-connector_bypass=1")
        admin.execute("SET mysql-capture_warnings=2")
        admin.execute("LOAD MYSQL VARIABLES TO RUNTIME")
        before = direct_counts()
        cur.execute("SELECT n FROM fast WHERE id=1")
        check(cur.fetchone() == (12,), 'globally enabled bypass')
        after = direct_counts()
        check(all(after[key] - before[key] == 1 for key in before), (before, after))

        def predictions():
            admin.execute("SELECT Variable_Value FROM stats_mysql_global WHERE Variable_Name='Backend_warning_predictions'")
            return int(admin.fetchone()[0])

        def warning_query():
            cur.execute("SELECT CAST('global-warning' AS UNSIGNED)")
            cur.fetchall()
            cur.execute("SHOW WARNINGS")
            check(len(cur.fetchall()) == 1, 'global warning capture')

        before_predictions = predictions()
        warning_query()
        warning_query()
        check(predictions() > before_predictions, 'globally enabled prediction')
        admin.execute("INSERT INTO mysql_hostgroup_attributes(hostgroup_id,hostgroup_settings) VALUES(17,%s)",
                      (json.dumps({'capture_warnings': 1, 'connector_bypass': 0}),))
        admin.execute('LOAD MYSQL SERVERS TO RUNTIME')
        before = direct_counts()
        before_predictions = predictions()
        cur.execute("SELECT n FROM fast WHERE id=1")
        check(cur.fetchone() == (12,), 'hostgroup disabled bypass')
        warning_query()
        check(direct_counts() == before and predictions() == before_predictions, 'ordinary hostgroup overrides')
        admin.execute('DELETE FROM mysql_hostgroup_attributes WHERE hostgroup_id=17')
        admin.execute('LOAD MYSQL SERVERS TO RUNTIME')
        admin.execute('SET mysql-connector_bypass=%s', (int(enabled),))
        admin.execute('SET mysql-capture_warnings=%s', (2 * int(enabled),))
        admin.execute('LOAD MYSQL VARIABLES TO RUNTIME')
        print('PASS global ordinary defaults with hostgroup overrides', flush=True)
        wires = [binary_client(db) for db in clients[:12]]
        for _ in range(12):
            with under_pressure(admin, clients, wires, ["SELECT n FROM fast WHERE id=1"] * len(wires)):
                for wire in wires:
                    check(wire.result(1) == ([b'\x0212'], 0), "default learned result")
            if stats(admin)["followers"]:
                break
        check(stats(admin)["followers"] > 0, (stats(admin), counters(admin)))
        print("PASS default policy learns and batches without hostgroup or rule opt-in", flush=True)

        # General function filtering is deferred until the existing parser
        # exposes the function list. Test calls under the ordinary gates.
        admin.execute("INSERT INTO mysql_query_rules(rule_id,active,username,destination_hostgroup,attributes,apply) "
                      "VALUES(10,1,'reader',17,%s,1)", (json.dumps({"backend_pipeline": {"admission": "allow"}}),))
        admin.execute("LOAD MYSQL QUERY RULES TO RUNTIME")
        before = stats(admin)["submitted"]
        rejects = counters(admin)["reject_sql"]
        queries = ["SELECT SLEEP(0)", "SELECT REVERSE('abc')", "SELECT LENGTH('abc')"]
        with under_pressure(admin, clients, wires[:len(queries)], queries):
            for wire, value in zip(wires, (b'\x010', b'\x03cba', b'\x013')):
                check(wire.result(1) == ([value], 0), "function result")
        check(stats(admin)["submitted"] == before + len(queries) and counters(admin)["reject_sql"] == rejects,
              (stats(admin), counters(admin)))
        print("PASS function filtering deferred for pipeline admission", flush=True)


def error_code(wire):
    wire.start_response()
    data = wire.next_packet()
    check(data[0] == 255, data)
    return int.from_bytes(data[1:3], 'little')


def isolation(binary, port, root):
    """Each client keeps its own outcome, whatever happens to the others in its batch."""
    with proxy(binary) as (admin, frontend), ExitStack() as stack:
        admin.execute("INSERT INTO mysql_servers(hostgroup_id,hostname,port,use_ssl,max_connections) "
                      "VALUES(17,'127.0.0.1',%s,1,8)", (port,))
        admin.execute("INSERT INTO mysql_hostgroup_attributes(hostgroup_id,hostgroup_settings) VALUES(17,%s)",
                      (json.dumps({"handle_warnings": 0, "capture_warnings": 0, "backend_pipeline": {
                          "depth": 32, "warnings": "ignore", "max_connections_pct": 50}}),))
        admin.execute("LOAD MYSQL SERVERS TO RUNTIME")
        admin.execute("INSERT INTO mysql_users(username,password,default_hostgroup,default_schema) "
                      "VALUES('reader',%s,17,'fixture')", (READER_PASSWORD,))
        admin.execute("LOAD MYSQL USERS TO RUNTIME")
        allow = json.dumps({"backend_pipeline": {"admission": "allow"}})
        admin.execute("INSERT INTO mysql_query_rules(rule_id,active,username,destination_hostgroup,retries,attributes,apply)"
                      " VALUES(10,1,'reader',17,0,%s,1)", (allow,))
        admin.execute("INSERT INTO mysql_query_rules(rule_id,active,username,match_pattern,timeout,apply) VALUES"
                      "(1,1,'reader','^SELECT 777$',150,0),(2,1,'reader','WHERE id=2$',150,0)")
        admin.execute("LOAD MYSQL QUERY RULES TO RUNTIME")
        admin.execute("SET mysql-backend_pipeline_mode=1")
        admin.execute("LOAD MYSQL VARIABLES TO RUNTIME")
        clients = [stack.enter_context(pymysql.connect(unix_socket=frontend, user="reader",
                   password=READER_PASSWORD, database="fixture", autocommit=True, read_timeout=5)) for _ in range(26)]
        wires = [binary_client(db) for db in clients[:16]]
        blocked = 'SELECT n FROM fast WHERE id=1'

        @contextmanager
        def running(queries, submitted=None):
            # The first query waits for a table lock, with the others behind it.
            time.sleep(1.05)  # expire the cooldown of an earlier failure
            before = stats(admin)
            root.execute('LOCK TABLES fixture.fast WRITE')
            try:
                with under_pressure(admin, clients, wires[:len(queries)], queries):
                    expected = before['submitted'] + (len(queries) if submitted is None else submitted)
                    for _ in range(100):
                        if stats(admin)['submitted'] >= expected:
                            break
                        time.sleep(.01)
                    time.sleep(.05)
                    check(stats(admin)['submitted'] == expected, ('in flight', expected, stats(admin)))
                    yield before
            finally:
                root.execute('UNLOCK TABLES')

        def backend_reads():
            root.execute("SELECT COUNT(*) FROM information_schema.processlist WHERE user='reader' AND info=%s", (blocked,))
            return root.fetchone()[0]

        def kill(i):
            clients[20].cursor().execute(f'KILL QUERY {clients[i].thread_id()}')

        with running([blocked, 'SELECT 43', 'SELECT 44']) as before:
            kill(1)
            check(error_code(wires[1]) == 1317, 'KILL QUERY answers the waiting client at once')
        check(wires[0].result(1) == ([b'\x0212'], 0) and wires[2].result(1) == ([b'\x0244'], 0), 'others survive')
        after = stats(admin)
        check([after[k] - before[k] for k in ('delivered', 'aborted', 'orphaned')] == [2, 1, 0], (before, after))
        print('PASS KILL QUERY of a waiting client', flush=True)

        with running([blocked, 'SELECT 777', 'SELECT 44']) as before:
            check(error_code(wires[1]) == 1907, 'timeout of a waiting client')
        check(wires[0].result(1) == ([b'\x0212'], 0) and wires[2].result(1) == ([b'\x0244'], 0), 'others survive')
        check(stats(admin)['timeouts'] == before['timeouts'] + 1, stats(admin))
        print('PASS timeout of a waiting client', flush=True)

        for name, query, code in (('KILL QUERY', blocked, 1317), ('timeout', 'SELECT n FROM fast WHERE id=2', 1907)):
            with running([query, 'SELECT 43', 'SELECT 44']):
                if code == 1317:
                    kill(0)
                check(error_code(wires[0]) == code, (name, 'running client'))
                # The table is still locked: these run again on other connections.
                check(wires[1].result(1) == ([b'\x0243'], 0) and wires[2].result(1) == ([b'\x0244'], 0), (name, 'others'))
                for _ in range(100):
                    if not backend_reads():
                        break
                    time.sleep(.01)
                check(not backend_reads(), (name, 'the query still runs on the server'))
            print('PASS', name, 'of the running client', flush=True)

        with running([blocked, 'SELECT 43', 'SELECT 44']):
            admin.execute("UPDATE mysql_servers SET status='OFFLINE_SOFT'")
            admin.execute("LOAD MYSQL SERVERS TO RUNTIME")
            time.sleep(.3)
        for w, value in zip(wires, (b'12', b'43', b'44')):
            check(w.result(1) == ([b'\x02' + value], 0), 'OFFLINE_SOFT drains the batch')
        admin.execute("UPDATE mysql_servers SET status='ONLINE'")
        admin.execute("LOAD MYSQL SERVERS TO RUNTIME")
        print('PASS OFFLINE_SOFT lets the batch finish', flush=True)

        # Unanswered commands must fit the server's socket buffer. Otherwise it can
        # block on a large reply while the proxy blocks on the next command.
        for size, expected in ((3000, 10), (20000, 1)):
            queries = [blocked] + [f'SELECT {100 + i}' for i in range(15)]
            queries = [q + ' /*'.ljust(size - len(q) - 2, 'x') + '*/' for q in queries]
            with running(queries, expected):
                pass
            for i, w in enumerate(wires):
                check(w.result(1) == ([b'\x0212' if not i else b'\x03' + str(99 + i).encode()], 0), ('window', size, i))
            print('PASS', expected, 'unanswered commands of', size, 'bytes', flush=True)

        admin.execute("SELECT errno,SUM(count_star) FROM stats_mysql_errors GROUP BY errno")
        check({int(k): int(v) for k, v in admin.fetchall()} == {1317: 2, 1907: 2}, 'stats_mysql_errors')
        print('PASS errors of a batch are recorded', flush=True)

        # Two statements in one command have two results.
        multi = [binary_client(stack.enter_context(pymysql.connect(unix_socket=frontend, user="reader",
                 password=READER_PASSWORD, database="fixture", autocommit=True, read_timeout=5,
                 client_flag=1 << 16))) for _ in range(2)]
        time.sleep(1.05)
        before = stats(admin)
        with under_pressure(admin, clients, multi, ['SELECT 41; SELECT 42', 'SELECT 43; SELECT 44']):
            for w, values in zip(multi, ((b'41', b'42'), (b'43', b'44'))):
                w.start_response()
                for i, value in enumerate(values):
                    check(w.next_packet() == b'\x01', 'column count')
                    w.definitions(1)
                    check(w.next_packet() == b'\x02' + value, 'multi-statement row')
                    check(bool(w.terminator(w.next_packet())[0] & 8) == (i == 0), 'more results')
        check(stats(admin)['submitted'] == before['submitted'], (before, stats(admin)))
        print('PASS multi-statement text stays out of a batch', flush=True)


def main():
    if len(sys.argv) < 2 or sys.argv[2:] not in ([], ['--total-clock']):
        raise SystemExit('usage: pipeline_probe.py BINARY [--total-clock]')
    binary = Path(sys.argv[1]).resolve()
    with tcp_server() as (sock, _, port), pymysql.connect(unix_socket=sock, user='root', autocommit=True) as db:
        with db.cursor() as c:
            c.execute("CREATE DATABASE fixture")
            c.execute("CREATE TABLE fixture.fast(id INT PRIMARY KEY, n INT)")
            c.execute("INSERT INTO fixture.fast VALUES(1,12),(2,34)")
            c.execute("CREATE TABLE fixture.big_reads(id INT PRIMARY KEY)")
            c.executemany("INSERT INTO fixture.big_reads VALUES(%s)", [(i,) for i in range(1, 1001)])
            c.execute("CREATE USER 'reader'@'127.0.0.1' IDENTIFIED WITH mysql_native_password BY %s REQUIRE SSL", (READER_PASSWORD,))
            c.execute("GRANT SELECT ON fixture.* TO 'reader'@'127.0.0.1'")
        isolation(binary, port, db.cursor())
        production_defaults(binary, port)
        for compression, modern in ((0, True), (1, False)):
            exercise(binary, port, compression, modern, db.cursor(), '--total-clock' in sys.argv[2:])


if __name__ == '__main__':
    main()
