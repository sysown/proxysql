"""Opt-in ordinary warning capture, isolated from the worker batch driver."""
from contextlib import ExitStack, contextmanager
import json
from pathlib import Path
import struct
import sys
import time

import pymysql
from probe import check, tcp_server, READER_PASSWORD
from shadow_probe import proxy, binary_client
from warning_failure_probe import relay, error


def pool(admin):
    admin.execute('SELECT ConnUsed,Queries FROM stats_mysql_connection_pool WHERE hostgroup=17')
    return tuple(map(int, admin.fetchone()))


def wait_pool(admin, used):
    deadline = time.monotonic() + 10
    while True:
        state = pool(admin)
        if state[0] == used:
            return state[1]
        if time.monotonic() >= deadline:
            raise AssertionError(('pool usage', used, state))
        time.sleep(.01)


def settings(admin, enabled, experiment=False):
    policy = {'handle_warnings': 1, 'capture_warnings': (2 if experiment else 1) if enabled else 0,
              'connector_bypass': int(experiment)}
    value = json.dumps(policy)
    admin.execute('INSERT OR REPLACE INTO mysql_hostgroup_attributes(hostgroup_id,hostgroup_settings) VALUES(17,%s)', (value,))
    admin.execute('LOAD MYSQL SERVERS TO RUNTIME')


def configure(admin, port, tls, compression=False):
    admin.execute('INSERT INTO mysql_servers(hostgroup_id,hostname,port,max_connections,use_ssl,compression) '
                  "VALUES(17,'127.0.0.1',%s,1,%s,%s)", (port, int(tls), int(compression)))
    settings(admin, False)
    admin.execute("INSERT INTO mysql_users(username,password,default_hostgroup,default_schema) VALUES('reader',%s,17,'fixture')", (READER_PASSWORD,))
    admin.execute('LOAD MYSQL USERS TO RUNTIME')
    admin.execute("SET mysql-backend_pipeline_mode='off'")
    admin.execute("SET mysql-enable_server_query_attributes='false'")
    admin.execute('SET mysql-enable_server_deprecate_eof=%s', ('false' if compression else 'true',))
    admin.execute('LOAD MYSQL VARIABLES TO RUNTIME')


def diagnostics(db, marker, code=1292, level='Warning'):
    c = db.cursor()
    c.execute('SHOW COUNT(*) WARNINGS')
    check(int(c.fetchone()[0]) == 1, 'warning count')
    for _ in range(2):
        c.execute('SHOW WARNINGS')
        rows = c.fetchall()
        check(len(rows) == 1 and rows[0][:2] == (level, code) and marker in rows[0][2], rows)


def counter(admin, name):
    admin.execute("SELECT Variable_Value FROM stats_mysql_global WHERE Variable_Name=%s", ('Backend_' + name,))
    return int(admin.fetchone()[0])


def metadata_equivalence(admin, frontend):
    # Compare complete frontend packets, including sequence IDs (checked by
    # Wire.next_packet), both EOF forms, numeric flags, aliases and padding.
    shapes = [(n, width) for n in (0, 1, 100) for width in (1, 8, 32)]
    shapes.extend([(10, 8), (1000, 8)])
    cases = []
    for n, width in shapes:
        # The 1,000-row range spans several packet sequence wraps and
        # result buffers with a string the size of Sysbench's c column.
        first = "RPAD(id,120,'x')" if n == 1000 else 'id'
        columns = ','.join([first, *(['n'] * (width - 1))])
        sql = (f'WITH RECURSIVE seq(id,n) AS (SELECT 1,1 UNION ALL SELECT id+1,n+1 FROM seq WHERE id<{n}) '
               f'SELECT {columns} FROM seq WHERE id<={n}')
        cases.append((sql, width, n))
    cases.append(("SELECT id, n AS renamed, CAST(n AS DECIMAL(8,3)), NULL, _binary'xyz', "
                  "DATE '2026-01-02', CAST(n AS UNSIGNED), n+0.5 FROM fast WHERE id=1", 8, 1))
    # Cross a result buffer boundary and use multi-byte string lengths.
    cases.append(('SELECT ' + ','.join(f'n AS `{i:03}{"a"*250}`' for i in range(160)) +
                  ' FROM fast WHERE id=1', 160, 1))

    for modern in (False, True):
        with pymysql.connect(unix_socket=frontend, user='reader', password=READER_PASSWORD, database='fixture',
                             autocommit=True, read_timeout=4, client_flag=int(modern) << 24) as db:
            wire = binary_client(db)
            wire.modern = modern
            baseline = []
            for fast in (False, True):
                settings(admin, True, fast)
                # With deprecated backend EOF, the synthetic metadata EOF
                # reflects the previous status (including session setup).
                wire.send([b'\x03SELECT n FROM fast WHERE id=1'])
                check(wire.result(1) == ([b'\x0212'], 0), 'warm metadata comparison')
                before = counter(admin, 'direct_text_metadata')
                rows_before = counter(admin, "direct_text_rows")
                for i, (sql, width, rows) in enumerate(cases):
                    wire.send([b'\x03' + sql.encode()])
                    wire.start_response()
                    packets = [wire.next_packet() for _ in range(1 + width + int(not modern) + rows + 1)]
                    check(packets[0] == bytes([width]), packets[0])
                    wire.terminator(packets[-1])
                    if fast:
                        check(packets == baseline[i], ('wire mismatch', modern, width, rows))
                    else:
                        baseline.append(packets)
                if not modern:
                    wire.send([b'\x04fast\0n'])
                    wire.start_response()
                    field = wire.next_packet()
                    check(field.startswith(b'\x03def') and b'\x01n\x01n' in field, 'filtered COM_FIELD_LIST')
                    wire.terminator(wire.next_packet())
                count = counter(admin, 'direct_text_metadata') - before
                check(count == (sum(case[1] for case in cases) if fast else 0), ('metadata count', count))
                row_count = counter(admin, "direct_text_rows") - rows_before
                check(row_count == (sum(case[2] for case in cases) if fast else 0), ("row count", row_count))
    settings(admin, False)
    print('PASS byte-identical metadata, rows and EOF for both frontend modes and wide headers', flush=True)


def learned(admin, db, root, w, stmt):
    c = db.cursor()
    hits = counter(admin, 'warning_prediction_hits')
    before = counter(admin, 'warning_predictions')
    for i in range(2):
        c.execute(f"SELECT CAST('learn-{i}' AS UNSIGNED),n FROM fast WHERE id=1")
        check(c.fetchone() == (0, 12) and c._result.warning_count == 1, 'learned primary')
        diagnostics(db, f'learn-{i}')
    check(counter(admin, 'warning_prediction_hits') == hits + 1, 'one warning trains the next execution')
    check(counter(admin, 'warning_predictions') == before + 1, 'first request reactive, second predicted')

    # A primary ERR has no wire warning count. The queued companion still belongs to it.
    root.execute('RENAME TABLE fixture.fast TO fixture.renamed')
    try:
        try:
            c.execute("SELECT CAST('learn-error' AS UNSIGNED),n FROM fast WHERE id=1")
            raise AssertionError('missing primary error')
        except pymysql.MySQLError as exc:
            check(exc.args[0] == 1146, exc)
        diagnostics(db, 'fixture.fast', 1146, 'Error')
    finally:
        root.execute('RENAME TABLE fixture.renamed TO fixture.fast')
    wait_pool(admin, 0)
    before = counter(admin, 'warning_predictions')
    for _ in range(9):
        c.execute("SELECT CAST('1' AS UNSIGNED),n FROM fast WHERE id=1")
        check(c.fetchone() == (1, 12) and not c._result.warning_count, 'clean primary')
        c.execute('SHOW WARNINGS')
        check(not c.fetchall(), 'no stale snapshot after a false positive')
    check(counter(admin, 'warning_predictions') == before + 8, 'stop after eight clean results')
    print('PASS learned text, primary ERR and false positives', flush=True)

    hits = counter(admin, 'warning_prediction_hits')
    for i in range(2):
        param = f'learn-ps-{i}'.encode()
        w.send([b'\x17' + stmt + struct.pack('<BIBBH', 0, 1, 0, 1, 253) + bytes([len(param)]) + param])
        check(w.result(1) == ([b'\0' * 10], 1), 'learned prepared result')
        diagnostics(db, param.decode())
    check(counter(admin, 'warning_prediction_hits') >= hits + 1, 'prepared prediction after one warning')
    print('PASS learned prepared execution', flush=True)

    before = counter(admin, 'direct_text_rows')
    c.execute("SELECT NULL,'',UNHEX('0000ff'),REPEAT('q',70000) UNION ALL SELECT NULL,'',NULL,'end'")
    check(c.fetchall() == ((None, '', b'\0\0\xff', 'q'*70000), (None, '', None, 'end')), 'row values')
    check(counter(admin, 'direct_text_rows') == before + 2, 'raw text path exercised')
    print('PASS direct text rows with NULL, empty, binary and large fields', flush=True)

    admin.execute('SET mysql-threshold_resultset_size=16384')
    admin.execute('LOAD MYSQL VARIABLES TO RUNTIME')
    before = counter(admin, 'direct_text_rows')
    c.execute("WITH RECURSIVE seq(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM seq WHERE n<640) "
              "SELECT n,REPEAT('r',4096) FROM seq")
    check(c.fetchall() == tuple((i, 'r'*4096) for i in range(1, 641)), 'streamed row order and values')
    check(counter(admin, 'direct_text_rows') == before + 640, 'streamed row count')
    c.execute('SELECT 1; SELECT 2')
    check(c.fetchall() == ((1,),) and c.nextset() and c.fetchall() == ((2,),) and not c.nextset(), 'two result sets')
    print('PASS streamed result, packet sequence wrap and multiple result sets', flush=True)

    # Reconfiguring the classifier drops old histories. With zero slots,
    # even a known warning digest must continue to capture reactively.
    admin.execute('SET mysql-query_classification_cache_size=0')
    admin.execute('LOAD MYSQL VARIABLES TO RUNTIME')
    before = counter(admin, 'warning_predictions')
    for _ in range(10):
        c.execute("SELECT CAST('uncached' AS UNSIGNED) FROM fast WHERE id=1")
        diagnostics(db, 'uncached')
    check(counter(admin, 'warning_predictions') == before, 'classifier disabled')
    admin.execute('SET mysql-query_classification_cache_size=4096')
    admin.execute('LOAD MYSQL VARIABLES TO RUNTIME')
    print('PASS reactive fallback with classifier cache disabled', flush=True)


def exercise(binary, port, root, tls, compression=False, experiment=False):
    with proxy(binary) as (admin, frontend), ExitStack() as stack:
        configure(admin, port, tls, compression)
        if experiment:
            metadata_equivalence(admin, frontend)
        clients = [stack.enter_context(pymysql.connect(unix_socket=frontend, user='reader', password=READER_PASSWORD,
                   database='fixture', autocommit=True, read_timeout=4,
                   client_flag=pymysql.constants.CLIENT.MULTI_STATEMENTS if experiment else 0)) for _ in range(2)]
        a, b = clients
        c = a.cursor()
        c.execute("SHOW SESSION STATUS LIKE 'Ssl_cipher'")
        check(bool(c.fetchone()[1]) == tls, 'backend TLS negotiation')
        c.execute("SHOW SESSION STATUS LIKE 'Compression'")
        check(c.fetchone()[1] == ('ON' if compression else 'OFF'), 'backend compression negotiation')
        query = "SELECT CAST('ordinary-warning' AS UNSIGNED) FROM fast WHERE id=1"
        c.execute(query)
        check(c.fetchone() == (0,) and c._result.warning_count == 1, 'ordinary warning result')
        wait_pool(admin, 1)
        diagnostics(a, 'ordinary-warning')
        check(pool(admin)[0] == 1, 'baseline keeps warning backend')
        settings(admin, True, experiment)
        c.execute('SELECT 42')
        wait_pool(admin, 0)
        admin.execute("SET mysql-log_mysql_warnings_enabled='true'")
        admin.execute('LOAD MYSQL VARIABLES TO RUNTIME')
        before = pool(admin)[1]
        c.execute(query)
        check(c.fetchone() == (0,) and c._result.warning_count == 1, 'captured warning result')
        check(wait_pool(admin, 0) == before + 2, 'one primary and one companion')
        b.cursor().execute('SELECT n FROM fast WHERE id=1')
        before = wait_pool(admin, 0)
        diagnostics(a, 'ordinary-warning')
        check(pool(admin)[1] == before, 'local diagnostic snapshots')
        other = b.cursor()
        other.execute('SHOW WARNINGS')
        check(not other.fetchall(), 'no cross-session warnings')
        c.execute('SELECT 42')
        c.execute('SHOW WARNINGS')
        check(not c.fetchall(), 'discard old snapshot')
        log = (Path(frontend).parent / 'log').read_text()
        check(log.count("message 'Truncated incorrect INTEGER value: 'ordinary-warning") == 1, 'one warning log')
        print('PASS ordinary capture frees the only backend while client is idle', flush=True)

        w = binary_client(a)
        stmt = w.prepare(b'SELECT CAST(? AS UNSIGNED) FROM fast WHERE id=1')
        param = b'prepared-warning'
        w.send([b'\x17' + stmt + struct.pack('<BIBBH', 0, 1, 0, 1, 253) + bytes([len(param)]) + param])
        check(w.result(1) == ([b'\0' * 10], 1), 'prepared capture')
        wait_pool(admin, 0)
        diagnostics(a, 'prepared-warning')
        print('PASS ordinary prepared warning capture', flush=True)

        if experiment:
            learned(admin, a, root, w, stmt)

        c.execute('INSERT IGNORE INTO fast(id,n) VALUES (1,12)')
        check(c._result.warning_count == 1, 'DML primary warning')
        wait_pool(admin, 0)
        diagnostics(a, 'Duplicate entry', 1062)
        a.begin()
        c.execute(query)
        diagnostics(a, 'ordinary-warning')
        check(pool(admin)[0] == 1, 'transaction must remain pinned')
        # Logging warnings runs its own SHOW WARNINGS, with or without capture.
        admin.execute("SET mysql-log_mysql_warnings_enabled='false'")
        admin.execute('LOAD MYSQL VARIABLES TO RUNTIME')
        for i in range(3):
            c.execute('INSERT IGNORE INTO fast(id,n) VALUES (1,12),(%s,1)', (900 + i,))
            check(c._result.warning_count == 1, 'warning of a DML in a transaction')
            c.execute('SELECT ROW_COUNT()')
            count = c.fetchone()
            check(count == (1,), ('ROW_COUNT() after a warning', i, count))
        a.rollback()
        wait_pool(admin, 0)
        print('PASS DML warnings and transaction ownership', flush=True)

        # Query caching uses the original normal result encoder and cache lookup.
        admin.execute("INSERT INTO mysql_query_rules(rule_id,active,match_pattern,cache_ttl,apply) "
                      "VALUES(10,1,'^SELECT 424242',10000,1)")
        admin.execute('LOAD MYSQL QUERY RULES TO RUNTIME')
        before = pool(admin)[1]
        for db in clients:
            cur = db.cursor()
            cur.execute('SELECT 424242 FROM fast WHERE id=1')
            check(cur.fetchone() == (424242,), 'cached result')
        check(wait_pool(admin, 0) == before + 1, 'ordinary cache hit')
        print('PASS ordinary capture configuration preserves query caching', flush=True)

        stmt = w.prepare(b'SELECT n FROM fast WHERE id=?')
        def execute():
            w.send([b'\x17' + stmt + struct.pack('<BIBBHq', 0, 1, 0, 1, 8, 1)])
            return w.result(1)
        check(execute() == ([b'\0\0' + struct.pack('<i', 12)], 0), 'old prepared metadata')
        wait_pool(admin, 0)
        if experiment:
            # Warm this exact handle, then exercise the metadata refresh on a prediction.
            hits = counter(admin, 'warning_prediction_hits')
            for _ in range(2):
                w.send([b'\x17' + stmt + struct.pack('<BIBBH', 0, 1, 0, 1, 253) + b'\x041bad'])
                rows, warnings = w.result(1)
                check(rows == [b'\0\0' + struct.pack('<i', 12)] and warnings, (rows, warnings))
                wait_pool(admin, 0)
            check(counter(admin, 'warning_prediction_hits') == hits + 1, 'trained before ALTER')
            predictions = counter(admin, 'warning_predictions')
        root.execute('ALTER TABLE fixture.fast MODIFY n BIGINT')
        check(execute() == ([b'\0\0' + struct.pack('<q', 12)], 0), 'updated prepared metadata')
        wait_pool(admin, 0)
        if experiment:
            check(counter(admin, 'warning_predictions') == predictions + 1, 'predicted execute after ALTER')
            c.execute('SHOW WARNINGS')
            check(not c.fetchall(), 'ALTER execution was clean')
        root.execute('ALTER TABLE fixture.fast MODIFY n INT')
        print('PASS ordinary prepared metadata change after ALTER TABLE', flush=True)
        settings(admin, False)
        c.execute(query)
        wait_pool(admin, 1)
        diagnostics(a, 'ordinary-warning')
        print('PASS disabling capture restores ordinary warning pinning', flush=True)


def failures(binary, port, fault, root, experiment=False):
    with proxy(binary) as (admin, frontend), ExitStack() as stack:
        configure(admin, port, False)
        settings(admin, True, experiment)
        # A separate query rule bounds the original command and its companion.
        admin.execute("INSERT INTO mysql_query_rules(rule_id,active,match_digest,timeout,apply) VALUES(10,1,'^SELECT CAST',100,1)")
        admin.execute('LOAD MYSQL QUERY RULES TO RUNTIME')
        db = stack.enter_context(pymysql.connect(unix_socket=frontend, user='reader', password=READER_PASSWORD,
                                 database='fixture', autocommit=True, read_timeout=4))
        killer = stack.enter_context(pymysql.connect(unix_socket=frontend, user='reader', password=READER_PASSWORD,
                                    database='fixture', autocommit=True, read_timeout=4))
        c = db.cursor()
        c.execute('SELECT CONNECTION_ID()')
        target_id = int(c.fetchone()[0])
        w = binary_client(db)
        if experiment:
            admin.execute("INSERT INTO mysql_query_rules(rule_id,active,match_digest,retries,apply) "
                          "VALUES(11,1,'^SELECT id,n',1,1)")
            admin.execute('LOAD MYSQL QUERY RULES TO RUNTIME')
            before = counter(admin, 'direct_text_metadata')
            fault.cut_metadata.set()
            w.send([b'\x03SELECT id,n FROM fast WHERE id=1'])
            check(w.result(2) == ([b'\x011\x0212'], 0), 'complete reply after ordinary retry')
            check(not fault.cut_metadata.is_set(), 'disconnect between column definitions')
            check(counter(admin, 'direct_text_metadata') == before + 2, 'no partial header published')
            print('PASS backend disconnect during column definitions and ordinary retry', flush=True)
            for _ in range(2):
                c.execute("SELECT CAST('ordinary-lost-warning' AS UNSIGNED) FROM fast WHERE id=1")
                wait_pool(admin, 0)
            check(counter(admin, 'warning_prediction_hits') == 1, 'predict before fault injection')
        for name, replacement in [('server ERR', 'SELECT missing_companion_column'), ('timeout', 'SELECT SLEEP(2)'),
                                  ('disconnect', 'SELECT SLEEP(2)'), ('kill query', 'SELECT SLEEP(2)')]:
            if name == 'kill query':
                admin.execute('UPDATE mysql_query_rules SET timeout=1000 WHERE rule_id=10')
                admin.execute('LOAD MYSQL QUERY RULES TO RUNTIME')
            fault.arm(replacement)
            w.send([b"\x03SELECT CAST('ordinary-lost-warning' AS UNSIGNED) FROM fast WHERE id=1"])
            check(w.result(1) == ([b'\x010'], 1), 'original warning result')
            check(fault.triggered.wait(2), 'companion reached')
            if name == 'disconnect':
                fault.disconnect()
            elif name == 'kill query':
                killer.cursor().execute(f'KILL QUERY {target_id}')
            w.send([b'\x03SHOW COUNT(*) WARNINGS'])
            check(w.result(1) == ([b'\x011'], 0), 'known count after failure')
            w.send([b'\x03SHOW WARNINGS'])
            error(w, 1158, 'warning capture interrupted')
            before = wait_pool(admin, 0)
            recovered = db.cursor()
            recovered.execute('SELECT n FROM fast WHERE id=1')
            check(recovered.fetchone() == (12,), 'recovery query result')
            check(wait_pool(admin, 0) == before + 1, 'connection recovered')
            print('PASS ordinary companion', name, flush=True)

        if experiment:
            admin.execute('UPDATE mysql_query_rules SET timeout=150 WHERE rule_id=10')
            admin.execute('LOAD MYSQL QUERY RULES TO RUNTIME')
            predictions = counter(admin, 'warning_predictions')
            root.execute('LOCK TABLES fixture.fast WRITE')
            try:
                c.execute("SELECT CAST('ordinary-lost-warning' AS UNSIGNED) FROM fast WHERE id=1")
                raise AssertionError('missing primary timeout')
            except pymysql.MySQLError as exc:
                check(exc.args[0] == 1907, exc)
            finally:
                root.execute('UNLOCK TABLES')
            check(counter(admin, 'warning_predictions') == predictions + 1, 'predicted primary timed out')
            other = killer.cursor()
            other.execute('SELECT 42')
            check(other.fetchone() == (42,), 'no pending companion on next checkout')
            c.execute('SELECT 43')
            check(c.fetchone() == (43,), 'same session recovers after timeout')
            print('PASS timeout of predicted primary and next checkout', flush=True)


def shared_metadata(binary, port, root):
    with proxy(binary, workers=4) as (admin, frontend), ExitStack() as stack:
        configure(admin, port, False)
        admin.execute('UPDATE mysql_servers SET max_connections=8 WHERE hostgroup_id=17')
        admin.execute('LOAD MYSQL SERVERS TO RUNTIME')
        sql = b'SELECT n FROM fast WHERE id=?'
        clients = [stack.enter_context(pymysql.connect(unix_socket=frontend, user='reader', password=READER_PASSWORD,
                   database='fixture', autocommit=True, read_timeout=4)) for _ in range(8)]
        # Warm every physical handle before DDL so a lazy backend PREPARE
        # cannot conceal a missing refresh during EXECUTE.
        for db in clients:
            db.begin()
        wires = [binary_client(db, expected_status=3) for db in clients]
        commands = [b'\x17' + wire.prepare(sql, column_type=3) + struct.pack('<BIBBHq', 0, 1, 0, 1, 8, 1)
                    for wire in wires]

        def execute_all(fmt):
            for wire, command in zip(wires, commands):
                wire.send([command])
            for wire in wires:
                check(wire.result(1) == ([b'\0\0' + struct.pack('<' + fmt, 12)], 0), 'shared prepared value')

        execute_all('i')
        for db, wire in zip(clients, wires):
            db.rollback()
            wire.expected_status = 2
        wait_pool(admin, 0)
        for change, fmt, field_type in (('BIGINT', 'q', 8), ('INT', 'i', 3)):
            root.execute('ALTER TABLE fixture.fast MODIFY n ' + change)
            execute_all(fmt)
            before = wait_pool(admin, 0)
            wires[0].prepare(sql, column_type=field_type)
            check(wait_pool(admin, 0) == before, 'metadata served from shared prepare cache')
        print('PASS shared prepared metadata across four workers after two type changes', flush=True)


@contextmanager
def fixture():
    with tcp_server() as (sock, _, port), pymysql.connect(unix_socket=sock, user='root', autocommit=True) as db:
        root = db.cursor()
        root.execute('CREATE DATABASE fixture')
        root.execute('CREATE TABLE fixture.fast(id INT PRIMARY KEY,n INT)')
        root.execute('INSERT INTO fixture.fast VALUES(1,12)')
        root.execute("CREATE USER 'reader'@'127.0.0.1' IDENTIFIED WITH mysql_native_password BY %s", (READER_PASSWORD,))
        root.execute("GRANT SELECT, INSERT ON fixture.* TO 'reader'@'127.0.0.1'")
        yield port, root


def main():
    binary = Path(sys.argv[1]).resolve()
    with fixture() as (port, root):
        experiment = '--experiment' in sys.argv
        exercise(binary, port, root, True, False, experiment)
        exercise(binary, port, root, True, True, experiment)
        shared_metadata(binary, port, root)
        with relay(port) as (backend_port, fault):
            failures(binary, backend_port, fault, root, experiment)


if __name__ == '__main__':
    main()
