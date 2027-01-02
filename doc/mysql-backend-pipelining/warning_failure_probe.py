"""Private integration fixture for an interrupted diagnostic companion.

The plain loopback relay can interrupt a result header or a selected row
or replace one known SHOW WARNINGS command with an error or a delayed response.
No test hook is required in the ProxySQL binary.
"""
from contextlib import ExitStack, contextmanager
import json
from pathlib import Path
import socket
import socketserver
import sys
import threading
import time

import pymysql
from pipeline_probe import stats, under_pressure
from probe import check, tcp_server, READER_PASSWORD
from shadow_probe import proxy, binary_client


class CompanionFault:
    def __init__(self):
        self.lock = threading.Lock()
        self.query = None
        self.connection = None
        self.triggered = threading.Event()
        self.cut_metadata = threading.Event()
        self.row = None
        self.replacement_row = None
        self.paused = threading.Event()
        self.resume = threading.Event()

    def pause_row(self, row):
        # Only the selected row on the first attempt is interrupted.
        self.paused.clear()
        self.resume.clear()
        self.row = row

    def malformed_row(self, row, replacement):
        with self.lock:
            self.replacement_row = (row, replacement)

    def arm(self, query):
        with self.lock:
            self.query = query.encode()
            self.connection = None
            self.triggered.clear()

    def replace(self, header, body, connection):
        with self.lock:
            if self.query is None or header[3] != 0 or body != b'\x03SHOW WARNINGS':
                return header + body
            body = b'\x03' + self.query
            self.query = None
            self.connection = connection
            self.triggered.set()
            return len(body).to_bytes(3, 'little') + b'\0' + body

    def disconnect(self):
        check(self.triggered.wait(2), 'companion fault was not reached')
        with self.lock:
            for sock in self.connection:
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass


def read_exact(sock, size):
    data = bytearray()
    while len(data) < size:
        part = sock.recv(size - len(data))
        if not part:
            raise EOFError
        data.extend(part)
    return bytes(data)


@contextmanager
def relay(port):
    fault = CompanionFault()

    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            with socket.create_connection(('127.0.0.1', port)) as backend:
                client = self.request
                connection = (client, backend)

                def responses():
                    try:
                        while True:
                            header = read_exact(backend, 4)
                            body = read_exact(backend, int.from_bytes(header[:3], 'little'))
                            if body == fault.row:
                                fault.row = None
                                client.sendall(header + body[:len(body) // 2])
                                fault.paused.set()
                                fault.resume.wait(8)
                                return  # disconnect midway through the row
                            with fault.lock:
                                if fault.replacement_row and body == fault.replacement_row[0]:
                                    body = fault.replacement_row[1]
                                    fault.replacement_row = None
                                    header = len(body).to_bytes(3, 'little') + header[3:]
                            client.sendall(header + body)
                            if fault.cut_metadata.is_set() and header[3] == 2 and body.startswith(b'\x03def'):
                                fault.cut_metadata.clear()
                                return  # disconnect after just the first column
                    except (EOFError, OSError):
                        pass
                    finally:
                        try:
                            client.shutdown(socket.SHUT_RDWR)
                        except OSError:
                            pass

                reader = threading.Thread(target=responses, daemon=True)
                reader.start()
                try:
                    while True:
                        header = read_exact(client, 4)
                        body = read_exact(client, int.from_bytes(header[:3], 'little'))
                        backend.sendall(fault.replace(header, body, connection))
                except (EOFError, OSError):
                    pass
                finally:
                    try:
                        backend.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass
                    reader.join(timeout=2)

    with socketserver.ThreadingTCPServer(('127.0.0.1', 0), Handler) as listener:
        listener.daemon_threads = True
        thread = threading.Thread(target=listener.serve_forever, daemon=True)
        thread.start()
        try:
            yield listener.server_address[1], fault
        finally:
            listener.shutdown()
            thread.join()


def error(wire, code, message=None):
    wire.start_response()
    pkt = wire.next_packet()
    check(pkt[0] == 255 and int.from_bytes(pkt[1:3], 'little') == code, pkt)
    if message:
        check(message.encode() in pkt, pkt)


def exercise(binary, backend_port, fault, replacement_port):
    with proxy(binary) as (admin, frontend), ExitStack() as stack:
        admin.execute("INSERT INTO mysql_servers(hostgroup_id,hostname,port,max_connections) "
                      "VALUES(17,'127.0.0.1',%s,3)", (backend_port,))
        settings = {'handle_warnings': 1, 'capture_warnings': 0, 'connector_bypass': 1, 'backend_pipeline': {
            'warnings': 'capture', 'depth': 8, 'max_connections_pct': 40, 'stall_ms': 100}}
        admin.execute('INSERT INTO mysql_hostgroup_attributes(hostgroup_id,hostgroup_settings) VALUES(17,%s)',
                      (json.dumps(settings),))
        admin.execute('LOAD MYSQL SERVERS TO RUNTIME')
        admin.execute("INSERT INTO mysql_users(username,password,default_hostgroup,default_schema) "
                      "VALUES('reader',%s,17,'fixture')", (READER_PASSWORD,))
        admin.execute('LOAD MYSQL USERS TO RUNTIME')
        rule = {'backend_pipeline': {'admission': 'allow'}}
        admin.execute('INSERT INTO mysql_query_rules(rule_id,active,username,destination_hostgroup,retries,attributes,apply) '
                      "VALUES(10,1,'reader',17,0,%s,1)", (json.dumps(rule),))
        admin.execute('LOAD MYSQL QUERY RULES TO RUNTIME')
        admin.execute("SET mysql-enable_server_query_attributes='false'")
        admin.execute("SET mysql-backend_pipeline_mode='on'")
        admin.execute('LOAD MYSQL VARIABLES TO RUNTIME')
        clients = [stack.enter_context(pymysql.connect(unix_socket=frontend, user='reader', password=READER_PASSWORD,
                   database='fixture', autocommit=True, read_timeout=4)) for _ in range(5)]
        pair = [binary_client(db) for db in clients[:2]]
        killer = stack.enter_context(pymysql.connect(unix_socket=frontend, user='reader', password=READER_PASSWORD,
                                     database='fixture', autocommit=True, read_timeout=4))
        c = clients[0].cursor()
        c.execute('SELECT CONNECTION_ID()')
        target_id = int(c.fetchone()[0])


        def recover(primary_error, warning_count):
            w = pair[0]
            w.send([b'\x03SHOW COUNT(*) WARNINGS'])
            if primary_error:
                error(w, 1158, 'warning capture interrupted')
            else:
                check(w.result(1) == ([b'\x01' + str(warning_count).encode()], 0), 'known primary count')
            w.send([b'\x03SHOW WARNINGS'])
            if primary_error or warning_count:
                error(w, 1158, 'warning capture interrupted')
            else:
                check(w.result(3) == ([], 0), 'no conditions in a clean primary')
            for db in clients[:2]:
                c = db.cursor()
                c.execute('SELECT 42')
                check(c.fetchone() == (42,), 'recovery after companion failure')
                c.execute('SHOW WARNINGS')
                check(not c.fetchall(), 'stale diagnostics after recovery')

        cases = [('server ERR', 'SELECT missing_companion_column', False, 1),
                 ('server ERR after clean primary', 'SELECT missing_companion_column', False, 0),
                 ('server ERR after primary ERR', 'SELECT missing_companion_column', True, 0),
                 ('stall', 'SELECT SLEEP(2)', False, 1),
                 ('disconnect', 'SELECT SLEEP(2)', False, 1),
                 ('kill query', 'SELECT SLEEP(2)', False, 1)]
        for name, replacement, primary_error, warning_count in cases:
            # Keep each trial outside the preceding digest's cooldown.
            time.sleep(1.05)
            if name == 'kill query':
                settings['backend_pipeline']['stall_ms'] = 1000
                admin.execute('UPDATE mysql_hostgroup_attributes SET hostgroup_settings=%s WHERE hostgroup_id=17', (json.dumps(settings),))
                admin.execute('LOAD MYSQL SERVERS TO RUNTIME')
            before = stats(admin)
            fault.arm(replacement)
            primary = 'SELECT missing FROM fast' if primary_error else ("SELECT CAST('lost-warning' AS UNSIGNED) FROM fast" if warning_count else 'SELECT 0 FROM fast')
            with under_pressure(admin, clients, pair, [primary, 'SELECT 19'], limit=3):
                if primary_error:
                    error(pair[0], 1054, 'missing')
                else:
                    check(pair[0].result(1) == ([b'\x010'], warning_count), 'original success must stand')
                check(fault.triggered.wait(2), (name, 'missing companion'))
                if name == 'disconnect':
                    fault.disconnect()
                elif name == 'kill query':
                    killer.cursor().execute(f'KILL QUERY {target_id}')
                # Retries are disabled. They matter only when the server connection is lost.
                lost = name == 'disconnect'
                if lost:
                    error(pair[1], 1158, 'Backend pipeline interrupted')
                else:
                    check(pair[1].result(1) == ([b'\x0219'], 0), (name, 'displaced client'))
            after = stats(admin)
            check(after['submitted'] == before['submitted'] + 2, (name, before, after))
            check(after['delivered'] == before['delivered'] + int(not primary_error), (name, after))
            check(after['aborted'] == before['aborted'] + int(lost) + int(primary_error), (name, after))
            if name == 'stall':
                check(after['timeouts'] == before['timeouts'] + 1, (name, after))
            elif name == 'kill query':
                check(after['timeouts'] == before['timeouts'], ('cancelled before watchdog', after))
            recover(primary_error, warning_count)
            print('PASS companion', name, 'preserves original response and clears diagnostics', flush=True)

        time.sleep(1.05)
        fault.malformed_row(b'\x0242', b'\xfc')
        with under_pressure(admin, clients, pair, ['SELECT 42', 'SELECT 43'], limit=3):
            error(pair[0], 1105)
            check(pair[1].result(1) == ([b'\x0243'], 0), 'client behind a malformed row')
        recover(False, 0)
        print('PASS malformed pipelined row fails only its client, without sending staged bytes', flush=True)

        # The configured ordinary retry budget also applies to an unresolved
        # read on a lost pipeline transport. The already delivered head is
        # never replayed, and the follower takes the ordinary checkout path.
        time.sleep(1.05)
        admin.execute("UPDATE mysql_query_rules SET retries=1")
        admin.execute("LOAD MYSQL QUERY RULES TO RUNTIME")
        before = stats(admin)
        fault.arm('SELECT SLEEP(2)')
        with under_pressure(admin, clients, pair, ['SELECT 42', 'SELECT 43'], limit=3):
            check(pair[0].result(1) == ([b'\x0242'], 0), 'completed primary')
            fault.disconnect()
            check(pair[1].result(1) == ([b'\x0243'], 0), 'ordinary retry')
        after = stats(admin)
        check(after['submitted'] == before['submitted'] + 2, (before, after))
        check(after['aborted'] == before['aborted'], (before, after))
        print('PASS transport failure retries only the unresolved follower through ordinary execution', flush=True)

        time.sleep(1.05)
        before = stats(admin)
        fault.arm('SELECT SLEEP(2)')
        with under_pressure(admin, clients, pair, ['SELECT 42', 'SELECT 43'], limit=3):
            check(pair[0].result(1) == ([b'\x0242'], 0), 'completed primary')
            check(fault.triggered.wait(2), 'companion reached')
            admin.execute("UPDATE mysql_servers SET status='OFFLINE_SOFT' WHERE hostgroup_id=17")
            admin.execute("INSERT INTO mysql_servers(hostgroup_id,hostname,port,max_connections) "
                          "VALUES(17,'127.0.0.1',%s,3)", (replacement_port,))
            admin.execute('LOAD MYSQL SERVERS TO RUNTIME')
            check(pair[1].result(1) == ([b'\x0243'], 0), 'ordinary retry on online server')
        after = stats(admin)
        check(after['submitted'] == before['submitted'] + 2, (before, after))
        check(after['aborted'] == before['aborted'], (before, after))
        print('PASS backend offline retries only the unresolved follower on an online server', flush=True)



def main():
    with tcp_server() as (sock, _, port), pymysql.connect(unix_socket=sock, user='root', autocommit=True) as db:
        with db.cursor() as c:
            c.execute('CREATE DATABASE fixture')
            c.execute('CREATE TABLE fixture.fast(id INT PRIMARY KEY)')
            c.execute('INSERT INTO fixture.fast VALUES(1)')
            c.execute("CREATE USER 'reader'@'127.0.0.1' IDENTIFIED WITH mysql_native_password BY %s", (READER_PASSWORD,))
            c.execute("GRANT SELECT ON fixture.* TO 'reader'@'127.0.0.1'")
        with relay(port) as (backend_port, fault):
            exercise(Path(sys.argv[1]).resolve(), backend_port, fault, port)


if __name__ == '__main__':
    main()
