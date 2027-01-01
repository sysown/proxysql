"""Single-client MySQL point reads. Run perf and allocator counters in separate processes."""
import csv
import json
import shlex
from pathlib import Path
import socket
import struct
import subprocess as sp
import sys
import tempfile

import pymysql

here = Path(__file__).resolve().parent
sys.path.insert(0, str(here.parent))
from probe import server
from shadow_probe import proxy
from ordinary_warning_probe import configure, counter


def run(binary, port, samples):
    table = csv.writer(sys.stdout, lineterminator='\n')
    table.writerow(['columns', 'mode', 'repetition', 'queries', 'instructions', 'cycles', 'malloc', 'calloc', 'realloc'])
    with tempfile.TemporaryDirectory() as work:
        path = Path(work)
        tally = path/'counts'
        tally.write_bytes(bytes(32))
        so = path/'count.so'
        sp.run(['cc', '-shared', '-fPIC', '-O2', Path(__file__).with_name('metadata_alloc.c'), '-o', so], check=True)
        measured = {}
        for allocation in (False, True):
            with proxy(binary if not allocation else wrapper(path, binary, so, tally)) as (c, frontend):
                pid, _, _ = struct.unpack('3i', c.connection._sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
                configure(c, port, False)
                tasks = Path(f'/proc/{pid}/task')
                worker = next(int(t.name) for t in tasks.iterdir() if (t/'comm').read_text().strip() == 'MySQLWorker0')
                if allocation:
                    with tally.open('r+b') as f:
                        f.seek(24)
                        f.write(struct.pack('Q', worker))
                for width in (1, 8, 32):
                    cmd = ['sysbench', '--db-driver=mysql', '--mysql-user=reader', '--mysql-password=fixture',
                           '--mysql-db=fixture', '--mysql-socket='+frontend, '--mysql-ssl=disabled',
                           '--db-ps-mode=disable', '--mysql-ignore-errors=0', '--threads=1', '--time=0',
                           '--table-size=100000', '--tables=1', '--rand-type=uniform', '--rand-seed=42']
                    script = 'oltp_point_select'
                    if width > 1:
                        script = str(here/'metadata_select.lua')
                        cmd += [f'--result-columns={width}']
                    modes = ['off', 'direct-rows', 'direct-metadata']
                    for rep in (1, 2):
                        for mode in modes:
                            policy = dict(handle_warnings=0, direct_text_rows=mode != 'off',
                                          direct_text_metadata=mode == 'direct-metadata')
                            c.execute("UPDATE mysql_hostgroup_attributes SET hostgroup_settings=%s WHERE hostgroup_id=17",
                                      (json.dumps(policy),))
                            c.execute('LOAD MYSQL SERVERS TO RUNTIME')
                            sp.run(cmd+['--events=200', script, 'run'], check=True, stdout=sp.DEVNULL)
                            before = counter(c, 'direct_text_metadata')
                            rows = counter(c, 'direct_text_rows')
                            key = (width, mode, rep, samples)
                            command = cmd+[f'--events={samples}', script, 'run']
                            if not allocation:
                                out = path/'perf'
                                sp.run(['perf', 'stat', '-x,', '-o', out, '-e', 'instructions:u,cycles:u', '-t', str(worker),
                                        '--', *command], check=True, stdout=sp.DEVNULL)
                                measured[key] = [int(line.split(',')[0]) for line in out.read_text().splitlines() if ':u' in line]
                                assert len(measured[key]) == 2, out.read_text()
                            else:
                                start = struct.unpack_from('QQQ', tally.read_bytes())
                                sp.run(command, check=True, stdout=sp.DEVNULL)
                                end = struct.unpack_from('QQQ', tally.read_bytes())
                                delta_alloc = [a-b for a, b in zip(end, start)]
                                if mode == 'off' and not any(delta_alloc):
                                    raise RuntimeError('Allocator hook inactive; build ProxySQL with NOJEMALLOC=1')
                                table.writerow([*key, *measured[key], *delta_alloc])
                                sys.stdout.flush()
                            delta = counter(c, 'direct_text_metadata') - before
                            assert delta == (samples*width if mode == 'direct-metadata' else 0), (key, delta)
                            assert counter(c, 'direct_text_rows') - rows == (0 if mode == 'off' else samples), key
                        modes.reverse()


def wrapper(path, binary, so, tally):
    script = path/'run'
    script.write_text('#!/bin/sh\nexec '+shlex.join(['env', f'LD_PRELOAD={so}', f'ALLOC_FILE={tally}', str(binary)])+' "$@"\n')
    script.chmod(0o700)
    return script


if __name__ == '__main__':
    if len(sys.argv) != 3:
        raise SystemExit('usage: metadata_profile.py BINARY QUERIES')
    with socket.socket() as reserve:
        reserve.bind(('127.0.0.1', 0))
        port = reserve.getsockname()[1]
    with server(port) as (sock, _), pymysql.connect(unix_socket=sock, user='root', autocommit=True) as db:
        c = db.cursor()
        c.execute('CREATE DATABASE fixture')
        c.execute("CREATE USER 'reader'@'127.0.0.1' IDENTIFIED WITH mysql_native_password BY 'fixture'")
        c.execute("GRANT SELECT ON fixture.* TO 'reader'@'127.0.0.1'")
        sp.run(['sysbench', '--mysql-user=root', f'--mysql-socket={sock}', '--mysql-db=fixture',
                '--tables=1', '--table-size=100000', '--rand-seed=42', 'oltp_point_select', 'prepare'],
               stdout=sp.DEVNULL, check=True)
        run(Path(sys.argv[1]).resolve(), port, int(sys.argv[2]))
