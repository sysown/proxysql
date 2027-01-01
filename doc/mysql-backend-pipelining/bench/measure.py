"""One ProxySQL shadow benchmark arm. Run inside the isolated loopback fixture."""
import csv
import json
import os
from pathlib import Path
import re
import subprocess as sp
import sys
import tempfile
import time
from contextlib import contextmanager

import pymysql

os.umask(0o077)
base = Path.cwd()
password = Path("pass").read_text()
ticks = os.sysconf('SC_CLK_TCK')
prefix = 'Backend_pipeline_shadow_'
workers = int(os.environ.get('PIPELINE_BENCH_WORKERS', '4'))
backend_connections = int(os.environ.get('PIPELINE_BENCH_CONNECTIONS', '40'))


@contextmanager
def proxy():
    with tempfile.TemporaryDirectory(dir=base) as work:
        config = Path(work) / 'proxy.cnf'
        config.write_text(f'''datadir="{work}"
admin_variables={{ admin_credentials="test:{password}"; mysql_ifaces="127.0.0.1:27453" }}
mysql_variables={{ threads={workers}; max_connections=5000; interfaces="127.0.0.1:27452";
 free_connections_pct=100; have_ssl=false; query_digests=true; multiplexing=true;
 monitor_enabled=false; session_idle_ms=1 }}
pgsql_variables={{ interfaces="{work}/pgsql.sock"; monitor_enabled=false }}
mysql_servers=( {{address="127.0.0.1" port=27480 hostgroup=0 max_connections={backend_connections} use_ssl=0}} )
mysql_users=( {{username="bench" password="{password}" default_hostgroup=0 active=1}} )
''')
        with open('proxy.log', 'w') as log:
            child = sp.Popen([base / 'proxysql', '-f', '-c', config], cwd=work, stdout=log, stderr=log)
            try:
                for _ in range(150):
                    if child.poll() is not None:
                        raise RuntimeError('ProxySQL exited')
                    try:
                        db = pymysql.connect(host='127.0.0.1', port=27453, user='test',
                                             password=password, autocommit=True)
                        break
                    except pymysql.MySQLError:
                        time.sleep(.1)
                else:
                    raise TimeoutError('ProxySQL startup')
                with db:
                    yield db.cursor(), child.pid
            finally:
                child.terminate()
                child.wait(timeout=10)


def configure(c, mode, budget, override=None, benchmark=False):
    policy = dict(max_connections_pct=40, depth=64, warnings='capture', samples=32)
    # Exercise the actual defaults in the adaptive suite.
    if budget != 500000:
        policy['fast_us'] = budget
    if mode == 'bypass':
        assert benchmark
        policy['adaptive_cooldown'] = False
        mode = 'benchmark'
    learn = mode == 'warnings-learn'
    metadata = mode == 'direct-metadata'
    direct = mode == 'direct-rows' or metadata
    ordinary_capture = mode in ('warnings-capture', 'warnings-learn')
    ordinary_warnings = ordinary_capture or mode == 'warnings-pin'
    if ordinary_warnings or direct:
        mode = 'off'
    capture = mode in ('capture', 'off-capture')
    if capture:
        assert benchmark
        mode = 'benchmark' if mode == 'capture' else 'off'
    elif benchmark and not ordinary_warnings:
        policy['warnings'] = 'ignore'
    if override:
        policy['mode'] = override
    # The admin SQL parser uses SQLite quoting for JSON text.
    def literal(obj):
        return "'" + json.dumps(obj).replace("'", "''") + "'"

    settings = {'backend_pipeline': policy, 'handle_warnings': int(capture or ordinary_warnings or not benchmark)}
    if ordinary_capture:
        settings['capture_warnings'] = True
    if learn:
        settings['learn_warnings'] = True
    if direct:
        settings['direct_text_rows'] = True
        settings['direct_text_metadata'] = metadata
    c.execute("INSERT OR REPLACE INTO mysql_hostgroup_attributes(hostgroup_id,hostgroup_settings) "
              f"VALUES(0,{literal(settings)})")
    c.execute('LOAD MYSQL SERVERS TO RUNTIME')
    rule = {'backend_pipeline': {'admission': 'allow'}}
    c.execute("INSERT OR REPLACE INTO mysql_query_rules(rule_id,active,username,destination_hostgroup,"
              f"retries,attributes,apply) VALUES(10,1,'bench',0,0,{literal(rule)},1)")
    c.execute('LOAD MYSQL QUERY RULES TO RUNTIME')
    c.execute('SET mysql-backend_pipeline_mode=%s', (mode,))
    c.execute('LOAD MYSQL VARIABLES TO RUNTIME')
    c.execute("SELECT variable_value FROM runtime_global_variables WHERE variable_name='mysql-backend_pipeline_mode'")
    assert c.fetchone()[0] == mode


def snapshot(c, pid, pool=False):
    c.execute("SELECT Variable_Name,Variable_Value FROM stats_mysql_global WHERE Variable_Name LIKE "
              "'Backend_pipeline_shadow_%' OR Variable_Name LIKE 'Backend_pipeline_bench_%' "
              "OR Variable_Name LIKE 'Backend_warning_%' OR Variable_Name LIKE 'Backend_direct_%' "
              "OR Variable_Name IN ('Questions','Com_frontend_stmt_execute')")
    stamp = time.monotonic_ns()
    user, system = map(int, Path(f'/proc/{pid}/stat').read_text().split()[13:15])
    counters = {k.removeprefix(prefix).removeprefix("Backend_pipeline_bench_"): int(v) for k, v in c.fetchall()}
    c.execute("SELECT Queries, ConnUsed, ConnFree FROM stats_mysql_connection_pool WHERE hostgroup=0")
    count, used, free = map(int, c.fetchone())
    if pool:
        c.execute('SELECT acquisitions_total,waits_total,wait_time_us_total '
                  'FROM stats_mysql_hostgroup_connection_pool WHERE hostgroup=0')
        counters['acquisitions'], counters['waits'], counters['wait_us'] = map(int, c.fetchone())
    return dict(ns=stamp, user=user, system=system, backend=count, **counters), used + free


def command(case, smoke=False, clients=500, sweep=False):
    warning_workload = case.startswith('warnings-')
    matrix = case.startswith('metadata-')
    text = case in ('text', 'range') or warning_workload or matrix
    scripts = {'range': 'range_select.lua', 'mix': 'oltp_read_only'}
    script = 'warning_point_select.lua' if warning_workload else scripts.get(case, 'oltp_point_select')
    args = ['stdbuf', '-oL', 'sysbench', f'--config-file={base}/client.cnf', '--db-driver=mysql',
            '--mysql-host=127.0.0.1', '--mysql-port=27452', '--mysql-db=bench', '--mysql-ssl=disabled',
            '--db-ps-mode=' + ('disable' if text else 'auto'), '--mysql-ignore-errors=0',
            '--rate=0', '--rand-type=uniform', '--rand-seed=42', '--report-interval=1', '--histogram=on',
            '--percentile=95', '--thread-init-timeout=60', '--forced-shutdown=10', '--tables=1', '--table-size=100000']
    args += ['--threads=1', '--events=2'] if smoke else [
        f'--threads={clients}', '--time=8' if sweep else '--time=20', '--warmup-time=2' if sweep else '--warmup-time=10']
    if case == 'mix':
        args.append('--skip-trx=on')
    if warning_workload:
        args.append('--warning-pct=' + case.removeprefix('warnings-'))
    if matrix and case != 'metadata-1-1':  # use stock oltp_point_select for the single column point read
        _, rows, columns = case.split('-')
        args.extend(['--result-rows=' + rows, '--result-columns=' + columns])
        script = 'metadata_select.lua'
    return args + [script, 'run']


def run(case, rtt, mode, rep, budget, suite='shadow', clients=500):
    clients = int(clients)
    sweep = suite == 'cooldown'
    args = command(case, clients=clients, sweep=sweep)
    reports = (1, 7) if sweep else (5, 15)
    name = f'{case}-{rtt}-{mode}-{rep}-{budget}'
    if sweep:
        name += f'-{clients}'
    with proxy() as (c, pid), open(name + '.log', 'w') as log:
        configure(c, mode, budget, benchmark=sweep or suite == "benchmark")
        points = []
        with sp.Popen(args, stdout=sp.PIPE, stderr=sp.STDOUT, text=True) as p:
            for line in p.stdout:
                report = re.match(r'^\[\s*(\d+)s\s*\]', line)
                if report and int(report[1]) in reports:
                    points.append(snapshot(c, pid, pool=sweep))
                log.write(line)
                log.flush()
            assert p.wait() == 0, name
        assert len(points) == 2, points
    (start, n0), (end, n1) = points
    d = {k: end[k] - v for k, v in start.items()}
    sec = d['ns'] / 1e9
    cpu = (d['user'] + d['system']) / ticks
    output = Path(name + '.log').read_text()

    def field(pattern):
        return re.search(pattern, output).group(1)

    qps = float(field(r'queries:\s+\d+\s+\(([\d.]+) per sec'))
    errors = int(field(r'ignored errors:\s+(\d+)'))
    reconn = int(field(r'reconnects:\s+(\d+)'))
    assert errors == reconn == 0 and abs(sec - (reports[1] - reports[0])) < .5
    assert d['failed'] == 0, d
    assert mode not in ('off', 'off-capture', 'warnings-pin', 'warnings-capture', 'warnings-learn', 'direct-rows') or d['evaluated'] == 0
    if case.startswith('metadata-'):
        _, rows, columns = case.split('-')
        assert d['evaluated'] == d['submitted'] == d['Com_frontend_stmt_execute'] == 0, d
        for counter, expected in [('rows', int(rows) if mode != 'off' else 0),
                                  ('metadata', int(columns) if mode == 'direct-metadata' else 0)]:
            observed = d['Backend_direct_text_' + counter]
            assert abs(observed - expected * d['Questions']) <= expected * (clients + 10), d
    elif mode == 'direct-rows':
        assert d['Backend_direct_text_rows'] > 0
    if mode == 'warnings-learn' and case == 'warnings-100':
        assert d['Backend_warning_prediction_hits'] > .98 * d['Questions'], d
    if sweep:
        assert d['aborted'] == d['orphaned'] == d['timeouts'] == 0, d
        assert abs(d['submitted'] - d['delivered']) <= clients + 10, d
        if mode != 'bypass':
            assert not d['cooldown_skipped'], d
    elif suite == 'benchmark':
        assert d['aborted'] == d['orphaned'] == d['timeouts'] == 0, d
        if clients == 1:
            assert end['evaluated'] == end['submitted'] == 0, end
        elif mode in ('benchmark', 'capture') and budget in (1000, 500000):
            # Record even a fully suppressed sampling window.
            assert end['submitted'] > 0, end
        else:
            assert (d['followers'] > 0) == (mode in ('benchmark', 'capture')), d
        if d['completed'] and 'threshold_us' in d:
            assert 0 < d['threshold_us'] <= (d['completed'] + 10) * budget, d
        assert abs(d['submitted'] - d['delivered']) <= 500, d
    if not sweep:
        assert abs(d['Questions'] / sec / qps - 1) < .20
    assert max(n0, n1) <= backend_connections
    result = dict(case=case, delay_us=rtt, mode=mode, rep=rep, fast_us=budget, qps=qps, clients=clients,
                  p95_ms=field(r'95th percentile:\s+([\d.]+)'), errors=errors, reconnects=reconn,
                  pool0=n0, pool1=n1, hz=ticks, slow_before=start['slow'], **d)
    with open('runs.csv', 'a+') as f:
        f.seek(0)
        header = next(csv.reader(f), None)
        if header is not None and set(header) != set(result):
            raise ValueError('runs.csv has a different counter schema; use a new output directory')
        writer = csv.DictWriter(f, fieldnames=header or list(result), lineterminator='\n')
        if header is None:
            writer.writeheader()
        writer.writerow(result)
    print(name, qps, round(cpu / sec, 3), round(cpu * 1e6 / d['Questions'], 3), d)


if __name__ == '__main__':
    run(*sys.argv[1:5], int(sys.argv[5]), *sys.argv[6:])
