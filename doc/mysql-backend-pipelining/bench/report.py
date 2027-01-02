"""Recompute the Markdown tables from the aligned ProxySQL samples."""
import csv
from pathlib import Path
from statistics import mean
import sys


def load(path):
    runs = {}
    with path.open() as stream:  # NOSONAR(pythonsecurity:S8707): local CLI intentionally reads the caller-selected input file.
        for record in csv.DictReader(stream):
            case = record.pop('case')
            mode = record.pop('mode')
            row = {k: (float(v) if k in ('qps', 'p95_ms') else int(v)) for k, v in record.items()}
            key = (case, row['delay_us'], mode, row['fast_us'], row['rep'])
            if 'wait_us' in row:
                key += (row['clients'],)
            assert key not in runs, key
            assert row['errors'] == row['reconnects'] == 0, key
            assert row['failed'] == 0, key
            # The worker counters are read in sequence while requests are in flight.
            tolerance = max(10, row['Questions'] * .001)
            assert abs(row['ready'] - row['as_is'] - row['setup']) <= tolerance, key
            assert row['eligible'] <= row['ready'] + tolerance, key
            assert mode != 'off' or row['evaluated'] == 0, key
            if case in ('prepared', 'mix'):
                assert abs(row['Questions'] - row['Com_frontend_stmt_execute']) <= tolerance, key
            else:
                assert row['Com_frontend_stmt_execute'] == 0, key
            elapsed = row['ns'] * 1e-9
            cpu = (row['user'] + row['system']) / row['hz']
            row['cores'] = cpu / elapsed
            row['cost'] = cpu * 1e6 / row['Questions']
            runs[key] = row
    return runs


def ratio(a, b):
    return 100 * (b/a - 1)


def pipeline_report(runs):
    workloads = ('prepared', 'text', 'mix')
    delays = (0, 100, 500)
    expected = {(case, delay, mode, 1000 if mode == 'off' else 1000000, rep)
                for case in workloads for delay in delays
                for mode in ('off', 'benchmark') for rep in (1, 2)}
    assert runs.keys() == expected, runs.keys() ^ expected
    print('| Workload | Added µs | QPS off | QPS batched | QPS change | CPU µs/q off | CPU µs/q batched | CPU change | '
          'p95 ms off | p95 ms batched | Submitted | Followers | Mean depth |')
    print('|---' + '|---:' * 12 + '|')
    for case in workloads:
        for delay in delays:
            off, on = [[runs[case, delay, mode, 1000 if mode == 'off' else 1000000, rep] for rep in (1, 2)]
                       for mode in ('off', 'benchmark')]
            for r in off + on:
                assert r['aborted'] == r['timeouts'] == r['orphaned'] == 0
                assert abs(r['submitted'] - r['delivered']) <= 500
                assert abs(r['submitted'] - r['batches'] - r['followers']) <= 500
            assert all(r['followers'] > 0 for r in on)
            assert all(r['submitted'] == 0 for r in off)
            q0, q1 = [mean(r['qps'] for r in rows) for rows in (off, on)]
            c0, c1 = [mean(r['cost'] for r in rows) for rows in (off, on)]
            p0, p1 = [mean(r['p95_ms'] for r in rows) for rows in (off, on)]
            n, sent, followers, batches = [sum(r[k] for r in on)
                                           for k in ('Questions', 'submitted', 'followers', 'batches')]
            print(f'| {case} | {delay} | {q0:,.0f} | {q1:,.0f} | {ratio(q0, q1):+.1f}% | '
                  f'{c0:.2f} | {c1:.2f} | {ratio(c0, c1):+.1f}% | {p0:.2f} | {p1:.2f} | '
                  f'{sent/n:.1%} | {followers/n:.1%} | {sent/batches:.1f} |')


def follower_report(runs):
    print('| Added µs | Clock | QPS | CPU µs/q | p95 ms | Threshold ms | Slow per million | Eligible | Followers |')
    print('|---:|---|---:|---:|---:|---:|---:|---:|---:|')
    for delay in (500, 100, 0):
        for label, reps in (('Total', (1, 4)), ('Previous reply', (2, 3))):
            rows = [runs['prepared', delay, 'benchmark', 500000, rep] for rep in reps]
            for r in rows:
                assert r['clients'] == 500 and r['completed'] > 0
                assert r['aborted'] == r['orphaned'] == r['timeouts'] == 0
                assert abs(r['submitted'] - r['batches'] - r['followers']) <= 500
                assert abs(r['submitted'] - r['delivered']) <= 500
                assert 0 < r['threshold_us'] <= 500000 * (r['completed'] + 10)
            qps, cost, p95 = (mean(r[k] for r in rows) for k in ('qps', 'cost', 'p95_ms'))
            n, completed, budget, slow, eligible, followers = (
                sum(r[k] for r in rows) for k in
                ('Questions', 'completed', 'threshold_us', 'slow', 'eligible', 'followers'))
            print(f'| {delay} | {label} | {qps:,.0f} | {cost:.2f} | {p95:.2f} | '
                  f'{budget/completed/1000:.2f} | {1e6*slow/completed:.1f} | {eligible/n:.1%} | {followers/n:.1%} |')


def cooldown_report(runs):
    settings = [(500, n) for n in (10, 40, 60, 100, 200, 500, 1000)] + [(100, 500), (0, 500)]
    near = [(500, 44), (500, 50)]
    if len(runs) == 12:
        settings = near
    elif len(runs) == 66:
        settings = sorted(settings + near, key=lambda x: (-x[0], x[1]))
    labels = {'off': 'Off', 'benchmark': 'Adaptive', 'bypass': 'Bypass'}
    expected = {('prepared', d, m, 500000, rep, c)
                for d, c in settings for m in labels for rep in (1, 2)}
    assert runs.keys() == expected, runs.keys() ^ expected
    print('| RTT µs | Clients | Mode | QPS | CPU µs/q | p95 ms | Mean queued | Wait ms | Followers | Slow | Starts | Skipped | Excluded |')
    print('|---:|---:|---|' + '---:|' * 10)
    for delay, clients in settings:
        for mode, label in labels.items():
            rows = [runs['prepared', delay, mode, 500000, rep, clients] for rep in (1, 2)]
            for r in rows:
                assert r['aborted'] == r['orphaned'] == r['timeouts'] == 0
                assert max(r['pool0'], r['pool1']) <= 40
                assert abs(r['submitted'] - r['delivered']) <= clients + 10
                assert mode == 'bypass' or not r['cooldown_skipped']
                assert mode != 'off' or not (r['submitted'] or r['cooldown_starts'])
            qps, cost, p95 = (mean(r[k] for r in rows) for k in ('qps', 'cost', 'p95_ms'))

            def total(key):
                return sum(r[key] for r in rows)

            queued = total('wait_us') * 1000 / total('ns')
            wait = f"{total('wait_us')/total('waits')/1000:.3f}" if total('waits') else '—'
            excluded = f"{1 - total('eligible')/total('ready'):.1%}" if total('ready') else '—'
            print(f'| {delay} | {clients} | {label} | {qps:,.0f} | {cost:.2f} | {p95:.2f} | '
                  f"{queued:.1f} | {wait} | {total('followers')/total('Questions'):.1%} | "
                  f"{total('slow'):,} | {total('cooldown_starts')} | {total('cooldown_skipped'):,} | {excluded} |")


def ordinary_report(runs):
    assert len(runs) == 48
    print('| Case | Added µs | QPS before | QPS after | Change | CPU µs/q before | CPU µs/q after | CPU change | '
          'p95 ms before | p95 ms after | Commands/q before | Commands/q after |')
    print('|---|' + '---:|' * 11)
    for case in ('text', 'range', 'warnings-0', 'warnings-10', 'warnings-90', 'warnings-100'):
        modes = ('warnings-capture', 'warnings-learn') if case.startswith('warnings-') else ('off', 'direct-rows')
        for delay in (0, 100):
            def averages(mode):
                pair = [runs[case, delay, mode, 500000, rep, 500] for rep in (1, 2)]
                for r in pair:
                    assert r['submitted'] == r['evaluated'] == 0 and max(r['pool0'], r['pool1']) <= 10
                    expected = (100 if case == 'range' else 1) if mode == 'direct-rows' else 0
                    assert abs(r['Backend_direct_text_rows'] / r['Questions'] - expected) < .01 * max(1, expected)
                return [mean(r[k] for r in pair) for k in ('qps', 'cost', 'p95_ms')] + [
                    mean(r['backend']/r['Questions'] for r in pair)]
            q, c, p, n = averages(modes[0])
            qq, cc, pp, nn = averages(modes[1])
            print(f'| {case} | {delay} | {q:,.0f} | {qq:,.0f} | {ratio(q, qq):+.1f}% | {c:.2f} | {cc:.2f} | '
                  f'{ratio(c, cc):+.1f}% | {p:.2f} | {pp:.2f} | {n:.3f} | {nn:.3f} |')


def metadata_report(runs):
    modes = ('off', 'direct-rows', 'direct-metadata')
    # Also allow a standalone forward/reverse repeat of one shape.
    cases = {key[0] for key in runs}
    if len(runs) == 30:
        assert cases == {'metadata-100-1', 'metadata-100-8', 'metadata-100-32', 'metadata-10-8', 'metadata-1000-8'}
    else:
        assert (len(runs), len(cases)) in ((60, 9), (6, 1))
    print('| Rows | Columns | CPU standard | CPU rows | CPU both | CPU change | QPS standard | QPS rows | QPS both | QPS change | p95 standard | p95 rows | p95 both |')
    print('|---:' * 13 + '|')
    for count in (1, 0, 10, 100, 1000):
        for width in (1, 8, 32):
            case = f'metadata-{count}-{width}'
            if case not in cases:
                continue
            reps = 4 if len(runs) == 60 and (count, width) == (1, 1) else 2
            groups = [[runs[case, 0, mode, 500000, rep, 500] for rep in range(1, reps+1)] for mode in modes]
            for group in groups:
                for r in group:
                    assert r['submitted'] == r['evaluated'] == 0 and max(r['pool0'], r['pool1']) <= 10
            cpu, qps, p95 = [[mean(r[k] for r in group) for group in groups] for k in ('cost', 'qps', 'p95_ms')]
            print(f'| {count} | {width} | {cpu[0]:.2f} | {cpu[1]:.2f} | {cpu[2]:.2f} | {ratio(cpu[0], cpu[2]):+.1f}% | '
                  f'{qps[0]:,.0f} | {qps[1]:,.0f} | {qps[2]:,.0f} | {ratio(qps[0], qps[2]):+.1f}% | '
                  f'{p95[0]:.2f} | {p95[1]:.2f} | {p95[2]:.2f} |')


def report(runs):
    if any(key[2] == 'direct-metadata' for key in runs):
        metadata_report(runs)
        return
    if any(key[2] == 'direct-rows' for key in runs):
        ordinary_report(runs)
        return
    if any('wait_us' in r for r in runs.values()):
        cooldown_report(runs)
        return
    if runs.keys() == {('prepared', d, 'benchmark', 500000, rep)
                       for d in (0, 100, 500) for rep in range(1, 5)}:
        follower_report(runs)
        return
    if runs.keys() == {('prepared', d, m, 500000, 1)
                       for d in (0, 100, 500) for m in ('off', 'benchmark')}:
        print('| Added µs | Mode | QPS | CPU µs/q | p95 ms | Mean threshold ms | Slow | Eligible | Submitted | Followers |')
        print('|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|')
        for (_, delay, mode, _, _), r in runs.items():
            n = r['Questions']
            threshold = f"{r['threshold_us']/r['completed']/1000:.2f}" if r['completed'] else '—'
            print(f"| {delay} | {mode} | {r['qps']:,.0f} | {r['cost']:.2f} | {r['p95_ms']:.2f} | "
                  f"{threshold} | {r['slow']} | {r['eligible']/n:.1%} | {r['submitted']/n:.1%} | {r['followers']/n:.1%} |")
        return
    if any(r.get('clients') == 1 for r in runs.values()):
        assert len(runs) == 5
        print('| Workload | Clients | Added µs | Mode | QPS | CPU µs/q | Evaluated | Submitted | Followers |')
        print('|---|---:|---:|---|---:|---:|---:|---:|---:|')
        for (case, delay, mode, _, _), r in runs.items():
            n = r['Questions']
            print(f"| {case} | {r['clients']} | {delay} | {mode} | {r['qps']:,.0f} | {r['cost']:.2f} | "
                  f"{r['evaluated']/n:.1%} | {r['submitted']/n:.1%} | {r['followers']/n:.1%} |")
        return
    if runs.keys() == {('prepared', d, 'benchmark', 1000, 1) for d in (0, 100, 500)}:
        print('| Added µs | QPS | CPU µs/q | Slow before sample | Eligible | Submitted | Followers |')
        print('|---:|---:|---:|---:|---:|---:|---:|')
        for d in (0, 100, 500):
            r = runs['prepared', d, 'benchmark', 1000, 1]
            print(f"| {d} | {r['qps']:,.0f} | {r['cost']:.2f} | {r['slow_before']} | "
                  f"{r['eligible']:,} | {r['submitted']:,} | {r['followers']:,} |")
        return
    if any(key[2] == 'benchmark' for key in runs):
        pipeline_report({k: v for k, v in runs.items() if k[2] != 'shadow'})
        if not any(key[2] == 'shadow' for key in runs):
            return
        print()
        runs = {k: v for k, v in runs.items() if k[2] != 'benchmark'}

    def pair(case, delay, mode):
        return [runs[case, delay, mode, 1000, i] for i in (1, 2)]

    # The first experiment used a separately qualified SQL control.
    legacy = any(key[0] == 'qualified' for key in runs)
    workloads = ('prepared', 'text', 'mix') + (('qualified',) if legacy else ())
    timed = 'qualified' if legacy else 'text'
    expected = {(case, delay, mode, 1000, rep)
                for case in workloads
                for delay in (0, 100, 500) for mode in ('off', 'shadow') for rep in (1, 2)}
    expected.update((timed, delay, 'shadow', 1000000, 1) for delay in (0, 100, 500))
    assert runs.keys() == expected, runs.keys() ^ expected

    def pooled(cases, mode):
        samples = [r for (case, _, m, b, _), r in runs.items()
                   if case in cases and m == mode and b == 1000]
        cpu = sum((r['user'] + r['system']) / r['hz'] for r in samples)
        queries = sum(r['Questions'] for r in samples)
        return cpu * 1e6 / queries, queries, sum(r['eligible'] for r in samples)

    groups = [('prepared', 'mix', 'text'), ('prepared', 'mix'), ('text',)]
    if legacy:
        groups.append(('qualified',))
    for cases in groups:
        off_cost = pooled(cases, 'off')[0]
        on_cost, queries, eligible = pooled(cases, 'shadow')
        print(f"{' + '.join(cases)}  {off_cost:.3f} → {on_cost:.3f} µs/q "
              f"({ratio(off_cost, on_cost):+.2f}%), {eligible:,} / {queries:,} eligible")
    print()
    print('| Workload | Added µs | QPS off | QPS shadow | CPU µs/q off | CPU µs/q shadow | CPU change | Eligible / questions |')
    print('|---|---:|---:|---:|---:|---:|---:|---:|')
    for case in workloads:
        for delay in (0, 100, 500):
            off, on = [pair(case, delay, mode) for mode in ('off', 'shadow')]
            q0, q1 = [mean(r['qps'] for r in rows) for rows in (off, on)]
            c0, c1 = [mean(r['cost'] for r in rows) for rows in (off, on)]
            n = sum(r['Questions'] for r in on)
            eligible = sum(r['eligible'] for r in on)
            print(f'| {case} | {delay} | {q0:,.0f} | {q1:,.0f} | {c0:.2f} | {c1:.2f} | '
                  f'{ratio(c0, c1):+.2f}% | {eligible:,} / {n:,} |')

    if 'ps_hits' in next(iter(runs.values())):
        print('\n| Workload | Added µs | PS hits | PS misses | Hit rate | Shadow failures |')
        print('|---|---:|---:|---:|---:|---:|')
        for case in ('prepared', 'mix'):
            for delay in (0, 100, 500):
                samples = pair(case, delay, 'shadow')
                hits, misses, failed = (sum(r[k] for r in samples) for k in ('ps_hits', 'ps_misses', 'failed'))
                rate = f'{100 * hits / (hits + misses):.2f}%' if hits + misses else '—'
                print(f'| {case} | {delay} | {hits:,} | {misses:,} | {rate} | {failed:,} |')

    columns = [('Questions', 'Questions'), ('ready', 'Ready'), ('as_is', 'As is'), ('setup', 'Setup')]
    if not legacy:
        columns.append(('slow_before', 'Slow before sample'))
    columns.extend([('slow', 'Slow in sample'), ('eligible', 'Eligible')])
    print('\n| Added µs | Budget µs | ' + ' | '.join(title for _, title in columns) + ' | Eligible % |')
    print('|---:' * (len(columns) + 3) + '|')
    for delay in (0, 100, 500):
        for budget in (1000, 1000000):
            rows = [r for (case, d, mode, b, _), r in runs.items()
                    if (case, d, mode, b) == (timed, delay, 'shadow', budget)]
            totals = [sum(r[k] for r in rows) for k, _ in columns]
            counts = ' | '.join(f'{v:,}' for v in totals)
            percent = 100 * totals[-1] / totals[0]
            fraction = '≈100%' if abs(percent - 100) < .01 else f'{percent:.2f}%'
            print(f'| {delay} | {budget:,} | {counts} | {fraction} |')


if __name__ == '__main__':
    report(load(Path(sys.argv[1])))
