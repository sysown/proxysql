# MySQL backend pipeline benchmarks

[Multi-row text results](multirow.md) · [Point-select CPU, system calls and prepared statements](ordinary-costs.md) · [Metadata forwarding](metadata.md) · [Cooldown comparison](cooldown.md) · [Follower timing](followers.md) · [Earlier measurements](results.md) · [Admission and counters](../shadow.md) · [Worker implementation](../driver.md) · [Historical measurements](previous.md)

The historical measurements predate digest-based admission and prepared execution support. The harness runs stock Sysbench workloads and custom Lua workloads for [ordinary execution](ordinary-experiments.md). The optional benchmark suite sends real batches to a disposable database. Use only the isolated test build for this suite. Normal builds cannot enable the driver.

## Reproduce

Use an unprivileged user on Linux with Docker, an Ubuntu 24.04 compatible userspace, `tc`, system Python 3 with PyMySQL and Sysbench 1.1 installed under `/usr/local`. Provide a ProxySQL binary, an extracted MySQL 8.4 distribution containing `usr/sbin/mysqld` and a new output directory. Run from this directory.

```sh
# Ordinary 4.0 build, off and shadow
bash run.sh /path/to/proxysql /path/to/mysql84-root /path/to/new-results

# Separate benchmark build, off, shadow and real pipelining
bash run.sh /path/to/benchmark/proxysql /path/to/mysql84-root /path/to/new-batch-results benchmark
python3 -B report.py /path/to/new-batch-results/runs.csv

# Standard execution, direct text rows, and direct rows plus metadata
bash run.sh /path/to/benchmark/proxysql /path/to/mysql84-root /path/to/new-metadata metadata

# Range reads, 10 to 1,000 rows, one worker and ten backends
bash run.sh /path/to/benchmark/proxysql /path/to/mysql84-root /path/to/new-multirow metadata multirow

# Session-owned text rows and learned warning capture with the worker pipeline off
bash run.sh /path/to/benchmark/proxysql /path/to/mysql84-root /path/to/new-ordinary ordinary

# Repeat just the paired off and benchmark arms
bash run.sh /path/to/benchmark/proxysql /path/to/mysql84-root /path/to/new-pairs paired

# One prepared point run per delay with an explicit 1 ms ceiling
bash run.sh /path/to/benchmark/proxysql /path/to/mysql84-root /path/to/new-controls timing

# Test the saturation trigger at one client and 500 clients
bash run.sh /path/to/benchmark/proxysql /path/to/mysql84-root /path/to/new-pressure pressure

# Compare off and benchmark at the current defaults
bash run.sh /path/to/benchmark/proxysql /path/to/mysql84-root /path/to/new-adaptive adaptive

# Compare previous-reply timing to a build using total elapsed time
bash run.sh /path/to/benchmark/proxysql /path/to/mysql84-root /path/to/new-followers followers /path/to/total/proxysql

# Compare ordinary execution, adaptive cooldown and skipping adaptive cooldown
bash run.sh /path/to/benchmark/proxysql /path/to/mysql84-root /path/to/new-cooldown cooldown
bash run.sh /path/to/benchmark/proxysql /path/to/mysql84-root /path/to/near-capacity cooldown-near
```

[run.sh](run.sh) mounts the host's `/usr` and MySQL distribution read-only in a disposable container with an isolated loopback network. It uses `NET_ADMIN` for netem inside that namespace. [setup.py](setup.py) creates a database with 100,000 rows and grants the benchmark user SELECT on it. [check.py](check.py) verifies the commands in the MySQL general log before timing. [measure.py](measure.py) contains the ProxySQL configuration and sampling code.

## Workload

Use 500 closed-loop clients, four workers, one server capped at 40 connections, a 40% pipeline cap on that server (16 connections across all workers) and a maximum depth of 64. Delay only responses from the MySQL port. The added round-trip delays are 0, 100 and 500 µs. Timed runs use TCP without TLS or compression. The separate [integration probe](../pipeline_probe.py) exercises TLS and compression.

| Case | Script | Prepared mode | Queries per event |
|---|---|---|---:|
| prepared | `oltp_point_select` | auto | 1 |
| text | `oltp_point_select` | disable | 1 |
| mix | `oltp_read_only --skip-trx=on` | auto | 14 |

Each arm starts a fresh ProxySQL. Except for the cooldown sweep, it warms up for 10 seconds and measures for 20 seconds. At each workload and delay the full suite runs off, shadow, benchmark, benchmark, shadow, off. A separate text shadow run at each delay relaxes the timing budget. The paired suite runs off, benchmark, benchmark, off and omits the shadow controls. All modes use one explicit allow rule and zero retries. Only the followers suite switches binaries within a run. The full and paired suites use warning policy `ignore` throughout. The shadow-only suite uses `capture`.

The adaptive and followers suites omit `fast_us` and `cooldown_ms` to exercise the defaults of a 500 ms ceiling and 1 second cooldown. Both use the [adaptive threshold](../shadow.md#adaptive-slow-query-threshold). The adaptive suite runs one off and one enabled arm at each delay. The followers suite takes the current binary first and the earlier total-time binary last. At each delay, repetitions 1 and 4 use total latency. Repetitions 2 and 3 time followers from the preceding complete reply. The harness writes the two binary hashes in total, previous-reply order. The [comparison](followers.md) includes instructions to reproduce both builds.

The existing full, paired, shadow, timing and pressure suites retain their explicit ceiling values. The 1 ms arms now limit the adaptive threshold to 1 ms. The 1 second arms permit it to grow as high as 1 second. All use the new default cooldown. The pressure suite runs a single prepared client at zero added delay in off and benchmark modes, then all three workloads at 500 clients and 500 µs with batching enabled.

The [earlier measurements](results.md) predate the adaptive threshold and used a 30 s cooldown. Their 36 paired runs and three timing controls also predate the saturation trigger. Repeating those suites on the current source will use the new behavior.

## Cooldown sweep

The `cooldown` suite runs the prepared workload with 10, 40, 60, 100, 200, 500 and 1,000 clients at 500 µs added RTT. It repeats 500 clients at 100 and 0 µs. The follow-up `cooldown-near` suite adds 44 and 50 clients at 500 µs with identical settings. At each point, the order is off, adaptive, bypass, bypass, adaptive, off. The CSV calls the adaptive arm `benchmark`. Both enabled arms use benchmark mode. The bypass arm alone sets [`adaptive_cooldown`](../driver.md#comparing-cooldown-policies) to false. Both retain the default 500 ms ceiling and 1 second cooldown for hard overruns and failures.

For this sweep each run warms up for 2 seconds and measures for 8 seconds. The 1 and 7 second reports delimit the 6 second counter sample. The first and second repetitions of a mode therefore contribute a combined 12 seconds of counter data. Use the same binary for every arm. To recompute the table run `python3 -B report.py /path/to/new-cooldown/runs.csv`.

The mean number queued is the increase in `stats_mysql_hostgroup_connection_pool.wait_time_us_total` divided by elapsed microseconds. The mean wait per queued request divides that increase by the increase in `waits_total`. Both include waits ended by joining a batch. Some waits straddle the sampling boundaries, so both measures are estimates. The adaptive threshold uses a separate subset of waits ending in physical checkout. Excluded is the fraction of ready requests missing eligibility. The explicit allow rule removes learning as a source of exclusions.

## Interpretation

Sysbench reports throughput over the measurement window and p95 latency per event. Mix latency covers fourteen reads. CPU cost uses ProxySQL user and system CPU time divided by the increase in `Questions` during the middle 10 seconds, between the 5 s and 15 s Sysbench reports, or during the shorter interval above for the cooldown sweep. It excludes MySQL and load generator CPU. Counters cover the same interval as CPU. [report.py](report.py) averages per-run QPS, CPU cost and p95 for each pair and pools counters before dividing. Pooled overall CPU uses total process time divided by total questions in each mode.

The prepared hit rate uses only executions reaching the backend statement check. Initial misses can occur during warmup. A hit can still be in cooldown. A miss takes the ordinary prepare-and-execute path and contributes no timing sample. Successful multirow replies contribute normal timing samples.

`ready` measures common compatibility including statement availability. `eligible` also applies timing policy. `submitted` includes the first command in each physical batch. `followers` counts only commands actually sent behind another. These counters answer different questions. Their independent reads can differ by a few commands at a sample boundary.

The harness checks client errors, reconnects, connection counts and driver aborts. Two runs per mode show direction and scale on this host. Small changes close to the variation between repeats need more samples.
