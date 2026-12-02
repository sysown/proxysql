# Cluster leader election

Leader election is available in v4 builds and is disabled by default. v3.0 and v3.1 retain their existing cluster and read-only behavior.

Each node independently chooses a configuration writer from its runtime `proxysql_servers` membership: the reachable candidate with the greatest weight wins, with the lowest UUID breaking equal-weight ties. Zero weights remain eligible. Nodes need distinct persistent UUIDs, and peers must satisfy the existing version and plugin-set compatibility checks.

## Liveness and convergence

Successful `GLOBAL_CHECKSUM()` polls refresh peer liveness, including when the checksum has not changed. A learned self identity remains alive without self-poll traffic. A member with no learned identity cannot be elected. Reconnecting endpoints must publish their current identity before becoming eligible again.

A newly computed leader must remain the preferred candidate for the grace period before taking effect. Short interruptions therefore need not change leadership. With election enabled, nodes start in automatic read-only mode until their election settles. A node omitted from runtime membership cannot elect itself. Empty membership retains standalone behavior.

Election follows the cluster's availability-oriented model. During a network partition, each reachable partition can elect its own writer; configuration epochs remain the reconciliation mechanism after communication returns. The leader status describes that node's local view. Applications requiring a single writer across partitions need a separate fencing policy.

## Configuration

| Admin variable | Default | Meaning |
|---|---:|---|
| `admin-cluster_leader_election` | `false` | Enable automatic leader selection and follower read-only mode |
| `admin-cluster_leader_node_timeout_ms` | `3000` | Time since the last successful poll after which a peer expires |
| `admin-cluster_leader_grace_ms` | `3000` | Continuous observation required before applying a leader change |

Configure the same membership and election settings on all nodes. Load membership before enabling election on a live deployment:

```sql
LOAD PROXYSQL SERVERS TO RUNTIME;
SET admin-cluster_leader_election=true;
LOAD ADMIN VARIABLES TO RUNTIME;
```

Membership weights determine priority. Runtime loading preserves integer weights beyond the 32-bit range.

## Operator control

```sql
PROXYSQL READONLY;       -- force read-only
PROXYSQL READWRITE;      -- force read-write, including on a follower
PROXYSQL READONLY AUTO;  -- return to automatic election control
```

Overrides survive election ticks and routine Admin-variable reloads. The commands change runtime mode; `admin-read_only` remains the configured variable. An explicit change to that variable updates the runtime mode as well.

Read-only mode refuses direct SQL changes and core LOAD/SAVE configuration commands. Registered plugin Admin commands and their aliases remain available on followers and in forced read-only mode; election does not impose a command restriction on plugins. Reads and the operator override commands remain available. Internal cluster synchronization continues applying configuration.

If no candidate is eligible, a member remains read-only. To repair membership, connect to a reachable node, use `PROXYSQL READWRITE`, correct and load `proxysql_servers`, then return to `PROXYSQL READONLY AUTO`.

## Observability

`stats_proxysql_servers_status` exposes each member's learned UUID, locally observed leader flag, checksum version, successful/failed poll counters and last-success age. `SELECT GLOBAL_UUID()` returns the local identity. Prometheus exposes `proxysql_cluster_leader_status`, `proxysql_cluster_leader_changes_total` and per-peer `proxysql_servers_alive`.
