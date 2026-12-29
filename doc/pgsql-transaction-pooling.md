# PostgreSQL transaction pooling

Available from the v3.1 tier. `pooling_mode` is set per hostgroup, in `pgsql_hostgroup_attributes`:

```sql
INSERT INTO pgsql_hostgroup_attributes (hostgroup_id, hostgroup_settings)
VALUES (10, '{"pooling_mode":"transaction"}');
LOAD PGSQL SERVERS TO RUNTIME;
```

The default hostgroup of the authenticated user decides the mode of a session.

| `pooling_mode` | Behaviour |
| --- | --- |
| `normal` (default) | The usual session handling: query processing, session tracking and multiplexing. |
| `transaction` | Messages are relayed as they are. The backend goes back to the pool when a transaction ends. |
| `transaction_tracked` | The same relay. In addition, `SET` and `RESET` follow the client from one backend to the next. |

## No query processing, by design

Sessions in the two transaction modes do not go through the query processor. For them there is no:

- query rule, and so no routing, rewriting, mirroring, query cache or query timeout set by a rule;
- **firewall**: `pgsql_firewall_whitelist_*` is not enforced. Do not use these modes for users that depend on it;
- digest or command counter.

All their traffic goes to the default hostgroup of the user. Queries are also not written to the event log, not
subject to `pgsql-default_query_timeout`, and not counted in the `Queries` column of `stats_pgsql_connection_pool`.

Still enforced: authentication, `max_connections`, `pgsql-connection_max_age_ms`,
`pgsql-max_transaction_time`, `pgsql-max_transaction_idle_time` and `pgsql-wait_timeout`.

The servers must be reached over TCP: a Unix-domain socket cannot be used in these modes.

## What follows the client

Two transactions of the same client can run on different backends, and a backend serves other clients in between.

| | `transaction` | `transaction_tracked` |
| --- | --- | --- |
| Settings that PostgreSQL reports when they change: `client_encoding`, `DateStyle`, `IntervalStyle`, `standard_conforming_strings`, `TimeZone`, `application_name` and, from PostgreSQL 18, `search_path` | yes | yes |
| Named prepared statements of the extended query protocol | yes | yes |
| `SET` and `RESET` of the other settings that ProxySQL tracks, such as `search_path` and `statement_timeout` ([list](pgsql-set-reset-tracking.md#the-tracked-settings)) | no | yes |
| `SET` of any other setting, `SET ROLE`, `SET SESSION AUTHORIZATION` | no | the client keeps the backend |
| Temporary tables, session advisory locks, `LISTEN`, SQL `PREPARE`, `WITH HOLD` cursors, and settings that PostgreSQL does not report when they are changed with `set_config()` | no | no |

What does not follow the client is **left behind on the backend, where the next client can find it**. Use what ends
with the transaction instead: `SET LOCAL`, `ON COMMIT DROP`, `pg_advisory_xact_lock()`.

ProxySQL applies the settings that differ with a `SET` before the first query of a transaction. It prefers a
backend that already has them, so clients that share a pool should use the same values when possible. A client that
gives no `application_name` has `proxysql`.

The value of the client also wins over one that `pgsql-init_connect` gives to a setting that PostgreSQL reports. Use the
`pgsql-default_*` variables for those, for example `pgsql-default_timezone`.

`RESET` gives what the backend was opened with: the values of the `pgsql-default_*` variables, and the defaults of
the server for the other settings. The settings that a client gave at login are applied again at its next
transaction, but not while it keeps its backend. `DISCARD ALL` releases the backend, so they are back in the next query.

### SET in `transaction_tracked`

`SET` and `RESET` are recognized as the first word of a statement, also in a simple query with several statements. A
change made in a transaction is undone if the transaction is rolled back.

A client keeps its backend when ProxySQL cannot apply a change to another one:

- the setting is not one that ProxySQL tracks, for example `work_mem` or `lock_timeout`;
- `SET` and a command that controls transactions, such as `BEGIN` or `COMMIT`, are in the same simple query;
- a transaction that changed a setting is rolled back to a savepoint;
- it is not certain where each statement of a query with a `SET` ends. This can be so with a `BEGIN ATOMIC` function
  body, with text that is not ASCII in an encoding such as SJIS, or with a backslash in a query that is pipelined.

It keeps it until it disconnects, or runs `DISCARD ALL` or `RESET ALL` (after `SET ROLE` or
`SET SESSION AUTHORIZATION`, and in the last case above, only `DISCARD ALL`). A `RESET ALL` in a transaction counts when the transaction commits.
Such clients need a backend each: size the pool for them. When one disconnects, the backend is reset with
`DISCARD ALL` before it serves another client.

### Prepared statements

A named statement can be executed in any later transaction. ProxySQL prepares it on the backends that do not have
it, under a name of its own that all the clients with the same text share, if they also have the same `search_path`,
`DateStyle`, `IntervalStyle`, `TimeZone`, `client_encoding` and `standard_conforming_strings`: PostgreSQL uses them when
it prepares a statement, for example to read a date in it. A client that changes one of these later executes the
statement with the new value, if it waits for the reply to the `SET` first. After a change of `client_encoding`,
prepare the statements again that are not ASCII.

When a table changes so that a statement returns other columns, PostgreSQL refuses the statement once per backend with
`cached plan must not change result type`. ProxySQL then prepares it again when it is used next. What a client pipelined
before that error arrives can fail with it too.

`pgsql-max_stmts_per_connection` limits how many are kept on a backend: beyond it the least recently used one is
closed, and prepared again when it is needed. Raise it if clients use more statements than that. The unnamed statement
is sent as it is, so it must be executed before the `Sync`, or in the same transaction.

## When a backend is released

When it reports that it is not in a transaction and has answered everything that was sent to it.
Extended-query messages with no `Sync` keep it with the client. When ProxySQL cannot be certain that nothing
is left to answer, for example after an extended-query `COPY FROM STDIN` that failed, it keeps the backend with
the client until the client disconnects.

A backend that was sent a cancel request is closed instead of released: the request can arrive late, and would then
cancel the query of another client.

A client that gives startup `options` that ProxySQL does not track has a backend of its own, and is handled as in
`normal` mode.

## Changing the mode

Changing `pooling_mode` retires the pooled connections of the hostgroup. A session that is in a transaction
can finish it. Then, and at once if it is not in a transaction, the session is closed with SQLSTATE `57P01`, and the client
must connect again to use the new mode.

A query rule cannot send a `normal` session to a hostgroup with another mode: the query fails with an error.
