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
| `transaction_tracked` | As above, but only simple `SELECT` statements are relayed directly. Everything else goes through the session tracking of `normal` mode: the settings it tracks follow the client, and a statement it cannot track keeps the backend with the client. |

## No query processing, by design

Sessions in the two transaction modes do not go through the query processor. For them there is no:

- query rule, and so no routing, rewriting, mirroring, query cache or query timeout set by a rule;
- **firewall**: `pgsql_firewall_whitelist_*` is not enforced. Do not use these modes for users that depend on it;
- digest or command counter.

All their traffic goes to the default hostgroup of the user. Queries that are relayed are also not written to
the event log, not subject to `pgsql-default_query_timeout`, and not counted in the `Queries` column of
`stats_pgsql_connection_pool`.

Still enforced: authentication, `max_connections`, `pgsql-connection_max_age_ms`,
`pgsql-max_transaction_time`, `pgsql-max_transaction_idle_time` and `pgsql-wait_timeout`.

## What an application must not rely on in `transaction` mode

Two transactions of the same client can run on different backends, and a backend serves other clients in
between. Only these settings, which PostgreSQL reports when they change, follow the client: `client_encoding`,
`DateStyle`, `IntervalStyle`, `standard_conforming_strings`, `TimeZone` and, from PostgreSQL 18, `search_path`.
Any other session state is left behind on the backend, where the next client can find it: other `SET`
parameters (`application_name` included), prepared statements that outlive a transaction, temporary
tables, session advisory locks, `LISTEN`. Use `SET LOCAL`, and prepare and execute in one transaction, or
use `transaction_tracked`.

A backend is released when it reports an idle state and has answered everything that was sent to it.
Extended-query messages with no `Sync` keep it with the client. When ProxySQL cannot be certain that nothing
is left to answer, for example after an extended-query `COPY FROM STDIN` that failed, it keeps the backend with
the client until the client disconnects.

## Changing the mode

Changing `pooling_mode` retires the pooled connections of the hostgroup. A session that is in a transaction
can finish it. Then, and at once if it is not in a transaction, the session is closed with SQLSTATE `57P01`, and the client
must connect again to use the new mode.

A query rule cannot send a `normal` session to a hostgroup with another mode: the query fails with an error.
