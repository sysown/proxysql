# MySQL query attributes

*ProxySQL v3.1 and later (`PROXYSQL31`). Tracked in [#6762](https://github.com/sysown/proxysql/issues/6762).*

MySQL 8.0.23 added [query attributes](https://dev.mysql.com/doc/refman/8.4/en/query-attributes.html):
typed, named values a client sends with a statement, next to the SQL text. On the server they are
read by loadable functions, components and plugins, for example
`mysql_query_attribute_string('name')` from the `query_attributes` component.

ProxySQL carries the attributes of text-protocol queries (`COM_QUERY`) from the client to the
backend. Both sides are opt-in.

## Enabling

| Variable | Default | Effect |
|----------|---------|--------|
| `mysql-enable_client_query_attributes` | `false` | Advertise `CLIENT_QUERY_ATTRIBUTES` to MySQL clients. |
| `mysql-enable_server_query_attributes` | `false` | Request `CLIENT_QUERY_ATTRIBUTES` when opening backend connections. |

```sql
SET mysql-enable_client_query_attributes='true';
SET mysql-enable_server_query_attributes='true';
LOAD MYSQL VARIABLES TO RUNTIME;
SAVE MYSQL VARIABLES TO DISK;
```

Both are needed to pass attributes end to end. Each connection keeps what it negotiated when it
was opened: the variables apply to new client connections and new backend connections.

`PROXYSQL INTERNAL SESSION` reports the outcome per connection as
`client_flag.client_query_attributes`, under `conn` for the client and under `backends[].conn`
for each backend connection. For a backend it is what was negotiated, not what was requested:
it is `0` for a server that does not advertise the capability (MySQL before 8.0.23, MariaDB),
whatever the variable says.

The capability changes how `COM_QUERY` and `COM_STMT_EXECUTE` are laid out on the wire, which is
why it is negotiated explicitly. When `mysql-enable_client_query_attributes` is `false`, the bit is
never advertised, even if it is set in `mysql-server_capabilities`. It is not advertised on the
Admin, SQLite3 Server and ClickHouse interfaces.

## What is supported

- Attributes on `COM_QUERY`: any number, with their order, names, types, NULLs and values. The
  block is forwarded byte for byte.
- Query rules, digests, rewrites, the firewall and the query logs see the SQL text only. A
  query rewritten by a rule keeps its attributes.
- Attributes belong to one command. They are sent again if that query is retried on another
  backend connection, and never with any other query: not with the queries ProxySQL issues on the
  backend itself (`SET`, `init_connect`, ...), not with the next query of the same client, not
  with a query of another client that reuses the backend connection.
- Mirrored queries run with the same attributes. ProxySQL skips a mirror copy that it cannot
  forward with its attributes. The client receives the response to the original command.
- Clients that do not negotiate the capability, and clients that negotiate it and send no
  attributes, work as before.
- Prepared statements keep working on connections that negotiated the capability, on both
  sides: the changed `COM_STMT_EXECUTE` layout is handled.
- Fast forward sessions: the backend connection follows what the client negotiated, regardless
  of `mysql-enable_server_query_attributes`, because packets are relayed unchanged. This
  includes a session switched to fast forward by a query rule (`switch_to_fast_forward`): the
  query that triggers the switch is relayed in the client's layout, with its attributes.

## Fast forward and servers without query attributes

ProxySQL advertises the capability before it knows which user connects, so a fast forward user
negotiates it like any other when `mysql-enable_client_query_attributes` is `true`; clients
built on libmysqlclient 8.0.23+ always do. Such a session can only use a backend connection that
negotiated it too, which a server without query attributes (MySQL before 8.0.23, MariaDB)
cannot provide. ProxySQL follows `mysql-connect_retries_on_failure` and returns error `1815`
("Fast-forward connection attempt failed; server lacks the required capabilities") once the
configured retries are exhausted, or immediately when the setting is `0`. It follows the same
policy for a `CLIENT_DEPRECATE_EOF` mismatch. Keep
`mysql-enable_client_query_attributes` off while fast forward users reach such servers.
Clients that do not negotiate the capability are not affected.

## What is not supported

- **Query attributes on prepared statements**: a `COM_STMT_EXECUTE` with more parameters than
  the statement has, or with a named parameter. MySQL exposes a named parameter as a query
  attribute even when it fills a placeholder, and the name cannot be forwarded. The execution
  is refused with error `9025`; the statement and the connection stay usable.
- **Queries ProxySQL handles locally** (for example tracked `SET` statements and
  `PROXYSQL INTERNAL SESSION`) reject nonempty query attributes with error `9026` before
  executing the command.

## Result cache

A query that carries attributes is never served from the result cache and its result is never
stored in it, whatever `cache_ttl` its query rule sets. The cache key is the SQL text, and the
same SQL can return different results with different attributes. Queries without attributes are
cached as usual.

## Errors

| Code | When |
|------|------|
| `1835` (`ER_MALFORMED_PACKET`) | In a parsed session, ProxySQL rejects a truncated or malformed `COM_QUERY` parameter block before forwarding it. The client connection stays usable. |
| `9024` | The query carries attributes and the backend connection did not negotiate the capability. |
| `9025` | Query attributes on a prepared statement. |
| `9026` | An attributed query would be handled locally by ProxySQL. |
| `1153` (`ER_NET_PACKET_TOO_LARGE`) | The query and its attributes together exceed `mysql-max_allowed_packet`. |
| `1815` | Fast forward: the client negotiated query attributes and the server does not support them. |

Once a session is in fast forward, ProxySQL relays packets unchanged and the backend handles
any malformed parameter blocks. FFTO observes the traffic without changing the relay.

In parsed sessions, ProxySQL either preserves the client's attributes or returns an error.
Error `9024` depends on the capability negotiated by the backend connection. A connection may lack the
capability because its server did not advertise it or because it was opened while
`mysql-enable_server_query_attributes` was `false`.

Right after `mysql-enable_server_query_attributes` is enabled, the connection pool still holds
connections opened without the capability. When an attributed query is given one of them,
ProxySQL returns it to the pool and opens a new connection for that query, once. This happens
before the session's settings are applied to the pooled connection, so settings that apply to
the next transaction only (`SET TRANSACTION ...`) still apply to the query. The routing
constraints of the query (`min_gtid`, `gtid_from_hostgroup`, `max_lag_ms`) still select the
server the new connection is opened on. This is not possible for a connection bound to the
session (open transaction, multiplexing disabled): the query then gets error `9024`.

## Replication clients

A session that switches to fast forward for `COM_REGISTER_SLAVE`, `COM_BINLOG_DUMP` or
`COM_BINLOG_DUMP_GTID` is allowed to do so even if the client and the backend connection
negotiated the capability differently, as for `CLIENT_DEPRECATE_EOF`. These commands have the
same layout either way.

## Implementation notes

- The client's `COM_QUERY` is split when it is received: the parameter block is validated and
  kept with the session for the duration of the command, and the packet becomes an ordinary
  `COM_QUERY`. See `mysql_query_attributes_parse()` and `MySQL_Session::GPFC_QueryAttributes()`.
- A `COM_STMT_EXECUTE` in the new layout is rewritten in place to the old one. See
  `mysql_stmt_execute_to_legacy_layout()`.
- The bundled MariaDB Connector/C is patched (`deps/mariadb-client-library/query_attributes.patch`).
  On a connection that negotiated the capability it sends the parameter header with every
  `COM_QUERY`, with zero parameters unless a block was attached for that command with
  `mariadb_set_query_attributes()`, and it builds `COM_STMT_EXECUTE` in the matching layout. If
  sending a command reconnects (ProxySQL does not enable that), the layout is chosen again for
  the new connection, and an attributed query fails if the capability is gone. The
  patch is compiled on every tier and stays dormant unless the capability is requested in the
  connect flags, which only v3.1+ code does.
- Tests: `mysql_query_attributes_unit-t` (wire helpers, part of `mysql_unit_suite-t`), `mysql_query_attributes_libmysql-t`
  (end to end, with libmysqlclient 8.4 and the `query_attributes` component),
  `mysql-query_attributes_malformed-t` (malformed and hand-built blocks).
