# Generate PostgreSQL SCRAM verifiers in ProxySQL Admin

`SCRAM_SHA_256(password)` returns a PostgreSQL-compatible SCRAM-SHA-256
verifier. The function runs in ProxySQL Admin without a PostgreSQL connection.
Pass the password as non-empty text without NUL bytes. Quote numeric passwords
as SQL string literals to preserve leading zeroes.
It uses a fresh random salt for each call and defaults to 4,096 iterations.
Use `SCRAM_SHA_256(password, iterations)` to set an integer from 4,096 through
1,000,000. Match the backend's `scram_iterations` setting where available.

```sql
SELECT SCRAM_SHA_256('example-password') AS verifier;
```

Capture the result once per user and per rotation. Store the same verifier in
`pgsql_users.password` and supply it to PostgreSQL in `CREATE ROLE ... PASSWORD`
or `ALTER ROLE ... PASSWORD`. PostgreSQL stores the verifier as supplied. A
separate call generates a different salt, so it breaks SCRAM pass-through even
when given the same password. Load the updated users to runtime and persist or
sync the configuration through your usual Admin workflow.

The input password travels in the Admin SQL statement. Use TLS for remote
Admin connections, keep the statement out of command-line arguments and shell
history, and suppress SQL and result logging in automation. The
`AS verifier` alias gives the result a fixed column name. Without an alias,
SQLite can use the SQL expression, including the password literal, as the
column name. Treat the returned verifier as sensitive too.
