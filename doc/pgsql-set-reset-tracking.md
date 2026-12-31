# PostgreSQL SET and RESET tracking

ProxySQL records the session settings a client changes with `SET` and `RESET`, and follows the transaction
statements that undo them, so that a pooled backend connection always carries the settings of the client using it.
After every statement, ProxySQL's record of each tracked setting equals what PostgreSQL itself would hold for this
client. When ProxySQL cannot follow a statement, it does one of two safe things instead of continuing with a wrong
value:

- it **locks** the session on its hostgroup (see [What locks the session](#what-locks-the-session-on-its-hostgroup));
- it **refuses** the statement with SQLSTATE `0A000` (see [Errors answered by ProxySQL](#errors-answered-by-proxysql)).

This document covers both client protocols (simple query and extended query) and both backend modes (native and
libpq). `set_config()` has its own document: `pgsql-set-config-tracking.md`.

```mermaid
flowchart TD
    A["SET or RESET"] --> L{"Session locked<br/>on a hostgroup?"}
    L -- yes --> F["Forwarded as written, not tracked.<br/>An extended RESET may be refused."]
    L -- no --> P{"How it arrives"}
    P -- "simple Query,<br/>one statement" --> S1["ProxySQL answers it itself.<br/>The backend is synced before<br/>the next statement."]
    P -- "simple Query,<br/>several statements" --> S2["Split, classified and checked.<br/>Forwarded. Applied after<br/>PostgreSQL's reply."]
    P -- "extended query" --> E1["Forwarded. Kept pending.<br/>Applied when the backend<br/>accepts it."]
```

## Contents

- [When it is active](#when-it-is-active)
- [The tracked settings](#the-tracked-settings)
- [How tracking works](#how-tracking-works)
- [Reset forms and value SETs](#reset-forms-and-value-sets)
- [application_name](#application_name)
- [Simple query: one statement per Query](#simple-query-one-statement-per-query)
- [Extended query](#extended-query)
- [Simple query: several statements in one Query](#simple-query-several-statements-in-one-query)
- [Transactions and savepoints](#transactions-and-savepoints)
- [ParameterStatus](#parameterstatus)
- [What locks the session on its hostgroup](#what-locks-the-session-on-its-hostgroup)
- [Errors answered by ProxySQL](#errors-answered-by-proxysql)
- [Known differences](#known-differences)
- [Accepted and refused patterns](#accepted-and-refused-patterns)
- [Drivers](#drivers)
- [Glossary](#glossary)

## When it is active

- In every tier (v3.0, v3.1, v4.0), with no setting to turn it on.
- For sessions that are not locked on a hostgroup. A locked session forwards SET and RESET as written and does not
  track them; an extended RESET there may be refused (see [Errors answered by ProxySQL](#errors-answered-by-proxysql)).
- Not in fast-forward or mirror sessions.
- ProxySQL recognises `SET` and `RESET` from the query digest. With `pgsql-query_digests=false` there is no digest,
  whatever `pgsql-commands_stats` is, and SET and RESET are not tracked at all: a value set by one client can reach
  the next. (The transaction tracker and `set_config()` tracking work without a digest.)
- Native backend mode exists only in v3.1 and v4.0. v3.0 builds always use libpq backend mode, so what this document
  says about native mode applies to v3.1 and v4.0 only.

## The tracked settings

| Kind | Settings | Notes |
|---|---|---|
| Critical | `client_encoding`, `DateStyle`, `IntervalStyle`, `standard_conforming_strings`, `TimeZone`, `search_path` | Always have a value. A client that does not send one at login gets the `pgsql-default_<setting>` value (for example `pgsql-default_timezone`). Sent to a new backend connection as startup options. All are reported to clients in ParameterStatus (PostgreSQL 16 and 17 do not report `search_path`; 18 does). |
| Non-critical | `allow_in_place_tablespaces`, `bytea_output`, `client_min_messages`, `enable_bitmapscan`, `enable_hashjoin`, `enable_indexscan`, `enable_nestloop`, `enable_seqscan`, `enable_sort`, `escape_string_warning`, `extra_float_digits`, `maintenance_work_mem`, `synchronous_commit` | Have a value only when the client sent one at login or set one. Never sent as startup options. Not reported in ParameterStatus. |
| The client's name | `application_name` | Non-critical, but reported in ParameterStatus. `pgsql-forward_application_name` decides whether PostgreSQL gets it (see [application_name](#application_name)). |
| Untracked | anything else: `work_mem`, `statement_timeout`, `app.tenant`, ... | A SET or RESET of one locks the session. |

## How tracking works

### Two values per setting, and the sync

For each tracked setting ProxySQL keeps two values:

- the **client value**: what the client should see;
- the **backend value**: what ProxySQL believes the backend connection it uses really has.

Before a statement runs on a backend, ProxySQL compares the two. For each setting that differs it first sends
`SET name TO <client value>` to the backend, then the statement. This document calls that **the sync**.

The sync never runs in the middle of an extended-query frame or of a simple Query: it would run inside the
client's batch, or inside the implicit transaction PostgreSQL wraps around it. This one fact explains most of the
refusals in this document.

### Login values and start values

Two values decide what a reset does:

- The **login value** of a setting: the value this client sent when it connected. For a critical setting the
  client did not send, it is ProxySQL's `pgsql-default_<setting>` value. For a non-critical setting the client did
  not send, there is none: the client should have the server's default.
- The **start value** of a setting on a backend connection: the value that connection was opened with.
  ProxySQL opens a new backend connection with the critical settings the client that needed it had at that moment,
  passed as startup options. Non-critical settings are never startup options, so their start value is the server's
  default. The exception is `application_name` (see [application_name](#application_name)).

`RESET TimeZone` on PostgreSQL goes back to the **start value of that connection**. For a client connected
directly, that is its own login value. Through ProxySQL, the connection may have been opened by another client,
and then the start value is **that other client's** value. Even a connection this client opened itself has other
start values if the client had already changed a setting when ProxySQL opened it.

Example: client A connects with `TimeZone=Asia/Tokyo`. ProxySQL opens a backend connection with
`-c TimeZone=Asia/Tokyo`. A disconnects. Client B connects with `TimeZone=UTC` and gets the same connection.
If B runs `RESET TimeZone` on that connection, PostgreSQL sets `Asia/Tokyo`, but B should get `UTC`.

A reset therefore leaves one of two situations:

- **The values match**: the connection's start value equals the client's login value. The reset left the right
  value. Nothing more is needed.
- **The values differ**: the reset left the backend at another client's value. ProxySQL records that and fixes
  it with the sync before the next statement. Until then, nothing else may run on that connection in the same
  frame or Query.

### Simple query, extended query and frames

PostgreSQL clients talk to the server with one of two protocols:

- **Simple query**: the client sends one `Query` message with SQL text. The text can hold several statements
  separated by `;`. PostgreSQL runs them in order and ends with one ReadyForQuery.
- **Extended query**: the client sends `Parse`, `Bind`, `Describe`, `Execute`, `Close` messages and ends the
  group with `Sync`. One group can hold several statements.

Terms used below:

- A **frame** is every extended-query message up to and including `Sync`. A `Flush` makes the server send what it
  has, but does not end the frame.
- **Implicit transaction.** PostgreSQL runs the statements of one frame, and of one simple Query, in one implicit
  transaction, unless the client opened an explicit one. If a statement fails, the earlier statements of the
  frame or Query are rolled back too, SETs included.
- **ReadyForQuery** (`Z`) ends each frame and each simple Query. It carries the transaction status: `I` idle,
  `T` in a transaction, `E` in an aborted transaction.

### Native and libpq backend modes

ProxySQL talks to PostgreSQL servers in one of two ways, chosen by `pgsql-use_native_backend_protocol`:

- **Native mode** (v3.1 and v4.0 only, on by default there): ProxySQL's own implementation of the protocol. It can
  batch a client's extended messages and forward the backend's messages, ParameterStatus included.
- **libpq mode**: ProxySQL uses PostgreSQL's client library. libpq keeps the backend's ParameterStatus messages to
  itself, so ProxySQL writes the ones the client must see. In libpq mode ProxySQL refuses named portals (`0A000`):
  only the unnamed portal exists.

### How the examples are written

All examples use the same setup, which is also the setup of the tests:

- The client logs in with `TimeZone=UTC`, `search_path="$user", public`, `DateStyle=ISO, MDY`,
  `IntervalStyle=postgres`, `standard_conforming_strings=on`, `client_encoding=UTF8`, `extra_float_digits=3`.
- **OTHER backend**: a pooled connection another client opened with `TimeZone=Asia/Tokyo`, `search_path=sa`,
  `DateStyle=SQL, DMY`, `IntervalStyle=sql_standard`, `standard_conforming_strings=off`, `client_encoding=LATIN1`.
  Its start values differ from the client's login values.
- **SAME backend**: a pooled connection opened with the client's own login values.
- `[A, B, C]` is one extended frame: Parse, Bind, Execute for each statement, then one Sync.
- `Q: A; B; C` is one simple Query message.
- "Refused" means the client gets an ErrorResponse with SQLSTATE `0A000`.

## Reset forms and value SETs

A **reset form** is a statement that puts a setting back to the connection's start value. ProxySQL recognises
every spelling PostgreSQL accepts:

| Form | Example | Setting |
|---|---|---|
| `RESET name` | `RESET TimeZone` | the one named |
| `RESET ALL` | `RESET ALL` | every setting |
| `RESET TIME ZONE` | `RESET TIME ZONE` | `TimeZone` |
| `SET [SESSION] name TO DEFAULT` | `SET search_path TO DEFAULT`, `SET SESSION search_path TO DEFAULT` | the one named |
| `SET [SESSION] name = DEFAULT` | `SET TimeZone = DEFAULT` | the one named |
| `SET TIME ZONE DEFAULT` | `SET TIME ZONE DEFAULT` | `TimeZone` |
| `SET TIME ZONE LOCAL` | `SET TIME ZONE LOCAL` | `TimeZone` (PostgreSQL reads `LOCAL` as `DEFAULT`) |
| `SET NAMES DEFAULT` | `SET NAMES DEFAULT` | `client_encoding` |
| bare `SET NAMES` | `SET NAMES` | `client_encoding` |

Spelling rules: keywords in any case; comments (`/* */`, `--`) allowed before and between words; one trailing
`;`; the setting name may be double-quoted (`RESET "TimeZone"`).

These are **not** reset forms of a tracked setting:

| Statement | What it is |
|---|---|
| `SET LOCAL TimeZone TO DEFAULT` | `SET LOCAL`: locks the session. |
| `SET SESSION AUTHORIZATION DEFAULT` | Not a setting. Locks when alone; a pool-cleanup statement inside a multi-statement Query. |
| `SET SESSION CHARACTERISTICS AS TRANSACTION ...` | Not a setting. |
| `SET TimeZone TO 'DEFAULT'` | A quoted `'DEFAULT'` is a value, not the keyword. PostgreSQL refuses it for `TimeZone`; for `search_path` it is a schema named `DEFAULT`. |
| `RESET statement_timeout`, `RESET app.tenant` | A reset of an untracked setting: nothing is recorded. Alone it locks the session. As a follower in an extended frame, see [What may follow a reset in the same frame](#what-may-follow-a-reset-in-the-same-frame). |
| `DISCARD ALL` | Not a reset form. ProxySQL handles it separately. |

**DateStyle with `DEFAULT` in its value** (`SET DateStyle = 'DEFAULT'`, or a list such as `'ISO, DEFAULT'`) is a
value SET, but `DEFAULT` inside a DateStyle list means the connection's start value. ProxySQL treats it partly
like a reset (see [DateStyle](#datestyle)).

A **value SET** sets a tracked setting to a value: `SET [SESSION] name {TO | =} value`, `SET TIME ZONE 'zone'`,
`SET NAMES 'encoding'`. ProxySQL checks the value first with its own validator. A value the validator refuses gets
`22023 invalid value for parameter "<name>": "<value>"` from ProxySQL. A time zone given as an `INTERVAL` locks the
session, because ProxySQL cannot apply it again on another connection.

`SET [LOCAL | SESSION] TRANSACTION ...` is forwarded without tracking or a lock: it only changes the transaction
already open.

## application_name

Each client keeps its own `application_name`, given at login or with a SET. `RESET` returns to the login name, a
`ROLLBACK` or an error in the frame's implicit transaction to the name from before it. `PROXYSQL INTERNAL SESSION`
shows it. The next client on the backend connection never gets it.

`pgsql-forward_application_name` (an integer, default `0`; anything but `0` and `1` is refused) decides whether
PostgreSQL is told:

| | `0`: kept in ProxySQL | `1`: sent to PostgreSQL |
|---|---|---|
| Login name | ProxySQL keeps it | The sync sends it to the backend, as for `TimeZone` |
| `SET`, `RESET` alone, simple or extended | ProxySQL answers | Tracked, as `TimeZone` |
| `SHOW application_name` alone | ProxySQL answers | PostgreSQL answers |
| `set_config()` alone, simple (when `set_config()` tracking is on) | ProxySQL answers | Tracked |
| `set_config()` alone, extended (when `set_config()` tracking is on) | PostgreSQL runs it, the session locks | Tracked. With the value in `$1` the session locks, as for every setting |
| `SET`, `RESET` in a multi-statement Query | PostgreSQL runs it, the session locks | Tracked, no lock |
| `RESET ALL` in a multi-statement Query | ProxySQL resets the name, no lock | Tracked, no lock |
| `pg_stat_activity` | `proxysql` | The client's name |
| Name a backend connection is opened with | `proxysql` | That of the client that needs it |
| Client without a name | `SHOW` is empty, as PostgreSQL gives | The same, and `pg_stat_activity` shows an empty name |

With `0` ProxySQL sends no `SET application_name` of its own, with one exception below.

**Changing the variable** needs no reconnect. A client follows at its next message, once it has no transaction, no
open extended group and no hostgroup lock. After a change to `0`, a backend connection that still has a name gets
one `SET application_name TO 'proxysql'` before its next statement, or after the end of an open extended group or a
failed transaction. An open connection keeps the name it started with until it is replaced: after a change to `0`, a
reset that PostgreSQL runs on an older one brings back the name of the client that opened it, until one more such `SET`.

**After a reset** the name follows the rules for every other setting with `1`. The server goes back to the name its
connection was opened with. Where that is another client's, what comes after the reset in the same frame or
multi-statement Query is refused with `0A000` (see
[What may follow a reset in the same frame](#what-may-follow-a-reset-in-the-same-frame) and
[The check before sending](#the-check-before-sending)): `[RESET ALL, SELECT 1]`. Clients differ in their names more
often than in other settings, so this is more likely for the name, and nearly certain for names that hold a process ID.
With `0` the name never causes a refusal: PostgreSQL does not have it.

**The query cache** leaves the name out of its key: clients with different names share cached results. With `1` a
cached query that reads the name, such as `SELECT current_setting('application_name')`, can therefore give a client
another client's name. Do not cache such a query.

Limits:

- `0`: `current_setting('application_name')`, `SHOW ALL`, `pg_settings` and `pg_stat_activity` say `proxysql`. So
  does `SHOW application_name` inside a multi-statement Query, or in a session that is locked. When PostgreSQL got
  the name from a SET it ran itself (`SET application_name TO 'm'; SELECT 1`), they all say that name instead.
- `0`: an extended `SET` still sends PostgreSQL its Parse message, which holds the text. PostgreSQL never runs it.
- `0`: when an error undoes a SET in a frame that no backend took part in, the ParameterStatus with the old name
  comes with the next statement a backend answers. `SHOW` is right at once.
- `0`: after `[SET application_name TO 'x', Flush]` a simple Query that fails before any Sync does not undo the SET,
  as PostgreSQL would, when ProxySQL answered all of that part. An error in the next extended part does undo it.
- `1`: names that differ per process cost one more SET nearly every time a connection changes client. A client
  without a name has the empty one, so it costs a SET too when the connection has another. A new connection needs none.
- `1`: in a locked session `RESET` and `RESET ALL` give the name the connection was opened with, which can be another
  client's, not the login name: PostgreSQL runs them. An extended one is refused there when critical start values
  differ; a different name alone does not refuse it.
- `set_config()` is tracked only when its tracking is on (it is off by default). Otherwise PostgreSQL runs it and the
  name stays on the pooled connection, as any setting does.
- A name written as `E'...'`, `U&'...'` or `$$...$$`, a number that is not a plain whole one, or a name with a
  backslash while `standard_conforming_strings` is off, is not read. ProxySQL answers
  `22023 invalid value for parameter "application_name"`, as `TimeZone` gets for `E'...'`, and the name stays.
  PostgreSQL would accept it. libpq's `PQescapeLiteral()` writes `E'...'` for a name that holds a backslash.
- In a multi-statement Query such a SET, or with `0` any SET of the name, goes to PostgreSQL and locks the
  session. With `pgsql-set_query_lock_on_hostgroup=0` there is no lock, and the name can reach the next client.
- With `pgsql-query_digests=false` a SET of the name is not tracked, as for every setting (see
  [When it is active](#when-it-is-active)): also with `0` it reaches PostgreSQL and the next client. With `0`
  PostgreSQL then answers `SHOW application_name` too: `proxysql`, or the name such a SET gave.
- A name is kept as printable ASCII, other bytes written as `\xNN`, and cut to 63 characters after that. PostgreSQL
  cuts first, so its `SHOW` gives more of a long name with such bytes. `pg_stat_activity` shows the same in both.
  With `1` an extended SET reaches PostgreSQL as written: `SHOW` gives PostgreSQL's longer form until ProxySQL next
  sends the name. After a simple SET it gives the 63 characters.
- `SET LOCAL application_name` locks the session, as `SET LOCAL` does for every setting.
- `fast_forward` sessions: ProxySQL does not look at their queries. With `1` the connection is opened with the login
  name. With `0` it has `proxysql`, while the ParameterStatus at login gives the client its own.

## Simple query: one statement per Query

### A SET

`Q: SET TimeZone TO 'Europe/Paris'`

1. ProxySQL validates the value.
2. It sets the client value to `Europe/Paris`.
3. It answers the client itself: CommandComplete `SET`, a ParameterStatus `TimeZone=Europe/Paris` (when the value
   changes), and ReadyForQuery.
4. Nothing goes to the backend yet. Before the client's next statement, the sync sends
   `SET TimeZone TO 'Europe/Paris'`.

### A reset form

`Q: RESET TimeZone` (also `SET TimeZone TO DEFAULT`, `SET TIME ZONE LOCAL`, `SET NAMES`, `RESET ALL`, and every other
spelling of [Reset forms](#reset-forms-and-value-sets))

1. ProxySQL sets the client value to the client's **login value** (`UTC`). For a non-critical setting the client
   did not send at login, the client value is cleared.
2. It answers the client itself, with a ParameterStatus when a reported setting changed.
3. Nothing goes to the backend. The sync before the next statement sends what is needed.

This is exact on any backend: the reset never runs on the backend, so the backend's start value does not matter.

### What the sync sends

| Client value | Backend value | The sync sends |
|---|---|---|
| `X` | `Y` (or none) | `SET name TO X` (quoted where the setting needs it) |
| none (non-critical only) | `Y` | `SET name TO DEFAULT` |
| equal | equal | nothing |

`SET name TO DEFAULT` is exact here: a non-critical setting is never a startup option, so `DEFAULT` on the backend
is the server's default, which is what a client without a value should have. If the backend does not know the
setting at all (an earlier SET of it failed with `42704`), nothing is sent. Inside an extended frame this SET cannot
be sent; the statement is refused instead.

The sync never resets the whole connection for a non-critical setting, so a RESET inside a transaction keeps the
transaction. Each line below is its own simple Query:

```sql
BEGIN;
INSERT INTO t VALUES (1);
SET enable_seqscan TO off;   -- answered by ProxySQL
SELECT 1;                    -- the sync sends SET enable_seqscan TO off first
RESET enable_seqscan;        -- answered by ProxySQL: the client value is cleared
INSERT INTO t VALUES (2);    -- the sync sends SET enable_seqscan TO DEFAULT first
COMMIT;
```

The transaction stays open throughout and the table holds rows 1 and 2, as on PostgreSQL. The same holds with
`SET enable_seqscan TO DEFAULT` or `RESET ALL` instead of `RESET enable_seqscan`, and in extended query.

### In an aborted transaction

When the backend reports the transaction aborted (`E`), PostgreSQL refuses every statement except the ones that
end the transaction. ProxySQL then does not answer a SET or RESET itself: it forwards it, and the backend answers
`25P02 current transaction is aborted`. Nothing is recorded. Extended query works the same way.

When a `COMMIT`, `ROLLBACK` or `ROLLBACK TO` earlier in the same frame or Query has already ended the aborted
state, the statements after it are handled normally (see [Aborted transactions](#aborted-transactions)).

## Extended query

In extended query, ProxySQL cannot answer a SET or RESET itself: the client's statement has a portal, can be
executed again, and its reply belongs in the middle of a frame. So the statement goes to the backend, and ProxySQL
records what the backend did.

### A SET

`[SET TimeZone TO 'Europe/Paris']`

1. At Execute, ProxySQL validates the value. A value its validator refuses is answered locally with `22023`.
2. It keeps the change **pending**: both values stay as they are.
3. Because both values are unchanged, the sync sends nothing for `TimeZone`. Only the client's own SET reaches the
   backend.
4. When the backend answers CommandComplete, ProxySQL writes the new value to **both** values (the backend has it
   now, so no later sync is needed).
5. If the backend refuses the SET, or skips it because an earlier statement of the frame failed, the pending change
   is dropped. Nothing changes.

Example: `[SET TimeZone TO 'Bogus/Zone']`. ProxySQL's validator cannot know every zone name, so it accepts the value.
PostgreSQL refuses it with `22023`. The client gets that error and no ParameterStatus, and the recorded value stays
`UTC`.

ParameterStatus: native mode forwards the backend's own, at the frame's ReadyForQuery, only on success. In libpq mode
ProxySQL writes it there (see [ParameterStatus](#parameterstatus)).

A tracked `SELECT set_config('name', 'value', false)` over the extended protocol takes the same path (see
`pgsql-set-config-tracking.md`).

### A reset form

`[RESET TimeZone]` (also every other reset form, `RESET ALL` included)

1. The statement goes to the backend **unchanged**. The reply, the CommandComplete tag, the portal and any error
   are PostgreSQL's own.
2. ProxySQL keeps a pending reset.
3. On success, for each setting the reset covers:
   - the **client value** becomes the client's login value (cleared for a non-critical setting it did not send);
   - the **backend value** becomes this connection's start value (cleared where that is the server's default, as for
     every non-critical setting but `application_name`).

   This is exactly what the backend did.
4. If the two values now differ, the sync before the **next frame** fixes the backend, while it is idle.

Example on the OTHER backend:

| Step | Client sends | The backend gets | Client value | Backend value | Backend really has |
|---|---|---|---|---|---|
| 0 | (connection picked up) | sync `SET TimeZone TO 'UTC'` | UTC | UTC | UTC |
| 1 | `[SET TimeZone TO 'Europe/Paris']` | the SET | Europe/Paris | Europe/Paris | Europe/Paris |
| 2 | `[RESET TimeZone]` | the RESET | UTC | Asia/Tokyo | Asia/Tokyo |
| 3 | `[SHOW TimeZone]` | sync `SET TimeZone TO 'UTC'`, then SHOW | UTC | UTC | UTC |

SHOW prints `UTC`, as on PostgreSQL. On the SAME backend, step 2 leaves both values at `UTC`, and step 3 sends no
sync.

`RESET ALL` works the same way for every tracked setting at once. A reset statement prepared in one frame and
executed in later frames is recognised from the statement text stored at Parse, so named statements and portals
work too.

### What may follow a reset in the same frame

After a reset that leaves the two values **different**, the backend holds another client's value until the next
sync, and the sync cannot run before the frame ends. So the rest of that frame may only hold messages that read no
setting.

**Allowed after such a reset, until the frame's Sync:**

- the messages (Parse, Bind, Describe, Execute) of **another reset form**, of any setting;
- the same reset statement bound and executed again (`executemany`), and a Describe or Close of the reset's own
  portal;
- a protocol `Close` message, of any statement or portal;
- `Flush`;
- `Sync`.

**Refused (`0A000 Tracked variables out of sync inside an extended-query group`):** the first message of anything
else, including:

| Refused follower | Why |
|---|---|
| `SHOW`, `SELECT`, DML, any ordinary statement | It would run with the other client's value. For example `[RESET TimeZone, SELECT now()]` would compute in `Asia/Tokyo`. |
| A value SET, tracked or not (`SET search_path TO 'x'`, `SET work_mem ...`), `SET LOCAL`, `SET ROLE`, `SET SESSION AUTHORIZATION` | None of these is a reset form. For a value SET there is also a concrete risk: the backend reads the SET's text with *its* `client_encoding` and `standard_conforming_strings`. Checked on PostgreSQL 16 during the design: after `[RESET ALL, SET search_path TO 'x\y']` on a `LATIN1` / `standard_conforming_strings=off` backend PostgreSQL stored `xy`, and `'schéma'` became `schÃ©ma`, while ProxySQL would record the client's value. Nothing would ever fix it. |
| Transaction control: `BEGIN`, `START TRANSACTION`, `COMMIT`, `END`, `ROLLBACK`, `ABORT`, `SAVEPOINT`, `RELEASE`, `ROLLBACK TO`, the `AND CHAIN` forms, `PREPARE TRANSACTION` | ProxySQL's transaction snapshots hold one value per setting. A snapshot taken while the two values differ would put a wrong pair back later. |
| SQL `CLOSE`, `UNLISTEN`, `DISCARD`, `DEALLOCATE`, `SELECT pg_advisory_unlock_all()`, `LISTEN`, `NOTIFY` | Not reset forms. The extended rule allows only reset forms, to stay simple. (A multi-statement simple Query allows most of them, see [The check before sending](#the-check-before-sending).) |
| A Parse or Describe of another statement | Parse resolves names with the stale `search_path`. |
| A Bind or Execute of another statement, also one prepared in an earlier frame, a portal bound before the reset, or a suspended portal fetched further | Bind converts text parameters with `TimeZone` and `DateStyle`; Execute formats rows with them. Checked on PostgreSQL 16 during the design, with the rule switched off: `$1::timestamptz` bound with `2024-01-01 10:00` gave `+09`, and `$1::date` with `02/03/2024` was read as DMY. |
| A simple `Query` message sent before the frame's Sync | ProxySQL would answer a SET or RESET itself, or run the statement on the stale backend. Refused even when it is a SET or RESET. |

**What happens on a refusal:**

1. The client gets ErrorResponse `0A000 Tracked variables out of sync inside an extended-query group`.
2. A ReadyForQuery follows the error, and the frame's remaining messages are discarded. (If the client ended that
   part with Flush, the ReadyForQuery comes at its Sync.)
3. ProxySQL closes the backend connection instead of returning it to the pool. PostgreSQL then rolls back
   everything the frame did, the reset and any SET before it included.
4. ProxySQL puts its values back to what they were before the frame.
5. Inside an explicit transaction, the transaction is lost with the connection. The session is **poisoned**: every
   statement gets `25P02` until the client ends the transaction with `ROLLBACK` (or `COMMIT`, `END`, `ABORT`, which
   are answered as `ROLLBACK`). Nothing autocommits in between. The ROLLBACK reply reports the restored settings.

Not affected by the rule:

- statements **before** the reset in the frame: `[SELECT 1, RESET TimeZone]`, `[BEGIN, RESET TimeZone]`,
  `[SET a, COMMIT, RESET TimeZone]`;
- the **next frame**: `[RESET TimeZone]` then `[SHOW TimeZone]` (the sync runs between them);
- a reset that leaves the two values equal (see [When nothing is refused](#when-nothing-is-refused)).

Examples on the OTHER backend:

| Frame | Result |
|---|---|
| `[RESET TimeZone]` then `[SHOW TimeZone]` | `UTC` |
| `[SET TimeZone TO 'Europe/Paris', RESET TimeZone]` | OK |
| `[RESET TimeZone, RESET search_path, SET extra_float_digits TO DEFAULT, RESET enable_seqscan]` | OK (only reset forms) |
| `[RESET TimeZone, RESET TimeZone]` (executemany) | OK |
| `[RESET TimeZone, Close(portal "")]` (sqlx framing) | OK |
| `[RESET TimeZone, SHOW TimeZone]` | refused |
| `[RESET TimeZone, Flush, SHOW TimeZone]` | refused (Flush does not end the frame) |
| `[RESET ALL, SET TimeZone TO 'Asia/Kolkata']` | refused |
| `[BEGIN, RESET TimeZone, COMMIT]` (a psycopg 3 pipeline) | refused |
| `[RESET TimeZone, BEGIN]` | refused |
| `[RESET TimeZone, CLOSE nosuchcursor]` (SQL `CLOSE`) | refused |
| `[RESET TimeZone, Parse(SELECT now()), Describe]` | refused |

Whether a batch is refused **depends on the connection it lands on**: on a SAME backend nothing is refused, except
after a reset of a non-critical setting the client sent at login. The driver survey under [Drivers](#drivers) found
no driver that builds a refused frame by itself; only batches the application builds can.

**A reset of an untracked setting as a follower.** `RESET statement_timeout` (or any reset form of an untracked
setting) after a differing reset passes as a follower, because the rule only checks the reset syntax. It is then
forwarded without a lock and without tracking, while the same statement alone would lock the session. This follows
from the code; the tests do not cover it.

### When nothing is refused

The rule above applies only when the reset leaves the two values different. Nothing is refused when:

- the backend connection was opened with this client's login values (SAME backend); or
- the reset only touches non-critical settings the client did **not** send at login (`RESET enable_seqscan`): both
  sides are the server's default. `[RESET enable_seqscan, SHOW enable_seqscan]` is a plain forward.

**Non-critical settings sent at login.** `extra_float_digits` (and any other non-critical setting) is never a startup
option. If the client sent it at login (the test client sends `extra_float_digits=3`), `RESET ALL` or
`RESET extra_float_digits` always leaves the backend at the server default while the client should have its login
value. For such a client, `RESET ALL` followed in the same frame by anything but another reset form is **always**
refused, even on a connection it opened itself. The next frame is fine.

### Two more refusals of the same kind

**A simple Query inside an open extended group.** A client can send a `Query` message after extended messages and
before their Sync. After a reset that leaves the values different, that Query is refused, even if it is a SET or a
RESET. Otherwise a SET or reset form there is answered by ProxySQL and ends the group. The Sync ProxySQL then sends
for the group goes alone: in `[SET enable_seqscan TO off, Flush]`, then `RESET enable_seqscan`, the setting is unset
before the next statement, not inside the group.

**A reset on a named portal while the unnamed portal is half read (native mode).** PostgreSQL drops the unnamed
portal when a simple Query runs, and the sync before the next frame is a simple Query. If the client keeps a
suspended unnamed portal (Execute with a row limit, not finished) and runs a reset on a *named* portal that leaves
the values different, the next sync would destroy the client's portal (checked on PostgreSQL 16 during the design:
its next fetch failed with `34000`, and its `COMMIT` turned into `ROLLBACK`). So that reset is refused. A reset on
the unnamed portal itself replaces that portal, and libpq mode refuses named portals, so neither needs the rule.

### Flush

A frame can be split into parts by `Flush`. A Flush does not end the frame, so the rule covers everything up to the
Sync:

- `[RESET TimeZone, Flush]`, then `Sync`: OK.
- `[SET TimeZone TO 'Europe/Paris', Flush, RESET TimeZone, Flush]`, then `Sync`: OK.
- `[RESET TimeZone, Flush, SHOW TimeZone]`: refused.

A part that only parsed or described (postgres.js sends `Parse, Describe, Flush` for a query with an untyped
parameter) can leave the frame open on no backend connection. The next part then runs on a pooled connection, where
a difference is an ordinary sync, not a stale reset. That case is not refused.

### The frame's implicit transaction

PostgreSQL runs a frame in one implicit transaction. `[SET TimeZone TO 'Europe/Paris', SELECT 1/0]` leaves
`TimeZone` unchanged: the error rolls the SET back.

When an extended SET or reset is applied outside an explicit transaction, ProxySQL takes a snapshot of the client
values first (only frames that change a tracked setting pay for it). At the frame's end:

| Backend status at the frame's ReadyForQuery | Frame failed? | What ProxySQL does |
|---|---|---|
| idle (`I`) | yes | puts both values back from the snapshot |
| idle (`I`) | no | drops the snapshot, keeps the values |
| in a transaction (`T` or `E`) | either | the snapshot becomes the transaction's own (a `BEGIN` later in the frame made the earlier statements part of that transaction) |

More cases, all matching PostgreSQL:

| Frame | Result |
|---|---|
| `[SET a, SELECT 1/0]` | SET undone |
| `[SET a, SELECT 1/0, SET b]` | both undone; `b` never ran |
| `[SELECT 1/0, SET a]` | `a` never ran |
| `[SET a, SELECT 1]` then `[SELECT 1/0]` | `a` kept: its frame committed |
| `[SET a, COMMIT]` (no BEGIN) | `a` kept |
| `[SET a, ROLLBACK]` (no BEGIN) | `a` undone |
| `[SET a, BEGIN]` then `[SELECT 1/0]` then `[ROLLBACK]` | `a` undone: it belonged to the transaction |
| `[SET a, BEGIN, COMMIT, SET b, SELECT 1/0]` | `a` kept, `b` undone |
| `[SET a]` with a Parse or Bind error later in the frame, or a deferred constraint failing at the frame's commit | `a` undone |
| `[SET a, error, Flush]`, error read, then `Sync` | `a` undone |
| a query rule's `error_msg` refuses a statement after the SET in the frame | `a` undone, no ParameterStatus for it |

### DateStyle

`DateStyle` has two parts, a format (`ISO`, `SQL`, `Postgres`, `German`) and an order (`DMY`, `MDY`, `YMD`). A SET
of only one part keeps the other part from the connection's current DateStyle.

- **`SET DateStyle = 'DEFAULT'`.** ProxySQL's validator turns `DEFAULT` into the client's login DateStyle, but the
  backend reads it as *its* start value. When the two differ, ProxySQL marks the backend's DateStyle unknown: the
  rule of [What may follow a reset](#what-may-follow-a-reset-in-the-same-frame) covers the rest of the frame, and the
  next frame's sync sends the client's value. `[SET DateStyle = 'DEFAULT', SELECT now()::date::text]` is refused on
  the OTHER backend and runs on the SAME one. The backend's ParameterStatus for DateStyle is replaced as for a reset.
- **A partial DateStyle after a reset.** `[RESET DateStyle, SET DateStyle TO 'YMD']` on the OTHER backend: the backend
  merges `YMD` with its own start format (`SQL, YMD`), while the client should get `ISO, YMD`. In an extended frame
  the rule refuses it. In a simple multi-statement Query ProxySQL records the client's result and marks the
  backend's DateStyle unknown, so the next statement's sync sends the right value.
- **After a transaction statement.** `ROLLBACK` and `ROLLBACK TO` put DateStyle back, and the part a later partial SET
  keeps comes from that restored value. Inside one multi-statement Query ProxySQL cannot know it before the reply:
  `SET DateStyle TO 'Postgres'; ROLLBACK; SET DateStyle TO 'DMY'` in a transaction locks the session.

## Simple query: several statements in one Query

### When ProxySQL reads every statement

ProxySQL reads every statement of a simple Query when either is true:

- a statement **after the first** starts with `SET`, `RESET`, `BEGIN`, `START`, `COMMIT`, `END`, `ROLLBACK`, `ABORT`,
  `SAVEPOINT`, `RELEASE` or `PREPARE`; or
- the Query starts with `SET` or `RESET` and holds more than one statement.

The first test is part of the scan ProxySQL already makes of every query. For a Query longer than
`pgsql-query_digests_max_query_length`, the keyword is looked for right after each raw `;`, in the same single linear
pass. A Query holding a backslash is also read as text when its digest shows no such keyword: the digest reads `\'`
as an escaped quote in every literal, so with `standard_conforming_strings` on it would hide the `RESET ALL` of
`SELECT 'C:\'; RESET ALL`. The rest of this section applies only to Queries that pass this test.

The pool-reset queries drivers send are of this kind:

```sql
-- asyncpg
SELECT pg_advisory_unlock_all(); CLOSE ALL; UNLISTEN *; RESET ALL;
-- Npgsql
SET SESSION AUTHORIZATION DEFAULT;RESET ALL;CLOSE ALL;UNLISTEN *;SELECT pg_advisory_unlock_all();DISCARD SEQUENCES;DISCARD TEMP
-- PHP 8.6 persistent connections
CLOSE ALL; SET SESSION AUTHORIZATION DEFAULT; RESET ALL; UNLISTEN *; SELECT pg_advisory_unlock_all(); DISCARD TEMP; DISCARD SEQUENCES
```

On the OTHER backend each of them leaves `TimeZone=UTC`, the client's login value, and none locks the session.

### How the Query is split

ProxySQL splits the Query at each `;` that ends a statement, reading the text as PostgreSQL's scanner does:

- a `;` inside a string literal, a quoted name, a dollar-quoted string (`$$ ... $$`, `$tag$ ... $tag$`), a comment
  (`--` to the end of the line, nested `/* */`) or parentheses does not end a statement;
- a backslash escapes a quote only inside `E'...'`, or in every literal when the client's
  `standard_conforming_strings` is `off`;
- an `E'...'` literal continued on another line (`E'a' -- note` newline `'b'`) is one literal;
- the `BEGIN ATOMIC ... END` body of `CREATE FUNCTION` / `CREATE PROCEDURE` stays with its CREATE;
- empty statements are dropped.

ProxySQL never trusts its split blindly: PostgreSQL's reply confirms it (see [After the reply](#after-the-reply)).

### What each statement counts as

| Kind | Statements |
|---|---|
| Reset | a reset form of a tracked setting |
| Tracked SET | a value SET of a tracked setting, with a value the validator accepts |
| Pool cleanup | `CLOSE` (any), `UNLISTEN`, `DEALLOCATE`, `DISCARD PLANS`, `DISCARD SEQUENCES`, `DISCARD TEMP`/`TEMPORARY`, `SELECT pg_advisory_unlock_all()` (also `pg_catalog.pg_advisory_unlock_all()`; a function of that name in another schema is Other), `SET SESSION AUTHORIZATION DEFAULT` |
| Transaction control | statements starting with `BEGIN`, `START`, `COMMIT`, `END`, `ROLLBACK`, `ABORT`, `SAVEPOINT`, `RELEASE`, `PREPARE` |
| Other | everything else, including `SET [LOCAL \| SESSION] TRANSACTION`, `DISCARD ALL` |

`SET SESSION AUTHORIZATION DEFAULT` counts as cleanup because in a session that is not locked it changes nothing:
any other `SET SESSION AUTHORIZATION` would have locked the session.

Some statements make the whole Query lock the session instead; they are listed under
[What locks the session](#what-locks-the-session-on-its-hostgroup).

### The check before sending

When the backend connection is known, ProxySQL walks the statements in order. Once it meets a reset that leaves the
two values different **on this connection**, or a DateStyle SET with `DEFAULT` in its value that does, every later
statement must be one of:

- another reset;
- a tracked SET;
- a pool-cleanup statement.

A later statement of any other kind (transaction control or "other") makes ProxySQL refuse the Query:
`0A000 Tracked variables out of sync inside a multi-statement query`. **Nothing of the Query is sent.** Inside an
explicit transaction the session is poisoned (the client must ROLLBACK). Statements before that reset are not
checked.

Examples on the OTHER backend:

| Query | Result |
|---|---|
| the asyncpg, Npgsql and PHP pool resets above | OK |
| `RESET ALL` | OK |
| `SET TimeZone TO 'Europe/Paris'; SET search_path TO public; RESET search_path; SET extra_float_digits TO 1` | OK |
| `RESET ALL; SET search_path TO 'x\y'` | OK (see below) |
| `RESET ALL; CLOSE nosuchcursor` | sent; the CLOSE fails, and PostgreSQL rolls back the whole Query, RESET included. ProxySQL puts its values back too. |
| `BEGIN; RESET TimeZone` (transaction left open) | OK |
| inside a transaction: `SET TimeZone TO 'Europe/Paris'; COMMIT; RESET TimeZone` | OK |
| `RESET ALL; SELECT now()::text` | refused |
| `RESET TimeZone; SHOW TimeZone` | refused |
| `RESET TimeZone; DISCARD ALL` | refused (`DISCARD ALL` is not on the cleanup list) |
| `BEGIN; RESET TimeZone; ROLLBACK` | refused |
| `BEGIN; RESET ALL; COMMIT` | refused |
| `RESET TimeZone; BEGIN; CLOSE nosuch` | refused |
| `RESET TimeZone; ROLLBACK AND CHAIN` | refused |

**Why a value SET is allowed here but not in an extended frame:** PostgreSQL converts and reads the **whole** simple
Query with the client's encoding and string settings before it runs any statement in it, so a SET after a reset is
read correctly. In an extended frame each statement is read when it runs, with the backend's settings of that moment.

**Why transaction control is refused:** a snapshot taken while the two values differ would put a wrong pair back
later.

On a SAME backend nothing is refused, except for a client that sent a non-critical setting at login (see
[When nothing is refused](#when-nothing-is-refused)): for it, `RESET ALL; <anything but a reset, tracked SET or
cleanup>` is always refused.

### After the reply

The Query goes to PostgreSQL **unchanged**. ProxySQL counts the CommandComplete (and EmptyQueryResponse) messages:
PostgreSQL sends one per statement it ran.

**The count guard.** If the Query succeeded, the count must equal the number of statements ProxySQL split. If it
failed, the count must be smaller: PostgreSQL stops at the failed statement. Any other count means PostgreSQL read
the text differently: ProxySQL then applies nothing and locks the session. An error at the Query's implicit commit
(a deferred constraint) counts as an error of the last statement: PostgreSQL sends that statement's CommandComplete
only after the commit.

Otherwise ProxySQL applies the statements that completed, **in order**, exactly as it applies extended statements:

- a tracked SET: both values take the new value;
- a reset: client value = login value, backend value = this connection's start value;
- transaction control: given to the transaction tracker, with savepoint names read from the raw text;
- cleanup and other statements: nothing.

Then the Query's implicit transaction decides what survives, as for an extended frame:

- outside an explicit transaction, if a statement failed, everything since the Query's start (or since its last
  `COMMIT` / `ROLLBACK`) is put back;
- `SET a; COMMIT` with no BEGIN keeps `a`; `SET a; ROLLBACK` with no BEGIN undoes it, as on PostgreSQL;
- inside an explicit transaction, a failure leaves it aborted; the later ROLLBACK puts the values back.

The next statement's sync then fixes the backend.

A Query handled this way is never served from, or stored in, the query cache: served from the cache, its SETs and
resets would never run.

Two related details:

- `SELECT pg_backend_pid()` is answered by ProxySQL only when it is alone. `SELECT pg_backend_pid(); RESET TimeZone`
  goes to the backend, and its RESET is tracked. A query longer than `pgsql-query_digests_max_query_length` always
  goes to the backend: its digest is cut and could hide the statements after it.
  The two answers are different numbers. Alone, the client gets its ProxySQL session ID, the same one ProxySQL sent
  as the process ID at login (BackendKeyData). Forwarded, it gets the process ID of the pooled backend connection
  that ran the query, as `SELECT pg_catalog.pg_backend_pid()` always does. That backend can serve another client
  next. Passed to `pg_terminate_backend()` or `pg_cancel_backend()` through ProxySQL, it is read as a ProxySQL
  session ID: it usually matches none, and the call still answers `t`.
- With `pgsql-query_digests_keep_comment=true`, a SET or RESET behind a leading block comment
  (`/* app */ SET TimeZone TO 'UTC'`) is tracked as without the comment.

## Transactions and savepoints

### Snapshots

ProxySQL keeps a stack of snapshots of the client values:

- `BEGIN` (or `START TRANSACTION`) pushes the first one;
- each `SAVEPOINT` pushes one more;
- `ROLLBACK` puts back the first one and clears the stack;
- `ROLLBACK TO name` puts back that savepoint's snapshot;
- `COMMIT` clears the stack and keeps the current values;
- `COMMIT AND CHAIN` clears it and pushes a new first one at once: PostgreSQL is in the next transaction right away,
  so a `SAVEPOINT` after it in the same frame or Query has a snapshot to push.

A restore writes **both** values (client and backend), because PostgreSQL's own rollback puts the backend back too.
ProxySQL learns of transaction statements from their text, and checks itself against the transaction status in each
ReadyForQuery. Frames and multi-statement Queries also take a snapshot for their implicit transaction (see
[The frame's implicit transaction](#the-frames-implicit-transaction)).

### Aborted transactions

After an error inside an explicit transaction, PostgreSQL marks it aborted (ReadyForQuery `E`) and puts the settings
back to the innermost savepoint, or to BEGIN. In that state, `COMMIT`, `END`, `COMMIT AND CHAIN` and
`PREPARE TRANSACTION` do **not** commit: PostgreSQL rolls back and answers with the tag `ROLLBACK`.

Example, one statement per frame or Query:

```sql
SET TimeZone TO 'Europe/Paris';
BEGIN;
SET TimeZone TO 'America/New_York';
SELECT 1/0;    -- error: the transaction is aborted
COMMIT;        -- PostgreSQL answers ROLLBACK
SHOW TimeZone; -- Europe/Paris, through ProxySQL as on PostgreSQL
```

What ProxySQL does:

- When the backend reports `E`, ProxySQL enters the aborted state and puts back the innermost snapshot, as
  PostgreSQL's abort does.
- In that state, `COMMIT`, `END`, `COMMIT AND CHAIN`, `PREPARE TRANSACTION` are handled as `ROLLBACK`. Every
  spelling counts: `COMMIT WORK`, `END TRANSACTION`, `COMMIT AND NO CHAIN`, `commit /* c */`, ...
- A successful `ROLLBACK TO` leaves the aborted state, as in PostgreSQL. `ROLLBACK TO a` then `COMMIT` keeps what was
  set before savepoint `a`.
- `COMMIT AND CHAIN` in an aborted transaction rolls back and opens the new transaction with the values of the old
  BEGIN.
- Statements PostgreSQL refuses in the aborted state (`SET`, `BEGIN`, `SAVEPOINT`, `RELEASE`, `COMMIT PREPARED`,
  ...) change nothing.
- **In the same frame or Query after the end.** In `[COMMIT, SET TimeZone TO 'Asia/Kolkata']` (or `ROLLBACK`,
  `ROLLBACK TO a`, `COMMIT AND CHAIN` followed by SETs or resets) right after an abort, the SET runs on PostgreSQL,
  because the end came first, and ProxySQL tracks it. The same holds for a simple Query such as
  `ROLLBACK; SET TimeZone TO 'Asia/Kolkata'`.

**A COMMIT that fails.** When a COMMIT itself fails (a deferred constraint) and the backend ends idle, the transaction
was rolled back. ProxySQL puts the values back. In extended mode, any failed statement that leaves the backend idle
ended the transaction with a rollback.

### PREPARE TRANSACTION and two-phase commit

| Statement | What ProxySQL does |
|---|---|
| `PREPARE TRANSACTION 'gid'` | Treated as `COMMIT`: PostgreSQL keeps the session's SETs at PREPARE TRANSACTION as COMMIT does. In an aborted transaction it is a rollback. If it fails (for example `max_prepared_transactions = 0`), the backend ends idle and it is a rollback. |
| `COMMIT PREPARED 'gid'`, `ROLLBACK PREPARED 'gid'` | Ignored: they finish a prepared transaction, not the session's, and change no setting. |
| `PREPARE name AS ...` | SQL PREPARE: not transaction control. Only `PREPARE TRANSACTION` followed by a literal counts. |

Example, one statement per frame or Query: `SET TimeZone TO 'Europe/Paris'`, `BEGIN`, `RESET TimeZone`, `SELECT 1/0`,
`PREPARE TRANSACTION 'g1'` leaves `Europe/Paris`, as on PostgreSQL.

### Savepoints

ProxySQL follows PostgreSQL's savepoint stack:

| Statement | Rule |
|---|---|
| `SAVEPOINT a` | Always pushes a new level, even when `a` already exists. |
| `ROLLBACK TO a` | Uses the **newest** `a`, puts back its values, drops the levels after it, and **keeps** `a`. A second `ROLLBACK TO a` works again. |
| `RELEASE a` | Uses the newest `a` and drops it and every level after it. An older `a` stays. |

Names follow PostgreSQL's rules:

- an unquoted name folds to lower case: `SAVEPOINT Sp` and `ROLLBACK TO sp` match;
- a quoted name is exact: `SAVEPOINT "Sp"` and `ROLLBACK TO sp` do not match (PostgreSQL fails the ROLLBACK TO);
- `""` inside a quoted name is one `"`;
- `U&"..."` has its escapes decoded: `U&"a\0062"` and `U&"a\+000062"` are the name `ab`, `U&"a!0062" UESCAPE '!'`
  too, and a UTF-16 surrogate pair is one character. Names are decoded and cut as UTF-8;
- a name longer than 63 bytes is cut to 63 bytes, never inside a character (after the `U&` escapes are decoded);
- no space is needed before a quoted name: `SAVEPOINT"a"`, `ROLLBACK TO"a"`;
- comments may appear before and between the words.

ProxySQL reads names from the statement's own text, not from its query digest, which can change them.

Examples (each statement its own frame or Query):

| Sequence | Result |
|---|---|
| `SET TimeZone TO 'Europe/Paris'; BEGIN; SAVEPOINT a; SET TimeZone TO 'UTC'; ROLLBACK TO a; SET TimeZone TO 'UTC'; ROLLBACK TO a` | `Europe/Paris`: the first ROLLBACK TO keeps `a`, so the second one finds it. |
| `BEGIN; SAVEPOINT a; SET TimeZone TO 'America/New_York'; SAVEPOINT a; SET TimeZone TO 'Asia/Kolkata'; ROLLBACK TO a` | `America/New_York`: ROLLBACK TO uses the newest `a`. |
| `SET TimeZone TO 'Europe/Paris'; BEGIN; SAVEPOINT a; SET TimeZone TO 'America/New_York'; SAVEPOINT a; SET TimeZone TO 'Asia/Kolkata'; RELEASE a; ROLLBACK TO a` | `Europe/Paris`: RELEASE drops the newest `a`, ROLLBACK TO uses the older one. |

### When ProxySQL ends a transaction itself

- **Poisoned session.** After a local error inside a transaction (for example a refusal described above), ProxySQL
  poisons the session. The client's ROLLBACK (or COMMIT, END, ABORT) is answered by ProxySQL with the tag `ROLLBACK`.
  ProxySQL puts back the values of BEGIN, and writes the ParameterStatus PostgreSQL's ROLLBACK would send, in both
  backend modes.
- **Backend death.** If the backend connection dies, ProxySQL puts back the values the frame or transaction changed
  (the frame's implicit snapshot and the explicit transaction's). Inside a transaction, with
  `pgsql-preserve_client_on_broken_backend_in_tx` (on by default), the client is kept, the transaction is poisoned, and
  its ROLLBACK leaves the values of BEGIN. Outside a transaction, a backend that dies while it holds a frame's unsynced
  work ends the client's session, as PostgreSQL's FATAL would.

## ParameterStatus

PostgreSQL sends a ParameterStatus message (`S`) for each reported setting whose value changed, with the
ReadyForQuery that ends the frame or Query. Drivers cache these values: pgJDBC, for example, reads
`standard_conforming_strings` from them. ProxySQL writes its own at the same place.

The reported settings are the critical ones (see [The tracked settings](#the-tracked-settings)). `search_path` is
reported by PostgreSQL 18 only. Where ProxySQL writes a ParameterStatus in place of the backend's, it writes only
settings the backend itself reports, by name, so PostgreSQL 16, 17 and 18 each get their own behaviour with no
version check.

ProxySQL remembers, for each reported setting, the last value it told the client. It writes a ParameterStatus only
when the client value differs from that, so a value that changed and came back (`[SET Paris, RESET]`) reports
nothing, as on PostgreSQL.

| Situation | Native backend mode | libpq backend mode |
|---|---|---|
| Simple SET or reset answered by ProxySQL | ProxySQL writes it in its reply | same |
| Extended value SET | the backend's own, at the frame's ReadyForQuery, only on success | ProxySQL writes it before the frame's ReadyForQuery, only on success |
| Extended reset, or `SET DateStyle = 'DEFAULT'` | the backend's message carries its start value, so ProxySQL drops it and writes the client value before the ReadyForQuery | ProxySQL writes the client value |
| Multi-statement simple Query with resets | as for an extended reset, for the settings the resets cover; the backend's other messages are forwarded | ProxySQL writes every changed setting |
| `ROLLBACK`, `ROLLBACK TO`, abort, aborted `COMMIT`, an error that undoes a frame's SET | the backend's own | ProxySQL writes the restored values before the ReadyForQuery |
| ProxySQL ends a poisoned transaction | ProxySQL writes them in its ROLLBACK reply | same |
| `DISCARD ALL` answered by ProxySQL | ProxySQL writes the settings it puts back | same |

ProxySQL inserts its messages before the ReadyForQuery already queued for the client. If something else was queued
after that ReadyForQuery, it waits and reports at the next one.

## What locks the session on its hostgroup

A locked session is pinned to its hostgroup, and ProxySQL stops tracking its settings: the backend is authoritative,
and whatever PostgreSQL did is what the client has. A lock taken by a multi-statement Query also marks the backend
connection so it is not shared with other clients. The lock costs pooling for that client.

**A single statement** locks the session when it is:

- a SET or RESET of an untracked setting (`SET work_mem`, `SET app.tenant`, `RESET statement_timeout`);
- `SET LOCAL ...`;
- `SET ROLE ...`, `SET SESSION AUTHORIZATION ...`;
- a time zone given as an `INTERVAL`;
- a SET ProxySQL's parser cannot read. One exception: a single SET of a **tracked** setting whose value the parser
  returns nothing for is forwarded without a lock and without tracking, so the next SETs still go through ProxySQL's
  validator.

**A multi-statement Query** locks the session when it holds:

- a SET or RESET of an untracked setting, `SET LOCAL`, `SET ROLE`, `SET SESSION AUTHORIZATION <user>`; with
  `pgsql-forward_application_name=0` also a SET or RESET of `application_name`, which ProxySQL answers when it is
  alone;
- a value the validator refuses, a time zone given as an `INTERVAL`, or a SET ProxySQL cannot parse;
- a DateStyle SET of only a format or only an order after a transaction statement (`BEGIN`, `COMMIT`, `ROLLBACK`,
  `SAVEPOINT`, ...) in the same Query: that statement may have undone the DateStyle the SET keeps its other part from
  (`'DEFAULT'` does not lock: it takes the missing part from the login value, which no transaction statement changes);
- a `COPY` together with a SET or reset form (a `COPY` without one does not lock: `BEGIN; COPY t FROM STDIN; COMMIT`);
- non-ASCII text while the client's `client_encoding` is a client-only encoding (`SJIS`, `BIG5`, `GBK`, `UHC`,
  `GB18030`, `JOHAB`, `SHIFT_JIS_2004`): a character there can contain a `\` or `;` byte, so the bytes cannot be split
  safely;
- `set_config()` (when `set_config()` tracking is on: `pgsql-set_parser_algorithm=3` or
  `pgsql-query_processor_parser=1`);
- a first statement `DISCARD` or `DEALLOCATE` with more statements after it;
- text in which ProxySQL detects `COPY ... FROM STDIN` / `TO STDOUT` and switches the session to fast forward (the
  detector also matches text like `SELECT 1 AS copy FROM t AS stdin`, which the split does not read as COPY). The lock
  is taken at that switch, and the check before sending does not run.

**After PostgreSQL's reply**, with nothing applied, a multi-statement Query locks the session when:

- it holds a `BEGIN ATOMIC` body: a body can use `CASE` or `END` as column labels, which can fool the split. It locks
  unless it starts with `CREATE` and PostgreSQL completed at most one statement (a lone
  `CREATE FUNCTION ... BEGIN ATOMIC ... END` changes no setting);
- the count of completed statements disagrees with the split (see [After the reply](#after-the-reply)).

ProxySQL logs a warning for each multi-statement lock: `Unable to parse multi-statements command with <cause> from
client <addr>: setting lock hostgroup. Command: <query>`.

A multi-statement lock needs `pgsql-set_query_lock_on_hostgroup=1` (the default). With `0` it does nothing, and
settings ProxySQL cannot follow can reach other clients.

## Errors answered by ProxySQL

| SQLSTATE and message | When | What happens |
|---|---|---|
| `0A000 Tracked variables out of sync inside an extended-query group` | A message that may not follow a reset that left the values different; a simple Query inside such a group; a named-portal reset while the unnamed portal is suspended; a `SET name TO DEFAULT` sync needed inside a frame; a simple Query that needs a sync inside an open extended group. | The backend connection is closed (the frame rolls back), the rest of the frame is discarded, and ProxySQL's values are put back. In a transaction the session is poisoned. |
| `0A000 Tracked variables out of sync inside a multi-statement query` | A multi-statement Query with a statement that may not follow a reset that left the values different. | Nothing is sent. In a transaction the session is poisoned. |
| `25P02 current transaction is aborted, commands ignored until end of transaction block` | Any statement but the transaction end in a poisoned session (PostgreSQL sends the same in an aborted transaction). | The client ends the transaction with ROLLBACK. |
| `22023 invalid value for parameter "<name>": "<value>"` | A SET value ProxySQL's validator refuses. | The SET does not run. |
| `0A000 RESET ALL is not supported when hostgroup is locked and connection startup values differ ...` and `0A000 RESET is not supported when hostgroup is locked ...` | An extended RESET in a locked session whose backend start values differ. | The RESET does not run. |

## Known differences

| Input | PostgreSQL | ProxySQL |
| --- | --- | --- |
| A frame or Query with a statement after a reset, on a backend whose start values differ (`[RESET TimeZone, SHOW TimeZone]`, `Q: RESET ALL; SELECT now()::text`). With `pgsql-forward_application_name=1` another `application_name` is enough | runs | refused with `0A000` |
| The same after `RESET ALL`, for a client that sent `extra_float_digits` at login, on any backend | runs | refused with `0A000` |
| `SET SESSION AUTHORIZATION DEFAULT` alone | runs | runs, and the session locks |
| `SET TimeZone TO 'europe/paris'`, where ProxySQL writes the ParameterStatus (simple query in both backend modes; extended query in libpq mode) | `TimeZone=Europe/Paris` | `TimeZone=europe/paris` |
| Simple `SET search_path TO x` on PostgreSQL 16 or 17 | no ParameterStatus | ParameterStatus `search_path` (a ROLLBACK there reports none, as on PostgreSQL) |
| `SELECT pg_backend_pid()` alone, and the same with more statements after it or longer than `pgsql-query_digests_max_query_length` | the session's process ID both times | alone: the ProxySQL session ID; otherwise the pooled backend connection's process ID |

## Accepted and refused patterns

The patterns below are cases of the TAP test `pgsql-set_reset_differential-t`, which runs each one against
PostgreSQL directly and through ProxySQL and compares every reply, every ParameterStatus and the values afterwards.
"OK" means they all match PostgreSQL. "The session locks" cells are not compared with PostgreSQL (a locked session
is not tracked); they follow from the code, and `RESET ALL; SET work_mem ...` is checked by a scenario of the same
test.

### One statement after a reset: extended frame versus simple Query

On the OTHER backend, after `SET TimeZone TO 'Europe/Paris'`, the frame `[RESET TimeZone, X]` or the Query
`RESET TimeZone; X`:

| X | Extended frame | Simple multi-statement Query |
|---|---|---|
| another reset form: `RESET search_path`, `RESET ALL`, `SET search_path TO DEFAULT`, `SET TIME ZONE LOCAL`, `SET TIME ZONE DEFAULT`, `RESET TIME ZONE`, `SET NAMES DEFAULT`, `SET DateStyle = DEFAULT` | OK | OK |
| protocol `Close` of another statement; `Flush` then `Sync` | OK | (not applicable) |
| the same reset statement bound and executed again; Describe or Close of the reset's own portal | OK | (not applicable) |
| tracked value SET: `SET search_path TO 'x'` | refused | OK |
| `SET SESSION AUTHORIZATION DEFAULT` | refused | OK |
| `CLOSE ALL`, `UNLISTEN *`, `DISCARD PLANS`, `DISCARD SEQUENCES`, `DEALLOCATE ALL`, `SELECT pg_advisory_unlock_all()` | refused | OK |
| `SET work_mem TO '1MB'`, `SET ROLE NONE` | refused | the session locks |
| `DISCARD ALL` | refused | refused |
| `BEGIN`, `START TRANSACTION`, `COMMIT`, `END`, `ROLLBACK`, `ABORT` | refused | refused |
| inside a transaction: `SAVEPOINT b`, `RELEASE a`, `ROLLBACK TO a`, `COMMIT AND CHAIN`, `ROLLBACK AND CHAIN`, `PREPARE TRANSACTION 'g'` | refused | refused |
| inside a transaction: `SET LOCAL TimeZone TO 'UTC'` | refused | the session locks |
| `SELECT 1`, `SHOW TimeZone` | refused | refused |
| `LISTEN ch`, `NOTIFY ch` | refused | (not tested) |
| Parse + Describe of a later `SELECT` | refused | (not applicable) |
| Bind of a statement prepared earlier, with a text `timestamptz` or `date` parameter | refused | (not applicable) |
| Execute of a portal bound before the reset; fetch from a suspended portal | refused | (not applicable) |

On the SAME backend `RESET TimeZone` leaves the values equal, so the rule refuses none of these (the tests run a
sample of them there). A reset of a non-critical setting the client sent at login is the exception. One case is
compared only in part: `SET LOCAL` in a transaction on a SAME backend locks the session, and in native mode the
tracker then misses the end of the transaction, so that frame comparison is skipped.

### Accepted extended patterns (OTHER backend)

- A reset alone, in pgJDBC framing `Parse, Bind, Describe, Execute, Sync`.
- Every reset form, alone, and as a named statement executed twice; spellings in lower case, with comments, extra
  spaces, a quoted name, a trailing `;`.
- A reset last after other statements: `[SELECT 1, SET TimeZone TO 'Europe/Paris', RESET TimeZone]`.
- SET then RESET in one frame (no ParameterStatus, as on PostgreSQL).
- `SET x TO DEFAULT` then `RESET y` in one frame.
- `RESET ALL` alone; four resets of different settings in one frame.
- A named `RESET ALL` prepared once and executed in later frames, with SETs between.
- `[SET, COMMIT, RESET]`; `[BEGIN, RESET]`; BEGIN, RESET, SHOW, COMMIT in separate frames.
- A reset in a transaction, then `ROLLBACK` (undone), or `ROLLBACK TO` a savepoint (undone), or `RELEASE` then `COMMIT`
  (kept).
- `ROLLBACK`, `ABORT`, `ROLLBACK WORK`, `ROLLBACK AND [NO] CHAIN`, `COMMIT AND CHAIN` in the frame **after** a reset
  frame (and a transaction opened with `START TRANSACTION` before it).
- A reset in an aborted transaction: `25P02` from PostgreSQL, nothing changes; `RESET ALL` skipped after an earlier
  error in its frame: nothing changes.
- Error frames before and after a reset frame; an aborted transaction left with `ROLLBACK TO`, then a reset.
- sqlx framing `Bind, Execute(RESET), Close(portal ""), Sync`; `executemany` of a reset; back-to-back frames in one
  write (node-postgres `pipeline: true`, tokio-postgres); five frames in a row; Flush-separated parts.
- `[SET enable_seqscan TO off, Flush]`, then a simple `RESET enable_seqscan` before the Sync (the Query ends the group).
- Describe and re-Execute, and Close then rebind, of a named reset portal in later frames.
- pgJDBC `setSchema(null)`: `SET SESSION search_path TO DEFAULT`.
- The `SET name TO DEFAULT` sync: two non-critical settings unset one after another; in a transaction then `ROLLBACK`
  or `COMMIT`; in a savepoint then `ROLLBACK TO`; `RESET ALL` with critical and non-critical changes; SETs and
  `RESET ALL` in one frame.

### Refused extended patterns (OTHER backend)

All are refused because the reset left the values different. On a SAME backend they run, except the patterns that
follow `RESET ALL` (or a reset of `extra_float_digits`) for a client that sent `extra_float_digits` at login, as the
test client does: those are refused on any backend.

- A reset followed in its frame by `SHOW` or `SELECT`, also after a `Flush`.
- A reset followed by a value SET: `[RESET ALL, SET TimeZone TO 'Asia/Kolkata']`,
  `[RESET TimeZone, SET TimeZone TO 'Asia/Kolkata', RESET ALL, SET search_path TO public]`, the DateStyle case
  `[RESET DateStyle, SET DateStyle TO 'YMD']`, and the encoding cases `[RESET ALL, SET search_path TO 'x\y']` and
  `[RESET ALL, SET search_path TO 'schéma']`.
- A reset followed by a failing SQL statement such as `CLOSE nosuchcursor`.
- Transaction control after the reset: `[BEGIN, RESET, COMMIT]`, `[BEGIN, RESET, ROLLBACK]`, `[BEGIN, RESET, error, COMMIT]`,
  `[SAVEPOINT a, RESET ALL, ROLLBACK TO a]`, `[SAVEPOINT a, RESET, RELEASE a, COMMIT]`, `[RESET, BEGIN]`,
  `[RESET, BEGIN, SAVEPOINT a]`, `[RESET, SAVEPOINT a]`, `[RESET, COMMIT AND CHAIN]`, `[RESET, COMMIT, BEGIN]`,
  `[RESET, COMMIT, SET ...]`, `[RESET, ROLLBACK, SET ...]`, `[RESET, ROLLBACK TRANSACTION]`, `[RESET, ABORT AND CHAIN]`,
  `[SET x TO DEFAULT, SAVEPOINT b]`, nested and duplicate savepoints after a reset.
- `[SET search_path TO public, RESET TimeZone, SELECT 1]`: refused, and the SET before the reset is undone too.
- `[RESET TimeZone, SELECT 1/0]`: refused before the error statement runs.
- `[SET DateStyle = 'DEFAULT', SELECT now()::date::text]` after `SET DateStyle TO 'German'`.
- A reset followed by Parse/Describe of another statement, Bind of a statement prepared earlier, Execute of a portal
  bound before the reset, or a fetch from a suspended portal.
- A reset on a named portal while the unnamed portal is suspended (native mode).
- A simple Query sent before the Sync of a frame holding such a reset.
- SAME backend, client that sent `extra_float_digits` at login: `[RESET ALL, SHOW ...]`.

### Accepted simple multi-statement patterns (OTHER backend)

- The asyncpg, Npgsql and PHP 8.6 pool resets; the asyncpg reset inside `BEGIN` then `ROLLBACK`.
- Several SETs and resets in one Query.
- A reset Query inside a transaction, then `ROLLBACK`.
- A reset Query that fails part way: `RESET ALL; CLOSE nosuchcursor` (the RESET is rolled back with it).
- `BEGIN; RESET TimeZone` left open, then `ROLLBACK` or `COMMIT`.
- `SET ...; BEGIN; RESET ...; CLOSE nosuch` (error), then `ROLLBACK`.
- `ROLLBACK TO nosuch; RESET ...` in an aborted transaction, then `ROLLBACK`.
- `SELECT 1; COMMIT` without BEGIN; `SET; COMMIT` without BEGIN (kept); `SET; ROLLBACK` without BEGIN (undone).
- Savepoint names with comments inside `ROLLBACK TO`, a quoted name across lines, a name holding `--`.
- `PREPARE TRANSACTION E'...'` with an escaped quote.
- Split checks: a backslash before a quote with `standard_conforming_strings` on (ends the literal) and off (escapes);
  inside `E''`; a `BEGIN ATOMIC` body; a dollar-quote tag with a non-ASCII letter; an `E''` literal continued past a
  `--` comment.
- `SET DateStyle TO 'SQL'; SET DateStyle TO 'YMD'` gives `SQL, YMD`, as on PostgreSQL.
- `RESET DateStyle; SET DateStyle TO 'YMD'` gives `ISO, YMD`.
- In a transaction, `SET DateStyle TO 'Postgres'; ROLLBACK; SET DateStyle TO 'DEFAULT'`: tracked, no lock.

### Refused simple multi-statement patterns (OTHER backend)

- `RESET ALL; SELECT now()::text`, `RESET TimeZone; SHOW TimeZone`, `RESET TimeZone; SELECT 1`.
- `RESET TimeZone; DISCARD ALL`.
- `BEGIN; RESET TimeZone; ROLLBACK`, `BEGIN; RESET ALL; COMMIT`,
  `BEGIN; RESET TimeZone; SAVEPOINT a; SET TimeZone TO 'America/New_York'; ROLLBACK TO a; COMMIT`,
  `BEGIN; SAVEPOINT a; RESET TimeZone; ROLLBACK TO a; RELEASE a; COMMIT`, `BEGIN; RESET TimeZone; COMMIT; CLOSE nosuch`,
  `RESET TimeZone; BEGIN; CLOSE nosuch`, `RESET TimeZone; ROLLBACK AND CHAIN`.

## Drivers

The test replays the traffic below, named after the driver that sends it:

| Driver traffic | Result |
|---|---|
| pgJDBC `setSchema(null)`: `SET SESSION search_path TO DEFAULT`, alone in a frame, framed `Parse, Bind, Describe, Execute, Sync` | OK |
| asyncpg pool reset: `SELECT pg_advisory_unlock_all(); CLOSE ALL; UNLISTEN *; RESET ALL;` (one simple Query), also inside `BEGIN` then `ROLLBACK` | OK |
| Npgsql pool reset: `SET SESSION AUTHORIZATION DEFAULT;RESET ALL;CLOSE ALL;UNLISTEN *;SELECT pg_advisory_unlock_all();DISCARD SEQUENCES;DISCARD TEMP` | OK, no lock |
| PHP 8.6 persistent-connection reset: `CLOSE ALL; SET SESSION AUTHORIZATION DEFAULT; RESET ALL; UNLISTEN *; SELECT pg_advisory_unlock_all(); DISCARD TEMP; DISCARD SEQUENCES` | OK |
| psycopg2 reset: `RESET ALL`, then `SET SESSION AUTHORIZATION DEFAULT`, each its own simple Query | OK (the second one, alone, locks the session) |
| asyncpg / psycopg 3 `executemany` of a reset: the same statement twice before one Sync | OK |
| sqlx framing: `Bind, Execute(RESET), Close(portal ""), Sync` | OK |
| node-postgres `pipeline: true`, tokio-postgres: back-to-back Sync-terminated frames, also in one write | OK |
| postgres.js: `Parse, Describe, Flush`, later `Bind, Execute, Sync` | OK |
| a psycopg 3 `pipeline()` the application builds: `[BEGIN, RESET TimeZone, COMMIT]` | refused on the OTHER backend |

A driver survey made during development (pgJDBC, Npgsql, pgx, psycopg 3, asyncpg, sqlx, node-postgres, postgres.js)
found no driver that puts a reset followed by an ordinary statement into one extended frame by itself. Only batches
the application builds do (for example a pgJDBC multi-statement string, an Npgsql `NpgsqlBatch`, a pgx `Batch`, a
psycopg 3 `pipeline()`), and those can be refused on a backend whose start values differ.

## Glossary

| Term | Meaning |
|---|---|
| Client value | What the client should see for a setting. |
| Backend value | What ProxySQL believes the backend connection has for a setting. |
| Sync | The `SET name TO <value>` (or `SET name TO DEFAULT`) ProxySQL sends before a statement when the two values differ. |
| Login value | The value the client connected with (or `pgsql-default_<setting>` for a critical setting it did not send). |
| Start value | The value a backend connection was opened with: the critical settings the opening client had at that moment, or the server's default for a non-critical setting. |
| Reset form | A statement that puts a setting back to the start value. |
| Values differ / match | Whether a reset left the backend at the client's login value (match) or at another value (differ). |
| OTHER / SAME backend | A connection opened by another client with other values / with this client's own values. |
| Frame | Extended-query messages up to and including Sync. |
| Implicit transaction | The transaction PostgreSQL wraps around a frame or a simple Query when no explicit one is open. |
| Snapshot | A copy of the client values, taken at BEGIN, at SAVEPOINT, and when a frame or a multi-statement Query first changes a setting outside a transaction. |
| Lock | The session is pinned to its hostgroup and its settings are no longer tracked. |
| Poisoned session | After a local error in a transaction: every statement gets `25P02` until the client ends the transaction. |
| Native / libpq mode | How ProxySQL talks to the PostgreSQL server (`pgsql-use_native_backend_protocol`). |
