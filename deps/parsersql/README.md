# ParserSQL

This directory vendors the [ParserSQL] SQL parser library that ProxySQL
links into `libsqlparser.a` and uses for `mysql-set_parser_algorithm=3`
/ `pgsql-set_parser_algorithm=3` (the ParserSQL-backed SET parser) and
related dialect-aware parsing paths.

[ParserSQL]: https://github.com/ProxySQL/ParserSQL

## Layout

- `parsersql-<VERSION>.tar.gz` — vendored upstream release tarball,
  expected to be byte-identical to `git archive --prefix=ParserSQL-<VERSION>/
  v<VERSION>` against the [upstream repo][ParserSQL]. A review snapshot may
  use a full upstream commit instead of a release tag, as recorded below.
- `parsersql` — symlink to the extracted source directory
  (`parsersql-<VERSION>/`), created by the top-level build at extract
  time. The symlink is what every other Makefile rule and `-I` /
  `-L` flag references, so the rest of the build is version-agnostic.
- `README.md` — this file.

`deps/Makefile`'s `parsersql/parsersql/libsqlparser.a` target unpacks
the tarball (renaming `ParserSQL-*` → `parsersql-*` for case-insensitive
filesystem friendliness) and runs `make lib` inside it.

## Local patches

ParserSQL 1.2.0 incorporates the UTF-8 identifier and MySQL analytical AST
changes from [PR #72](https://github.com/ProxySQL/ParserSQL/pull/72), and
parser work, arena and tree-depth bounds from
[PR #78](https://github.com/ProxySQL/ParserSQL/pull/78). The previous three
local patches are retired; the build uses the upstream archive directly.
ProxySQL's worker adapters retain their 1 MiB arena and 1024-level AST
limits when accepting results for session tracking or classification.
Batch parsing shares the arena across statements, so the arena memory limit
applies to the batch.

## Review snapshot

The compatibility digest integration uses ParserSQL commit
[`60ceac6f88b791d13713753775972f022dd48e4f`](https://github.com/ProxySQL/ParserSQL/commit/60ceac6f88b791d13713753775972f022dd48e4f)
from [PR #81](https://github.com/ProxySQL/ParserSQL/pull/81), based on v1.2.0.
The archive is a review snapshot; replace it with the corresponding tagged
upstream release after PR #81 is merged and before merging this ProxySQL change.

Reproduce the exact snapshot archive from the upstream checkout:

```bash
git archive --format=tar.gz --prefix=ParserSQL-1.2.0-60ceac6/ \
    60ceac6f88b791d13713753775972f022dd48e4f \
    -o /tmp/parsersql-1.2.0-60ceac6.tar.gz
```

## Upstream

- Repository: **https://github.com/ProxySQL/ParserSQL**
- License: see `parsersql/LICENSE` after extraction.
- Maintainers: same team as ProxySQL (sysown). It is a sibling project,
  not a third-party dependency — bug reports and PRs are welcome there.

## Bumping the version

```bash
# In the ParserSQL repo, after tagging vX.Y.Z:
git archive --format=tar.gz --prefix=ParserSQL-X.Y.Z/ vX.Y.Z \
    -o /tmp/parsersql-X.Y.Z.tar.gz

# In ProxySQL:
cd deps/parsersql
rm parsersql-*.tar.gz
cp /tmp/parsersql-X.Y.Z.tar.gz .
rm parsersql && ln -s parsersql-X.Y.Z parsersql
# Then git add the new tarball + symlink and commit.
```

The Makefile auto-detects the version via `parsersql-*.tar.gz` and
`ParserSQL-*/` glob patterns. Revalidate the downstream parser adapters and
run their regression tests before rebuilding. Once upstream includes a local
patch, remove its application and dependency from `deps/Makefile`.

## Working on the parser: fix it upstream, don't work around it

When `set_parser_algorithm=3` (or any other ParserSQL-backed code path)
misbehaves, the **preferred fix is in [ParserSQL][ParserSQL] itself**,
not a workaround in `lib/Query_Processor_ParserSQL.cpp` or in the
PgSQL_Session / MySQL_Session handlers.

Reasons:

1. **One source of truth.** ParserSQL exists to be the SQL parsing
   layer. If ProxySQL silently compensates for a parser bug, the next
   consumer (or a future ProxySQL refactor) will hit the same bug and
   re-discover the workaround.
2. **Tests live where the code lives.** Every parser fix should ship
   with regression coverage in `tests/test_*.cpp` upstream so the bug
   can't come back. Workarounds in ProxySQL only get tested by the
   downstream TAP suite, which is heavier and slower to run.
3. **Single version bump.** The expected workflow is: identify all
   related parser issues at once, fix them upstream in one PR, tag a
   new release, and bump here exactly once — rather than dribbling a
   ProxySQL workaround per bug followed by a parser bump that then
   needs the workarounds reverted.
4. **AST richness.** ParserSQL already carries node-type information
   (e.g. `NODE_LITERAL_STRING` vs `NODE_COLUMN_REF` for `'val'` vs
   `name`, `FLAG_IDENT_DELIMITED` for `"name"` vs `name`). When
   ProxySQL collapses everything to text in the walker, that
   information is lost and downstream code can't make correct
   decisions. Push richer typing into the AST upstream rather than
   re-deriving it in the consumer.

### When a ProxySQL-side change is the right call

- The fix is about *what ProxySQL does with* a correctly-parsed AST
  (e.g. which validator to apply, which session variable to track,
  whether to lock a hostgroup). The AST is fine; the policy is in
  ProxySQL.
- The fix is in the walker (`lib/Query_Processor_ParserSQL.cpp`) — for
  example, handling a new `NODE_*` type that ParserSQL emits but the
  walker hasn't been taught about yet.
- The bug is in ProxySQL's pre/post processing around the parse
  (digest, normalization, scope-prefix stripping, etc.).

### When a ParserSQL fix is the right call

- A SQL form that PostgreSQL or MySQL documents as valid returns
  `ParseResult::ERROR` or `PARTIAL`, or produces an AST shape that
  loses information the standard preserves.
- Two semantically-distinct inputs produce identical AST nodes (the
  parser is throwing away information the consumer needs).
- A keyword or shorthand isn't recognized (`SET SCHEMA`, `SET LOCAL`,
  `SET TRANSACTION ...`).
- The lexer truncates or mis-classifies tokens (`@@\`var\`` losing
  the closing backtick, `$word` falling through to a generic
  identifier instead of being rejected, etc.).

## Audit history

Significant audits / bumps:

- **v1.2.0 (2026-12-29)** — Adds PostgreSQL 19 grammar, more MySQL
  grammar, UTF-8 identifiers, string-mode options, statement-shape and
  string-literal APIs, and comprehensive parser resource limits. Retires
  the local UTF-8, analytical AST, and parse-bounds patches.
  ([Release notes](https://github.com/ProxySQL/ParserSQL/releases/tag/v1.2.0))
  The archive is generated from upstream commit
  `355490aec5d4bb46b1515fe8df37769dc41c48ef`, with SHA-256
  `13d2c69a2aea69644215e6551a3f7bae8bd83ed78ea8f5b34f28f1450cc392bf`.
- **v1.1.1 (2026-10-11)** — Correctness release for `SET ... TRANSACTION`
  and several PostgreSQL `SET` forms. MySQL `SET [GLOBAL|SESSION|LOCAL|
  PERSIST|PERSIST_ONLY] TRANSACTION` keeps its scope in the AST and digest,
  every characteristic is a canonical `NODE_TRANSACTION_OPTION`, and
  whitespace/comments/keyword case are normalized. PG `SET SESSION
  CHARACTERISTICS AS TRANSACTION` is marked with
  `FLAG_SET_TRANSACTION_CHARACTERISTICS`. SET statements that mix
  `TRANSACTION` with other items are rejected. PG `SET ROLE`, `SET SESSION
  AUTHORIZATION`, `SET CONSTRAINTS` and multi-value `search_path` digests
  are now emitted in full (they were `SET ` / first value only).
  ([Release notes](https://github.com/ProxySQL/ParserSQL/releases/tag/v1.1.1),
  [PR #71](https://github.com/ProxySQL/ParserSQL/pull/71))
  The archive is generated with the command above from upstream commit
  `c7adfcb1d578f3121f876bebf2ee5b4978cbf7af`, with SHA-256
  `3c4f4916c38d89ad9ea584e6f6ba7caaf38d0daba8b3053cd088f98bb572fe38`.
- **v1.1.0 (2026-10-10)** — Expands native PostgreSQL and MySQL grammar,
  including structured transaction starts, table DDL and query sources;
  adds AST traversal, cloning, replacement and parameterization APIs; and
  improves large IN-list parsing. Also preserves source spans during
  canonicalization and rejects expression-valued PostgreSQL generic SET
  assignments, including malformed `search_path` values.
  ([Release notes](https://github.com/ProxySQL/ParserSQL/releases/tag/v1.1.0),
  [SET regression fix](https://github.com/ProxySQL/ParserSQL/pull/70))
  The archive is generated with the command above from upstream commit
  `a123f6e94dff79f0823909401cc7a3ef4eff9e56`, with SHA-256
  `2d14704f15f94ce707e6349e77a1f34dc99349c83831d7038dc4adda3ca29c66`.
  AST-based digest text/hashes can change as emission and grammar improve;
  consumers should review persisted digest-based rules when upgrading.
  Parsing support does not imply query-engine execution support or complete
  PostgreSQL/MySQL grammar coverage.
- **v1.0.11 (2026-08-12)** — Adds lossless literal and user-variable AST
  nodes, full-input coverage for MySQL parsing, and user-variable usage
  classification. ProxySQL's typed SET adapter can therefore preserve exact
  replay literals while distinguishing safe read-only references from unsafe
  or unknown use.
- **v1.0.8 (2026-05-23)** — Tokenizer: unclosed delimited identifier
  (`"name` in PG, `` `name `` in MySQL) now emits `TK_ERROR` instead
  of silently consuming everything to EOF as one giant identifier.
  Closes the case-#172 cascade in ProxySQL's
  `pgsql-set_parameter_validation_test-t` under `set_parser_algorithm=3`,
  where `SET search_path = "unclosed_quote, public` was being parsed
  as identifier `unclosed_quote, public` and then accepted by the
  search_path validator — corrupting the stored value with what PG
  itself would have rejected outright.
  ([PR #44](https://github.com/ProxySQL/ParserSQL/pull/44))
- **v1.0.7 (2026-05-23)** — Tokenizer: allow `$` as PG identifier
  continuation char (per PG lexical-syntax docs). Before, `SET
  search_path = schema$1` truncated to `schema` and `$1` fell through
  as a placeholder, breaking ProxySQL's `set_parser_algorithm=3` path
  in `pgsql-set_parameter_validation_test-t` (case 169). First-char
  constraint preserved (`$<word>` at token start still emits
  `TK_ERROR`); MySQL behaviour unchanged.
  ([PR #43](https://github.com/ProxySQL/ParserSQL/pull/43))
- **v1.0.6 (2026-05-23)** — Hot-fix on top of v1.0.5: `parse_set()`'s
  PARTIAL → ERROR downgrade was too aggressive for multi-assignment
  SETs where one element is malformed alongside well-formed ones
  (`SET sql_mode='X', whatever=, autocommit=1`). v1.0.6 only
  downgrades when the parse produced no children at all, so the
  successful elements remain in the AST.
  ([PR #42](https://github.com/ProxySQL/ParserSQL/pull/42))
- **v1.0.5 (2026-05-23)** — Post-1.0.4 audit follow-up after a wider
  SET-form sweep. Adds three new node types
  (`NODE_SET_ROLE`, `NODE_SET_SESSION_AUTHORIZATION`,
  `NODE_SET_CONSTRAINTS`) so PG non-GUC SET forms are no longer
  misclassified as unknown GUC assignments; recognizes
  schema-qualified GUC names (`SET pg_catalog.search_path`,
  `SET myapp.setting`); preserves the full `SET TIME ZONE INTERVAL
  '1' HOUR` literal (was dropping value + unit); and surfaces
  clearly-malformed SET inputs (`SET = 1`, `SET x = ;`, `SET x =`,
  `SET x = ,foo`, `SET search_path TO`, bare `SET`, `SET GLOBAL`)
  as `ParseResult::ERROR` instead of `PARTIAL`.
  ([PR #40](https://github.com/ProxySQL/ParserSQL/pull/40))
- **v1.0.4 (2026-05-23)** — Six fixes from the initial
  `set_parser_algorithm=3` audit: backtick-delimited `@@\`var\``
  identifiers, PG `SET SCHEMA` / `SET SEED` shorthands, identifier
  quote-style flag (`FLAG_IDENT_DELIMITED`), bare PG `$word` →
  `ERROR`.
  ([PR #39](https://github.com/ProxySQL/ParserSQL/pull/39))
- **v1.0.3** — PG `SET TIME ZONE` alias + PG multi-value list
  (`SET search_path TO 'a', 'b'`).
  ([PR #38](https://github.com/ProxySQL/ParserSQL/pull/38))
