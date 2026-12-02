# ParserSQL

This directory vendors the [ParserSQL] SQL parser library that ProxySQL
links into `libsqlparser.a` and uses for `mysql-set_parser_algorithm=3`
/ `pgsql-set_parser_algorithm=3` (the ParserSQL-backed SET parser) and
related dialect-aware parsing paths.

[ParserSQL]: https://github.com/ProxySQL/ParserSQL

## Layout

- `parsersql-<VERSION>.tar.gz` — vendored upstream release tarball,
  expected to be byte-identical to `git archive --prefix=ParserSQL-<VERSION>/
  v<VERSION>` against the [upstream repo][ParserSQL].
- `parsersql` — symlink to the extracted source directory
  (`parsersql-<VERSION>/`), created by the top-level build at extract
  time. The symlink is what every other Makefile rule and `-I` /
  `-L` flag references, so the rest of the build is version-agnostic.
- `README.md` — this file.

`deps/Makefile`'s `parsersql/parsersql/libsqlparser.a` target unpacks
the tarball (renaming `ParserSQL-*` → `parsersql-*` for case-insensitive
filesystem friendliness) and runs `make lib` inside it.

## Local patches

`utf8-identifiers.patch` adds validated UTF-8 identifier tokenization and
regression tests to ParserSQL 1.1.1, and makes PostgreSQL integer parsing treat
an adjacent non-ASCII byte as trailing junk (`FETCH 1é` stays invalid). The
dependency recipe applies it before building; the upstream release tarball
remains unchanged. This fixes non-ASCII identifiers in MCP read-only validation
without suppressing lexer errors.

`mysql-analytical-ast.patch` is applied after the UTF-8 patch and carries the
MySQL analytical AST and SQL provenance changes from [draft PR #72](https://github.com/ProxySQL/ParserSQL/pull/72), based on upstream commit
`c7adfcb1d578f3121f876bebf2ee5b4978cbf7af` and ending at
`71dca32cd26ae2e7512ab00788cf944b49788205`, plus a local expression/query
recursion guard and regression tests for MySQL and PostgreSQL. The guard defaults
to a hard ceiling of 128 active expression/query parser entries; callers may
choose a lower `ParserConfig.max_parse_depth`. This bounds those recursive
paths, not every unrelated DDL grammar. Its tokenizer test hunk is
adapted to coexist with the UTF-8 patch. This local patch workflow is authorized
while the changes are developed upstream; track further parser changes here
and submit the upstream PR at the end of the work. The vendored archive remains
the original 1.1.1 release.

Upstream correspondence: the 1.1.1 archive equals upstream `c7adfcb`. Applying
`utf8-identifiers.patch` and then `mysql-analytical-ast.patch` yields a tree
that is byte-identical to branch `fix/mysql-analytical-ast-admission` of
[PR #72](https://github.com/ProxySQL/ParserSQL/pull/72) at
`7018f12fab540bb3e3489ebc4dd5c31756904a2f` (commits `24bae10`, `71dca32`,
`42612d4` recursion bound, `7018f12` UTF-8) for every tracked file. The branch
head `edb64ee` adds only regenerated upstream PostgreSQL-compatibility baselines
(`tests/pg_compat/*.jsonl`, `docs/compatibility/postgresql-18.md`) that this
vendored build does not carry. When that PR is released, bump the
archive and delete all the patches and their `deps/Makefile` entries. Any new
parser change must be made in that PR first and then regenerated here, then
re-verified with the same byte comparison.

`digest-keep-aliases.patch` is applied last. The DIGEST emitter dropped every
alias (`SELECT a AS x FROM t AS y WHERE y.id = 1` became
`SELECT a FROM t WHERE y.id = ?`), so statements differing only in their
aliases shared a digest and qualified references lost the alias they resolve
to. `Emitter::emit_alias()` now emits the alias in DIGEST mode as in NORMAL
mode, except that an alias written as a string literal (`'x'`, and `"x"` in
MySQL) is emitted as `?`, as the token-level digest and ProxySQL's legacy
digest do. Explicit, unquoted aliases then match those digests; an implicit
alias is emitted as `AS x`, and a delimited identifier keeps its quotes. The
patch adds `tests/test_digest.cpp` cases. The DIGEST emitter is used by the
v3.0 `mysql-query_processor_parser=1` and `pgsql-query_processor_parser=1`
digests (#6759). The same change is prepared for upstream ParserSQL
(`include/sql_parser/emitter.h`); drop this patch and its `deps/Makefile`
entries once the vendored release contains it.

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
`ParserSQL-*/` glob patterns. Revalidate and, if needed, rebase both local patches against the new release
and run their regression tests before rebuilding. Once upstream includes each
change, remove its patch and its application and dependency from `deps/Makefile`
instead of applying it again.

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
