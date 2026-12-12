/**
 * @file parsersql_digest_alias_unit-t.cpp
 * @brief Parser-mode digests keep column and table aliases (#6759).
 *
 * With mysql-query_processor_parser=1 (pgsql-query_processor_parser=1) the v3.0
 * digest is emitted by ParserSQL in DIGEST mode, which dropped every alias:
 * "SELECT @@autocommit AS issue6611_m2_text" was digested as
 * "SELECT @@autocommit", and "SELECT a AS x FROM t AS y WHERE y.id = 1" as
 * "SELECT a FROM t WHERE y.id = ?". Statements differing only in their aliases
 * then shared a digest (stats_mysql_query_digest rows, match_digest rules),
 * qualified references were left without the alias they resolve to, and the
 * digest differed from the one of mysql-query_processor_parser=0, which keeps
 * aliases.
 *
 * The test digests statements with the parser-mode entry points
 * (parsersql_digest_init_mysql / parsersql_digest_init_pgsql) and checks that
 * explicit, unquoted aliases are in the digest text (an implicit alias is
 * written "AS x", a delimited identifier keeps its quotes, and a string-literal
 * alias becomes "?" as in legacy mode) and that statements differing only in an
 * alias get different digests. It holds for every build tier: newer tiers
 * digest with the tokenizer in parser mode, which always kept aliases.
 */
#include "tap.h"
#include "test_globals.h"
#include "test_init.h"
#include "proxysql.h"
#include "cpp.h"
#include "query_processor.h"
#include "Query_Processor_ParserSQL.h"

#include <cstring>
#include <string>

using DigestInit = void (*)(SQP_par_t*, const char*, int);

struct Digest {
	bool found = false;
	std::string text;
	uint64_t hash = 0;
};

/** Digest text and hash as computed with *-query_processor_parser=1. */
static Digest parser_digest(DigestInit init, const std::string& sql) {
	SQP_par_t qp {};
	init(&qp, sql.data(), sql.size());
	Digest result;
	if (qp.digest_text) {
		result.found = true;
		result.text = qp.digest_text;
		result.hash = qp.digest;
	}
	if (qp.digest_text != qp.buf) free(qp.digest_text); // NOSONAR: adapter C allocation
	free(qp.first_comment); // NOSONAR: tokenizer comment ownership
	free(qp.query_prefix); // NOSONAR: query_parser_free ownership
	return result;
}

struct ExactCase {
	const char* sql;
	const char* expected; ///< the v3.0 parser-mode digest
	const char* alias;    ///< in the digest with every build tier
};

static const ExactCase mysql_exact[] = {
	// The probe of reg_test_6611_6612_transaction_errors-t.
	{ "SELECT @@autocommit AS issue6611_m2_text", "SELECT @@autocommit AS issue6611_m2_text", " AS issue6611_m2_text" },
	{ "SELECT COUNT(*) AS cnt FROM t", "SELECT COUNT(*) AS cnt FROM t", " AS cnt" },
	{ "SELECT x.c AS c1 FROM t AS x WHERE x.id = 1", "SELECT x.c AS c1 FROM t AS x WHERE x.id = ?", " AS x " },
	{ "UPDATE t AS x SET x.a = 1 WHERE x.id = 2", "UPDATE t AS x SET x.a = ? WHERE x.id = ?", " AS x " },
	{ "DELETE x FROM t AS x WHERE x.id = 2", "DELETE x FROM t AS x WHERE x.id = ?", " AS x " },
	{ "SELECT * FROM (SELECT 1 AS a) AS d", "SELECT * FROM (SELECT ? AS a) AS d", " AS d" },
	// An alias written as a string literal is digested as a literal, as in legacy mode.
	{ "SELECT 1 AS 'x'", "SELECT ? AS ?", " AS ?" },
	{ "SELECT a AS \"x\" FROM t", "SELECT a AS ? FROM t", " AS ?" },
};

static const ExactCase pgsql_exact[] = {
	{ "SELECT a AS x FROM t AS y WHERE y.id = 1", "SELECT a AS x FROM t AS y WHERE y.id = ?", " AS y " },
	{ "UPDATE t AS x SET a = 1 RETURNING a AS r", "UPDATE t AS x SET a = ? RETURNING a AS r", " AS r" },
	// "x" is an identifier in PostgreSQL.
	{ "SELECT a AS \"X y\" FROM t", "SELECT a AS \"X y\" FROM t", "X y" },
};

/** Two statements that differ only in their aliases. */
struct PairCase {
	const char* a;
	const char* b;
	const char* alias; ///< an alias of 'a' expected in its digest
};

static const PairCase mysql_pairs[] = {
	{ "SELECT @@autocommit AS issue6611_m2_text", "SELECT @@autocommit AS issue6611_m3_text", "issue6611_m2_text" },
	{ "SELECT a AS x FROM t", "SELECT a AS y FROM t", "x" },
	// The same aliases bound to the other table.
	{ "SELECT x.a FROM t1 x JOIN t2 y ON x.id = y.id", "SELECT x.a FROM t1 y JOIN t2 x ON x.id = y.id", "x" },
	{ "SELECT a AS x FROM t WHERE id IN (LAST_INSERT_ID())", "SELECT a AS y FROM t WHERE id IN (LAST_INSERT_ID())", "x" },
};

static const PairCase pgsql_pairs[] = {
	{ "SELECT a AS x FROM t", "SELECT a AS y FROM t", "x" },
	{ "SELECT x.a FROM t1 AS x, t2 AS y WHERE x.id = y.id", "SELECT x.a FROM t1 AS y, t2 AS x WHERE x.id = y.id", "x" },
};

static void check_exact(const char* name, DigestInit init, const ExactCase& c) {
	const Digest d = parser_digest(init, c.sql);
#ifdef PROXYSQL31
	// Parser mode digests with the tokenizer here; its spacing may differ.
	ok(d.found && d.text.find(c.alias) != std::string::npos, "%s digest of [%s] keeps the aliases (got: '%s')",
		name, c.sql, d.text.c_str());
#else
	ok(d.found && d.text == c.expected, "%s digest of [%s] keeps the aliases (got: '%s', expected: '%s')",
		name, c.sql, d.text.c_str(), c.expected);
#endif
}

/** Two statements whose string-literal aliases differ: they share a digest, as in legacy mode. */
static void check_literal_alias_pair(DigestInit init) {
	const Digest a = parser_digest(init, "SELECT 1 AS 'x'");
	const Digest b = parser_digest(init, "SELECT 1 AS 'y'");
	ok(a.found && b.found && a.text == b.text && a.hash == b.hash,
		"MySQL string-literal aliases are digested as literals ('%s' / '%s')", a.text.c_str(), b.text.c_str());
}

static void check_pair(const char* name, DigestInit init, const PairCase& c) {
	const Digest a = parser_digest(init, c.a);
	const Digest b = parser_digest(init, c.b);
	const std::string word = std::string(" ") + c.alias;
	ok(a.found && b.found && a.text.find(word) != std::string::npos && a.text != b.text && a.hash != b.hash,
		"%s statements differing only in aliases get different digests ('%s' / '%s')",
		name, a.text.c_str(), b.text.c_str());
}

int main() {
	const size_t n = sizeof(mysql_exact) / sizeof(mysql_exact[0]) + sizeof(pgsql_exact) / sizeof(pgsql_exact[0]) +
		sizeof(mysql_pairs) / sizeof(mysql_pairs[0]) + sizeof(pgsql_pairs) / sizeof(pgsql_pairs[0]);
	plan(n + 1);
	test_init_minimal();
	mysql_thread___query_digests_max_query_length = pgsql_thread___query_digests_max_query_length = 65000;
	mysql_thread___query_digests_max_digest_length = pgsql_thread___query_digests_max_digest_length = 2048;
	mysql_thread___query_digests_grouping_limit = pgsql_thread___query_digests_grouping_limit = 3;
	mysql_thread___query_digests_groups_grouping_limit = pgsql_thread___query_digests_groups_grouping_limit = 1;

	for (const ExactCase& c : mysql_exact) check_exact("MySQL", parsersql_digest_init_mysql, c);
	for (const ExactCase& c : pgsql_exact) check_exact("PostgreSQL", parsersql_digest_init_pgsql, c);
	for (const PairCase& c : mysql_pairs) check_pair("MySQL", parsersql_digest_init_mysql, c);
	for (const PairCase& c : pgsql_pairs) check_pair("PostgreSQL", parsersql_digest_init_pgsql, c);
	check_literal_alias_pair(parsersql_digest_init_mysql);

	test_cleanup_minimal();
	return exit_status();
}
