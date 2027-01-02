/**
 * @file query_digest_parser_parity_unit-t.cpp
 * @brief *-query_processor_parser must not change a digest (#6454).
 *
 * The legacy tokenizer is the only digest source; ParserSQL only classifies the
 * command. Both values of *-query_processor_parser must therefore give the same
 * digest, digest text and first comment for every query. This test drives the
 * real entry point, Query_Processor::query_parser_init(), with the parser on and
 * off and compares the results, for MySQL and for PostgreSQL.
 *
 * It also checks two cases where the two paths used to differ:
 *   - PgSQL_Query_Info passes a query length that includes the protocol's NUL
 *     terminator. The legacy path digested the terminator as a character, so a
 *     trailing ';' or whitespace was not trimmed ('SELECT 1;' -> 'select ?;'),
 *     while the parser path stripped it ('select ?').
 *   - A query without SQL tokens (comments or whitespace only) got digest text ""
 *     in legacy mode, and no digest at all (NULL, 0) in parser mode, which also
 *     kept it out of the digest stats.
 */
#include "tap.h"
#include "test_globals.h"
#include "test_init.h"
#include "proxysql.h"
#include "cpp.h"
#include "MySQL_Query_Processor.h"
#include "PgSQL_Query_Processor.h"
#include "query_digest_cache.h"

#include <cstring>
#include <iterator>
#include <string>
#include <vector>

extern MySQL_Query_Processor* GloMyQPro;
extern PgSQL_Query_Processor* GloPgQPro;

struct DigestResult {
	bool has_text = false;
	std::string text;
	uint64_t digest = 0;
	bool has_comment = false;
	std::string comment;
};

static bool operator==(const DigestResult& a, const DigestResult& b) {
	return a.has_text == b.has_text && a.text == b.text && a.digest == b.digest &&
		a.has_comment == b.has_comment && a.comment == b.comment;
}

static const char* show(const DigestResult& r) {
	return r.has_text ? r.text.c_str() : "(null)";
}

/**
 * @brief Digest 'query' (of 'length' bytes) through query_parser_init() of 'qpro'.
 */
template <typename QP>
static DigestResult digest_with(QP* qpro, const char* query, int length) {
	SQP_par_t qp;
	memset(&qp, 0, sizeof(qp));
	qpro->query_parser_init(&qp, query, length, 0);
	DigestResult r;
	r.has_text = qp.digest_text != nullptr;
	if (qp.digest_text) r.text = qp.digest_text;
	r.digest = qp.digest;
	r.has_comment = qp.first_comment != nullptr;
	if (qp.first_comment) r.comment = qp.first_comment;
	qpro->query_parser_free(&qp);
	return r;
}

/** @brief Digest as MySQL_Session does: the length is the query text alone. */
static DigestResult mysql_digest(const char* query, int parser) {
	mysql_thread___query_processor_parser = parser;
	return digest_with(GloMyQPro, query, (int)strlen(query));
}

/** @brief Digest as PgSQL_Session does: the length includes the NUL terminator. */
static DigestResult pgsql_digest(const char* query, int parser) {
	pgsql_thread___query_processor_parser = parser;
	return digest_with(GloPgQPro, query, (int)strlen(query) + 1);
}

/** @brief Digest a PgSQL query given without its NUL terminator. */
static DigestResult pgsql_digest_no_nul(const char* query, int parser) {
	pgsql_thread___query_processor_parser = parser;
	return digest_with(GloPgQPro, query, (int)strlen(query));
}

static void set_options(bool lowercase, bool keep_comment) {
	mysql_thread___query_digests_lowercase = pgsql_thread___query_digests_lowercase = lowercase;
	mysql_thread___query_digests_keep_comment = pgsql_thread___query_digests_keep_comment = keep_comment;
}

// Queries digested with every combination of lowercase and keep_comment.
static const std::vector<const char*> common_queries = {
	"SELECT 1",
	"SELECT 1;",
	"SELECT 1 ;  ",
	"SELECT 1 /* x */",
	"/*a*/ SELECT 1",
	"/*a*/SELECT 1;",
	"select A from T where B = 'x' and C = 10",
	"SELECT * FROM t WHERE id IN (1,2,3,4,5,6,7)",
	"SELECT * FROM t WHERE id IN (1, 2, 3) AND b IN ('a','b','c','d','e')",
	"SELECT 1; SELECT 2",
	"SELECT 1; SELECT 2;",
	"BEGIN; UPDATE t SET a = 1 WHERE id = 2; COMMIT;",
	"INSERT INTO t VALUES (1,'a'),(2,'b'),(3,'c'),(4,'d')",
	"SELECT a -- trailing line comment\n",
	"/* c */",
	"/* c */ ;",
	"-- only a line comment\n",
	"   ",
	"",
};

static const std::vector<const char*> mysql_queries = {
	"SELECT `a` FROM `t` WHERE x = 0x1F",
	"SELECT /*+ MAX_EXECUTION_TIME(10) */ a FROM t",
	"SELECT a FROM t # hash comment\n",
};

static const std::vector<const char*> pgsql_queries = {
	"SELECT $$x$$::text, 'a'::varchar(10)",
	"SELECT \"Col\" FROM \"T\" WHERE b = E'\\n' AND c = ARRAY[1,2,3]",
	"/* outer /* nested */ */ SELECT 1;",
};

static void test_parity(const char* dialect, DigestResult (*digest)(const char*, int),
	const std::vector<const char*>& queries) {
	for (bool lowercase : {false, true}) {
		for (bool keep_comment : {false, true}) {
			set_options(lowercase, keep_comment);
			for (const char* q : queries) {
				const DigestResult legacy = digest(q, 0);
				const DigestResult parser = digest(q, 1);
				ok(legacy == parser,
					"%s lowercase=%d keep_comment=%d: parser on/off give the same digest for '%s'"
					" (legacy '%s' 0x%016llX, parser '%s' 0x%016llX)",
					dialect, lowercase, keep_comment, q, show(legacy), (unsigned long long)legacy.digest,
					show(parser), (unsigned long long)parser.digest);
			}
		}
	}
}

/**
 * @brief The digest of a PgSQL query does not depend on its NUL terminator, so a
 *   trailing ';' and trailing whitespace are trimmed as for MySQL.
 */
static void test_pgsql_terminator(int parser) {
	set_options(true, false);
	const DigestResult plain = pgsql_digest("SELECT 1", parser);
	const DigestResult semi = pgsql_digest("SELECT 1;", parser);
	ok(plain.text == "select ?" && semi.text == "select ?" && plain.digest == semi.digest,
		"PgSQL parser=%d: 'SELECT 1' and 'SELECT 1;' share digest 'select ?' (got '%s' / '%s')",
		parser, show(plain), show(semi));
	const DigestResult cmnt = pgsql_digest("SELECT 1 /* x */", parser);
	ok(cmnt.text == "select ?",
		"PgSQL parser=%d: a trailing comment leaves no trailing space (got '%s')", parser, show(cmnt));
	for (const char* q : {"SELECT 1;", "SELECT 1 /* x */", "SELECT a FROM t WHERE b IN (1,2) ;  "}) {
		const DigestResult with_nul = pgsql_digest(q, parser);
		const DigestResult without_nul = pgsql_digest_no_nul(q, parser);
		ok(with_nul == without_nul,
			"PgSQL parser=%d: the NUL terminator does not change the digest of '%s' ('%s' vs '%s')",
			parser, q, show(with_nul), show(without_nul));
	}
	const DigestResult mysql_semi = mysql_digest("SELECT 1;", parser);
	ok(semi.text == mysql_semi.text && semi.digest == mysql_semi.digest,
		"PgSQL parser=%d: 'SELECT 1;' digests as in MySQL (got '%s', MySQL '%s')",
		parser, show(semi), show(mysql_semi));

	set_options(true, true);
	const DigestResult kept = pgsql_digest("/*a*/", parser);
	ok(kept.text == "/*a*/", "PgSQL parser=%d keep_comment: a lone kept comment has no trailing space (got '%s')",
		parser, show(kept));
	set_options(true, false);
}

/**
 * @brief A query without SQL tokens has the empty digest text and the hash of ""
 *   in both modes, so it is counted in the digest stats in both modes.
 */
static void test_no_sql_tokens(const char* dialect, DigestResult (*digest)(const char*, int)) {
	set_options(true, false);
	const uint64_t empty_hash = SpookyHash::Hash64("", 0, 0);
	for (int parser : {0, 1}) {
		for (const char* q : {"/* comment only */", " \t\n", ""}) {
			const DigestResult r = digest(q, parser);
			ok(r.has_text && r.text.empty() && r.digest == empty_hash,
				"%s parser=%d: '%s' has digest text \"\" and the hash of \"\" (got '%s' 0x%016llX)",
				dialect, parser, q, show(r), (unsigned long long)r.digest);
		}
	}
}

static void test_exact_cache() {
	Query_Digest_Cache<QUERY_DIGEST_BUF, 1> cache;
	Query_Digest_Cache_Context context { false, false, false, false, 3, 10, 65000, 2048, 0 };
	int computations = 0;
	auto read = [&](const char* query, bool comment = false) {
		SQP_par_t qp {};
		cache.get(&qp, query, strlen(query), [&] { return context; }, [&] {
			++computations;
			strcpy(qp.buf, "SELECT ?");
			qp.digest_text = qp.buf;
			qp.digest = computations;
			if (comment) qp.first_comment = const_cast<char*>("comment");
		});
		return qp.digest;
	};
	ok(read("SELECT 1") == 1 && read("SELECT 1") == 2 && read("SELECT 1") == 2,
		"exact cache admits repeated text and then bypasses computation");
	ok(read("SELECT 2") == 3 && read("SELECT 2") == 4 && read("SELECT 1") == 5,
		"colliding raw text never reuses a digest result");
	for (int i = 0; i < 2; ++i) read("SELECT 1");
	int previous = computations;
	context.max_digest_length = 16;
	ok(read("SELECT 1") == static_cast<uint64_t>(previous + 1), "changing digest length invalidates the cache");
	previous = computations;
	context.lowercase = true;
	ok(read("SELECT 1") == static_cast<uint64_t>(previous + 1), "changing tokenizer options invalidates the cache");
	previous = computations;
	for (int i = 0; i < 3; ++i) read("/* comment */ SELECT 1", true);
	ok(computations == previous + 3, "comments remain on the tokenizer path");
	previous = computations;
	for (int i = 0; i < 3; ++i) read("/* comment allocation failed */ SELECT 1");
	ok(computations == previous + 3, "potential comments bypass caching even without extracted text");
	previous = computations;
	read("SELECT 10/2");
	read("SELECT 10/2");
	read("SELECT 10/2");
	ok(computations == previous + 2, "division expressions are eligible for exact caching");
	// These keys have identical length, first eight and last eight bytes.
	// The candidate fingerprint is intentionally the same, but the result
	// must be recomputed when their middle bytes differ.
	const char* collision_a = "SELECT 'xxxxxxxx' AS alias";
	const char* collision_b = "SELECT 'yyyyyyyy' AS alias";
	previous = computations;
	read(collision_a);
	read(collision_a);
	const auto a = read(collision_a);
	ok(a == static_cast<uint64_t>(previous + 2), "fingerprint candidate becomes an exact hit");
	const auto b = read(collision_b);
	ok(b != a && read(collision_b) == b && read(collision_a) != b,
		"same fingerprint with different middle bytes never returns a stale digest");
}

static void test_cached_parser_results(const char* dialect, DigestResult (*digest)(const char*, int)) {
	for (int parser : {0, 1}) {
		set_options(false, false);
		const char* query = "SELECT ABC FROM T WHERE x IN (1,2,3,4,5,6)";
		const auto initial = digest(query, parser);
		digest(query, parser);
		const auto hit = digest(query, parser);
		ok(initial == hit, "%s parser=%d exact cache preserves digest text and hash", dialect, parser);
		set_options(true, false);
		const auto changed = digest(query, parser);
		digest(query, parser);
		ok(changed == digest(query, parser) && changed.text != initial.text,
			"%s parser=%d lowercasing invalidates the exact cache", dialect, parser);
		const char* annotated = "/* hostgroup=1 */ SELECT 1";
		const auto comment = digest(annotated, parser);
		digest(annotated, parser);
		ok(comment.has_comment && comment == digest(annotated, parser),
			"%s parser=%d first comment remains intact", dialect, parser);
	}
}

// Values obtained from the production tokenizers and SpookyHash in
// 7bd47c262 (the v3.1 parent of PR #6963). Keep these fixed across tokenizer
// and cache changes: digest hashes are part of the stable query-rule API.
struct StableDigest {
	bool pgsql;
	bool alternate_options;
	const char* query;
	const char* text;
	uint64_t full_hash;
	uint64_t truncated_hash;
};
static const StableDigest stable_digests[] = {
	{false, false, "SELECT 1",
		"SELECT ?", 0x1c46ae529dd5a40eULL, 0x1c46ae529dd5a40eULL},
	{false, true, "SELECT 1",
		"select ?", 0x1e092daeffbbf262ULL, 0x1e092daeffbbf262ULL},
	{true, false, "SELECT 1",
		"SELECT ?", 0x1c46ae529dd5a40eULL, 0x1c46ae529dd5a40eULL},
	{true, true, "SELECT 1",
		"select ?", 0x1e092daeffbbf262ULL, 0x1e092daeffbbf262ULL},
	{false, false, "SELECT Customer_ID FROM Account_12 WHERE id=12345678 AND status IN (1,2,3,4,5,6)",
		"SELECT Customer_ID FROM Account_12 WHERE id=? AND status IN (?,?,?,...)", 0x93bb5eb6c922dca7ULL, 0x2c4d99ba178efe62ULL},
	{false, true, "SELECT Customer_ID FROM Account_12 WHERE id=12345678 AND status IN (1,2,3,4,5,6)",
		"select customer_id from account_? where id=? and status in (?,?,?,...)", 0x77ba6159ca593bdULL, 0x6e1c5b0d0769d4c5ULL},
	{true, false, "SELECT Customer_ID FROM Account_12 WHERE id=12345678 AND status IN (1,2,3,4,5,6)",
		"SELECT Customer_ID FROM Account_12 WHERE id=? AND status IN (?,?,?,...)", 0x93bb5eb6c922dca7ULL, 0x2c4d99ba178efe62ULL},
	{true, true, "SELECT Customer_ID FROM Account_12 WHERE id=12345678 AND status IN (1,2,3,4,5,6)",
		"select customer_id from account_? where id=? and status in (?,?,?,...)", 0x77ba6159ca593bdULL, 0x6e1c5b0d0769d4c5ULL},
	{false, false, "/* route */ SELECT NULL, 12.5, 1e-3, 0xFF, 'a''b' FROM `T`",
		"SELECT NULL,?,?,?,? FROM `T`", 0x2485bcf4b6f37f09ULL, 0x1861eda8eec5d8c5ULL},
	{false, true, "/* route */ SELECT NULL, 12.5, 1e-3, 0xFF, 'a''b' FROM `T`",
		"/* route */ select ?,?,?,?,? from `t`", 0x241fe158c06de5e6ULL, 0xc577b60abe7e3566ULL},
	{true, false, "/* route */ SELECT NULL, TRUE, 12.5, 1e-3, $$a'b$$, ARRAY[1,2,3] FROM \"T\"",
		"SELECT NULL,?,?,?,?,? FROM \"T\"", 0xaa59496271a61f6ULL, 0x1861eda8eec5d8c5ULL},
	{true, true, "/* route */ SELECT NULL, TRUE, 12.5, 1e-3, $$a'b$$, ARRAY[1,2,3] FROM \"T\"",
		"/* route */ select ?,?,?,?,?,? from \"t\"", 0xe1eb4a428828fd05ULL, 0xc577b60abe7e3566ULL},
	{false, false, "INSERT INTO t VALUES (1,'a'),(2,'b'),(3,'c'),(4,'d'),(5,'e')",
		"INSERT INTO t VALUES (?,?),(?,?),(?,?),(?,?),(?,?)", 0x255b52a510a38fdaULL, 0x657f8b48e0f9e8f1ULL},
	{false, true, "INSERT INTO t VALUES (1,'a'),(2,'b'),(3,'c'),(4,'d'),(5,'e')",
		"insert into t values (?,?),(?,?),(?,?),(?,?),(?,?)", 0xc842e0e964fa7afaULL, 0x46e5b9875c2158ddULL},
	{true, false, "INSERT INTO t VALUES (1,'a'),(2,'b'),(3,'c'),(4,'d'),(5,'e')",
		"INSERT INTO t VALUES (?,?),(?,?),(?,?),(?,?),(?,?)", 0x255b52a510a38fdaULL, 0x657f8b48e0f9e8f1ULL},
	{true, true, "INSERT INTO t VALUES (1,'a'),(2,'b'),(3,'c'),(4,'d'),(5,'e')",
		"insert into t values (?,?),(?,?),(?,?),(?,?),(?,?)", 0xc842e0e964fa7afaULL, 0x46e5b9875c2158ddULL},
	{false, false, "SAVEPOINT my_savepoint",
		"SAVEPOINT ?", 0xffe2d7e9f6fc88e2ULL, 0xffe2d7e9f6fc88e2ULL},
	{false, true, "SAVEPOINT my_savepoint",
		"savepoint ?", 0x9c7fd8296905307fULL, 0x9c7fd8296905307fULL},
	{true, false, "SAVEPOINT my_savepoint",
		"SAVEPOINT my_savepoint", 0xf73fa9c622c46c1ULL, 0x5f7bc3ad1aa39a8dULL},
	{true, true, "SAVEPOINT my_savepoint",
		"savepoint my_savepoint", 0xfddf21738b8615dfULL, 0x74a75ca16f49c753ULL},
	{false, false, "SELECT 1; SELECT 2;",
		"SELECT ?; SELECT ?", 0x9a0e5576ec994270ULL, 0xe4376d913a89756eULL},
	{false, true, "SELECT 1; SELECT 2;",
		"select ?; select ?", 0x67ef44a313bfbe6ULL, 0xf30f94ce79d53f1cULL},
	{true, false, "SELECT 1; SELECT 2;",
		"SELECT ?; SELECT ?", 0x9a0e5576ec994270ULL, 0xe4376d913a89756eULL},
	{true, true, "SELECT 1; SELECT 2;",
		"select ?; select ?", 0x67ef44a313bfbe6ULL, 0xf30f94ce79d53f1cULL},
};

static void test_stable_digest_hashes() {
	for (const auto& test : stable_digests) {
		set_options(test.alternate_options, test.alternate_options);
		mysql_thread___query_digests_replace_null = pgsql_thread___query_digests_replace_null = test.alternate_options;
		mysql_thread___query_digests_no_digits = pgsql_thread___query_digests_no_digits = test.alternate_options;
		mysql_thread___query_digests_groups_grouping_limit = pgsql_thread___query_digests_groups_grouping_limit = test.alternate_options ? 1 : 10;
		for (int hash_length : {2048, 16}) {
			mysql_thread___query_digests_max_digest_length = pgsql_thread___query_digests_max_digest_length = hash_length;
			const uint64_t expected_hash = hash_length == 2048 ? test.full_hash : test.truncated_hash;
			for (int parser : {0, 1}) {
				const auto digest = test.pgsql ? pgsql_digest : mysql_digest;
				const auto first = digest(test.query, parser);
				digest(test.query, parser);
				const auto repeated = digest(test.query, parser);
				ok(first.has_text && first.text == test.text && first.digest == expected_hash && first == repeated,
					"%s parser=%d options=%d hash_length=%d: stable digest for '%s' (got '%s' 0x%016llX)",
					test.pgsql ? "PgSQL" : "MySQL", parser, test.alternate_options, hash_length,
					test.query, show(first), static_cast<unsigned long long>(first.digest));
			}
		}
	}
}

#ifdef PROXYSQL31
template <typename QP, typename UserInfo>
static void test_digest_stats_storage(QP* processor, bool& normalize_text, const char* dialect) {
    UserInfo ui;
    ui.username = strdup("digest_test_user");
    ui.schemaname = strdup("digest_test_schema");
    std::string text = "SELECT " + std::string(20000, 'a');
    for (bool normalize : {false, true}) {
        normalize_text = normalize;
        processor->update_query_digest(1, 1, text.data(), 0, &ui, 1, 1, "", 0, 0);
        umap_query_digest digests;
        umap_query_digest_text texts;
        processor->get_query_digests_reset(&digests, &texts);
        auto it = digests.find(1);
        auto* stats = it == digests.end() ? nullptr : static_cast<QP_query_digest_stats*>(it->second);
        const char* stored = stats ? stats->get_digest_text(&texts) : nullptr;
        ok(stored && std::strlen(stored) == 2048 && std::strncmp(stored, text.data(), 2048) == 0,
            "%s normalized statistics=%d: stored text respects the digest length limit", dialect, normalize);
        for (auto& entry : digests) delete static_cast<QP_query_digest_stats*>(entry.second);
        for (auto& entry : texts) free(entry.second);
    }
    normalize_text = false;
}

static void test_full_digest_and_historical_hash() {
    set_options(false, false);
    mysql_thread___query_digests_replace_null = pgsql_thread___query_digests_replace_null = false;
    mysql_thread___query_digests_no_digits = pgsql_thread___query_digests_no_digits = false;
    mysql_thread___query_digests_max_digest_length = pgsql_thread___query_digests_max_digest_length = 2048;
    mysql_thread___query_digests_max_query_length = pgsql_thread___query_digests_max_query_length = 64;
    const std::string sql = "SELECT " + std::string(100000, 'a') + " FROM t WHERE id=123";
    const std::string expected = "SELECT " + std::string(100000, 'a') + " FROM t WHERE id=?";
    // Captured from the pre-full-digest tokenizer with its 64-byte limit.
    constexpr uint64_t expected_hash = 0x2bd16eb6e11ded1bULL;
    for (bool pgsql : {false, true}) {
        for (int parser : {0, 1}) {
            auto r = pgsql ? pgsql_digest(sql.c_str(), parser) : mysql_digest(sql.c_str(), parser);
            ok(r.has_text && r.text == expected && r.digest == expected_hash,
                "%s parser=%d: complete long digest and historical hash", pgsql ? "PgSQL" : "MySQL", parser);
        }
    }
    mysql_thread___query_digests_max_query_length = pgsql_thread___query_digests_max_query_length = 65000;
}

static void test_complete_preserved_comments() {
    set_options(false, true);
    std::string sql = "DELETE FROM t WHERE ";
    for (int i = 0; i < 300; ++i) sql += "/*x*/1 OR ";
    sql += "1";
    // Independently recorded full normalized digest; the historical hash
    // below also comes from the original bounded implementation.
    const std::string expected =
        "DELETE FROM t WHERE "
        "/*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR "
        "/*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR "
        "/*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR "
        "/*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR "
        "/*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR "
        "/*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR "
        "/*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR "
        "/*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR "
        "/*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR "
        "/*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR "
        "/*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR "
        "/*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR "
        "/*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR "
        "/*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR "
        "/*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR "
        "/*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR "
        "/*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR "
        "/*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR "
        "/*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR "
        "/*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR "
        "/*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR "
        "/*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR "
        "/*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR "
        "/*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR "
        "/*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR "
        "/*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR "
        "/*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR "
        "/*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR "
        "/*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR "
        "/*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR "
        "/*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR "
        "/*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR "
        "/*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR "
        "/*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR "
        "/*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR "
        "/*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR "
        "/*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR "
        "/*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR "
        "/*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR "
        "/*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR "
        "/*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR "
        "/*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR "
        "/*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR "
        "/*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR "
        "/*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR "
        "/*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR "
        "/*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR "
        "/*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR "
        "/*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR "
        "/*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR /*x*/ ? OR "
        "?";
    for (bool pgsql : {false, true}) {
        for (int parser : {0, 1}) {
            auto r = pgsql ? pgsql_digest(sql.c_str(), parser) : mysql_digest(sql.c_str(), parser);
            ok(r.has_text && r.text == expected && r.has_comment && r.comment == "x" &&
                r.digest == 0xdec8c648e33067f8ULL,
                "%s parser=%d: full repeated preserved comments and historical hash", pgsql ? "PgSQL" : "MySQL", parser);
        }
    }
    set_options(false, false);
}

#endif

int main() {
#ifndef PROXYSQL31
	plan(1);
	skip(1, "v3.0 experimental ParserSQL digests do not promise legacy parity (#6507)");
	return exit_status();
#else

	const size_t parity_tests = 4 * (2 * common_queries.size() + mysql_queries.size() + pgsql_queries.size());
	plan(parity_tests + 2 * 7 + 2 * 6 + 9 + 2 * 6 + 4 * std::size(stable_digests) + 12);

	if (test_init_minimal() != 0 || test_init_query_processor() != 0) {
		BAIL_OUT("test initialization failed");
	}
	mysql_thread___query_digests = pgsql_thread___query_digests = true;
	mysql_thread___query_digests_max_query_length = pgsql_thread___query_digests_max_query_length = 65000;
	mysql_thread___query_digests_max_digest_length = pgsql_thread___query_digests_max_digest_length = 2048;
	mysql_thread___query_digests_grouping_limit = pgsql_thread___query_digests_grouping_limit = 3;
	mysql_thread___query_digests_groups_grouping_limit = pgsql_thread___query_digests_groups_grouping_limit = 1;
	mysql_thread___query_digests_replace_null = pgsql_thread___query_digests_replace_null = true;
	mysql_thread___query_digests_no_digits = pgsql_thread___query_digests_no_digits = false;

	std::vector<const char*> mysql_all = common_queries;
	mysql_all.insert(mysql_all.end(), mysql_queries.begin(), mysql_queries.end());
	std::vector<const char*> pgsql_all = common_queries;
	pgsql_all.insert(pgsql_all.end(), pgsql_queries.begin(), pgsql_queries.end());

	test_parity("MySQL", mysql_digest, mysql_all);
	test_parity("PgSQL", pgsql_digest, pgsql_all);
	test_pgsql_terminator(0);
	test_pgsql_terminator(1);
	test_no_sql_tokens("MySQL", mysql_digest);
	test_no_sql_tokens("PgSQL", pgsql_digest);
	test_exact_cache();
	test_cached_parser_results("MySQL", mysql_digest);
	test_cached_parser_results("PgSQL", pgsql_digest);
	test_stable_digest_hashes();
	test_full_digest_and_historical_hash();
	test_complete_preserved_comments();
	test_digest_stats_storage<MySQL_Query_Processor, MySQL_Connection_userinfo>(GloMyQPro, mysql_thread___query_digests_normalize_digest_text, "MySQL");
	test_digest_stats_storage<PgSQL_Query_Processor, PgSQL_Connection_userinfo>(GloPgQPro, pgsql_thread___query_digests_normalize_digest_text, "PgSQL");

	mysql_thread___query_processor_parser = pgsql_thread___query_processor_parser = 0;
	test_cleanup_query_processor();
	test_cleanup_minimal();
	return exit_status();
#endif
}
