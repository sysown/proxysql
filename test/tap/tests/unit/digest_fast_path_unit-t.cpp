/**
 * @file digest_fast_path_unit-t.cpp
 * @brief The shortcuts of digest_fast_path.h must not change any digest, for MySQL or for PostgreSQL.
 *
 * Digest text and hash are visible to users: query rules match them and stats are grouped by them. This test
 * compiles both tokenizers a second time with DIGEST_FAST_PATH=0, which leaves only the regular code of each
 * stage, and compares digest and first comment with those of libproxysql.a, for:
 *   - every pair of characters, in the places where a literal, a comment or a word can start;
 *   - generated queries, under generated query_digests_* options, with result buffers small enough to make the
 *     stages run several times.
 * Both would agree on a bug that the regular code has too, so a list of digests is also written out here.
 */
#include <assert.h>
#include <ctype.h>
#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#define DIGEST_FAST_PATH 0
#include "digest_fast_path.h"
#include "query_classification_cache.h"

// The functions of c_tokenizer.h have C linkage: a namespace alone would give the reference copies the names of the
// library's functions, and the test would compare one copy with itself (see test_two_copies()).
#define tokenizer                                   reference_tokenizer
#define free_tokenizer                              reference_free_tokenizer
#define tokenize                                    reference_tokenize
#define c_split_2                                   reference_c_split_2
#define mysql_query_strip_comments                  reference_mysql_query_strip_comments
#define mysql_query_digest_and_first_comment        reference_mysql_query_digest_and_first_comment
#define pgsql_query_strip_comments                  reference_pgsql_query_strip_comments
#define pgsql_query_digest_and_first_comment        reference_pgsql_query_digest_and_first_comment
#define pgsql_query_digest_buffer_size              reference_pgsql_query_digest_buffer_size
#define pgsql_stmt_first_keyword_is                 reference_pgsql_stmt_first_keyword_is
#define pgsql_stmt_skip_lead                        reference_pgsql_stmt_skip_lead
#define pgsql_digest_next_stmt                      reference_pgsql_digest_next_stmt
#define pgsql_text_has_word                         reference_pgsql_text_has_word
#define pgsql_digest_scan                           reference_pgsql_digest_scan
#define pgsql_text_find_words                       reference_pgsql_text_find_words
#define pgsql_query_full_digest                     reference_pgsql_query_full_digest
#define pgsql_query_scan                            reference_pgsql_query_scan
#define mysql_query_digest_first_stage              reference_mysql_query_digest_first_stage
#define mysql_query_digest_second_stage             reference_mysql_query_digest_second_stage
#define mysql_query_digest_and_first_comment_2      reference_mysql_query_digest_and_first_comment_2
#define mysql_query_digest_and_first_comment_one_it reference_mysql_query_digest_and_first_comment_one_it
#define pgsql_query_digest_first_stage              reference_pgsql_query_digest_first_stage
#define pgsql_query_digest_second_stage             reference_pgsql_query_digest_second_stage
#define pgsql_query_digest_and_first_comment_2      reference_pgsql_query_digest_and_first_comment_2
#define pgsql_query_digest_and_first_comment_one_it reference_pgsql_query_digest_and_first_comment_one_it

// The options of the tokenizers are 'extern' variables; the functions called here take them as an argument instead.
#define REFERENCE_VARIABLES(p) \
	__thread int  p##_thread___query_digests_max_query_length; \
	__thread bool p##_thread___query_digests_lowercase; \
	__thread bool p##_thread___query_digests_replace_null; \
	__thread bool p##_thread___query_digests_no_digits; \
	__thread int  p##_thread___query_digests_grouping_limit; \
	__thread int  p##_thread___query_digests_groups_grouping_limit; \
	__thread bool p##_thread___query_digests_keep_comment;

namespace reference {
#include "../../../../lib/c_tokenizer.cpp"
// Names that both files define for themselves: the compiler reports a new one.
#define is_normal_char pgsql_file_is_normal_char
#define is_token_char pgsql_file_is_token_char
#define is_space_char pgsql_file_is_space_char
#define is_digit_char pgsql_file_is_digit_char
#define is_hex_char pgsql_file_is_hex_char
#define is_digit_string pgsql_file_is_digit_string
#define is_arithmetic_op pgsql_file_is_arithmetic_op
#define replace_with_q_mark pgsql_file_replace_with_q_mark
#define st_no_mark_found pgsql_file_st_no_mark_found
#define st_cmnt_type_1 pgsql_file_st_cmnt_type_1
#define st_cmnt_type_2 pgsql_file_st_cmnt_type_2
#define st_literal_string pgsql_file_st_literal_string
#define st_literal_number pgsql_file_st_literal_number
#define st_replace_null pgsql_file_st_replace_null
#define get_digest_max_len pgsql_file_get_digest_max_len
#define get_result_buffer pgsql_file_get_result_buffer
#define cur_cmd_cmnt pgsql_file_cur_cmd_cmnt
#define is_group_pattern pgsql_file_is_group_pattern
#include "../../../../lib/pgsql_tokenizer.cpp"
#undef is_normal_char
#undef is_token_char
#undef is_space_char
#undef is_digit_char
#undef is_hex_char
#undef is_digit_string
#undef is_arithmetic_op
#undef replace_with_q_mark
#undef st_no_mark_found
#undef st_cmnt_type_1
#undef st_cmnt_type_2
#undef st_literal_string
#undef st_literal_number
#undef st_replace_null
#undef get_digest_max_len
#undef get_result_buffer
#undef cur_cmd_cmnt
#undef is_group_pattern
REFERENCE_VARIABLES(mysql)
REFERENCE_VARIABLES(pgsql)
}

#undef tokenizer
#undef free_tokenizer
#undef tokenize
#undef c_split_2
#undef mysql_query_strip_comments
#undef mysql_query_digest_and_first_comment
#undef pgsql_query_strip_comments
#undef pgsql_query_digest_and_first_comment
#undef pgsql_query_digest_buffer_size
#undef pgsql_stmt_first_keyword_is
#undef pgsql_stmt_skip_lead
#undef pgsql_digest_next_stmt
#undef pgsql_text_has_word
#undef pgsql_digest_scan
#undef pgsql_text_find_words
#undef pgsql_query_full_digest
#undef pgsql_query_scan
#undef mysql_query_digest_first_stage
#undef mysql_query_digest_second_stage
#undef mysql_query_digest_and_first_comment_2
#undef mysql_query_digest_and_first_comment_one_it
#undef pgsql_query_digest_first_stage
#undef pgsql_query_digest_second_stage
#undef pgsql_query_digest_and_first_comment_2
#undef pgsql_query_digest_and_first_comment_one_it

using reference::options;

// c_tokenizer.h can be included once only, and is in the namespace.
extern "C" {
char* mysql_query_digest_and_first_comment(const char* const q, int q_len, char** const fst_cmnt, char* const buf, const options* opts);
char* pgsql_query_digest_and_first_comment(const char* const q, int q_len, char** const fst_cmnt, char* const buf, const options* opts);
int pgsql_query_digest_buffer_size(int q_len, const options* opts);
char* mysql_query_digest_and_first_comment_one_it(char* q, int q_len, char** fst_cmnt, char* buf);
}
extern __thread int mysql_thread___query_digests_max_query_length;

#include "tap.h"
#include "test_globals.h"
#include "test_init.h"

typedef char* (*digest_fn)(const char* const, int, char** const, char* const, const options*);

struct Dialect {
	const char* name;
	digest_fn fast;
	digest_fn reference;
	bool mysql;
};

static const Dialect dialects[] = {
	{ "MySQL", ::mysql_query_digest_and_first_comment, reference::reference_mysql_query_digest_and_first_comment, true },
	{ "PgSQL", ::pgsql_query_digest_and_first_comment, reference::reference_pgsql_query_digest_and_first_comment, false },
};

static const options default_options = { false, false, false, false, 3, 10, 65000 };

static std::string show(const options& o) {
	char buf[160];
	snprintf(buf, sizeof(buf), "lowercase=%d replace_null=%d no_digits=%d keep_comment=%d grouping=%d groups=%d max=%d",
		o.lowercase, o.replace_null, o.replace_number, o.keep_comment, o.grouping_limit, o.groups_grouping_limit,
		o.max_query_length);
	return buf;
}

/** @brief Compares both tokenizers on a query. The result buffer is a heap block of the size they ask for, for ASAN. */
static bool same_digest(const Dialect& d, const std::string& query, const options& opts, std::string& diff) {
	std::string text[2];
	std::string comment[2];
	bool has_comment[2];
	const digest_fn fns[2] = { d.fast, d.reference };
	const int len = (int)query.size();
	int size = pgsql_query_digest_buffer_size(len, &opts);
	if (d.mysql) {
		size = (len < opts.max_query_length ? len : opts.max_query_length) + 1;
		if (size < 128) size = 128; // a DEBUG build of the MySQL tokenizer clears 127 bytes of the caller's buffer
	}
	for (int i = 0; i < 2; i++) {
		char* fst_cmnt = NULL;
		char* buf = (char*)calloc(size, 1);
		fns[i](query.c_str(), len, &fst_cmnt, buf, &opts);
		text[i] = buf;
		has_comment[i] = fst_cmnt != NULL;
		if (fst_cmnt) comment[i] = fst_cmnt;
		free(fst_cmnt);
		free(buf);
	}
	if (text[0] == text[1] && has_comment[0] == has_comment[1] && comment[0] == comment[1]) return true;
	diff = "query [" + query + "] " + show(opts) + ": digest [" + text[0] + "] expected [" + text[1] + "], comment [" +
		comment[0] + "] expected [" + comment[1] + "]";
	return false;
}

/** @brief Digests written by hand. */
struct Expected {
	bool mysql;
	bool pgsql;
	const char* query;
	const char* digest;
};

static const Expected expected[] = {
	{ true, true, "SELECT 1", "SELECT ?" },
	{ true, true, "  SELECT\t\ta ,  b\nFROM t  ;", "SELECT a,b FROM t" },
	{ true, true, "INSERT INTO t1k (id, val) VALUES (1, 'x')", "INSERT INTO t1k (id,val) VALUES (?,?)" },
	{ false, true, "INSERT INTO t1k (id, val) VALUES (7, 'x') ON CONFLICT (id) DO UPDATE SET val = EXCLUDED.val;",
		"INSERT INTO t1k (id,val) VALUES (?,?) ON CONFLICT (id) DO UPDATE SET val = EXCLUDED.val" },
	{ true, true, "UPDATE t1k SET val = repeat('y', 1000) WHERE id = 12;", "UPDATE t1k SET val = repeat(?,?) WHERE id = ?" },
	{ true, true, "SELECT t2.a2 FROM t2 WHERE b2 = 0x1F AND c = 1.5e-3", "SELECT t2.a2 FROM t2 WHERE b2 = ? AND c = ?" },
	// grouping_limit = 3: a group of four values stays, a longer one is collapsed, wherever it is
	{ true, true, "SELECT f(1,2,3) FROM t WHERE a IN (1,2,3)", "SELECT f(?,?,?) FROM t WHERE a IN (?,?,?)" },
	{ true, true, "SELECT f(1,2,3) FROM t WHERE a IN (1,2,3,4)", "SELECT f(?,?,?) FROM t WHERE a IN (?,?,?,?)" },
	{ true, true, "SELECT f(1,2,3) FROM t WHERE a IN (1,2,3,4,5)", "SELECT f(?,?,?) FROM t WHERE a IN (?,?,?,...)" },
	{ true, true, "SELECT f(1,2,3,4,5,6), g(1) FROM t WHERE a IN (1, 2)", "SELECT f(?,?,?,...),g(?) FROM t WHERE a IN (?,?)" },
	{ true, true, "SELECT 1,2,3,4", "SELECT ?,?,?,?" },
	{ true, true, "INSERT INTO t VALUES (1,2,3,4,5),(1,2,3,4,5)", "INSERT INTO t VALUES (?,?,?,...),(?,?,?,...)" },
	// groups_grouping_limit = 10
	{ true, true, "INSERT INTO t VALUES (1,2,3,4,5),(1,2,3,4,5),(1,2,3,4,5),(1,2,3,4,5),(1,2,3,4,5),(1,2,3,4,5),(1,2,3,4,5),(1,2,3,4,5),"
		"(1,2,3,4,5),(1,2,3,4,5),(1,2,3,4,5),(1,2,3,4,5)",
		"INSERT INTO t VALUES (?,?,?,...),(?,?,?,...),(?,?,?,...),(?,?,?,...),(?,?,?,...),(?,?,?,...),(?,?,?,...),"
		"(?,?,?,...),(?,?,?,...),(?,?,?,...),..." },
	// strings: escapes, doubled delimiters, the other delimiter and comment marks inside
	{ true, true, "SELECT 'it''s', 'a\\'b', 'c\\\\', '/* x */ -- \"' FROM t", "SELECT ?,?,?,? FROM t" },
	{ true, true, "SELECT '' FROM t WHERE a = 'a long value with 1 number, (parens) and + signs'", "SELECT ? FROM t WHERE a = ?" },
	{ true, false, "SELECT \"it's\" FROM t # x 'y'", "SELECT ? FROM t" },
	{ false, true, "SELECT \"Col 1\" FROM \"T\"", "SELECT \"Col 1\" FROM \"T\"" },
	// comments
	{ true, true, "/* c1 */ SELECT /* 'x' */ a FROM t -- end", "SELECT a FROM t" },
	{ true, true, "SELECT a-b, -1 FROM t", "SELECT a-b,? FROM t" },
	// words that only start like a literal
	{ true, true, "SELECT null_a, nul, notes, ON_1, x1, bx FROM net", "SELECT null_a,nul,notes,ON_1,x1,bx FROM net" },
	{ false, true, "SELECT true_a, falsey, array_agg(b), u, e, xx FROM arrays", "SELECT true_a,falsey,array_agg(b),u,e,xx FROM arrays" },
	// PostgreSQL literals and casts
	{ false, true, "SELECT TRUE, false, ARRAY[1,2,3], E'\\n', B'01', x'1F', U&'d' FROM t", "SELECT ?,?,?,?,?,?,? FROM t" },
	{ false, true, "SELECT $$a 'b' c$$, $t$ $$ $t$, a::varchar(10), b::int, c FROM t", "SELECT ?,?,a,b,c FROM t" },
};

static void test_expected(const Dialect& d) {
	for (const Expected& e : expected) {
		if ((d.mysql ? e.mysql : e.pgsql) == false) continue;
		std::string diff;
		const bool same = same_digest(d, e.query, default_options, diff);
		char* fst_cmnt = NULL;
		char* digest = d.fast(e.query, (int)strlen(e.query), &fst_cmnt, NULL, &default_options);
		ok(strcmp(digest, e.digest) == 0 && same, "%s: digest of [%s] is [%s], got [%s] %s", d.name, e.query, e.digest,
			digest, diff.c_str());
		free(fst_cmnt);
		free(digest);
	}
}

/** @brief A literal, comment or cast that a pair of characters can start must stop the shortcut that copies. */
static void test_all_pairs(const Dialect& d) {
	static const char* const before[] = { "", "a", "a ", "(", "9", "$" };
	static const char* const after[] = { "", "'x' y", " 1", "ull", "rue,", "RRAY[1]" };
	options all_on = default_options;
	all_on.lowercase = all_on.replace_null = all_on.replace_number = true;
	std::string diff;
	for (const char* pre : before) {
		for (const char* post : after) {
			for (int c1 = 0; c1 < 256 && diff.empty(); c1++) {
				for (int c2 = 0; c2 < 256 && diff.empty(); c2++) {
					const std::string query = std::string(pre) + (char)c1 + (char)c2 + post;
					if (same_digest(d, query, default_options, diff)) same_digest(d, query, all_on, diff);
				}
			}
		}
	}
	ok(diff.empty(), "%s: every pair of characters gives the reference digest %s", d.name, diff.c_str());
}

struct Random {
	uint32_t state;
	uint32_t operator()(uint32_t n) {
		state = state * 1103515245u + 12345u;
		return (state >> 16) % n;
	}
};

static const char* const pieces[] = {
	"SELECT ", "select", "INSERT INTO t (a, b)", " VALUES ", "WHERE id = ", " IN (", "a.b", "tbl_9", "9a", "_x", "n", "t",
	"(1,2,3,4,5)", "(?,?,?,?,?)", "(1,'a',NULL)", "(?,?,...)", ",...", "),...", "...", "?", "?,", "?)", ",", ", ", "(", ")",
	" ", "  ", "\t", "\n", "\r", "1", "0x1F", "1.5", "1e+10", "1e-3", "-1", "+ 2", " - 3", "- ", "+", "*", "/", "%", "=",
	"'abc'", "'it''s'", "'a\\'b'", "'\\\\'", "\"id\"", "\"", "'", "\\", "`x`", "`", "/*", "*/", "/* c */", "/*! 40101 x */",
	"/*!", "--", "-- c\n", "--x\n", "#c\n", "#", "NULL", "null", "nULLx", "TRUE", "false", "true1", "ARRAY[1,2]", "ARRAY [",
	"array", "]", "[", "U&'x'", "UESCAPE '!'", "E'\\n'", "e'", "b'01'", "$1", "$$", "$$a b$$", "$t$ x $t$", "$t$", "::int",
	"::varchar(10)", "::\"T\"", "::", ":a", ";", "\xc3\xa9", "\xff", "@@v", "ON CONFLICT (id) DO UPDATE SET val = EXCLUDED.val",
};
static constexpr uint32_t n_pieces = sizeof(pieces) / sizeof(pieces[0]);

static std::string random_query(Random& rnd) {
	std::string q;
	uint32_t n = 1 + rnd(rnd(4) ? 14 : 80);
	const uint32_t kind = rnd(5);
	const uint32_t first = rnd(n_pieces);
	const uint32_t span = 1 + rnd(12);
	for (; n > 0; n--) {
		switch (kind) {
		case 0: // any bytes
			q += (char)rnd(256);
			break;
		case 1: // characters that mean something to the tokenizer
			q += " '\"\\/*-#$:?,.()+aNtF19eExX0\n"[rnd(29)];
			break;
		case 2: // the same few pieces again and again
			q += pieces[(first + rnd(span)) % n_pieces];
			break;
		case 3: // groups of values
			q += "(";
			for (uint32_t i = rnd(6); i > 0; i--) q += rnd(5) ? (rnd(2) ? "?," : "12, ") : "'z',";
			q += rnd(8) ? "1)" : "1";
			q += rnd(6) ? "," : " ";
			break;
		default:
			q += pieces[rnd(n_pieces)];
		}
	}
	return q;
}

static void test_generated(const Dialect& d) {
	Random rnd { 6938 };
	std::string diff;
	unsigned cut = 0, collapsed = 0;
	for (int i = 0; i < 400000 && diff.empty(); i++) {
		options opts;
		opts.lowercase = rnd(2);
		opts.replace_null = rnd(2);
		opts.replace_number = rnd(3) == 0;
		opts.keep_comment = rnd(3) == 0;
		opts.grouping_limit = rnd(12) ? 1 + rnd(4) : 30;
		opts.groups_grouping_limit = rnd(5);
		// 16 is the lowest value of *-query_digests_max_query_length
		opts.max_query_length = rnd(2) ? 65000 : 16 + rnd(rnd(2) ? 20 : 200);
		const std::string query = random_query(rnd);
		cut += (int)query.size() > opts.max_query_length;
		collapsed += query.find("?,?,?,?") != std::string::npos;
		same_digest(d, query, opts, diff);
	}
	ok(diff.empty(), "%s: generated queries give the reference digests %s", d.name, diff.c_str());
	ok(cut > 20000 && collapsed > 5000, "%s: the generated queries reach the later iterations (%u) and the groups (%u)",
		d.name, cut, collapsed);
}

/** Sweep literal contents and closing/escaped delimiters across the scalar prefix and AVX2 boundaries. */
static void test_vector_boundaries(const Dialect& d) {
	std::string diff;
	for (bool lowercase : { false, true }) {
		options opts = default_options;
		opts.lowercase = lowercase;
		opts.replace_number = lowercase;
		opts.replace_null = true;
		for (size_t offset : { 0, 1, 15, 16, 17, 30, 31, 32, 33, 47, 48, 49, 63, 64, 65, 79, 80, 81 }) {
			for (char delim : { '\'', '"' }) {
				if (!d.mysql && delim == '"') continue;
				for (int byte = 0; byte < 256 && diff.empty(); ++byte) {
					std::string query = "SELECT ";
					query += delim;
					query += std::string(offset, 'A');
					query += static_cast<char>(byte);
					query += std::string(64, 'B');
					query += delim;
					query += ", 12345";
					same_digest(d, query, opts, diff);
				}
			}
		}
	}
	ok(diff.empty(), "%s: literal bytes at SIMD boundaries give reference digests %s", d.name, diff.c_str());
}

// Exercise long decimal runs and long ASCII words, with exceptional bytes
// at the scalar/vector boundary and with truncated output buffers.
static void test_lowercase_vectors(const Dialect& d) {
	std::string diff;
	for (size_t length : {31, 32, 33, 47, 48, 49, 63, 64, 65, 95, 96, 97, 257}) {
		for (bool lowercase : {false, true}) {
			options opts = default_options;
			opts.lowercase = lowercase;
			std::string number(length, '7');
			std::string word(length, 'A');
			word[0] = 'Z';
			for (const char* suffix : {"", "e+2", ".42", "X", "+ 1"}) {
				same_digest(d, "SELECT " + number + suffix + ", " + word + "_TEST", opts, diff);
			}
			for (char c : {'Z', 'z', '_', '$', '8', '-', ':', ' ', '\'', char(0xc3), char(0xa9)}) {
				word[length / 2] = c;
				same_digest(d, "SELECT " + word + " FROM ABC", opts, diff);
			}
			opts.max_query_length = 49;
			same_digest(d, "SELECT " + std::string(length, 'M') + ", " + number, opts, diff);
		}
	}
	if (!d.mysql) {
		options opts = default_options;
		opts.lowercase = true;
		for (size_t length : {16, 24, 31, 32, 48, 64, 80}) {
			same_digest(d, "SELECT " + std::string(length, 'A') + "$tag$Mixed Case Literal$tag$ FROM ABC", opts, diff);
		}
	}
	ok(diff.empty(), "%s: long decimal and lowercase word SIMD paths match reference %s", d.name, diff.c_str());
}

/** @brief A long literal is skipped, not copied: neither its length nor what is in it reaches the digest. */
static void test_long_literals(const Dialect& d) {
	for (const char* unit : { "x", "\\'", "''", "\\\\", "a, (1) /* - ", "\xc3\xa9" }) {
		std::string query = "INSERT INTO t VALUES (1, '";
		while (query.size() < 300000) query += unit;
		query += "', 2)";
		options opts = default_options;
		std::string diff;
		const bool same = same_digest(d, query, opts, diff);
		char* fst_cmnt = NULL;
		char* digest = d.fast(query.c_str(), (int)query.size(), &fst_cmnt, NULL, &opts);
		ok(same && strcmp(digest, "INSERT INTO t VALUES (?,?,?)") == 0, "%s: 300 KB literal of [%s], digest [%.60s]", d.name,
			unit, digest);
		free(fst_cmnt);
		free(digest);
	}
}

/** @brief Where 'stage 3' and 'stage 4' start. A position that is too early only costs time: checked here only. */
static void test_stage_starts() {
	struct StartCase { const char* text; int from; int stage_3; int stage_4; };
	static const StartCase cases[] = {
		//          text                      from   stage 3 (limit 2)   stage 4 (limit 2)
		{ "a (?,?) b (?,?)",                   0,     15,                 15 }, // nothing to collapse: both past the end
		{ "a (?,?) b (?,?,?)",                 0,     17,                 17 }, // as many as the limit allows
		{ "a (?,?) b (?,?,?,?)",               0,     10,                 19 }, // the '(' of the long group
		{ "?,?,?,?",                           0,      0,                  7 }, // no parenthesis before it
		{ "f(a) + ?,?,?,?",                    0,      3,                 14 }, // the last one is a ')'
		{ "a (?,?,...),(?,?,...)",             0,      2,                  2 },
		{ "a.b ... c",                         0,      9,                  0 }, // not after a ','
		{ "(?,...),?,?",                       7,      7,                  7 }, // the "..." is before the start
		{ "",                                  0,      0,                  0 },
	};
	for (const StartCase& c : cases) {
		char mem[64];
		char* const buf = mem + 1; // the end of an empty text is the byte before it
		strcpy(buf, c.text);
		char* end = buf + strlen(buf) - 1;
		const long s3 = digest_stage_3_start(buf, buf + c.from, end, 2) - buf;
		const long s4 = digest_stage_4_start(buf, buf + c.from, end, 2) - buf;
		ok(s3 == c.stage_3 && s4 == c.stage_4, "[%s] from %d: stage 3 starts at %ld (expected %d), stage 4 at %ld (expected %d)",
			c.text, c.from, s3, c.stage_3, s4, c.stage_4);
	}
}

// A delimiter at the last byte must not make the legacy one-iteration
// helper consume another byte or write beyond the output limit.
static void test_legacy_output_bound() {
	const int saved = mysql_thread___query_digests_max_query_length;
	mysql_thread___query_digests_max_query_length = 2;
	char query[] = {'a', '\''}; // deliberately no trailing NUL
	char* comment = nullptr;
	char* result = mysql_query_digest_and_first_comment_one_it(query, 2, &comment, nullptr);
	ok(result && strcmp(result, "a'") == 0, "legacy MySQL tokenizer consumes exactly the supplied two-byte input");
	free(result);
	free(comment);
	mysql_thread___query_digests_max_query_length = saved;
}

// A partially consumed first comment must be terminated at the number of bytes copied.
static void test_first_comment_termination() {
	const char query[] = "SELECT 1 /* unfinished";
	for (const digest_fn fn : {dialects[0].fast, dialects[0].reference}) {
		char buffer[128] = {};
		char* comment = nullptr;
		fn(query, sizeof(query) - 1, &comment, buffer, &default_options);
		const std::unique_ptr<char, decltype(&free)> owned_comment(comment, &free);
		const char* tokenizer = fn == dialects[0].fast ? "production" : "reference";
		const bool matches = comment && strcmp(comment, " unfinished") == 0;
		if (!matches) {
			diag("Expected first comment ' unfinished', got '%s'", comment ? comment : "(null)");
		}
		ok(matches, "MySQL %s: partial first comment is terminated after the extracted text", tokenizer);
	}
}

/** @brief The linker accepts two functions of the same name: the test would then compare one copy with itself. */
static void test_two_copies() {
	for (const Dialect& d : dialects) ok(d.fast != d.reference, "%s: the reference is another copy of the tokenizer", d.name);
}

int main() {
	int n_expected = 0;
	for (const Expected& e : expected) n_expected += e.mysql + e.pgsql;
	plan(n_expected + 2 * (1 + 2 + 6 + 1 + 1) + 9 + 5);
	if (test_init_minimal() != 0) return EXIT_FAILURE;
	test_two_copies();
	test_stage_starts();
	test_legacy_output_bound();
	test_first_comment_termination();
	for (const Dialect& d : dialects) {
		test_expected(d);
		test_all_pairs(d);
		test_generated(d);
		test_vector_boundaries(d);
		test_lowercase_vectors(d);
		test_long_literals(d);
	}
	test_cleanup_minimal();
	return exit_status();
}
