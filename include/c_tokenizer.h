
#pragma once
#ifndef C_TOKENIZER_H
#define C_TOKENIZER_H

#include <stddef.h>
#include <stdint.h>

#define PROXYSQL_TOKENIZER_BUFFSIZE	128

#ifndef FIRST_COMMENT_MAX_LENGTH
#define FIRST_COMMENT_MAX_LENGTH  1024
#endif /* FIRST_COMMENT_MAX_LENGTH */

typedef struct
{
	char        buffer[PROXYSQL_TOKENIZER_BUFFSIZE];
	int         s_length;
	char*       s;
	const char* delimiters;
	char*       current;
	char*       next;
	int         is_ignore_empties;
}
tokenizer_t;

enum { TOKENIZER_EMPTIES_OK, TOKENIZER_NO_EMPTIES };

/**
 * @brief Struct for holding all the configuration options used for query digests generation.
 */
typedef struct _options {
	bool lowercase;
	bool replace_null;
	bool replace_number;
	bool keep_comment;
	int grouping_limit;
	int groups_grouping_limit;
	int max_query_length;
} options;


#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */
void tokenizer( tokenizer_t *, const char* s, const char* delimiters, int empties );
const char* free_tokenizer( tokenizer_t* tokenizer );
const char* tokenize( tokenizer_t* tokenizer );

void c_split_2(const char *in, const char *del, char **out1, char **out2);
char* mysql_query_strip_comments(char* s, int len, bool lowercase);
char* mysql_query_digest_and_first_comment(const char* const q, int q_len, char** const fst_cmnt, char* const buf, const options* opts);
char* pgsql_query_strip_comments(char* s, int len, bool lowercase);
char* pgsql_query_digest_and_first_comment(const char* const q, int q_len, char** const fst_cmnt, char* const buf, const options* opts);

// Total size, in bytes including the final null terminator, that
// pgsql_query_digest_and_first_comment() writes for a query of 'q_len' bytes with 'opts'. With
// query_digests_keep_comment the digest can be longer than the query, because each kept comment
// is copied verbatim plus a separator space; a caller-supplied 'buf' must be at least this big.
int pgsql_query_digest_buffer_size(int q_len, const options* opts);

// True when `text` begins with `keyword` as a complete SQL keyword. Nothing is skipped:
// give it a statement start from pgsql_stmt_skip_lead() or pgsql_digest_next_stmt().
// The character after the keyword only has to be a non-identifier one, so a quoted name
// abutting it still matches, while a longer word starting with the keyword does not.
bool pgsql_stmt_first_keyword_is(const char* text, const char* keyword);

// First token of the statement `text` starts, past leading whitespace, block comments
// (nested) and line comments, or NULL when there is none. A digest keeps block comments with
// query_digests_keep_comment, so `/*c*/ listen ch` is a LISTEN; raw query text can hold both
// kinds. When a block comment has no terminator NULL is returned and, if `lost` is not NULL,
// *lost points at it (see pgsql_digest_next_stmt()); otherwise *lost is set to NULL.
const char* pgsql_stmt_skip_lead(const char* text, const char** lost);

// Start of the statement after the one `stmt` points into, in a query digest holding a
// multi-statement Simple Query, as pgsql_stmt_skip_lead() finds it, or NULL when there is none.
// The digest has already turned string literals into '?', but quoted identifiers and (with
// query_digests_keep_comment) block comments survive, so a ';' inside them is not a boundary.
// A digest can also stop making sense: a kept comment longer than FIRST_COMMENT_MAX_LENGTH
// loses its terminator, and a digest cut at query_digests_max_query_length can end inside a
// quote. On a block comment or quote with no terminator NULL is returned and, if `lost` is not
// NULL, *lost points at its opening "/*" or quote: from there on, the comment or quoted text
// itself included, the scan cannot tell statements apart. Otherwise *lost is set to NULL.
const char* pgsql_digest_next_stmt(const char* stmt, const char** lost);

// True when `keyword` appears anywhere in `text` as a whole word, by the boundary rule of
// pgsql_stmt_first_keyword_is() on both sides. For the part of a digest left in *lost, which
// starts at the unterminated comment or quote, so a word inside that comment counts too.
bool pgsql_text_has_word(const char* text, const char* keyword);

// What pgsql_digest_scan() and pgsql_query_scan() report, as bits.
enum : uint32_t {
	PGSQL_SCAN_LISTEN      = 1u << 0, // a statement starts with LISTEN
	PGSQL_SCAN_DO          = 1u << 1, // a statement starts with DO
	PGSQL_SCAN_SET_CONFIG  = 1u << 2, // the word set_config anywhere (also "set_config")
	PGSQL_SCAN_PG_SETTINGS = 1u << 3, // the word pg_settings anywhere (also "pg_settings")
	// What leaves state on the backend connection, so the client has to keep it: a statement that starts with
	// CREATE .. TEMP .., CREATE [TEMP] SEQUENCE or PREPARE, and the functions that take a session-level advisory
	// lock (pg_[try_]advisory_lock[_shared]) anywhere.
	PGSQL_SCAN_TEMP_OBJECT   = 1u << 5,
	PGSQL_SCAN_SEQUENCE      = 1u << 6,
	PGSQL_SCAN_PREPARE       = 1u << 7,
	PGSQL_SCAN_ADVISORY_LOCK = 1u << 8,
	PGSQL_SCAN_SESSION_STATE = PGSQL_SCAN_TEMP_OBJECT | PGSQL_SCAN_SEQUENCE | PGSQL_SCAN_PREPARE | PGSQL_SCAN_ADVISORY_LOCK,
	PGSQL_SCAN_ALL         = PGSQL_SCAN_LISTEN | PGSQL_SCAN_DO | PGSQL_SCAN_SET_CONFIG | PGSQL_SCAN_PG_SETTINGS |
		PGSQL_SCAN_SESSION_STATE,
	// A statement after the first starts with SET or RESET, or with a transaction keyword (BEGIN,
	// START, COMMIT, END, ROLLBACK, ABORT, SAVEPOINT, RELEASE, PREPARE). Only a Simple Query asks
	// for it: a Parse holds one statement. Not in PGSQL_SCAN_ALL.
	PGSQL_SCAN_SET_RESET   = 1u << 4,
};

// Every target found in `digest`, in one walk over it: a statement keyword when any statement
// begins with it, by the rule of pgsql_stmt_first_keyword_is() (a Simple Query can carry several
// statements, and checking only the first lets `SELECT 1; LISTEN ch` through, issue #6438); a
// word target when it stands as a whole word outside kept comments, or as a quoted identifier.
// A U&"..." identifier cannot be compared, so it counts as set_config and pg_settings: it can over-match.
// From the point the scan is lost at -- the opening of an unterminated comment or quote -- any
// whole-word occurrence of any target counts, so a damaged digest errs toward a match. That
// includes the text of a kept comment cut at FIRST_COMMENT_MAX_LENGTH. A scan lost right after a
// ';' also counts as PGSQL_SCAN_SET_RESET: the statement there cannot be read.
uint32_t pgsql_digest_scan(const char* digest);

// The session state that the first statement of `text` (a digest or the raw query) removes, as PGSQL_SCAN_* bits:
// DISCARD TEMP|TEMPORARY, DISCARD SEQUENCES or SELECT [pg_catalog.]pg_advisory_unlock_all(), and nothing but that.
// `alone`: no other statement follows it.
uint32_t pgsql_released_state(const char* text, bool* alone);

// Every target standing as a whole word anywhere in `text`, statement keywords included, by the
// boundary rule of pgsql_text_has_word(). Raw text: words inside literals and comments count.
// A U&"..." identifier counts as set_config and pg_settings, as in pgsql_digest_scan().
// CREATE and PREPARE are common words in data, so each counts only where it can be the statement: CREATE before
// [OR REPLACE] [LOCAL|GLOBAL] TEMP|TEMPORARY|SEQUENCE or a comment, PREPARE at the start of the text or after a ';'.
// PGSQL_SCAN_SET_RESET counts when a ';' (any, also one inside a literal or comment) is followed,
// past whitespace and comments, by a keyword PGSQL_SCAN_SET_RESET looks for, or by a comment that
// holds a ';': every statement after the first follows a ';'. A ';' inside a literal can match too
// (`SELECT 'a; RESET ALL'`), so a caller confirms the statements before relying on the bit.
// Only the `targets` bits are reported; without PGSQL_SCAN_SET_RESET and PGSQL_SCAN_PREPARE the ';' are not looked at.
// Linear in the text. Reads at most `len` bytes and stops at a NUL, so a query buffer is read in place.
uint32_t pgsql_text_find_words(const char* text, size_t len = SIZE_MAX,
	uint32_t targets = PGSQL_SCAN_ALL | PGSQL_SCAN_SET_RESET);

// Digest of the whole of `query` (NUL-terminated), with the current query_digests_* options
// except that nothing is cut at query_digests_max_query_length and comments are dropped.
// For the rare checks that must see every statement where the session has no digest, or one
// that may be cut. The caller frees the result; NULL for a NULL or oversized query.
char* pgsql_query_full_digest(const char* query);

// The targets of a query, the way pgsql_digest_scan() reports them. `digest` is the session's
// digest of `query` and is used as is unless it is NULL (pgsql-query_digests off), empty, or
// the query is longer than query_digests_max_query_length -- then the digest can end before a
// trailing statement. In those cases a present-but-empty digest is not trusted either: the
// raw query is read instead, its first statement directly and then all of it digested in
// full; only when it holds a target as a word at all, so other queries pay one scan of
// their text. Only the bits in `targets` are looked for and reported.
uint32_t pgsql_query_scan(const char* digest, const char* query, uint32_t targets = PGSQL_SCAN_ALL);

// For TAP Test
char* mysql_query_digest_first_stage(const char* const q, int q_len, char** const fst_cmnt, char* const buf);
char* mysql_query_digest_second_stage(const char* const q, int q_len, char** const fst_cmnt, char* const buf);
char* mysql_query_digest_and_first_comment_2(const char* const q, int q_len, char** const fst_cmnt, char* const buf);
char* mysql_query_digest_and_first_comment_one_it(char* s, int len, char** first_comment, char* buf);
char* pgsql_query_digest_first_stage(const char* const q, int q_len, char** const fst_cmnt, char* const buf);
char* pgsql_query_digest_second_stage(const char* const q, int q_len, char** const fst_cmnt, char* const buf);
char* pgsql_query_digest_and_first_comment_2(const char* const q, int q_len, char** const fst_cmnt, char* const buf);
char* pgsql_query_digest_and_first_comment_one_it(char* s, int len, char** first_comment, char* buf);
#ifdef __cplusplus
}

#include <string_view>
#include <vector>

// Statement texts of a simple Query, split at the ';' that end statements as psql reads them: not
// inside a literal, quoted name, dollar-quoted string, comment, parentheses or the BEGIN ATOMIC body
// of CREATE [OR REPLACE] FUNCTION|PROCEDURE. A backslash escapes inside E'..' literals, and inside
// every literal when `backslash_escapes` (the client's standard_conforming_strings is off). Empty
// statements dropped. Each one starts past its leading whitespace and comments and ends before its
// trailing whitespace and comments. Reads at most `len` bytes and stops at a NUL. The bytes are read as they are:
// in a client-only encoding (SJIS, BIG5, ...) a character can hold a backslash or ';' byte, so the
// caller must not split such text. `atomic_body`, when given, is set when a BEGIN ATOMIC body was met:
// psql's rule for its end (CASE and END words) misreads a body that uses them as labels (`AS end`).
std::vector<std::string_view> pgsql_split_statements(const char* query, size_t len, bool backslash_escapes = false,
	bool* atomic_body = nullptr);
#endif /* __cplusplus */

#endif
