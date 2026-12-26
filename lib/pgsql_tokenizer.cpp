#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <assert.h>
#include <limits.h>
#include <stddef.h>
#include "c_tokenizer.h"
#include "digest_fast_path.h"

extern __thread int  pgsql_thread___query_digests_max_query_length;
extern __thread bool pgsql_thread___query_digests_lowercase;
extern __thread bool pgsql_thread___query_digests_replace_null;
extern __thread bool pgsql_thread___query_digests_no_digits;
extern __thread int  pgsql_thread___query_digests_grouping_limit;
extern __thread int  pgsql_thread___query_digests_groups_grouping_limit;
extern __thread bool pgsql_thread___query_digests_keep_comment;

#define SIZECHAR	sizeof(char)

// check char if it could be table name
static inline char is_normal_char(char c)
{
	if(c >= 'a' && c <= 'z')
		return 1;
	if(c >= 'A' && c <= 'Z')
		return 1;
	if(c >= '0' && c <= '9')
		return 1;
	if (c == '$' || c == '_')
		return 1;
	return 0;
}

// token char - not table name string
static inline char is_token_char(char c)
{
	return !is_normal_char(c);
}

// space - it's much easy to remove duplicated space chars
static inline char is_space_char(char c)
{
	if(c == ' ' || c == '\t' || c == '\n' || c == '\r')
		return 1;
	return 0;
}

// check digit
static inline char is_digit_char(char c)
{
	if(c >= '0' && c <= '9')
		return 1;
	return 0;
}

// check if it can be HEX char
static inline char is_hex_char(char c)
{
	if((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))
		return 1;
	return 0;
}

// between pointer, check string is number - need to be changed more functions
// TODO: f-1 shouldn't be access if 'f' is the first position supplied, could lead to
// buffer overflow. NOTE: This is now addressed by 'is_digit_string_2'.
static char is_digit_string(char *f, char *t)
{
	if(f == t)
	{
		if(is_digit_char(*f))
			return 1;
		else
			return 0;
	}

	int is_hex = 0;
	int i = 0;

	// 0x, 0X, n.m, nE+m, nE-m, Em
	while(f != t)
	{
		char is_float =
			*f == '.' || tolower(*f) == 'e' ||
			(tolower(*(f-1)) == 'e' && (*f == '+' || *f == '-'));

		if(i == 1 && *(f-1) == '0' && (*f == 'x' || *f == 'X'))
		{
			is_hex = 1;
		}

		// none hex
		else if(!is_hex && !is_digit_char(*f) && is_float == 0)
		{
			return 0;
		}

		// hex
		else if(is_hex && !is_hex_char(*f))
		{
			return 0;
		}
		f++;
		i++;
	}

	return 1;
}

static inline char is_arithmetic_op(char op) {
	if (op == '+') {
		return 1;
	} else if (op == '-') {
		return 1;
	} else if (op == '*') {
		return 1;
	} else if (op == '/') {
		return 1;
	} else if (op == '%') {
		return 1;
	} else {
		return 0;
	}
}

static inline void replace_with_q_mark(
	char grouping_digest, int grouping_lim, int* grouping_count, char** p_r, char* grouping_limit_exceeded
) {
	if (*grouping_count < grouping_lim) {
		**p_r = '?';
		(*p_r)++;

		if (grouping_digest) {
			*grouping_count += 1;
		}
	} else {
		if (!(*grouping_limit_exceeded)) {
			**p_r = '.';
			(*p_r)++;
			**p_r = '.';
			(*p_r)++;
			**p_r = '.';
			(*p_r)++;

			*grouping_limit_exceeded=1;
		} else {
			// since delimiters are always copied, if 'grouping_lim' is exceeded, we remove any extra ','
			// that have been copied after the previously placed '...'.
			//
			// NOTE: Avoid copying delimiters in case of query grouping can lead to commas not being copied
			// before values not being replaced, like 'NULL' values.
			if (*(*p_r - 1) == ',') {
				(*p_r)--;
			}
		}
	}
}

/**
 * @brief Helper functiont that initializes the supplied 'options' struct with the configuration variables
 *   values.
 *
 * @param opts The options struct to be initialized.
 */
static inline void get_pgsql_options(options* opts) {
	opts->lowercase = pgsql_thread___query_digests_lowercase;
	opts->replace_null = pgsql_thread___query_digests_replace_null;
	opts->replace_number = pgsql_thread___query_digests_no_digits;
	opts->grouping_limit = pgsql_thread___query_digests_grouping_limit;
	opts->groups_grouping_limit = pgsql_thread___query_digests_groups_grouping_limit;
	opts->keep_comment = pgsql_thread___query_digests_keep_comment;
	opts->max_query_length = pgsql_thread___query_digests_max_query_length;
}

/**
 * @brief Enum holding all the states responsible for value parsing using during 'stage 1' parsing.
 */
enum pgsql_p_st {
	st_no_mark_found = 0,
	st_cmnt_type_1 = 1,
	st_cmnt_type_2 = 2,
	st_literal_string = 3,
	st_literal_number = 4,
	st_replace_null = 5,
	st_dollar_quote_string = 6,
	st_pg_typecast = 7,
	st_literal_prefix_type = 8,
	st_replace_boolean = 9,
	st_array_literal = 10,
	st_quoted_identifier = 11
};

/**
 * @brief Parsing information from received query and the result buffer shared between the different
 *   processing stages.
 */
typedef struct pgsql_shared_st {
	/* @brief Global computed compression offset from the previous iteration. Used when uncompressed query
		exceeds the maximum buffer side specified by `pgsql_thread___query_digests_max_query_length` */
	int gl_c_offset;
	/* @brief Maximum length of the resulting digest. */
	int d_max_len;
	/**
	 * @brief Capacity of the result buffer, in bytes excluding the final null terminator.
	 * @details Usually equal to 'd_max_len'. It is larger when 'keep_comment' is enabled:
	 *   the kept comments are copied verbatim and a separator space is appended after each
	 *   one, so the digest can be longer than the query (see 'get_result_buffer_len').
	 */
	int res_max_len;
	/* @brief Pointer to current reading position of the supplied query. */
	const char* q;
	/* @brief Length of the supplied query. */
	int q_len;
	/* @brief Current position of the iteration over the supplied queried. */
	int q_cur_pos;
	/* @brief Pointer to the initial position of the result buffer. */
	char* res_init_pos;
	/* @brief Pointer to the initial position of the result buffer *for current processing iteration* */
	char* res_it_init_pos;
	/* @brief Current position of the iteration over the return buffer. */
	char* res_cur_pos;
	/* @brief Position in the return buffer prior to the start of any parsing st that isn't 'no_mark_found'. */
	char* res_pre_pos;
	/* @brief The current state being processed by 'stage_1'. */
	enum pgsql_p_st st;
	/* @brief Last copied char to the result buffer. */
	char prev_char;
	/* @brief Preserve currently imposed 'prev_char' in **on current** char processing instead of replacing it. */
	bool keep_prev_char;
	/* @brief Decides whether or not the next char should be copy during 'stage_1'. */
	bool copy_next_char;
} pgsql_shared_st;

/**
 * @brief State used for parsing 'type_1' comments, i.e: /\* *\/.
 */
typedef struct pgsql_cmnt_type_1_st {
	/* @brief Counter holding the length of the 'cmd' comment currently being processed. */
	int cur_cmd_cmnt_len;
	/**
	 * @brief Flag showing first comment parsing state. '0' when no comment or end has been found, and '1'
	 *   when the first comment has already been found.
	 * @details This flag is NEVER reset, since only the first found comment is retrieved for being further
	 *   processed.
	 */
	int fst_cmnt_end;
	/* @brief Counter keeping track of the number of chars copied into 'first_comment' buffer. */
	int fst_cmnt_len;

	/* @brief Nesting level for nested comments. */
	int nest_level;

	/**
	 * @brief Number of separator spaces actually written after a kept comment.
	 * @details The digest length limit is 'd_max_len' plus this count, so a separator is not
	 *   mistaken for ordinary content, while a query with no kept comment is still capped at
	 *   'd_max_len' (see 'digest_len_limit').
	 */
	int kept_sep_count;
} pgsql_cmnt_type_1_st;

/**
 * @brief State used for parsing 'literal strings' values, i.e: 'foo', etc..
 */
typedef struct pgsql_literal_string_st {
	/**
	 * @brief Boolean flag showing if the first delimiter from a literal string has been found.
	 *   '0' when hasn't yet been found, and '1' while in the processing a literal string.
	 */
	int delim_num;
	/* @brief Found char delimiter found for the literal string being processed. */
	char delim_char;
	const char* q_start_pos;
	bool is_unicode;  /* set only for U&'...' */
} pgsql_literal_string_st;

/**
 * @brief State used for parsing 'quoted identifier' values, i.e: "foo", etc..
 */
typedef struct pgsql_quoted_identifier_st {
	int delim_num;           // 0 = not started, 1 = in progress
	char delim_char;         // Always '"' for PostgreSQL
	const char* q_start_pos; // Start position in query
} pgsql_quoted_identifier_st;

/**
 * @brief State used for parsing 'literal digit' values, e.g: 84, 0x100, 1E-10, etc...
 */
typedef struct pgsql_literal_digit_st {
	bool first_digit;
	char* start_pos;
} pgsql_literal_digit_st;

/**
 * State used for parsing 'literal strings' values, i.e: 'foo', "bar", etc..
 * 
 */
typedef struct pgsql_dollar_quote_string_st {
	const char* tag_start;  // pointer to start of $tag$
	size_t tag_len;       // length of tag (can be 0 for $$)
} pgsql_dollar_quote_string_st;

/**
 * @brief Created for an alternative implementation of NULL parsing.
 *   Currently unused. TODO: Remove.
 */
typedef struct pgsql_literal_null_st {
	int null_pos;
} pgsql_literal_null_st;

/**
 * @brief State used for parsing PostgreSQL type casts, i.e: ::typename.
 */
typedef struct pgsql_typecast_st {
	bool started;
} pgsql_typecast_st;

/**
 * @brief State used for parsing PostgreSQL array literals, i.e: ARRAY[...]
 */
typedef struct pgsql_array_literal_st {
	int bracket_depth;      // Track nesting depth of brackets
} pgsql_array_literal_st;

/**
 * @brief State used for 'stage_1' parsing.
 */
typedef struct pgsql_stage_1_st {
	struct pgsql_cmnt_type_1_st pgsql_cmnt_type_1_st;
	struct pgsql_literal_string_st literal_str_st;
	struct pgsql_literal_digit_st literal_dig_st;
	struct pgsql_dollar_quote_string_st dollar_quote_str_st;
	struct pgsql_typecast_st pg_tc_st;
	struct pgsql_array_literal_st array_st;
	struct pgsql_quoted_identifier_st quoted_iden_st;
	/* @brief Holds the previous iteration parsing ending position. */
	char* pre_it_pos;
	/**
	 * @brief Previous iteration parsing ending position for 'stage_1'.
	 * @details This position should be kept as the 'stage_1' final position may differ from final positions
	 *   for later stages. This event takes place when 'stage_1' hasn't finished parsing a value which
	 *   requires copying (i.e. a 'number literal') and digest buffer runned out of space. Under this
	 *   circunstance, later stages don't process the 'number literal' interval, but copy it's values in case
	 *   that a later 'stage_1' iteration can resume the literal parsing.
	 */
	char* new_end_pos;
} pgsql_stage_1_st;

/**
 * @brief Holds the state used for 'stage_2' parsing.
 */
typedef struct pgsql_stage_2_st {
	/* @brief Previous iteration last parsing position in the result buffer, after the stage
		compression has taken place. */
	char* pre_it_pos;
	/* @brief Last iteration computed compression offset resulted after stage processing. */
	int c_offset;
} pgsql_stage_2_st;

typedef struct pgsql_stage_3_st {
	/* @brief Previous iteration last parsing position in the result buffer, after the stage
		compression has taken place. */
	char* pre_it_pos;
	/* @brief Last iteration computed compression offset resulted after stage processing. */
	int c_offset;
} pgsql_stage_3_st;

typedef struct pgsql_stage_4_st {
	/* @brief Previous iteration last parsing position in the result buffer, after the stage
		compression has taken place. */
	char* pre_it_pos;
	/* @brief Last iteration computed compression offset resulted after stage processing. */
	int c_offset;
} pgsql_stage_4_st;

static __attribute__((always_inline)) inline
void init_shared_st(struct pgsql_shared_st* pgsql_shared_st, const char* const q, int q_len, int d_max_len, char* res) {
	pgsql_shared_st->q = q;
	pgsql_shared_st->q_len = q_len;
	pgsql_shared_st->d_max_len = d_max_len;
	pgsql_shared_st->res_max_len = d_max_len;
	// all position start with the beginning of the result buffer
	pgsql_shared_st->res_init_pos = res;
	pgsql_shared_st->res_it_init_pos = res;
	pgsql_shared_st->res_cur_pos = res;
	pgsql_shared_st->res_pre_pos = res;
	// initial state for the first stage state machine
	pgsql_shared_st->st = st_no_mark_found;
}

static __attribute__((always_inline)) inline
void init_stage_1_st(struct pgsql_stage_1_st* fst_stage_st) {
	fst_stage_st->literal_dig_st.first_digit = 1;
}

static inline int get_digest_max_len(int len, int max_query_length) {
	int digest_max_len = 0;

	if (len > max_query_length) {
		digest_max_len = max_query_length;
	} else {
		digest_max_len = len;
	}

	return digest_max_len;
}

/**
 * @brief Capacity of the result buffer, in bytes excluding the final null terminator, needed
 *   to digest a query of 'len' characters with the supplied options.
 *
 * @details 'd_max_len' bounds the part of the query that is read, but the digest can be longer
 *   than that part: with 'keep_comment' every kept comment is copied verbatim and a separator
 *   space is appended after it, so each comment adds one byte to the result. A terminated
 *   block comment is at least four bytes ("/\* *\/"), so reserving 'len / 4' extra bytes plus
 *   one covers every possible comment. Without 'keep_comment' comments are removed whole and
 *   need no extra room.
 */
static inline int get_result_buffer_len(int len, const options* opts) {
	int res_len = len;
	if (opts->keep_comment) {
		res_len += (len / 4) + 1;
	}
	return res_len;
}

/**
 * @brief Result buffer size, in bytes including the final null terminator, that
 *   'pgsql_query_digest_and_first_comment()' will write for a query of 'q_len' bytes with the
 *   supplied options.
 *
 * @details Callers that pass their own buffer must provide at least this many bytes; a smaller
 *   buffer would be written past its end with 'keep_comment' on. Together with the query length
 *   and options this is enough: the size depends only on 'q_len', 'opts->max_query_length' and
 *   'opts->keep_comment'.
 */
int pgsql_query_digest_buffer_size(int q_len, const options* opts) {
	const int d_max_len = get_digest_max_len(q_len, opts->max_query_length);
	return get_result_buffer_len(d_max_len, opts) + SIZECHAR;
}

/**
 * @brief Logical length limit of the digest, in bytes excluding the final null terminator.
 *
 * @details 'd_max_len' caps the digest exactly as before 'keep_comment' existed: a query
 *   without kept comments is still processed up to 'd_max_len' result bytes. Each kept-comment
 *   separator space that is actually written extends the limit by one byte, so the separator
 *   is not counted as ordinary content but the portion of the query that is read grows only by
 *   the separators themselves. The limit never exceeds the buffer capacity 'res_max_len'.
 */
static __attribute__((always_inline)) inline
int digest_len_limit(const pgsql_shared_st* pgsql_shared_st, const pgsql_cmnt_type_1_st* c_t_1_st) {
	int limit = pgsql_shared_st->d_max_len + c_t_1_st->kept_sep_count;
	if (limit > pgsql_shared_st->res_max_len) {
		limit = pgsql_shared_st->res_max_len;
	}
	return limit;
}

static inline char* get_result_buffer(int len, char* buf) {
	char* r = NULL;

	if (buf == NULL) {
		r = (char *) calloc(len + SIZECHAR, sizeof(char));
	} else {
		r = buf;
	}

	return r;
}

// Characters for the shortcuts of digest_fast_path.h, from the conditions of get_next_st(): comments, '$', strings,
// quoted identifiers and casts can start anywhere; NULL, ARRAY, TRUE, FALSE and the prefixes U&, E, B, X at the
// beginning of a word. A new condition in get_next_st() needs its first character here.
static constexpr digest_char_table pgsql_char_table = make_digest_char_table("/-$'\":", "natfuebx");

/**
 * @brief Return the next st to be processed. State filtering based on end of query being reached is also
 *   performed here.
*
 * @param pgsql_shared_st The shared processing state used to decide which is the next 'processing state'.
 *
 * @return The next processing state.
 */
static __attribute__((always_inline)) inline
enum pgsql_p_st get_next_st(const options* opts, struct pgsql_shared_st* pgsql_shared_st) {
	char prev_char = pgsql_shared_st->prev_char;
	enum pgsql_p_st st = st_no_mark_found;

	// cmnt type 1 - start with '/*'
	if(
		// v1_crashing_payload_05
		pgsql_shared_st->q_cur_pos < (pgsql_shared_st->q_len - 2) &&
		*pgsql_shared_st->q == '/' && *(pgsql_shared_st->q+1) == '*'
	) {
		st = st_cmnt_type_1;
	}
	// cmnt type 2 - --... 
	else if (*pgsql_shared_st->q == '-' && pgsql_shared_st->q_cur_pos < (pgsql_shared_st->q_len - 1) && 
		*(pgsql_shared_st->q + 1) == '-')
	{
		// PG: -- starts comment regardless of following space
		if (prev_char != '-') { st = st_cmnt_type_2; }
		else if (pgsql_shared_st->q_cur_pos == 0) { st = st_cmnt_type_2; }
	}
	// dollar-quoted string start (Postgres: $tag$ or $$)
	else if (*pgsql_shared_st->q == '$') {
		// Check for a PostgreSQL dollar-quoted string.
		// Format: $tag$ ... $tag$
		//
		// The tag may be empty or consist only of letters, digits, or underscores.
		// Example valid tags: $$, $foo$, $TAG_123$
		//
		// Here we scan characters after the first '$' to verify that:
		//   1. All tag characters are [A-Za-z0-9_], and
		//   2. The tag is terminated by another '$'
		//
		// If so, we treat it as the start of a dollar-quoted string literal.
		const char* p = pgsql_shared_st->q + 1;
		while (p < pgsql_shared_st->q + (pgsql_shared_st->q_len - pgsql_shared_st->q_cur_pos) &&
			((*p >= 'A' && *p <= 'Z') || (*p >= 'a' && *p <= 'z') || (*p >= '0' && *p <= '9') || *p == '_')) {
			p++;
		}
		if (p < pgsql_shared_st->q + (pgsql_shared_st->q_len - pgsql_shared_st->q_cur_pos) && *p == '$') {
			st = st_dollar_quote_string; // add new enum state for dollar-quoted string
		}
	}
	// string - single-quote is string in both
	else if (is_token_char(pgsql_shared_st->prev_char) && *pgsql_shared_st->q == '\'') {
		st = st_literal_string;
	}
	// double-quoted identifier
	else if (is_token_char(pgsql_shared_st->prev_char) && *pgsql_shared_st->q == '"') {
		st = st_quoted_identifier;
	}
	// may be digit - start with digit
	else if (is_token_char(prev_char) && is_digit_char(*pgsql_shared_st->q)) {
		st = st_literal_number;
	}
	// NULL processing
	else if (
		is_token_char(pgsql_shared_st->prev_char) &&
		(*pgsql_shared_st->q == 'n' || *pgsql_shared_st->q == 'N') && opts->replace_null
	) {
		st = st_replace_null;
	} // PostgreSQL type cast ::typename
	else if (prev_char != '"' && 
		pgsql_shared_st->q_cur_pos < pgsql_shared_st->q_len - 1 &&
		*pgsql_shared_st->q == ':' && *(pgsql_shared_st->q + 1) == ':') {

		// Peek the first char after '::'
		const char* p = pgsql_shared_st->q + 2;

		// Valid starts for a PostgreSQL type name:
		//   - letter or underscore
		//   - double-quote
		if (is_normal_char(*p) || *p == '"') {
			st = st_pg_typecast;
		}
	} 
	// ARRAY literal detection
	else if (
		is_token_char(pgsql_shared_st->prev_char) &&
		(tolower(*pgsql_shared_st->q) == 'a')
		) {
		// Check for "ARRAY" keyword
		size_t remaining = pgsql_shared_st->q_len - pgsql_shared_st->q_cur_pos;

		// We need at least "ARRAY[" which is 6 characters
		if (remaining >= 6) {
			const char* p = pgsql_shared_st->q;

			// Check for "ARRAY" (case-insensitive)
			if (tolower(p[0]) == 'a' && tolower(p[1]) == 'r' &&
				tolower(p[2]) == 'r' && tolower(p[3]) == 'a' &&
				tolower(p[4]) == 'y') {

				// Now check if next character after "ARRAY" is '[' or space followed by '['
				size_t pos = 5; // After "ARRAY"

				// Skip any whitespace
				while (pos < remaining && is_space_char(p[pos])) {
					pos++;
				}

				// Check if we have '[' at this position
				if (pos < remaining && p[pos] == '[') {
					st = st_array_literal;
				}
			}
		}
	}
	// Boolean literal detection
	else if (
		is_token_char(pgsql_shared_st->prev_char) &&
		(tolower(*pgsql_shared_st->q) == 't' || tolower(*pgsql_shared_st->q) == 'f')
		) {
			st = st_replace_boolean;
	} else if (is_token_char(pgsql_shared_st->prev_char)) {
		const char* q = pgsql_shared_st->q;
		size_t remaining = pgsql_shared_st->q_len - pgsql_shared_st->q_cur_pos;

		// U&' prefix
		if (remaining >= 3 && (q[0] == 'U' || q[0] == 'u') &&
			q[1] == '&' && q[2] == '\'') {
			st = st_literal_prefix_type;
		} else if (remaining >= 2 && q[1] == '\'') { // Single-char prefixes
			char lower_prefix = (char)tolower(q[0]);
			if (lower_prefix == 'e' || 
				lower_prefix == 'b' ||
				lower_prefix == 'x') {
				st = st_literal_prefix_type;
			}
		}
	}

	return st;
}

static __attribute__((always_inline)) inline
void inc_proc_pos(pgsql_shared_st* pgsql_shared_st) {
	if (pgsql_shared_st->keep_prev_char == false) {
		pgsql_shared_st->prev_char = *pgsql_shared_st->q;
	} else {
		pgsql_shared_st->keep_prev_char = false;
	}

	pgsql_shared_st->q++;
	pgsql_shared_st->q_cur_pos++;
}

/**
 * @brief Copy the next character and increment the current processing position.
 *
 * @param opts Options that determine how the next character is going to be copied.
 * @param pgsql_shared_st The shared state to modify.
 */
static __attribute__((always_inline)) inline
void copy_next_char(pgsql_shared_st* pgsql_shared_st, const options* opts) {
	// copy the next character; translating any space char into ' '
	if (opts->lowercase==0) {
		*pgsql_shared_st->res_cur_pos++ = !is_space_char(*pgsql_shared_st->q) ? *pgsql_shared_st->q : ' ';
	} else {
		*pgsql_shared_st->res_cur_pos++ = !is_space_char(*pgsql_shared_st->q) ? tolower(*pgsql_shared_st->q) : ' ';
	}

	inc_proc_pos(pgsql_shared_st);
}

static thread_local char cur_cmd_cmnt[FIRST_COMMENT_MAX_LENGTH];

/**
 * @brief Safer version of 'is_digit_string' performing boundary checks.
 *
 * @param pgsql_shared_st The shared state used for the boundary checks.
 * @param f Initial position of the string being checked.
 * @param t Final position of the string being checked.
 *
 * @return '1' if the supplied string is recognized as a 'digit_string', '0' otherwise.
 */
static char is_digit_string_2(pgsql_shared_st* pgsql_shared_st, char *f, char *t)
{
	if(f == t)
	{
		if(is_digit_char(*f))
			return 1;
		else
			return 0;
	}

	int is_hex = 0;
	int i = 0;

	// 0x, 0X, n.m, nE+m, nE-m, Em
	while(f != t)
	{
		char is_float = 0;

		if (f > pgsql_shared_st->res_init_pos) {
			is_float = *f == '.' || tolower(*f) == 'e' || (tolower(*(f-1)) == 'e' && (*f == '+' || *f == '-'));
		} else {
			is_float = *f == '.' || tolower(*f) == 'e';
		}

		if(f > pgsql_shared_st->res_init_pos && i == 1 && *(f-1) == '0' && (*f == 'x' || *f == 'X'))
		{
			is_hex = 1;
		}
		// none hex
		else if(!is_hex && !is_digit_char(*f) && is_float == 0)
		{
			return 0;
		}
		// hex
		else if(is_hex && !is_hex_char(*f))
		{
			return 0;
		}

		f++;
		i++;
	}

	return 1;
}

/**
 * @brief Allocates the first-comment buffer when the first byte of it is about to be stored.
 * @details On allocation failure the first comment is not collected: 'fst_cmnt_end' is set,
 *   so no later byte tries again, and the digest itself is unaffected.
 * @return True when '*fst_cmnt' points to a buffer of FIRST_COMMENT_MAX_LENGTH bytes.
 */
static __attribute__((always_inline)) inline
bool fst_cmnt_buf_ready(pgsql_cmnt_type_1_st* c_t_1_st, char** fst_cmnt) {
	if (*fst_cmnt == NULL) {
		*fst_cmnt = (char*)malloc(FIRST_COMMENT_MAX_LENGTH);
		if (*fst_cmnt == NULL) {
			c_t_1_st->fst_cmnt_end = 1;
			return false;
		}
		// set a final NULL terminator for safety
		*(*fst_cmnt + FIRST_COMMENT_MAX_LENGTH - 1) = 0;
	}
	return true;
}

/**
 * @brief Records one character of a "/\* *\/" comment: into 'cur_cmd_cmnt' when comments are kept,
 *   and into the first comment while that one is still being collected. Both are bounded.
 */
static __attribute__((always_inline)) inline
void copy_cmnt_type_1_char(const options* opts, pgsql_cmnt_type_1_st* c_t_1_st, char** fst_cmnt, char c) {
	if (opts->keep_comment) {
		// copy the char into 'cur_cmd_cmnt'
		if (c_t_1_st->cur_cmd_cmnt_len < FIRST_COMMENT_MAX_LENGTH-1) {
			cur_cmd_cmnt[c_t_1_st->cur_cmd_cmnt_len] = c;
			c_t_1_st->cur_cmd_cmnt_len++;
		}
	}

	// first comment hasn't finished, we are yet copying it
	if (c_t_1_st->fst_cmnt_end == 0 &&
		c_t_1_st->fst_cmnt_len < FIRST_COMMENT_MAX_LENGTH - 1 &&
		fst_cmnt_buf_ready(c_t_1_st, fst_cmnt)) {
		char* next_fst_cmnt_char = *fst_cmnt + c_t_1_st->fst_cmnt_len;
		*next_fst_cmnt_char = !is_space_char(c) ? c : ' ';
		c_t_1_st->fst_cmnt_len++;
	}
}

/**
 * @brief Finishes a "/\* *\/" comment that is still open when the query ends.
 * @details An unterminated comment must not leak any of its characters into the digest as
 *   ordinary text -- the last byte of the query was being copied as such. The bytes collected
 *   so far under 'keep_comment' are copied as the (unterminated) kept comment, and the rest of
 *   the query is consumed.
 *
 * @param opts Options, only 'keep_comment' is used.
 * @param pgsql_shared_st Shared state used to continue the query processing.
 * @param c_t_1_st The comment parsing state.
 * @param fst_cmnt Pointer to the first-comment buffer, left unmodified when not tracked.
 */
static __attribute__((always_inline)) inline
void finish_unterminated_cmnt(const options* opts, pgsql_shared_st* pgsql_shared_st,
	pgsql_cmnt_type_1_st* c_t_1_st, char** fst_cmnt) {
	// Finalize first comment if we were tracking it
	if (c_t_1_st->fst_cmnt_end == 0 && *fst_cmnt != NULL) {
		char* c_end = *fst_cmnt + c_t_1_st->fst_cmnt_len;
		*c_end = 0;
		c_t_1_st->fst_cmnt_end = 1;
	}

	// Keep the comment bytes collected so far when comments are preserved. No separator space
	// is added: the comment ends the query, and 'final_stage' trims a trailing space anyway.
	if (opts->keep_comment) {
		char* res_final_pos = pgsql_shared_st->res_init_pos + digest_len_limit(pgsql_shared_st, c_t_1_st);
		cur_cmd_cmnt[c_t_1_st->cur_cmd_cmnt_len] = 0;
		int res_free_space = res_final_pos - pgsql_shared_st->res_cur_pos;
		int copy_length = res_free_space > c_t_1_st->cur_cmd_cmnt_len ?
			c_t_1_st->cur_cmd_cmnt_len : res_free_space;
		memcpy(pgsql_shared_st->res_cur_pos, cur_cmd_cmnt, copy_length);
		pgsql_shared_st->res_cur_pos += copy_length;
		pgsql_shared_st->prev_char = ' ';
		c_t_1_st->cur_cmd_cmnt_len = 0;
	}

	// Consume the remaining query bytes so the parser does not treat the last one as text.
	pgsql_shared_st->q += (pgsql_shared_st->q_len - pgsql_shared_st->q_cur_pos);
	pgsql_shared_st->q_cur_pos = pgsql_shared_st->q_len;

	// reset nesting so parser isn't left in the middle of a comment
	c_t_1_st->nest_level = 0;
}

/**
 * @brief Process a detected comment of type "/\* *\/". Determines when to exit the 'st_cmnt_type_1' state.
 * @details Function assumes that 'pgsql_shared_st->q' is pointing to the initial mark '/' of the comment start, and
 *   that it's safe to look forward for '*'. State 'st_cmnt_type_1' doesn't copy any data to the result
 *   buffer, unless the comment is a 'cmd' comment, in which case the comment is copied from the query to the
 *   resulting buffer **after** the comment final delimiter '*\/' has been found.
 *
 * @param pgsql_shared_st Shared state used to continue the query processing.
 * @param c_t_1_st The 'comment_type_1' parsing state, holds the found information about the comment being parsed.
 *
 * @return The next processing state, it could be either:
 *   - 'st_cmnt_type_1' if the comment hasn't yet completed to be parsed.
 *   - 'st_no_mark_found' if the comment has completed to be parsed.
 */
static __attribute__((always_inline)) inline
enum pgsql_p_st process_cmnt_type_1(const options* opts, pgsql_shared_st* pgsql_shared_st, pgsql_cmnt_type_1_st* c_t_1_st, char** fst_cmnt) {
	enum pgsql_p_st next_st = st_cmnt_type_1;

	// initial mark "/*" detection, and a nested one right after it ("/*/*")
	// comments are not copied by while processed, boundary checks should rely on 'q_cur_pos' and 'q_len'.
	while (pgsql_shared_st->q_cur_pos <= (pgsql_shared_st->q_len-2) && *pgsql_shared_st->q == '/' && *(pgsql_shared_st->q+1) == '*') {

		if (c_t_1_st->nest_level == 0) 
			c_t_1_st->cur_cmd_cmnt_len = 0;

		// Increment nesting level /*
		c_t_1_st->nest_level++;

		// copy the initial mark "/*" if comment preserving is enabled. A nested "/*" can
		// arrive after the kept comment already filled 'cur_cmd_cmnt', so each byte is
		// bounded like every other byte of the comment: at most FIRST_COMMENT_MAX_LENGTH-1
		// bytes, leaving room for the terminator written when the comment ends.
		if (opts->keep_comment) {
			for (int i = 0; i < 2 && c_t_1_st->cur_cmd_cmnt_len < FIRST_COMMENT_MAX_LENGTH - 1; i++) {
				cur_cmd_cmnt[c_t_1_st->cur_cmd_cmnt_len] = *(pgsql_shared_st->q + i);
				c_t_1_st->cur_cmd_cmnt_len++;
			}
		}

		if (c_t_1_st->fst_cmnt_end == 0 && c_t_1_st->nest_level > 1 &&
			c_t_1_st->fst_cmnt_len < FIRST_COMMENT_MAX_LENGTH - 2 &&
			// "/*/*" opens the nested comment before any byte of the outer one was collected
			fst_cmnt_buf_ready(c_t_1_st, fst_cmnt)) {
			char* next_fst_cmnt_char = *fst_cmnt + c_t_1_st->fst_cmnt_len;
			*next_fst_cmnt_char = *(pgsql_shared_st->q);
			next_fst_cmnt_char++;
			*next_fst_cmnt_char = *(pgsql_shared_st->q + 1);
			next_fst_cmnt_char++;
			c_t_1_st->fst_cmnt_len += 2;
		}

		// discard processed "/*"
		pgsql_shared_st->q += 2;
		pgsql_shared_st->q_cur_pos += 2;

		// v1_crashing_payload_04
		if (pgsql_shared_st->q_cur_pos >= pgsql_shared_st->q_len - 1) {
			// Record the one byte that can still follow the opener before the query ends
			// (into the kept comment and the first comment, when they are tracked).
			if (pgsql_shared_st->q_cur_pos < pgsql_shared_st->q_len) {
				copy_cmnt_type_1_char(opts, c_t_1_st, fst_cmnt, *pgsql_shared_st->q);
			}
			finish_unterminated_cmnt(opts, pgsql_shared_st, c_t_1_st, fst_cmnt);
			return st_no_mark_found;
		}
	}

//  TODO: Check if there is exclusion between this regular first comments and first comment that are 'cmd'
//  comments by spec. To further clarify, should comments '/*!' be not considered first comments to be copied
//  into the supplied 'fst_cmnt' memory? Or should they be considered for further processing?
//  {

	// One character of the comment, or both of a "*/". As in PostgreSQL's lexer the comment is
	// read from left to right in tokens: a "*/" is recognized at its '*' and consumed whole, and
	// an "/*" is consumed whole above, so the '/' of a "*/" never opens a comment ("*/*/" closes
	// twice) and the '*' of an "/*" never closes one ("/*/" stays open).
	const bool closing = *pgsql_shared_st->q == '*' && pgsql_shared_st->q_cur_pos + 1 < pgsql_shared_st->q_len &&
		*(pgsql_shared_st->q + 1) == '/';
	copy_cmnt_type_1_char(opts, c_t_1_st, fst_cmnt, *pgsql_shared_st->q);

	if (closing) {
		// move onto the '/' of "*/"; it is consumed below, or by the caller while still nested
		pgsql_shared_st->q++;
		pgsql_shared_st->q_cur_pos++;
		copy_cmnt_type_1_char(opts, c_t_1_st, fst_cmnt, *pgsql_shared_st->q);

		// Decrement nesting level when we encounter "*/"
		if (c_t_1_st->nest_level > 0)
			c_t_1_st->nest_level--;

		// Only end the comment when we're back at nest level 0
		if (c_t_1_st->nest_level == 0) {
			if (opts->keep_comment) {
				const char* res_final_pos =
					pgsql_shared_st->res_init_pos + digest_len_limit(pgsql_shared_st, c_t_1_st);
				cur_cmd_cmnt[c_t_1_st->cur_cmd_cmnt_len] = 0;
				int res_free_space = res_final_pos - pgsql_shared_st->res_cur_pos;
				int comment_size = c_t_1_st->cur_cmd_cmnt_len;
				
				int copy_length = res_free_space > comment_size ? comment_size : res_free_space;
				memcpy(pgsql_shared_st->res_cur_pos, cur_cmd_cmnt, copy_length);
				pgsql_shared_st->res_cur_pos += copy_length;

				// The separator space extends the digest length limit by one: count it, then
				// write it only if the buffer has room. Counting it first keeps the separator
				// from being taken for ordinary content.
				if (*(pgsql_shared_st->res_cur_pos - 1) != ' ') {
					int next_limit = pgsql_shared_st->d_max_len + c_t_1_st->kept_sep_count + 1;
					if (next_limit > pgsql_shared_st->res_max_len) next_limit = pgsql_shared_st->res_max_len;
					if (pgsql_shared_st->res_cur_pos != pgsql_shared_st->res_init_pos + next_limit) {
						c_t_1_st->kept_sep_count++;
						*pgsql_shared_st->res_cur_pos++ = ' ';
					}
				}
				// Re-initialize the comment state
				c_t_1_st->cur_cmd_cmnt_len = 0;
			}

			{
				const char* res_final_pos =
					pgsql_shared_st->res_init_pos + digest_len_limit(pgsql_shared_st, c_t_1_st);
				if (pgsql_shared_st->res_init_pos != pgsql_shared_st->res_cur_pos && pgsql_shared_st->res_cur_pos != res_final_pos &&
				// if the prev copied char isn't a space comment wasn't space separated in the query:
				// ```
				// Q: `SELECT/*FOO*/1`
				//          ^ no space char
				// ```
				// thus we impose an extra space in replace for the ommited comment
				*(pgsql_shared_st->res_cur_pos - 1) != ' '
				) {
					*pgsql_shared_st->res_cur_pos++ = ' ';
				}
			}

			// back to main pgsql_shared_st->query parsing state
			pgsql_shared_st->prev_char = ' ';
			next_st = st_no_mark_found;

			// Finalize first comment if we were tracking it
			if (c_t_1_st->fst_cmnt_end == 0 && *fst_cmnt != NULL) {
				if (c_t_1_st->fst_cmnt_len >= 2) {
					c_t_1_st->fst_cmnt_len -= 2;
				}
				char* c_end = *fst_cmnt + c_t_1_st->fst_cmnt_len;
				*c_end = 0;
				c_t_1_st->fst_cmnt_end = 1;
			}

			pgsql_shared_st->q_cur_pos += 1;
			pgsql_shared_st->q++;
		} else {
			// Still in nested comment - don't exit comment state yet
			next_st = st_cmnt_type_1;
		}
	}

	// Check if we've reached the end of query
	if (pgsql_shared_st->q_cur_pos >= pgsql_shared_st->q_len - 1) {
		if (next_st == st_cmnt_type_1) {
			// Still open: the comment has no terminator and must not leak any character.
			finish_unterminated_cmnt(opts, pgsql_shared_st, c_t_1_st, fst_cmnt);
		}
		// A comment that closed right at the end is handled above; the outer loop may still
		// have to process the final character normally.
		return st_no_mark_found;
	}

	return next_st;
}

/**
 * @brief Handles the processing state 'st_cmnt_type_2'.
 * @details State 'st_cmnt_type_2' doesn't copy any data to the result buffer. It just skip the current char
 *   by char until finding the delimiter.
 *
 * @param pgsql_shared_st Shared state used to continue the query processing.
 *
 * @return The next processing state, it could be either:
 *   - 'st_cmnt_type_2' if the comment hasn't yet completed to be parsed.
 *   - 'st_no_mark_found' if the comment has completed to be parsed.
 */
static __attribute__((always_inline)) inline
enum pgsql_p_st process_cmnt_type_2(pgsql_shared_st* pgsql_shared_st) {
	enum pgsql_p_st next_state = st_cmnt_type_2;

	// discard processed "-- "
	if (
		pgsql_shared_st->q_cur_pos <= (pgsql_shared_st->q_len - 3) &&
		*pgsql_shared_st->q == '-' && *(pgsql_shared_st->q+1)=='-'
	) {
		pgsql_shared_st->q += 2;
		pgsql_shared_st->q_cur_pos += 2;
	}

	if (*pgsql_shared_st->q == '\n' || *pgsql_shared_st->q == '\r' || (pgsql_shared_st->q_cur_pos >= pgsql_shared_st->q_len - 1)) {
		next_state = st_no_mark_found;
		pgsql_shared_st->prev_char = ' ';

		pgsql_shared_st->q++;
		pgsql_shared_st->q_cur_pos++;
	}

	return next_state;
}

static inline void try_consume_uescape(pgsql_shared_st* s) {
	const char* p = s->q;
	size_t rem = s->q_len - s->q_cur_pos;

	/* skip whitespace */
	while (rem && is_space_char(*p)) { p++; rem--; }

	/* case-insensitive UESCAPE */
	if (rem < 7 ||
		tolower(p[0]) != 'u' || tolower(p[1]) != 'e' ||
		tolower(p[2]) != 's' || tolower(p[3]) != 'c' ||
		tolower(p[4]) != 'a' || tolower(p[5]) != 'p' ||
		tolower(p[6]) != 'e') {
		return;
	}

	p += 7; rem -= 7;

	while (rem && is_space_char(*p)) { p++; rem--; }

	/* optional E prefix */
	if (rem && (p[0] == 'e' || p[0] == 'E')) {
		p++; rem--;
	}

	if (!rem || *p != '\'') return;

	/* consume quoted escape literal */
	p++; rem--;
	while (rem) {
		if (*p == '\\' && rem > 1) {
			p += 2; rem -= 2;
			continue;
		}
		if (*p == '\'') {
			p++; rem--;
			break;
		}
		p++; rem--;
	}

	/* commit */
	size_t consumed = (s->q_len - s->q_cur_pos) - rem;
	s->q += consumed;
	s->q_cur_pos += consumed;
}

/**
 * @brief Handles the processing state 'st_literal_string'.
 * @details State 'st_literal_string' doesn't copy any data to the result buffer, instead, it just skips the
 *   current char until the end delimiter is found. Then replaces the previous position in the result buffer
 *   with the mark '?'.
 *
 *  TODO: This function currently doesn't take into account if 'NO_BACKSLASH_ESCAPES' sql_mode is being used.
 *  This can lead to 'stats_pgsql_query_digest' pollution because a valid query could be received with strings
 *  ending in '\''. With current implementation this final '\'' will be collapsed, leading to a string not
 *  properly finding the target string delimiter. To solve this scenario the following approach could be taken:
 *   - Add an additional parameter to 'Query_Info::begin' that propagates 'no_backslash_escapes' from
 *     'PgSQL_Session::client_myds::myconn::options' through 'Query_Info::query_parser_init'.
 *   - Add a new parameter to 'query_parser_init' (or reuse currently unused 'flags' for this purpose).
 *   - Add a new parameter to 'pgsql_query_digest_and_first_comment_2' to propagate this flags.
 *   - Add a new field into the 'options' struct defined in this file for holding such flags.
 *   - Pass 'options' already received by 'stage_1_parsing' into this function and make use of it for deciding
 *     whether to ignore the processing of chars within the string when are preceded by '\'.
 *  This is just a proposal and a future implementation may be subject to change.
 *
 * @param pgsql_shared_st Shared state used to continue the query processing.
 * @param str_st The literal string parsing state, holds the information so far found about the state.
 *
 * @return The next processing state, it could be either:
 *   - 'st_literal_string' if the string literal hasn't yet completed to be parsed.
 *   - 'st_no_mark_found' if the string literal has completed to be parsed.
 */
static __attribute__((always_inline)) inline
enum pgsql_p_st process_literal_string(pgsql_shared_st* pgsql_shared_st, pgsql_literal_string_st* str_st) {
	enum pgsql_p_st next_state = st_literal_string;
	bool is_unicode = str_st->is_unicode;

	// process the first delimiter
	if (str_st->delim_num == 0) {
		// store found delimiter
		str_st->q_start_pos = pgsql_shared_st->q;
		str_st->delim_char = *pgsql_shared_st->q;
		str_st->delim_num = 1;

		// NOTE: Don't increment the position in query buffer, as explained in 'stage_1_parsing'.
		return next_state;
	}

	// need to be ignored case
	if(pgsql_shared_st->q > str_st->q_start_pos + SIZECHAR)
	{
		if(
			(pgsql_shared_st->prev_char == '\\' && *pgsql_shared_st->q == '\\') || // to process '\\\\', '\\'
			(pgsql_shared_st->prev_char == '\\' && *pgsql_shared_st->q == str_st->delim_char) || // to process '\''
			(pgsql_shared_st->prev_char == str_st->delim_char && *pgsql_shared_st->q == str_st->delim_char) // to process ''''
		)
		{
			pgsql_shared_st->keep_prev_char = true;
			pgsql_shared_st->prev_char = 'X';

			// NOTE: Don't increment the position in query buffer. See 'stage_1_parsing' doc.
			return next_state;
		}
	}

	// satisfied closing string - swap string to ?
	if(
		*pgsql_shared_st->q == str_st->delim_char &&
		(pgsql_shared_st->q_len == pgsql_shared_st->q_cur_pos+1 || *(pgsql_shared_st->q + SIZECHAR) != str_st->delim_char)
	) {
		// NOTE: may not be necessary since we don't increment 'res_cur_pos' during this state. Since all the
		// characters are ignored.
		pgsql_shared_st->res_cur_pos = pgsql_shared_st->res_pre_pos;

		// place the replacement mark
		*pgsql_shared_st->res_cur_pos++ = '?';
		pgsql_shared_st->prev_char = '?';

		// don't copy this char if last
		if (pgsql_shared_st->q_len == pgsql_shared_st->q_cur_pos + 1) {
			pgsql_shared_st->copy_next_char = 0;
			// keep the same state, no token was found
			return next_state;
		}

		// reinit the string literal state
		str_st->delim_char = 0;
		str_st->delim_num = 0;
		str_st->q_start_pos = 0;

		// update the shared state
		pgsql_shared_st->prev_char = str_st->delim_char;
		if(pgsql_shared_st->q_cur_pos < pgsql_shared_st->q_len) {
			pgsql_shared_st->q++;
		}
		pgsql_shared_st->q_cur_pos++;

		// exit the literal parsing state
		next_state = st_no_mark_found;

		if (is_unicode) {
			try_consume_uescape(pgsql_shared_st);
			str_st->is_unicode = 0;
		}
	}

	return next_state;
}

/**
 * @brief Handles the processing state 'st_dollar_quote_string'.
 *
 * @param pgsql_shared_st Shared state used to continue the query processing.
 * @param dq_st The dollar-quoted string parsing state, holds the information so far found about the state.
 *
 * @return The next processing state, it could be either:
 *   - 'st_dollar_quote_string' if the dollar-quoted string hasn't yet completed to be parsed.
 *   - 'st_no_mark_found' if the dollar-quoted string has completed to be parsed.
 */
static __attribute__((always_inline)) inline
enum pgsql_p_st process_dollar_quote_string(pgsql_shared_st* pgsql_shared_st, pgsql_dollar_quote_string_st* dq_st)
{
	enum pgsql_p_st next_state = st_dollar_quote_string;

	// Number of bytes remaining in the input buffer
	size_t remaining = pgsql_shared_st->q_len - pgsql_shared_st->q_cur_pos;

	// ============================================================
	// PHASE 1 — Detect and initialize the opening $tag$
	// ============================================================
	if (dq_st->tag_start == NULL) {

		// At least "$$" is needed to form a valid opening delimiter
		if (remaining < 2) {		
			return st_no_mark_found;
		}

		// Start scanning after the first '$' to read the tag
		const char* p = pgsql_shared_st->q + 1; // skip first $

		// Read tag characters until another '$' or buffer end
		// Valid characters: [A-Za-z0-9_]
		while ((size_t)(p - pgsql_shared_st->q) < remaining && *p != '$') {
			char c = *p;
			if (!((c >= 'a' && c <= 'z') || 
				  (c >= 'A' && c <= 'Z') || 
				  (c >= '0' && c <= '9') ||
				   c == '_'))
			{
				// Illegal tag character -> this is not a dollar-quote
				return st_no_mark_found;
			}
			p++;
		}

		// If we reached end-of-buffer or didn't find a closing '$', it's not valid
		if ((size_t)(p - pgsql_shared_st->q) >= remaining || *p != '$') {
			return st_no_mark_found;
		}

		// Store tag metadata:
		// Example: $TAG$ -> tag_start points to 'T', tag_len = 3
		dq_st->tag_start = pgsql_shared_st->q + 1;                  // first char of tag
		dq_st->tag_len = (int)(p - dq_st->tag_start);         // 0 for $$

		// Check that skipping "$tag$" will not exceed buffer bounds
		if (pgsql_shared_st->q_cur_pos + dq_st->tag_len + 2 > (size_t)pgsql_shared_st->q_len)
			return st_no_mark_found;

		// Advance input pointers past the opening delimiter
		pgsql_shared_st->q += dq_st->tag_len + 2;
		pgsql_shared_st->q_cur_pos += dq_st->tag_len + 2;
	}

	// ============================================================
	// PHASE 2 — Inside the dollar-quoted string
	// Look for the closing delimiter $tag$
	// ============================================================
	remaining = pgsql_shared_st->q_len - pgsql_shared_st->q_cur_pos;

	// Check if enough bytes remain to match the closing delimiter
	if (remaining >= (size_t)(dq_st->tag_len + 2)) {

		// Validate: '$' + tag + '$'
		if (*pgsql_shared_st->q == '$' &&
			memcmp(pgsql_shared_st->q + 1, dq_st->tag_start, dq_st->tag_len) == 0 &&
			*(pgsql_shared_st->q + 1 + dq_st->tag_len) == '$')
		{
			// Found the closing delimiter

			// Replace the entire dollar-quoted string with a single '?'
			pgsql_shared_st->res_cur_pos = pgsql_shared_st->res_pre_pos;
			*pgsql_shared_st->res_cur_pos++ = '?';

			// Skip past the closing delimiter
			pgsql_shared_st->q += dq_st->tag_len + 2;
			pgsql_shared_st->q_cur_pos += dq_st->tag_len + 2;

			// Reset stored tag so the next string can be detected
			dq_st->tag_start = NULL;
			dq_st->tag_len = 0;

			return st_no_mark_found;
		}
	} else {
		// Not enough bytes left to form a closing delimiter: the string is unterminated
		// and runs to the end of the input. Consume the rest of the input and forget the
		// tag, so the string ends here, the same way an unterminated quoted literal does.
		// Returning without consuming anything is not safe: the caller would call
		// get_next_st() on the same '$', which can match '$$' or '$tag$' again and bring
		// it straight back here with no progress, looping forever (e.g. "SELECT $ab$ x$$").
		// It would also copy the unterminated string's tail into the digest.
		pgsql_shared_st->q += remaining;
		pgsql_shared_st->q_cur_pos = pgsql_shared_st->q_len;
		dq_st->tag_start = NULL;
		dq_st->tag_len = 0;
		return st_no_mark_found;
	}

	// Reached end-of-buffer while still inside the string
	return next_state;
}

/**
 * @brief Handles the processing state 'st_literal_digit'.
 *
 * @param pgsql_shared_st Shared state used to continue the query processing.
 * @param digit_st The literal digit parsing state, holds the information so far found about the state.
 * @param opts TODO: Currently unused, remove.
 *
 * @return The next processing state, it could be either:
 *   - 'st_literal_digit' if the literal number hasn't yet completed to be parsed.
 *   - 'st_no_mark_found' if the literal number has completed to be parsed.
 */
static __attribute__((always_inline)) inline
enum pgsql_p_st process_literal_digit(pgsql_shared_st* pgsql_shared_st, pgsql_literal_digit_st* digit_st, const options* opts) {
	enum pgsql_p_st next_state = st_literal_number;

	// process the first digit
	if (digit_st->first_digit == 1 && is_token_char(pgsql_shared_st->prev_char) && is_digit_char(*pgsql_shared_st->q)) {
		// store the start position of digit literal in the result buffer for later iterations
		digit_st->start_pos = pgsql_shared_st->res_pre_pos;

		// store the first digit
		*pgsql_shared_st->res_cur_pos = *pgsql_shared_st->q;
		digit_st->first_digit = 0;

		// NOTE: Don't increment the position in query buffer, as explained in 'stage_1_parsing'.
	}

	// token char or last char
	char is_float_char = *pgsql_shared_st->q == '.' ||
		( tolower(pgsql_shared_st->prev_char) == 'e' && ( *pgsql_shared_st->q == '-' || *pgsql_shared_st->q == '+' ) );
	if ((is_token_char(*pgsql_shared_st->q) && is_float_char == 0) || pgsql_shared_st->q_len == pgsql_shared_st->q_cur_pos + 1) {
		if (is_digit_string_2(pgsql_shared_st, digit_st->start_pos, pgsql_shared_st->res_cur_pos)) {
			pgsql_shared_st->res_cur_pos = digit_st->start_pos;

			// place the replacement mark
			*pgsql_shared_st->res_cur_pos++ = '?';
			pgsql_shared_st->prev_char = '?';

			// don't copy this char if last and is not token
			if (is_token_char(*pgsql_shared_st->q) == 0 && pgsql_shared_st->q_len == pgsql_shared_st->q_cur_pos + 1) {
				pgsql_shared_st->copy_next_char = 0;
				// keep the same state, no token was found
				return next_state;
			}
		}

		digit_st->start_pos = NULL;
		digit_st->first_digit = 0;
		next_state = st_no_mark_found;
	}

	return next_state;
}

/**
 * @brief Alternative impl for 'NULL' replacement, unused right now. TODO: Remove.
 */
static __attribute__((always_inline)) inline
enum pgsql_p_st process_replace_null_single_chars(pgsql_shared_st* pgsql_shared_st, pgsql_literal_null_st* null_st) {
	enum pgsql_p_st next_st = st_replace_null;
	const char* null_str = "null";

	if (null_st->null_pos <= 3) {
		if (tolower(*pgsql_shared_st->q) == null_str[null_st->null_pos]) {
			null_st->null_pos++;
		} else {
			next_st = st_no_mark_found;
		}

		if (pgsql_shared_st->q_cur_pos == pgsql_shared_st->q_len - 1 && null_st->null_pos == 4) {
			// no need for changing the state it's the last char
			pgsql_shared_st->copy_next_char = 0;
			pgsql_shared_st->res_cur_pos = pgsql_shared_st->res_pre_pos;

			// place the replacement mark
			*pgsql_shared_st->res_cur_pos++ = '?';
			pgsql_shared_st->prev_char = '?';
		}
	} else if (null_st->null_pos == 4){
		if (is_token_char(*pgsql_shared_st->q)) {
			pgsql_shared_st->copy_next_char = 0;
			pgsql_shared_st->res_cur_pos = pgsql_shared_st->res_pre_pos;

			// place the replacement mark
			*pgsql_shared_st->res_cur_pos++ = '?';
			pgsql_shared_st->prev_char = '?';

			// don't copy current char, go immediately back to initial state
			next_st = st_no_mark_found;
		}
	}

	return next_st;
}

/**
 * @brief Process the 'st_replace_null' state.
 * @details This state processing function doesn't check if 'replace_null' feature is enabled or not. If the
 *   feature isn't enabled, this state should never be reached. The state 'st_replace_null' is a one operation
 *   state always, if the 'NULL' value to be replaced isn't found, processing goes back to 'st_no_mark_found'
 *   state  immediately, for this reason, this state is responsible of copying the current char before
 *   returning.
 *
 * @param pgsql_shared_st Shared state used to continue the query processing.
 * @param opts Options to be used for the copying of the current char.
 */
static __attribute__((always_inline)) inline
enum pgsql_p_st process_replace_null(pgsql_shared_st* pgsql_shared_st, const options* opts) {
	enum pgsql_p_st next_st = st_no_mark_found;
	char null_found = 0;

	if ((pgsql_shared_st->q_len - pgsql_shared_st->q_cur_pos) > 4) {
		null_found =
			(*pgsql_shared_st->q == 'N' || *pgsql_shared_st->q == 'n') &&
			(*(pgsql_shared_st->q+1) == 'U' || *(pgsql_shared_st->q+1) == 'u') &&
			(*(pgsql_shared_st->q+2) == 'L' || *(pgsql_shared_st->q+2) == 'l') &&
			(*(pgsql_shared_st->q+3) == 'L' || *(pgsql_shared_st->q+3) == 'l') &&
			is_token_char(*(pgsql_shared_st->q+4));
	} else if ((pgsql_shared_st->q_len - pgsql_shared_st->q_cur_pos) == 4) {
		null_found =
			(*pgsql_shared_st->q == 'N' || *pgsql_shared_st->q == 'n') &&
			(*(pgsql_shared_st->q+1) == 'U' || *(pgsql_shared_st->q+1) == 'u') &&
			(*(pgsql_shared_st->q+2) == 'L' || *(pgsql_shared_st->q+2) == 'l') &&
			(*(pgsql_shared_st->q+3) == 'L' || *(pgsql_shared_st->q+3) == 'l');
	} else {
		null_found = 0;
	}

	if (null_found == 1) {
		// place the replacement mark
		pgsql_shared_st->res_cur_pos = pgsql_shared_st->res_pre_pos;
		*pgsql_shared_st->res_cur_pos++ = '?';
		pgsql_shared_st->prev_char = '?';

		pgsql_shared_st->q += 4;
		pgsql_shared_st->q_cur_pos += 4;
	} else {
		// process the first char and continue
		copy_next_char(pgsql_shared_st, opts);
	}

	return next_st;
}

/**
 * @brief Process the 'st_pg_typecast' state.
 * @details The state 'st_pg_typecast' is responsible of
 *   skipping the typecast name and any modifiers after the initial "::" has been detected.
 *
 * @param pgsql_shared_st Shared state used to continue the query processing.
 * @param tc The pg_typecast parsing state, holds the information so far found about the state.
 */
static __attribute__((always_inline)) inline
enum pgsql_p_st process_pg_typecast(pgsql_shared_st* s, pgsql_typecast_st* tc)
{
	// On entering state
	if (!tc->started) {
		tc->started = true;

		// Skip the initial "::"
		s->q += 2;
		s->q_cur_pos += 2;

		// Skip any whitespace after ::
		while (s->q_cur_pos < s->q_len && is_space_char(*s->q)) {
			s->q++;
			s->q_cur_pos++;
		}
	}

	if (s->q_cur_pos >= s->q_len) {
		return st_no_mark_found;
	}

	char c = *s->q;

	// Check if we're in a quoted type name (e.g., "some type")
	if (c == '"') {
		// Skip opening quote
		s->q++;
		s->q_cur_pos++;

		// Find closing quote
		while (s->q_cur_pos < s->q_len && *s->q != '"') {
			// Handle escaped quotes
			if (*s->q == '\\' && s->q_cur_pos < s->q_len - 1 && s->q[1] == '"') {
				s->q += 2;
				s->q_cur_pos += 2;
			}
			else {
				s->q++;
				s->q_cur_pos++;
			}
		}

		if (s->q_cur_pos < s->q_len && *s->q == '"') {
			s->q++;
			s->q_cur_pos++;
		}

		// After quoted identifier, there might be modifiers
		c = (s->q_cur_pos < s->q_len) ? *s->q : '\0';
	}

	// Parse type name (alphanumeric and underscores)
	while (s->q_cur_pos < s->q_len &&
		((c >= 'a' && c <= 'z') ||
			(c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') ||
			c == '_')) {
		s->q++;
		s->q_cur_pos++;
		c = (s->q_cur_pos < s->q_len) ? *s->q : '\0';
	}

	// Skip whitespace, but only if it's followed by a modifier or
	// array bracket (e.g. `::int (10)`, `::int []`).  If the
	// whitespace is just a separator before the next token (e.g.
	// `::int FROM ...`), preserve it so the dispatcher sees the
	// space and emits it between the typecast and the following
	// token in the output.  Without this lookahead the typecast
	// handler used to consume the trailing space and produced
	// digests like `count(*)from x` (issue #5755).
	if (s->q_cur_pos < s->q_len && is_space_char(c)) {
		int saved_pos = s->q_cur_pos;
		const char* saved_q = s->q;
		while (s->q_cur_pos < s->q_len && is_space_char(c)) {
			s->q++;
			s->q_cur_pos++;
			c = (s->q_cur_pos < s->q_len) ? *s->q : '\0';
		}
		if (c != '(' && c != '[') {
			s->q = saved_q;
			s->q_cur_pos = saved_pos;
			c = (s->q_cur_pos < s->q_len) ? *s->q : '\0';
		}
	}

	// Handle type modifiers (parentheses with parameters)
	if (c == '(') {
		int paren_depth = 1;
		s->q++;
		s->q_cur_pos++;

		while (s->q_cur_pos < s->q_len && paren_depth > 0) {
			c = *s->q;

			if (c == '(') {
				paren_depth++;
			}
			else if (c == ')') {
				paren_depth--;
			}
			else if (c == '\'' || c == '"') {
				// Skip string literals inside type modifiers
				char quote_char = c;
				s->q++;
				s->q_cur_pos++;

				while (s->q_cur_pos < s->q_len && *s->q != quote_char) {
					// Handle escaped quotes
					if (*s->q == '\\' && s->q_cur_pos < s->q_len - 1 && s->q[1] == quote_char) {
						s->q += 2;
						s->q_cur_pos += 2;
					}
					else {
						s->q++;
						s->q_cur_pos++;
					}
				}

				if (s->q_cur_pos < s->q_len && *s->q == quote_char) {
					s->q++;
					s->q_cur_pos++;
				}
				continue;
			}

			s->q++;
			s->q_cur_pos++;
		}

		c = (s->q_cur_pos < s->q_len) ? *s->q : '\0';
	}

	// Handle array brackets
	while (c == '[' && s->q_cur_pos < s->q_len - 1 && s->q[1] == ']') {
		s->q += 2;
		s->q_cur_pos += 2;
		c = (s->q_cur_pos < s->q_len) ? *s->q : '\0';

		// Skip any whitespace
		while (s->q_cur_pos < s->q_len && is_space_char(c)) {
			s->q++;
			s->q_cur_pos++;
			c = (s->q_cur_pos < s->q_len) ? *s->q : '\0';
		}
	}

	// All typecast consumption (type name + optional whitespace +
	// modifiers + array brackets) is complete by this point, so the
	// state must always exit.  The previous attempt to detect "end of
	// typecast" via an enumerated delimiter list dropped through to
	// `return next` for any character not in that list (e.g. the 'F'
	// of `FROM` after `::INT FROM "Inventory"`), which kept the
	// dispatcher in `st_pg_typecast`, advanced the cursor by one extra
	// char per outer-loop iteration, and silently swallowed the rest
	// of the query.  See issue #5755.
	//
	// Also reset `started` so a subsequent `::cast` later in the same
	// query (e.g. `SELECT 1::INT, 2::TEXT`) re-enters cleanly via the
	// entry block at the top of this function.
	tc->started = false;
	return st_no_mark_found;
}

/**
 * @brief Process the 'st_replace_boolean' state.
 * @details The state 'st_replace_boolean' is a one operation
 *   state always, if the boolean value to be replaced isn't found, processing goes back to 'st_no_mark_found'
 *   state  immediately, for this reason, this state is responsible of copying the current char before
 *   returning.
 *
 * @param pgsql_shared_st Shared state used to continue the query processing.
 * @param opts Options to be used for the copying of the current char.
 */
static __attribute__((always_inline)) inline
enum pgsql_p_st process_replace_boolean(pgsql_shared_st* pgsql_shared_st, const options* opts) {
	enum pgsql_p_st next_st = st_no_mark_found;
	char boolean_found = 0;

	size_t remaining = pgsql_shared_st->q_len - pgsql_shared_st->q_cur_pos;

	// Check for "TRUE"
	if (tolower(*pgsql_shared_st->q) == 't' && remaining >= 4) {
		if ((tolower(pgsql_shared_st->q[1]) == 'r' || pgsql_shared_st->q[1] == 'R') &&
			(tolower(pgsql_shared_st->q[2]) == 'u' || pgsql_shared_st->q[2] == 'U') &&
			(tolower(pgsql_shared_st->q[3]) == 'e' || pgsql_shared_st->q[3] == 'E') &&
			(remaining == 4 || is_token_char(pgsql_shared_st->q[4]))) {

			// Replace with '?'
			pgsql_shared_st->res_cur_pos = pgsql_shared_st->res_pre_pos;
			*pgsql_shared_st->res_cur_pos++ = '?';
			pgsql_shared_st->prev_char = '?';

			// Skip the boolean literal
			pgsql_shared_st->q += 4;
			pgsql_shared_st->q_cur_pos += 4;

			boolean_found = 1;
		}
	}
	// Check for "FALSE"
	else if (tolower(*pgsql_shared_st->q) == 'f' && remaining >= 5) {
		if ((tolower(pgsql_shared_st->q[1]) == 'a' || pgsql_shared_st->q[1] == 'A') &&
			(tolower(pgsql_shared_st->q[2]) == 'l' || pgsql_shared_st->q[2] == 'L') &&
			(tolower(pgsql_shared_st->q[3]) == 's' || pgsql_shared_st->q[3] == 'S') &&
			(tolower(pgsql_shared_st->q[4]) == 'e' || pgsql_shared_st->q[4] == 'E') &&
			(remaining == 5 || is_token_char(pgsql_shared_st->q[5]))) {

			// Replace with '?'
			pgsql_shared_st->res_cur_pos = pgsql_shared_st->res_pre_pos;
			*pgsql_shared_st->res_cur_pos++ = '?';
			pgsql_shared_st->prev_char = '?';

			// Skip the boolean literal
			pgsql_shared_st->q += 5;
			pgsql_shared_st->q_cur_pos += 5;

			boolean_found = 1;
		}
	}

	if (!boolean_found) {
		// Not a boolean literal - copy the current char and continue
		copy_next_char(pgsql_shared_st, opts);
	}

	return next_st;
}

/**
 * @brief Handles the processing state 'st_array_literal'.
 * @details State 'st_array_literal' doesn't copy any data to the result buffer, it just skips the
 *   current char until the end of the array literal is found. Then replaces the previous position
 *   in the result buffer with the mark '?'.
 *
 * @param pgsql_shared_st Shared state used to continue the query processing.
 * @param array_st The array literal parsing state, holds the information so far found about the state.
 *
 * @return The next processing state, it could be either:
 *   - 'st_array_literal' if the array literal hasn't yet completed to be parsed.
 *   - 'st_no_mark_found' if the array literal has completed to be parsed.
 */
static __attribute__((always_inline)) inline
enum pgsql_p_st process_array_literal(pgsql_shared_st* pgsql_shared_st, pgsql_array_literal_st* array_st) {
	enum pgsql_p_st next_state = st_array_literal;

	// 1. INITIALIZATION: Check for "ARRAY" + whitespace + "["
	if (array_st->bracket_depth == 0) {

		/* Ensure enough input remains for "ARRAY" */
		if (pgsql_shared_st->q_cur_pos + 5 > pgsql_shared_st->q_len)
			return st_no_mark_found;

		// We're at the 'A' of "ARRAY"
		// Skip "ARRAY" (5 chars)
		const char* p = pgsql_shared_st->q + 5;
		size_t remaining = pgsql_shared_st->q_len - pgsql_shared_st->q_cur_pos - 5;

		// Skip any whitespace
		while (remaining > 0 && is_space_char(*p)) {
			p++;
			remaining--;
		}

		/* Must be at '[' */
		if (remaining == 0 || *p != '[')
			return st_no_mark_found;

		/* Move shared state to '[' */
		size_t skip_count = (size_t)(p - pgsql_shared_st->q);
		pgsql_shared_st->q += skip_count;
		pgsql_shared_st->q_cur_pos += skip_count;

		// We're now at the '[', set bracket depth to 1
		array_st->bracket_depth = 1;

		/* Skip '[' safely */
		if (pgsql_shared_st->q_cur_pos < pgsql_shared_st->q_len) {
			pgsql_shared_st->q++;
			pgsql_shared_st->q_cur_pos++;
		} else {
			return next_state;
		}
	}

	// 2. PROCESSING: Find the end of the array
	if (pgsql_shared_st->q_cur_pos >= pgsql_shared_st->q_len) 
		return st_no_mark_found;

	// Process the array content
	char c = *pgsql_shared_st->q;

	// If we encounter quotes inside the array, skip over the quoted literal so ']' inside quotes is ignored.
	if (c == '\'' || c == '"') {
		char quote_char = c;

		// consume opening quote
		pgsql_shared_st->q++;
		pgsql_shared_st->q_cur_pos++;

		while (pgsql_shared_st->q_cur_pos < pgsql_shared_st->q_len) {
			char cc = *pgsql_shared_st->q;

			// backslash escape
			if (cc == '\\' && pgsql_shared_st->q_cur_pos + 1 < pgsql_shared_st->q_len) {
				pgsql_shared_st->q += 2;
				pgsql_shared_st->q_cur_pos += 2;
				continue;
			}

			// SQL doubled single-quote
			if (quote_char == '\'' && cc == '\'' &&
				pgsql_shared_st->q_cur_pos + 1 < pgsql_shared_st->q_len &&
				*(pgsql_shared_st->q + 1) == '\'') {
				pgsql_shared_st->q += 2;
				pgsql_shared_st->q_cur_pos += 2;
				continue;
			}

			// closing quote
			if (cc == quote_char) {
				pgsql_shared_st->q++;
				pgsql_shared_st->q_cur_pos++;
				break;
			}

			pgsql_shared_st->q++;
			pgsql_shared_st->q_cur_pos++;
		}

		// if unterminated, wait for more input
		if (pgsql_shared_st->q_cur_pos >= pgsql_shared_st->q_len)
			return st_no_mark_found;

	} else if (c == '$') {
		// Check if this is a dollar-quoted string
		const char* p = pgsql_shared_st->q + 1;
		size_t remaining = pgsql_shared_st->q_len - pgsql_shared_st->q_cur_pos;
		size_t tag_len = 0;

		// Read the tag (can be empty or [A-Za-z0-9_])
		while (tag_len < remaining - 1 && p[tag_len] != '$') {
			char tag_char = p[tag_len];
			if (!((tag_char >= 'a' && tag_char <= 'z') ||
				(tag_char >= 'A' && tag_char <= 'Z') ||
				(tag_char >= '0' && tag_char <= '9') ||
				tag_char == '_')) {
				// Not a valid dollar-quoted string tag character
				break;
			}
			tag_len++;
		}

		// Check if we have a valid dollar-quoted string opening delimiter
		if (tag_len < remaining - 1 && p[tag_len] == '$') {
			// We have a valid opening delimiter: $tag$ or $$
			const char* tag_start = p;

			// Move past the opening delimiter
			pgsql_shared_st->q += tag_len + 2; // Skip $ + tag + $
			pgsql_shared_st->q_cur_pos += tag_len + 2;

			// Now find the closing delimiter
			while (pgsql_shared_st->q_cur_pos < pgsql_shared_st->q_len) {
				// Check if we have enough characters for the closing delimiter
				if (*pgsql_shared_st->q == '$' &&
					pgsql_shared_st->q_cur_pos + tag_len + 1 < (size_t)pgsql_shared_st->q_len) {

					// Check if this matches our opening tag
					if (memcmp(pgsql_shared_st->q + 1, tag_start, tag_len) == 0 &&
						*(pgsql_shared_st->q + tag_len + 1) == '$') {

						// Found the closing delimiter
						pgsql_shared_st->q += tag_len + 2;
						pgsql_shared_st->q_cur_pos += tag_len + 2;
						tag_start = NULL;
						tag_len = 0;
						break;
					}
				}

				pgsql_shared_st->q++;
				pgsql_shared_st->q_cur_pos++;
			}

			// If we didn't find the closing delimiter, wait for more input
			if (pgsql_shared_st->q_cur_pos >= pgsql_shared_st->q_len)
				return st_no_mark_found;
		}
	}

	c = *pgsql_shared_st->q;

	// 3. BRACKET COUNTING
	if (c == '[') {
		array_st->bracket_depth++;
	} else if (c == ']') {
		array_st->bracket_depth--;

		if (array_st->bracket_depth == 0) {
			// End of array literal found
			pgsql_shared_st->res_cur_pos = pgsql_shared_st->res_pre_pos;

			// Replace the whole thing with '?'
			*pgsql_shared_st->res_cur_pos++ = '?';
			pgsql_shared_st->prev_char = '?';

			/* Skip closing ']' */
			if (pgsql_shared_st->q_cur_pos < pgsql_shared_st->q_len) {
				pgsql_shared_st->q++;
				pgsql_shared_st->q_cur_pos++;
			}

			return st_no_mark_found;
		}
	}

	// Keep same state to continue in next iteration
	return next_state;
}

/**
 * @brief Process the 'st_literal_prefix' state.
 * @details The state 'st_literal_prefix' is responsible of
 *   skipping the prefix name before the initial string delimiter has been detected.
 *
 * @param pgsql_shared_st Shared state used to continue the query processing.
 * @param str_st The literal string parsing state, holds the information so far found about the state.
 */
static __attribute__((always_inline)) inline
enum pgsql_p_st process_literal_prefix_type(pgsql_shared_st* s, pgsql_literal_string_st* str_st) {

	enum pgsql_p_st next_state = st_no_mark_found;

	const char* q = s->q;
	size_t remaining = s->q_len - s->q_cur_pos;

	// U&' prefix
	if (remaining >= 3 && (q[0] == 'U' || q[0] == 'u') &&
		q[1] == '&' && q[2] == '\'') {
		str_st->is_unicode = 1;
		s->q += 2;
		s->q_cur_pos += 2;
		next_state = st_literal_prefix_type;

	} else if (remaining >= 2 && q[1] == '\'') { // Single-char prefixes
		char lower_prefix = (char)tolower(q[0]);
		if (lower_prefix == 'e' ||
			lower_prefix == 'b' ||
			lower_prefix == 'x') {
			s->q++;
			s->q_cur_pos++;
			next_state = st_literal_prefix_type;
		}
	} 

	if (next_state == st_literal_prefix_type) {
		next_state = process_literal_string(s, str_st);
	}

	return next_state;
}

/**
 * @brief Handles the processing state 'st_quoted_identifier'.
 * @details State 'st_quoted_identifier' copies the quoted identifier as-is to the result buffer.
 *   In PostgreSQL, double quotes are used for quoted identifiers that can contain special characters,
 *   preserve case, or use reserved words as identifiers.
 *
 * @param pgsql_shared_st Shared state used to continue the query processing.
 * @param str_st The literal string parsing state, holds the information so far found about the state.
 *
 * @return The next processing state, it could be either:
 *   - 'st_quoted_identifier' if the quoted identifier hasn't yet completed to be parsed.
 *   - 'st_no_mark_found' if the quoted identifier has completed to be parsed.
 */
static __attribute__((always_inline)) inline
enum pgsql_p_st process_quoted_identifier(pgsql_shared_st* pgsql_shared_st, pgsql_quoted_identifier_st* str_st) {
	enum pgsql_p_st next_state = st_quoted_identifier;

	// process the first delimiter
	if (str_st->delim_num == 0) {
		// store found delimiter
		str_st->q_start_pos = pgsql_shared_st->q;
		str_st->delim_char = *pgsql_shared_st->q; // Should be '"'
		str_st->delim_num = 1;
		return next_state;
	}

	// Check for closing quote
	if (*pgsql_shared_st->q == '"') {
		// Reset the quoted identifier state
		str_st->delim_char = 0;
		str_st->delim_num = 0;
		str_st->q_start_pos = 0;

		// Exit the quoted identifier parsing state
		next_state = st_no_mark_found;
	}

	return next_state;
}

/**
 * @brief Gets the 'digest_end' position to be used as the end of character iteration for the currently
 *   processed stage.
 * @details If the stage being processed is a 'compression' stage, i.e, it isn't 'stage 1'. The end of the
 *   digest for performing the compression *could be* neither the final position in which 'stage 1'
 *   finalized or the end of the buffer being used to write the digest. If 'stage 1' was parsing a number,
 *   the position used for the end of the compression stage shall be the position of the starting digit in
 *   the number being parsed marked by 'pgsql_stage_1_st->pgsql_literal_digit_st.start_pos'.
 *
 * @param pgsql_shared_st Shared state used to continue the query processing.
 * @param pgsql_stage_1_st The 'stage 1' state used to decide which will be the 'digest_end' position for the
 *   current stage.
 * @return Last complete character, or nullptr when the compression range is empty.
 */
static __attribute__((always_inline)) inline
char* get_stage_digest_end(pgsql_shared_st* pgsql_shared_st, pgsql_stage_1_st* pgsql_stage_1_st) {
	char* end_pos = pgsql_shared_st->res_cur_pos;
	if (pgsql_shared_st->st == st_literal_number && pgsql_stage_1_st->literal_dig_st.start_pos != nullptr) {
		end_pos = pgsql_stage_1_st->literal_dig_st.start_pos;
	}

	// No inclusive end exists when there are no complete characters to compress.
	return end_pos > pgsql_shared_st->res_init_pos ? end_pos - 1 : nullptr;
}

/**
 * @brief Sets the new starting position for the current stage being processed.
 * @details Computes the restart as an integer offset before forming a pointer. If the offset is
 *   outside the completed digest, restarts at 'res_init_pos'.
 *
 *   Extra details:
 *   If the current stages processing iteration isn't the first one, the previous iteration of the
 *   current stage to be processed already performed a compression till a certain position. Iterating the
 *   whole result buffer again in this iteration is pointless, since most of the buffer should have been
 *   already compressed by this stage.
 *
 * @param pgsql_shared_st Shared state used to continue the query processing.
 * @param digest_end Last complete character in the current compression range.
 * @param previous_pos End position saved by this stage's previous iteration, or nullptr.
 * @param lookback Number of characters to revisit before the adjusted previous position.
 */
static __attribute__((always_inline)) inline
void set_stage_next_start_pos(pgsql_shared_st* pgsql_shared_st, char* digest_end, char* previous_pos, ptrdiff_t lookback) {
	char* next_start_pos = pgsql_shared_st->res_init_pos;
	if (pgsql_shared_st->res_init_pos != pgsql_shared_st->res_it_init_pos && previous_pos && digest_end) {
		const ptrdiff_t next_offset = (previous_pos - pgsql_shared_st->res_init_pos) - lookback;
		const ptrdiff_t end_offset = digest_end - pgsql_shared_st->res_init_pos;
		if (next_offset >= 0 && next_offset < end_offset) {
			next_start_pos += next_offset;
		}
	}
	pgsql_shared_st->res_cur_pos = next_start_pos;
	pgsql_shared_st->res_pre_pos = next_start_pos;
}

/**
 * @brief Finalizes the compression stage and updates the supplied stage iteration final position 'stage_pre_it_pos'.
 * @details Copies the required characters beyond stage 'digest_end' that haven't been processed by the
 *   compression stage, like for example, when 'stage 1' was interrupted parsing a digit because the result
 *   buffer run out of memory.
 *
 * @param pgsql_shared_st Shared state used to continue the query processing.
 * @param digest_end The computed 'digest_end' for the stage being processed.
 * @param pgsql_stage_1_st The state from the previous iteration of 'stage 1'.
 * @param stage_pre_it_pos Pointer to be updated with the final position being processed for compression by
 *   the stage.
 */
static __attribute__((always_inline)) inline
void end_compression_stage_it(pgsql_shared_st* pgsql_shared_st, char* digest_end, pgsql_stage_1_st* pgsql_stage_1_st, char** stage_pre_it_pos) {
	if (pgsql_stage_1_st->literal_dig_st.start_pos &&
		pgsql_stage_1_st->literal_dig_st.start_pos > pgsql_shared_st->res_init_pos &&
		digest_end == pgsql_stage_1_st->literal_dig_st.start_pos - 1 && pgsql_stage_1_st->new_end_pos)
	{
		char* f_digits = pgsql_stage_1_st->literal_dig_st.start_pos;
		pgsql_stage_1_st->literal_dig_st.start_pos = pgsql_shared_st->res_pre_pos;
		*stage_pre_it_pos = pgsql_stage_1_st->literal_dig_st.start_pos;

		while (f_digits < pgsql_stage_1_st->new_end_pos) {
			*pgsql_shared_st->res_pre_pos++ = *f_digits++;
			pgsql_shared_st->res_cur_pos++;
		}

		*pgsql_shared_st->res_pre_pos = 0;
		pgsql_stage_1_st->new_end_pos = pgsql_shared_st->res_pre_pos;
	} else {
		*pgsql_shared_st->res_pre_pos = 0;
		*stage_pre_it_pos = pgsql_shared_st->res_pre_pos;
	}
}

/**
 * @brief Performs the first stage parsing. This stage replaces values and extra spaces from the query, and
 *   extracts any 'first comment' found within it.
 * @details This parsing stage is responsible for replacing the following elements from the query:
 *   - String literals.
 *   - Number literals: Hexadecimal, scientific notation, floating point numbers, regular numbers.
 *   - NULL literals, if option 'replace_nulls' is supplied.
 *   - Comments of any class; the first comment found of type '/\**\/' should be retrieved via 'fst_cmnt'
 *     parameter. If the comment is a 'cmd' comment, it should be copied into the query digest instead of
 *     being ignored.
 *   - Leading spaces and double spaces found.
 *
 *   This stage is the unique stage that performs copy of the characters being processed, all the other stages
 *   perform further compression on the query digest resulted after this stage initial value replacement.
 *
 *   Implementation Details:
 *   1. The stage parsing is implemented as an main loop consuming the characters present in the supplied query
 *   buffer, this iteration stops when all the characters have been consumed or the result buffer is
 *   exhausted.
 *   2. The detection of parsing states is performed by function 'get_next_st', whenever a new parsing state
 *   is required for parsing current and subsequent chars, the transition to that state happens immediately,
 *   without consuming current char.
 *   3. The state processing functions are responsible for deciding whether or not the characters processed
 *   during that state are copied into the resulting buffer. For states that doesn't automatically switch back
 *   to neutral state 'st_no_mark_found', it's *not required* to consume the first digit. Since this will
 *   automatically takes place at the end of the current iteration.
 *
 * @param pgsql_shared_st Shared state used to continue the query processing.
 * @param pgsql_stage_1_st The first stage state to be updated.
 * @param opts Options used to homogenize queries via 'lowercase' or 'replace_nulls' options.
 * @param fst_cmnt Pointer to be updated with the found first comment, left unmodified otherwise.
 */
static __attribute__((always_inline)) inline
void stage_1_parsing(pgsql_shared_st* pgsql_shared_st, pgsql_stage_1_st* pgsql_stage_1_st, const options* opts, char** fst_cmnt) {
	// state required between different iterations of special parsing states
	pgsql_cmnt_type_1_st* const pgsql_cmnt_type_1_st = &pgsql_stage_1_st->pgsql_cmnt_type_1_st;
	pgsql_literal_string_st* const literal_str_st = &pgsql_stage_1_st->literal_str_st;
	pgsql_literal_digit_st* const literal_dig_st = &pgsql_stage_1_st->literal_dig_st;
	pgsql_dollar_quote_string_st* const dollar_quote_str_st = &pgsql_stage_1_st->dollar_quote_str_st;
	pgsql_typecast_st* const pg_tc_st = &pgsql_stage_1_st->pg_tc_st;
	pgsql_array_literal_st* const array_st = &pgsql_stage_1_st->array_st;
	pgsql_quoted_identifier_st* const quoted_identifier_str_st = &pgsql_stage_1_st->quoted_iden_st;

	// starting state can belong to a previous iteration
	enum pgsql_p_st cur_st = pgsql_shared_st->st;

	// if the previous iteration was parsing a number
	if (pgsql_stage_1_st->new_end_pos != NULL) {
		pgsql_shared_st->res_cur_pos = pgsql_stage_1_st->new_end_pos;
		pgsql_shared_st->res_pre_pos = pgsql_stage_1_st->new_end_pos;
	}

	// NOTE: Required for 'digest_corner_cases_3.hjson'
	// Space detection can fail when comming from another iteration if 'prev_char' is not reset.
	// This can allow to copy the null terminator due to the logic in 'double spaces' supression.
	if (pgsql_shared_st->res_init_pos != pgsql_shared_st->res_it_init_pos) {
		pgsql_shared_st->prev_char = *(pgsql_shared_st->res_pre_pos - 1);
	}

	// Stop when either:
	//  1. There is no more room left in the result buffer. The limit is 'd_max_len' plus one
	//     byte for every kept-comment separator written, so a query with no kept comment is
	//     still processed up to 'd_max_len' (see digest_len_limit()).
	//  2. The final position of the received query has been reached.
	for (;;) {
		if (pgsql_shared_st->q_cur_pos >= pgsql_shared_st->q_len ||
			(pgsql_shared_st->res_cur_pos - pgsql_shared_st->res_init_pos) >= digest_len_limit(pgsql_shared_st, pgsql_cmnt_type_1_st)) {
			break;
		}
		if (cur_st == st_no_mark_found) {
			if (DIGEST_FAST_PATH && digest_copy_plain(pgsql_shared_st, pgsql_char_table, opts->lowercase, digest_len_limit(pgsql_shared_st, pgsql_cmnt_type_1_st) - (pgsql_shared_st->res_cur_pos - pgsql_shared_st->res_init_pos))) {
				continue;
			}

			// update the last position over the return buffer to be the current position
			pgsql_shared_st->res_pre_pos = pgsql_shared_st->res_cur_pos;
			cur_st = get_next_st(opts, pgsql_shared_st);

			// if next st isn't 'no_mark_found' transition to it without consuming current char
			if (cur_st != st_no_mark_found) {
				continue;
			} else {
				// generic space removal operations
				// ================================
				// Removal of spaces that doesn't belong to any particular parsing state.

				// ignore all the leading spaces
				if (pgsql_shared_st->res_cur_pos == pgsql_shared_st->res_init_pos && is_space_char(*pgsql_shared_st->q)) {
					pgsql_shared_st->q++;
					pgsql_shared_st->q_cur_pos++;
					continue;
				}

				// suppress all the double spaces.
				// ==============================
				//
				// The suppression is performed using the address of the second space found as the
				// pivoting point for further space suppression in the result buffer:
				//
				// ```
				// Q: `SELECT\s\s  1`
				//              ^ address used to be replaced by next char
				// ```
				if (is_space_char(pgsql_shared_st->prev_char) && is_space_char(*pgsql_shared_st->q)) {
					// if current position in result buffer is the first space found, we move to the next
					// position, in order to respect the first space char.
					if (!is_space_char(*(pgsql_shared_st->res_cur_pos-1))) {
						pgsql_shared_st->res_cur_pos++;
					}

					pgsql_shared_st->prev_char = ' ';
					*pgsql_shared_st->res_cur_pos = ' ';

					pgsql_shared_st->q++;
					pgsql_shared_st->q_cur_pos++;
					continue;
				}

				// copy the current char
				copy_next_char(pgsql_shared_st, opts);
			}
		} else {
			switch (cur_st) {
				case st_cmnt_type_1:
					// by default, we don't copy the next char for comments
					pgsql_shared_st->copy_next_char = 0;
					cur_st = process_cmnt_type_1(opts, pgsql_shared_st, pgsql_cmnt_type_1_st, fst_cmnt);
					if (cur_st == st_no_mark_found) {
						pgsql_shared_st->copy_next_char = 1;
						continue;
					}
					break;
				case st_cmnt_type_2:
					pgsql_shared_st->copy_next_char = 0;
					cur_st = process_cmnt_type_2(pgsql_shared_st);
					if (cur_st == st_no_mark_found) {
						pgsql_shared_st->copy_next_char = 1;
						continue;
					}
					break;
				case st_literal_string:
					if (DIGEST_FAST_PATH && literal_str_st->delim_num == 1 && digest_skip_literal(pgsql_shared_st, literal_str_st->delim_char)) {
						continue;
					}
					// NOTE: Not required to copy since spaces are not going to be processed here
					pgsql_shared_st->copy_next_char = 0;
					cur_st = process_literal_string(pgsql_shared_st, literal_str_st);
					if (cur_st == st_no_mark_found) {
						pgsql_shared_st->copy_next_char = 1;
						continue;
					}
					break;
				case st_quoted_identifier:
					pgsql_shared_st->copy_next_char = 1; // We copy characters in this state
					cur_st = process_quoted_identifier(pgsql_shared_st, quoted_identifier_str_st);
					if (cur_st == st_no_mark_found) {
						pgsql_shared_st->copy_next_char = 1;
						continue;
					}
					break;
				case st_dollar_quote_string:
					pgsql_shared_st->copy_next_char = 0;
					cur_st = process_dollar_quote_string(pgsql_shared_st, dollar_quote_str_st);
					if (cur_st == st_no_mark_found) {
						pgsql_shared_st->copy_next_char = 1;
						continue;
					}
					break;
				case st_literal_number:
					pgsql_shared_st->copy_next_char = 1;
					cur_st = process_literal_digit(pgsql_shared_st, literal_dig_st, opts);
					if (cur_st == st_no_mark_found) {
						literal_dig_st->first_digit = 1;
						pgsql_shared_st->copy_next_char = 1;
						continue;
					}
					break;
				case st_replace_null:
					// pgsql_shared_st->copy_next_char = 1;
					cur_st = process_replace_null(pgsql_shared_st, opts);
					if (cur_st == st_no_mark_found) {
						// pgsql_literal_null_st.null_pos = 0;
						pgsql_shared_st->copy_next_char = 1;
						continue;
					}
					break;
				case st_replace_boolean:
					// pgsql_shared_st->copy_next_char = 1;
					cur_st = process_replace_boolean(pgsql_shared_st, opts);
					if (cur_st == st_no_mark_found) {
						pgsql_shared_st->copy_next_char = 1;
						continue;
					}
					break;
				case st_pg_typecast:
					pgsql_shared_st->copy_next_char = 0;
					cur_st = process_pg_typecast(pgsql_shared_st, pg_tc_st);
					if (cur_st == st_no_mark_found) {
						pgsql_shared_st->copy_next_char = 1;
						continue;
					}
					break;
				case st_array_literal:
					pgsql_shared_st->copy_next_char = 0;
					cur_st = process_array_literal(pgsql_shared_st, array_st);
					if (cur_st == st_no_mark_found) {
						pgsql_shared_st->copy_next_char = 1;
						continue;
					}
					break;
				case st_literal_prefix_type:
					pgsql_shared_st->copy_next_char = 0;
					cur_st = process_literal_prefix_type(pgsql_shared_st, literal_str_st);
					if (cur_st == st_no_mark_found) {
						pgsql_shared_st->copy_next_char = 1;
						continue;
					}
					break;
				default:
					break;
			}

			if (pgsql_shared_st->copy_next_char) {
				copy_next_char(pgsql_shared_st, opts);
			} else {
				inc_proc_pos(pgsql_shared_st);
			}
		}
	}

	// place the final null terminator
	*pgsql_shared_st->res_cur_pos = 0;
	pgsql_shared_st->st = cur_st;

	// store final state position
	pgsql_stage_1_st->pre_it_pos = pgsql_shared_st->res_cur_pos;

	// if stage isn't finished parsing an element, set the current parsing position at which the last
	// element was copied.
	if (pgsql_shared_st->st == st_literal_number) {
		pgsql_stage_1_st->new_end_pos = pgsql_shared_st->res_cur_pos;
	} else {
		pgsql_stage_1_st->new_end_pos = NULL;
	}
}

/**
 * @brief Performs the second stage parsing. This stage is is already a compression stage responsible of
 *   removing the following patterns:
 *   - Spaces after '(', and before ')'.
 *   - Spaces before and after arithmetic operators.
 *   - Removal of (+|-) when acting on a single value.
 *   - When enabled, via 'pgsql_thread___query_digests_no_digits', removal of digits that aren't literals.
 *
 * @param pgsql_shared_st Shared state used to continue the query processing.
 * @param pgsql_stage_1_st The state resulting from the previous execution of 'stage 1'.
 * @param pgsql_stage_2_st The state from previous execution of 'stage 2' to be udpated.
 * @param opts Options used for deciding wether or not enabling digits replacement.
 */
static __attribute__((always_inline)) inline
void stage_2_parsing(pgsql_shared_st* pgsql_shared_st, pgsql_stage_1_st* pgsql_stage_1_st, pgsql_stage_2_st* pgsql_stage_2_st, const options* opts) {
	char* digest_end = get_stage_digest_end(pgsql_shared_st, pgsql_stage_1_st);
	if (digest_end == nullptr) {
		pgsql_stage_2_st->c_offset = 0;
		pgsql_stage_2_st->pre_it_pos = pgsql_stage_1_st->new_end_pos ?
			pgsql_stage_1_st->literal_dig_st.start_pos : pgsql_shared_st->res_cur_pos;
		return;
	}

	// Compute the starting point for the second stage. The offset chosen of (5 + 1) is derived from the
	// pattern: `? + ddd` where 'd' stands for 'digit'. This pattern could take place in case the first
	// stage was interrupted while parsing a digit.
	//
	// previous_iteration:
	//
	// ```
	//    `,? + d`
	//          ^ first digit 'stage_1' position && last 'stage_2' compression pos
	// ```
	//
	// next_iteration:
	//
	// ```
	//    `,? + d`
	//     ^ next_start pos
	// ```
	//
	// Using an offset of at least `6` should prevent missing patterns in this current iteration.
	const ptrdiff_t lookback = ptrdiff_t(pgsql_shared_st->gl_c_offset) - pgsql_stage_2_st->c_offset + (5 + 1);
	set_stage_next_start_pos(pgsql_shared_st, digest_end, pgsql_stage_2_st->pre_it_pos, lookback);

	// second stage: Space and (+|-) replacement
	while (pgsql_shared_st->res_cur_pos <= digest_end) {
		if (DIGEST_FAST_PATH) {
			digest_stage_2_copy(pgsql_shared_st, pgsql_char_table, digest_end, opts->replace_number);
			if (pgsql_shared_st->res_cur_pos > digest_end) break;
		}
		if (*pgsql_shared_st->res_cur_pos == ' ') {
			char lc = '0';

			if (pgsql_shared_st->res_cur_pos > pgsql_shared_st->res_init_pos) {
				lc = *(pgsql_shared_st->res_cur_pos-1);
			}

			char rc = *(pgsql_shared_st->res_cur_pos+1);

			if (lc == '(' || rc == ')') {
				pgsql_shared_st->res_cur_pos++;
			} else if ((is_arithmetic_op(lc) && rc == '?') || lc == ',' || rc == ',') {
				char llc = '0';

				if (pgsql_shared_st->res_cur_pos > pgsql_shared_st->res_init_pos + 1) {
					llc = *(pgsql_shared_st->res_cur_pos-2);
				}

				if (opts->keep_comment && (llc == '*' && lc == '/')) {
					*pgsql_shared_st->res_pre_pos++ = *pgsql_shared_st->res_cur_pos++;
				} else {
					pgsql_shared_st->res_cur_pos++;
				}
			} else if (is_arithmetic_op(rc) && lc == '?' && is_token_char(lc)) {
				pgsql_shared_st->res_cur_pos++;
			} else {
				*pgsql_shared_st->res_pre_pos++ = *pgsql_shared_st->res_cur_pos++;
			}
		} else if (*pgsql_shared_st->res_cur_pos == '+' || *pgsql_shared_st->res_cur_pos == '-') {
			char llc = '0';
			if (pgsql_shared_st->res_cur_pos > pgsql_shared_st->res_init_pos + 1) {
				llc = *(pgsql_shared_st->res_cur_pos-2);
			}
			char lc = '0';
			if (pgsql_shared_st->res_cur_pos > pgsql_shared_st->res_init_pos) {
				lc = *(pgsql_shared_st->res_cur_pos-1);
			}
			char rc = *(pgsql_shared_st->res_cur_pos+1);

			// patterns to cover:
			//  - ? + ?
			//  - ?,+?
			//  - c +?
			//  - c + ?
			//  - c+ ?
			//  - c+?
			//  - c, + ?
			if (lc == ' ') {
				if (is_normal_char(llc)) {
					pgsql_shared_st->res_cur_pos++;
				} else if (is_token_char(llc) && (llc != '?' && llc != ')') && (rc == '?' || rc == ' ')) {
					pgsql_shared_st->res_cur_pos++;
				} else {
					*pgsql_shared_st->res_pre_pos++ = *pgsql_shared_st->res_cur_pos++;
				}
			} else {
				if (is_token_char(lc) && (lc != '?' && lc != ')') && (rc == '?' || rc == ' ')) {
					pgsql_shared_st->res_cur_pos++;
				} else {
					*pgsql_shared_st->res_pre_pos++ = *pgsql_shared_st->res_cur_pos++;
				}
			}
		} else if (opts->replace_number == 1 && is_digit_char(*pgsql_shared_st->res_cur_pos) ) {
			if (pgsql_shared_st->res_pre_pos > pgsql_shared_st->res_init_pos && *(pgsql_shared_st->res_pre_pos-1) != '?') {
				*pgsql_shared_st->res_pre_pos++ = '?';
			}
			pgsql_shared_st->res_cur_pos++;
		} else {
			*pgsql_shared_st->res_pre_pos++ = *pgsql_shared_st->res_cur_pos++;
		}
	}

	// store this iteration position and compute the compression offset
	int c_2_offset = digest_end - pgsql_shared_st->res_pre_pos + 1;
	pgsql_stage_2_st->c_offset = c_2_offset > 0 ? c_2_offset : 0;

	end_compression_stage_it(pgsql_shared_st, digest_end, pgsql_stage_1_st, &pgsql_stage_2_st->pre_it_pos);
	pgsql_shared_st->res_cur_pos = pgsql_shared_st->res_pre_pos;
}

/**
 * @brief Performs the third stage compression. This stage is a compression stage responsible for collapsing
 *   the value grouping pattern like '(?,?,?)' into '(?,...)' using the config value given by
 *   'pgsql_thread___query_digests_grouping_limit'.
 *
 * @param pgsql_shared_st Shared state used to continue the query processing.
 * @param pgsql_stage_1_st The state resulting from the previous execution of 'stage 1'.
 * @param pgsql_stage_3_st The state from previous execution of 'stage 2' to be updated.
 * @param opts Options used for deciding how to perform the group collapsing.
 */
static __attribute__((always_inline)) inline
void stage_3_parsing(pgsql_shared_st* pgsql_shared_st, pgsql_stage_1_st* pgsql_stage_1_st, pgsql_stage_3_st* pgsql_stage_3_st, const options* opts) {
	if (opts->grouping_limit == 0) { return; }

	// compute the 'digest_end' for the stage 3
	char* digest_end = get_stage_digest_end(pgsql_shared_st, pgsql_stage_1_st);
	if (digest_end == nullptr) {
		pgsql_stage_3_st->c_offset = 0;
		pgsql_stage_3_st->pre_it_pos = pgsql_stage_1_st->new_end_pos ?
			pgsql_stage_1_st->literal_dig_st.start_pos : pgsql_shared_st->res_cur_pos;
		return;
	}

	// Compute the starting point for the third stage. The 'min_group_size' value is obtained from
	// the following pattern:
	//
	// previous_iteration - after 'stage_3':
	//
	// ```
	//    `(?,?,?,?,?,?,...+ d`
	//     ^                 ^ first digit 'stage_1' position && last 'stage_3' compression pos
	//     | required min 'next_start_pos' for next 'stage_3'
	// ```
	//
	// The break down is:
	//   * opts->grouping_limit*2: Maximum number of characters of groups left.
	//   * 7: sizeof('...+ ') + sizeof('(') + 1.
	//
	int min_group_size = opts->grouping_limit*2 + 7;
	const ptrdiff_t lookback = ptrdiff_t(pgsql_shared_st->gl_c_offset) - pgsql_stage_3_st->c_offset + min_group_size + 1;
	set_stage_next_start_pos(pgsql_shared_st, digest_end, pgsql_stage_3_st->pre_it_pos, lookback);

	if (DIGEST_FAST_PATH) {
		pgsql_shared_st->res_cur_pos = pgsql_shared_st->res_pre_pos =
			digest_stage_3_start(pgsql_shared_st->res_init_pos, pgsql_shared_st->res_cur_pos, digest_end, opts->grouping_limit);
	}

	char group_candidate = 0;

	// it's a fixed pattern, we can perform a lookahead replacement
	while (pgsql_shared_st->res_cur_pos <= digest_end) {
		// If this isn't the first iteration, it's possible to found an expansion pack '...' that is followed
		// by characters copied in 'stage_1' during this iteration:
		//
		// ```
		//    `(?,?,?,?,?,?,...,?,?)`
		//                     ^ last 'stage_3' compression pos, followed by new: `,?,?)`
		// ```
		if (group_candidate == 1 && (pgsql_shared_st->res_pre_pos - pgsql_shared_st->res_init_pos) > 4) {
			char found_exp_pack =
				*(pgsql_shared_st->res_pre_pos-1) == '.' &&
				*(pgsql_shared_st->res_pre_pos-2) == '.' &&
				*(pgsql_shared_st->res_pre_pos-3) == '.' &&
				*(pgsql_shared_st->res_pre_pos-4) == ',';

			if (found_exp_pack == 1 && ((digest_end - pgsql_shared_st->res_cur_pos) >= 1)) {
				// collapse new patterns founds after the expansion
				char* new_cur_pos = pgsql_shared_st->res_cur_pos;
				bool is_last = 0;

				// if the first character is a ',' we skip it to count the '?,' patterns
				if (*new_cur_pos == ',') {
					new_cur_pos += 1;
				}

				while (new_cur_pos < digest_end) {
					if (*new_cur_pos == '?' && *(new_cur_pos+1) == ',') {
						new_cur_pos += 2;
					} else {
						if (*new_cur_pos == '?' && *(new_cur_pos+1) == ')') {
							new_cur_pos += 1;
							is_last = 1;
						}
						break;
					}
				}

				// We update the current position if either:
				//  * At least one '?,' was found.
				//  * The final pattern '?)' was found.
				if ((new_cur_pos > pgsql_shared_st->res_cur_pos + 1) || is_last) {
					pgsql_shared_st->res_cur_pos = new_cur_pos;
				}

				// If the first stage hasn't finished parsing a number literal, the following situation is
				// possible, since we previously skipped the found ',':
				//
				// ```
				//    `(?,?,?,...,dddd)`
				//                ^ new_cur_pos
				// ```
				//
				// In this case, we break to avoid copying the last char. That copy should be performed by
				// `end_compression_stage_it`.
				if (pgsql_stage_1_st->literal_dig_st.start_pos) {
					if (new_cur_pos >= digest_end && is_digit_char(*new_cur_pos)) {
						break;
					}
				}
			}
		}

		char* cur_char = pgsql_shared_st->res_cur_pos;
		char pattern_fits = (digest_end - pgsql_shared_st->res_cur_pos) > opts->grouping_limit*2;
		if (group_candidate == 1 && pattern_fits) {
			// NOTE: Minimal viable pattern for replacement is the starting point: '?,?,'.
			// This pattern also matches the size of a 32bit register, so probably will only
			// take one comparison for matching it. This removes a lot of false cases matching the first
			// '?', or '?,' that could be found in column names when digit replacement is performed.
			char is_min_pattern =
				*cur_char == '?' && *(cur_char+1) == ',' &&
				*(cur_char+2) == '?' && (*(cur_char+3) == ',' || *(cur_char+3) == ')');

			// The pattern to match shouldn't be preceded by an arithmetic operator, otherwise, patterns
			// like this '?+?,?,?' could start counting from the first match of '?,', which shouldn't be
			// the case.
			if (is_arithmetic_op(*(cur_char-1)) == 0 && is_min_pattern) {
				int pattern_len = 0;
				char pattern_broken = 0;
				char* pattern_pos = pgsql_shared_st->res_cur_pos;

				while ((pattern_pos < digest_end) && pattern_broken == 0) {
					if (*pattern_pos == '?' && *(pattern_pos+1) == ',') {
						pattern_pos += 2;
						pattern_len += 1;
					} else {
						if (*(pattern_pos+1) == ')') {
							pattern_broken = 2;
						} else {
							pattern_broken = 1;
						}
					}
				}

				// in case of the final pattern being '?)', we need to count the '?' as being replaced for
				// the grouping for matching replacements of the exact length.
				int f_pattern_len = pattern_broken == 2 ? pattern_len * 2 + 1 : pattern_len * 2;

				if (f_pattern_len >= (opts->grouping_limit * 2 + 3)) {
					for (int i = 0; i < pattern_len; i++) {
						if (i < opts->grouping_limit) {
							*pgsql_shared_st->res_pre_pos++ = '?';
							*pgsql_shared_st->res_pre_pos++ = ',';
						} else if (i == opts->grouping_limit) {
							*pgsql_shared_st->res_pre_pos++ = '.';
							*pgsql_shared_st->res_pre_pos++ = '.';
							*pgsql_shared_st->res_pre_pos++ = '.';
						}
					}

					// we jump over the final '?' in case the final pattern was '?)'
					if (pattern_broken == 2) {
						pgsql_shared_st->res_cur_pos = pattern_pos + 1;
					} else {
						pgsql_shared_st->res_cur_pos = pattern_pos - 1;
					}
				} else {
					for (int i = 0; i < pattern_len; i++) {
						*pgsql_shared_st->res_pre_pos++ = '?';
						*pgsql_shared_st->res_pre_pos++ = ',';
					}

					// Update the current position to the position where pattern was broken
					pgsql_shared_st->res_cur_pos = pattern_pos;
				}
			} else {
				*pgsql_shared_st->res_pre_pos++ = *pgsql_shared_st->res_cur_pos++;
			}
		} else {
			*pgsql_shared_st->res_pre_pos++ = *pgsql_shared_st->res_cur_pos++;
		}

		// grouping candidates always start with '('
		if (*cur_char == '(') {
			group_candidate = 1;
		} else if (*cur_char == ')') {
			group_candidate = 0;
		}
	}

	int c_3_offset = digest_end - pgsql_shared_st->res_pre_pos + 1;
	pgsql_stage_3_st->c_offset = c_3_offset > 0 ? c_3_offset : 0;

	end_compression_stage_it(pgsql_shared_st, digest_end, pgsql_stage_1_st, &pgsql_stage_3_st->pre_it_pos);
	pgsql_shared_st->res_cur_pos = pgsql_shared_st->res_pre_pos;
}

/**
 * @brief Check if there is a group pattern of kind '(?,?,?)' following the supplied position.
 *
 * @param pos The starting pattern position. The initial '('.
 * @param opts Options used to compute the pattern length.
 *
 * @return '1' if a pattern has been found, '0' otherwise.
 */
static inline
bool is_group_pattern(const char* pos, const options* opts) {
	int group_size = (1 + opts->grouping_limit*2 +  3  + 1);
	bool is_group_pattern = 1;
	int i = 0;

	for (i = 0; i < group_size; i++) {
		if (i == 0) {
			if (*pos != '(') {
				is_group_pattern = 0;
				break;
			}
		} else if (i == group_size - 1) {
			if (*(pos + i) != ')') {
				is_group_pattern = 0;
				break;
			}
		} else if (i % 2 == 1) {
			if (i <= opts->grouping_limit * 2) {
				if (*(pos + i) != '?') {
					is_group_pattern = 0;
					break;
				}
			} else {
				if (*(pos + i) != '.') {
					is_group_pattern = 0;
					break;
				}
			}
		} else {
			if (i <= opts->grouping_limit * 2) {
				if (*(pos + i) != ',') {
					is_group_pattern = 0;
					break;
				}
			} else {
				if (*(pos + i) != '.') {
					is_group_pattern = 0;
					break;
				}
			}
		}
	}

	return is_group_pattern;
}

/**
 * @brief Performs the fourth stage compression. This stage is a compression stage responsible for collapsing
 *   the value grouping patterns already compressed by 'stage 3' into a more compact representation, e.g:
 *
 * Pattern:
 *
 * ```
 * (?,?,...),(?,?,...),(?,?,...),(?,?,...),(?,?,...)
 * ```
 *
 * For 'pgsql_thread___query_digests_groups_grouping_limit=3' would be compressed into:
 *
 * ```
 * (?,?,...),(?,?,...),(?,?,...),...
 * ```
 *
 * @param pgsql_shared_st Shared state used to continue the query processing.
 * @param pgsql_stage_1_st The state resulting from the previous execution of 'stage 1'.
 * @param pgsql_stage_4_st The state from previous execution of 'stage 4' to be updated.
 * @param opts Options used for deciding how to perform the group collapsing.
 */
static __attribute__((always_inline)) inline
void stage_4_parsing(pgsql_shared_st* pgsql_shared_st, pgsql_stage_1_st* pgsql_stage_1_st, pgsql_stage_4_st* pgsql_stage_4_st, const options* opts) {
	if (opts->groups_grouping_limit == 0 || opts->grouping_limit == 0) { return; }

	char* digest_end = get_stage_digest_end(pgsql_shared_st, pgsql_stage_1_st);
	if (digest_end == nullptr) {
		pgsql_stage_4_st->c_offset = 0;
		pgsql_stage_4_st->pre_it_pos = pgsql_stage_1_st->new_end_pos ?
			pgsql_stage_1_st->literal_dig_st.start_pos : pgsql_shared_st->res_cur_pos;
		return;
	}
	//                       '( +       ?,?,n            + ... + ')  ,'
	int group_pattern_size = (1 + opts->grouping_limit*2 +  3  + 1 + 1);
	// Compute the starting point for the fourth stage. Since the previous iteration could have ended in a
	// non-collapsed chain of patterns (if the expanded version of last pattern didn't fit in the buffer). The
	// last position from the previous iteration could be:
	//
	// * 'pgsql_thread___query_digests_grouping_limit': 2
	// * 'pgsql_thread___query_digests_groups_grouping_limit': 6
	//
	// ```
	// (?,?,...),(?,?,...),(?,?,...),(?,?,...),(?,?,...),(?,?,...),(?,?,+d)
	//                                                                   ^ last position
	// ```
	//
	// Since the '7' pattern was never found, no collapsing took place, so in order to ensure that we lie
	// behind the whole pattern for this iteration we use the offset:
	//
	// ```
	// (group_pattern_size * (opts->groups_grouping_limit + 2))
	// ```
	const ptrdiff_t lookback = ptrdiff_t(group_pattern_size) * (opts->groups_grouping_limit + 2);

	// compute the starting point for the fourth stage
	set_stage_next_start_pos(pgsql_shared_st, digest_end, pgsql_stage_4_st->pre_it_pos, lookback);

	if (DIGEST_FAST_PATH) {
		pgsql_shared_st->res_cur_pos = pgsql_shared_st->res_pre_pos =
			digest_stage_4_start(pgsql_shared_st->res_init_pos, pgsql_shared_st->res_cur_pos, digest_end, opts->grouping_limit);
	}

	// it's a fixed pattern, we can perform a lookahead replacement
	while (pgsql_shared_st->res_cur_pos <= digest_end) {
		char* cur_char = pgsql_shared_st->res_cur_pos;

		if ((pgsql_shared_st->res_pre_pos - pgsql_shared_st->res_init_pos) > 5) {
			char found_exp_pack =
				*(pgsql_shared_st->res_pre_pos-1) == '.' &&
				*(pgsql_shared_st->res_pre_pos-2) == '.' &&
				*(pgsql_shared_st->res_pre_pos-3) == '.' &&
				*(pgsql_shared_st->res_pre_pos-4) == ',' &&
				*(pgsql_shared_st->res_pre_pos-5) == ')';

			if (found_exp_pack == 1) {
				char* cur_pattern_pos = cur_char;
				int found_group_patterns = 0;

				// Jump over the found comma or space, same as in 'stage_3'. For a specific case regarding
				// the space see 'digest_corner_cases_2.hjson' payload.
				if (*cur_pattern_pos == ',' || *cur_pattern_pos == ' ') {
					cur_pattern_pos += 1;
				}

				while((digest_end - cur_pattern_pos) >= (group_pattern_size - 2)) {
					if (is_group_pattern(cur_pattern_pos, opts) == 1) {
						if ((digest_end - cur_pattern_pos) == (group_pattern_size - 1)) {
							cur_pattern_pos += group_pattern_size - 1;
						} else {
							cur_pattern_pos += group_pattern_size;
						}

						found_group_patterns += 1;
					} else {
						break;
					}
				}

				if (cur_pattern_pos > pgsql_shared_st->res_cur_pos + 1) {
					pgsql_shared_st->res_cur_pos = cur_pattern_pos - 1;
					continue;
				}

				if (cur_pattern_pos >= digest_end) {
					break;
				}
			}
		}

		char pattern_fits =
			// The last group has no trailing comma; compare lengths before forming lookahead pointers.
			(digest_end - pgsql_shared_st->res_cur_pos) >=
			(ptrdiff_t(group_pattern_size) * (opts->groups_grouping_limit + 1) - 2);

		// fast check for knowing that this can potentially be a group pattern
		if (pattern_fits && *cur_char == '(' && *(cur_char+1) == '?' && *(cur_char+2) == ',') {
			char* pattern_start = cur_char;
			char* cur_pattern_pos = cur_char;
			int found_group_patterns = 0;

			while((digest_end - cur_pattern_pos) >= (group_pattern_size - 2)) {
				if (is_group_pattern(cur_pattern_pos, opts) == 1) {
					cur_pattern_pos += group_pattern_size - 1;
					if (*cur_pattern_pos == ',') {
						cur_pattern_pos++;
					}

					found_group_patterns += 1;
				} else {
					break;
				}
			}

			// count found forward patterns
			if (found_group_patterns > opts->groups_grouping_limit) {
				memmove(pgsql_shared_st->res_pre_pos, pattern_start, (long) group_pattern_size * opts->groups_grouping_limit);
				pgsql_shared_st->res_pre_pos += group_pattern_size * opts->groups_grouping_limit;
				*pgsql_shared_st->res_pre_pos++ = '.';
				*pgsql_shared_st->res_pre_pos++ = '.';
				*pgsql_shared_st->res_pre_pos++ = '.';

				pgsql_shared_st->res_cur_pos = cur_pattern_pos;
			}
		}

		if (pgsql_shared_st->res_cur_pos > digest_end) {
			break;
		} else {
			*pgsql_shared_st->res_pre_pos++ = *pgsql_shared_st->res_cur_pos++;
		}
	}

	int c_4_offset = digest_end - pgsql_shared_st->res_pre_pos + 1;
	pgsql_stage_4_st->c_offset = c_4_offset > 0 ? c_4_offset : 0;

	end_compression_stage_it(pgsql_shared_st, digest_end, pgsql_stage_1_st, &pgsql_stage_4_st->pre_it_pos);

	pgsql_shared_st->res_cur_pos = pgsql_shared_st->res_pre_pos;
}

/**
 * @brief Final stage, reponsible of performing final cleanups to the digest after the rest of the processing
 *   is performed, at the moment it peforms:
 *
 *   * Final space replacement.
 *   * Trimmed digits replacement.
 *
 * @param pgsql_shared_st Shared state used to continue the query processing.
 * @param pgsql_stage_1_st Stage 1 final state, used for the trimmed digits replacement.
 * @param opts Options, currently unused.
 */
static __attribute__((always_inline)) inline
void final_stage(pgsql_shared_st* pgsql_shared_st, pgsql_stage_1_st* pgsql_stage_1_st, const options* opts) {
	// Simple final cleanup for making queries more homogeneous when trimmed.
	// Since literal number processing requires the copy of the literal into the output buffer, processing
	// could finish before a number is completely parsed, due to compression non being able to create enough
	// room to complete the processing. In this case, it's possible to have digest ending like:
	//
	// ```
	// INSERT INTO db.table pi_value VALUES (3.141592
	//                                              ^ end because no room for parsing all the digits
	// ```
	//
	// In this case a final effor is performed to homogenize the query, replacing the literal by '?':
	//
	// ```
	// INSERT INTO db.table pi_value VALUES (?
	//                                       ^ replaced literal
	// ```
	if (pgsql_stage_1_st->literal_dig_st.start_pos != NULL) {
		if (digest_len_limit(pgsql_shared_st, &pgsql_stage_1_st->pgsql_cmnt_type_1_st) <= (pgsql_shared_st->res_cur_pos - pgsql_shared_st->res_init_pos)) {
			if (pgsql_shared_st->st == st_literal_number && is_digit_char(*pgsql_stage_1_st->literal_dig_st.start_pos)) {
				*pgsql_stage_1_st->literal_dig_st.start_pos++ = '?';
				*pgsql_stage_1_st->literal_dig_st.start_pos = '\0';
			}
		}
	}

	// Remove all trailing whitespaces and semicolons
	// ==============================================
	//
	// - Final spaces left by comments which are never collapsed, ex:
	//
	// ```
	// Q: `select 1.1   -- final_comment  \n`
	// D: `select ?  `
	//              ^ never collapsed
	// ```
	//
	// - Semicolons (';') marking the end of the query are also removed.
	{
		// v1_crashing_payload_06
		char* f_char = pgsql_shared_st->res_cur_pos;
		// An empty result has nothing to trim, and 'res_cur_pos - 1' would point
		// before the buffer. The first char is never trimmed (unchanged behaviour).
		if (f_char > pgsql_shared_st->res_init_pos) {
			f_char--;
			while (f_char > pgsql_shared_st->res_init_pos && (*f_char == ' ' || *f_char == ';')) {
				f_char--;
			}
			f_char++;
		}
		*f_char = '\0';
		// NOTE: Since this is the last operation this isn't really required. But it's left in case this block
		// is moved in the future.
		pgsql_shared_st->res_cur_pos = f_char;
	}
}

/**
 * @brief Parse the supplied query and returns a query digest. Newer implementation based on different parsing
 *   stages in order to simplify branching and processing logic:
 *
 *   - First stage: Replacing of literal values and double spaces. The goal of this stage is homogenize the
 *     query values as much as possible to reduce branching in further processing stages.
 *   - Second stage: Replacing of extra spaces and arithmetic operators (+|-) when they are in front of a
 *     single value.
 *   - Third stage: Perform different supported grouping operations for the already replaced values.
 *
 * @param s The query to be parsed.
 * @param len The length of the received query.
 * @param fst_cmnt Pointer to store the fst cmnt found in the query, if any.
 * @param buf Buffer to use to store the digest for the supplied query, if no buffer is supplied, memory will
 *   be allocated based on 'pgsql_thread___query_digests_max_query_length' and supplied query length.
 *
 * @return A pointer to the start of the supplied buffer, or the allocated memory containing the digest.
 */
char* pgsql_query_digest_and_first_comment(const char* const q, int q_len, char** const fst_cmnt, char* const buf, const options* opts) {
	// No DEBUG-only memset of the caller's buffer here: callers may pass a
	// buffer of exactly pgsql_query_digest_buffer_size() bytes, which can be
	// smaller than the 127 bytes a fixed-size clear would write (#6451).

	/* buffer to store first comment. */
	int d_max_len = get_digest_max_len(q_len, opts->max_query_length);
	const int res_max_len = get_result_buffer_len(d_max_len, opts);
	char* res = get_result_buffer(res_max_len, buf);

#ifdef DEBUG
	res[res_max_len] = 0;
#endif

	// state shared between all the parsing states
	struct pgsql_shared_st pgsql_shared_st;
	memset(&pgsql_shared_st, 0, sizeof(struct pgsql_shared_st));
	init_shared_st(&pgsql_shared_st, q, q_len, d_max_len, res);
	// With 'keep_comment' the digest can be longer than the query ('res_max_len' > 'd_max_len').
	pgsql_shared_st.res_max_len = res_max_len;

	// individual states for stages
	struct pgsql_stage_1_st pgsql_stage_1_st;
	memset(&pgsql_stage_1_st, 0, sizeof(struct pgsql_stage_1_st));
	init_stage_1_st(&pgsql_stage_1_st);
	struct pgsql_stage_2_st pgsql_stage_2_st;
	struct pgsql_stage_3_st pgsql_stage_3_st;
	struct pgsql_stage_4_st pgsql_stage_4_st;
	memset(&pgsql_stage_2_st, 0, sizeof(struct pgsql_stage_2_st));
	memset(&pgsql_stage_3_st, 0, sizeof(struct pgsql_stage_3_st));
	memset(&pgsql_stage_4_st, 0, sizeof(struct pgsql_stage_4_st));

	char min_digest_size = 0;

	// TODO: This may requires a stopping point, configurable or not, otherwise parsing can become slow for
	// very big queries that will require multiple compression stages for processing them. Instead if a
	// maximum number of iterations is imposed, those queries will stop being parsed before the maximum
	// compression, but the overhead can be greatly reduced. Example of these queries can be:
	//
	// ```
	//                                                             ˇ Query continues...
	// INSERT INTO db.table (colj-1,colk,...) VALUES (?,...),(?,...) ON DUPLICATE KEY UPDATE col1 = VALUES(col2) + VALUES(col3)')
	//                           'n' number of values ^      ^ 'm' number of repetitions
	// ```
	//
	// If 'n' and 'm' are big numbers, the number of iterations for performing the collapsing would totally be
	// dependent of: length(query) / max_query_digest_length. Most of this kind of query, will keep being
	// collapsed, since none of the iterations will fill the buffer, since all the new values will be
	// collapsed. Due to this, we might want to offer a way or limit to stop the iteration and offer a
	// trade off between compression and performance for very big queries.
	while (min_digest_size == 0) {
		stage_1_parsing(&pgsql_shared_st, &pgsql_stage_1_st, opts, fst_cmnt);
		stage_2_parsing(&pgsql_shared_st, &pgsql_stage_1_st, &pgsql_stage_2_st, opts);
		stage_3_parsing(&pgsql_shared_st, &pgsql_stage_1_st, &pgsql_stage_3_st, opts);
		stage_4_parsing(&pgsql_shared_st, &pgsql_stage_1_st, &pgsql_stage_4_st, opts);

		// compute the compression offset of the whole iteration
		pgsql_shared_st.gl_c_offset = pgsql_stage_1_st.pre_it_pos - pgsql_shared_st.res_cur_pos;
		if (
			pgsql_shared_st.q_cur_pos >= pgsql_shared_st.q_len ||
			digest_len_limit(&pgsql_shared_st, &pgsql_stage_1_st.pgsql_cmnt_type_1_st) <= (pgsql_shared_st.res_cur_pos - pgsql_shared_st.res_init_pos) ||
			pgsql_shared_st.gl_c_offset == 0
		) {
			min_digest_size = 1;
		} else {
			// we need to update the shared state for processing again from the previous ending point
			char* new_start_point = pgsql_shared_st.res_cur_pos;
			pgsql_shared_st.res_it_init_pos = new_start_point;
			pgsql_shared_st.res_cur_pos = new_start_point;
			pgsql_shared_st.res_pre_pos = new_start_point;
		}
	}

	final_stage(&pgsql_shared_st, &pgsql_stage_1_st, opts);

	return res;
}

static __attribute__((always_inline)) inline
enum pgsql_p_st process_literal_string_space_rm(pgsql_shared_st* pgsql_shared_st, pgsql_literal_string_st* str_st) {
	enum pgsql_p_st next_state = st_literal_string;

	// process the first delimiter
	if (str_st->delim_num == 0) {
		str_st->delim_char = *pgsql_shared_st->q;
		str_st->delim_num = 1;

		// TODO: Remove exp space replacement
		*pgsql_shared_st->res_cur_pos++ = *pgsql_shared_st->q;

		// consume the delimiter from the query
		pgsql_shared_st->q++;
		pgsql_shared_st->q_cur_pos++;
	}

	// need to be ignored case
	if(pgsql_shared_st->res_cur_pos > pgsql_shared_st->res_pre_pos + SIZECHAR)
	{
		if(
			(pgsql_shared_st->prev_char == '\\' && *pgsql_shared_st->q == '\\') || // to process '\\\\', '\\'
			(pgsql_shared_st->prev_char == '\\' && *pgsql_shared_st->q == str_st->delim_char) || // to process '\''
			(pgsql_shared_st->prev_char == str_st->delim_char && *pgsql_shared_st->q == str_st->delim_char) // to process ''''
		)
		{
			pgsql_shared_st->prev_char = 'X';
			pgsql_shared_st->q++;
			pgsql_shared_st->q_cur_pos++;

			return next_state;
		}
	}

	// satisfied closing string - swap string to ?
	if(
		*pgsql_shared_st->q == str_st->delim_char &&
		(pgsql_shared_st->d_max_len == pgsql_shared_st->q_cur_pos+1 || *(pgsql_shared_st->q + SIZECHAR) != str_st->delim_char)
	) {
		pgsql_shared_st->res_cur_pos = pgsql_shared_st->res_pre_pos;
		char* _p = pgsql_shared_st->res_pre_pos - 3;

		// remove '+|-' symbols before the found literal
		if ( _p >= pgsql_shared_st->res_init_pos && ( *(_p+2) == '-' || *(_p+2) == '+') ) {
			if (
				( *(_p+1) == ',' ) || ( *(_p+1) == '(' ) ||
				( ( *(_p+1) == ' ' ) && ( *_p == ',' || *_p == '(' ) )
			) {
				pgsql_shared_st->res_cur_pos--;
			}
		}

		// remove spaces before the found literal
		if ( _p >= pgsql_shared_st->res_init_pos && is_space_char(*(_p + 2))) {
			if  (
				( *(_p+1) == ',' ) || ( *(_p+1) == '(' ) || ( is_arithmetic_op(*(_p+1)) )
			) {
				if ( _p >= pgsql_shared_st->res_init_pos && ( *(_p+3) == '\''|| *(_p+3) == '"' )) {
					pgsql_shared_st->res_cur_pos--;
				}
			}
		}

		// place the replacement mark
		*pgsql_shared_st->res_cur_pos++ = '?';
		pgsql_shared_st->prev_char = '?';

		// don't copy this char if last
		if (pgsql_shared_st->d_max_len == pgsql_shared_st->q_cur_pos + 1) {
			pgsql_shared_st->copy_next_char = 0;
			// keep the same state, no token was found
			return next_state;
		}

		// reinit the string literal state
		str_st->delim_char = 0;
		str_st->delim_num = 0;

		// update the shared state
		pgsql_shared_st->prev_char = str_st->delim_char;
		if(pgsql_shared_st->q_cur_pos < pgsql_shared_st->d_max_len) {
			pgsql_shared_st->q++;
		}
		pgsql_shared_st->q_cur_pos++;

		// exit the literal parsing state
		next_state = st_no_mark_found;
	}

	return next_state;
}

static __attribute__((always_inline)) inline
enum pgsql_p_st process_literal_digit_space_rm(pgsql_shared_st* pgsql_shared_st, pgsql_literal_digit_st* digit_st, options* opts) {
	enum pgsql_p_st next_state = st_literal_number;

	// consume the first digit
	if (digit_st->first_digit == 1 && is_token_char(*(pgsql_shared_st->q-1)) && is_digit_char(*pgsql_shared_st->q)) {
		// place the previous position at the number start
		*pgsql_shared_st->res_cur_pos++ = *pgsql_shared_st->q;
		digit_st->first_digit = 0;

		pgsql_shared_st->q++;
		pgsql_shared_st->q_cur_pos++;
	}

	// is float
	if (
		*pgsql_shared_st->q == '.' || (*pgsql_shared_st->q == 'e' || *pgsql_shared_st->q == 'E') ||
		(
			(*pgsql_shared_st->q == '+' || *pgsql_shared_st->q == '-') &&
			(pgsql_shared_st->prev_char == 'e' || pgsql_shared_st->prev_char == 'E')
		)
	) {
		pgsql_shared_st->prev_char = *pgsql_shared_st->q;
		pgsql_shared_st->copy_next_char = 0;

		return next_state;
	}

	// token char or last char
	if (is_token_char(*pgsql_shared_st->q) || pgsql_shared_st->d_max_len == pgsql_shared_st->q_cur_pos + 1) {
		if (is_digit_string(pgsql_shared_st->res_pre_pos, pgsql_shared_st->res_cur_pos)) {
			pgsql_shared_st->res_cur_pos = pgsql_shared_st->res_pre_pos;

			char* _p = pgsql_shared_st->res_pre_pos - 3;

			// remove symbol and keep parenthesis or comma
			if (_p >= pgsql_shared_st->res_init_pos && ( *(_p+2) == '-' || *(_p+2) == '+') ) {
				if (
					( *(_p+1) == ',' ) || (*(_p+1) == '(') ||
					( (*(_p+1) == ' ') && (*_p == ',' || *_p == '(') )
				) {
					pgsql_shared_st->res_cur_pos--;
				}
			}

			// Remove spaces before number counting with possible '.' presence
			if (_p >= pgsql_shared_st->res_init_pos && *_p == '.' &&
				(*(_p+1) == ' ' || *(_p+1) == '.') &&
				(*(_p+2) == '-' || *(_p+2) == '+')
			) {
				if (*(_p + 1) == ' ') {
					pgsql_shared_st->res_cur_pos--;
				}
				pgsql_shared_st->res_cur_pos--;
			}

			// remove spaces after a opening bracket when followed by a number
			if (_p >= pgsql_shared_st->res_init_pos && *(_p+1) == '(' && *(_p+2) == ' ') {
				pgsql_shared_st->res_cur_pos--;
			}

			// remove spaces before number
			if (_p >= pgsql_shared_st->res_init_pos && is_space_char(*(_p + 2))) {
				// a point '.' can be found prior to a number in case of query grouping
				if ( _p >= pgsql_shared_st->res_init_pos &&
					(*(_p+1) == '-' || *(_p+1) == '+' || *(_p+1) == '*' || *(_p+1) == '/' ||
					 *(_p+1) == '%' || *(_p+1) == ',' || *(_p+1) == '.')
				) {
					pgsql_shared_st->res_cur_pos--;
				}
			}

			// place the replacement mark
			*pgsql_shared_st->res_cur_pos++ = '?';
			pgsql_shared_st->prev_char = '?';

			// don't copy this char if last
			if (pgsql_shared_st->d_max_len == pgsql_shared_st->q_cur_pos + 1) {
				pgsql_shared_st->copy_next_char = 0;
				// keep the same state, no token was found
				return next_state;
			}
		} else {
			// collapse any digits found in the string
			if (opts->replace_number) {
				int str_len = pgsql_shared_st->res_cur_pos - pgsql_shared_st->res_pre_pos + 1;
				int collapsed = 0;

				for (int i = 0; i < str_len; i++) {
					char* const c_p_r_t = ((char*)pgsql_shared_st->res_pre_pos + i);
					char* const n_p_r_t = ((char*)pgsql_shared_st->res_pre_pos + i + 1);

					if (is_digit_char(*c_p_r_t) && is_digit_char(*n_p_r_t)) {
						memmove(c_p_r_t, c_p_r_t + 1, str_len - i);
						collapsed += 1;
					}
				}

				pgsql_shared_st->res_cur_pos -= collapsed;

				int new_str_len = pgsql_shared_st->res_cur_pos - pgsql_shared_st->res_pre_pos + 1;
				for (int i = 0; i < new_str_len; i++) {
					char* const c_p_r_t = ((char*)pgsql_shared_st->res_cur_pos + i);
					if (is_digit_char(*c_p_r_t)) {
						*c_p_r_t = '?';
					}
				}
			}
		}

		next_state = st_no_mark_found;
	}

	return next_state;
}

char* pgsql_query_strip_comments(char *s, int _len, bool lowercase) {
	int i = 0;
	int len = _len;
	char *r = (char *) malloc(len + SIZECHAR);
	char *p_r = r;
	char *p_r_t = r;

	char prev_char = 0;

	char flag = 0;

	char fns=0;

	while(i < len)
	{
		// =================================================
		// START - read token char and set flag what's going on.
		// =================================================
		if(flag == 0)
		{
			// store current position
			p_r_t = p_r;

			// comment type 1 - start with '/*'
			if(prev_char == '/' && *s == '*')
			{
				flag = 1;
			}

			// comment type 2 - start with '--'
			else if(prev_char == '-' && *s == '-')
			{
				flag = 2;
			}
			// not above case - remove duplicated space char
			else
			{
				flag = 0;
				if (fns==0 && is_space_char(*s)) {
					s++;
					i++;
					continue;
				}
				if (fns==0) fns=1;
				if(is_space_char(prev_char) && is_space_char(*s)){
					prev_char = ' ';
					*p_r = ' ';
					s++;
					i++;
					continue;
				}
			}
		}

		// =================================================
		// PROCESS and FINISH - do something on each case
		// =================================================
		else
		{
			// --------
			// comment
			// --------
			if(
				// comment type 1 - /* .. */
				(flag == 1 && prev_char == '*' && *s == '/') 
				||
				// comment type 2 - --... \n
				(flag == 2 && (*s == '\n' || *s == '\r' || (i == len -1) ))
			)
			{
				p_r = p_r_t;
				if (flag == 1 || (i == len -1)) {
					p_r -= SIZECHAR;
				}
				prev_char = ' ';
				flag = 0;
				s++;
				i++;
				continue;
			}
		}

		// =================================================
		// COPY CHAR
		// =================================================
		// convert every space char to ' '
		if (lowercase==false) {
			*p_r++ = !is_space_char(*s) ? *s : ' ';
		} else {
			*p_r++ = !is_space_char(*s) ? (tolower(*s)) : ' ';
		}
		prev_char = *s++;

		i++;
	}

	// remove a trailing space
	if (p_r>r) {
		char *e=p_r;
		e--;
		if (*e==' ') {
			*e=0;
		}
	}

	*p_r = 0;

	return r;
}

char* pgsql_query_digest_first_stage(const char* const q, int q_len, char** const fst_cmnt, char* const buf) {
	/* buffer to store first comment. */
	// global options
	options opts;
	get_pgsql_options(&opts);

	int d_max_len = get_digest_max_len(q_len, opts.max_query_length);
	// Sized as in pgsql_query_digest_and_first_comment(): with 'keep_comment' the digest
	// can be longer than the query, so the separator spaces need room too.
	const int res_max_len = get_result_buffer_len(d_max_len, &opts);
	char* res = get_result_buffer(res_max_len, buf);

	// state shared between all the parsing states
	struct pgsql_shared_st pgsql_shared_st;
	memset(&pgsql_shared_st, 0, sizeof(struct pgsql_shared_st));
	init_shared_st(&pgsql_shared_st, q, q_len, d_max_len, res);
	pgsql_shared_st.res_max_len = res_max_len;

	struct pgsql_stage_1_st pgsql_stage_1_st;
	memset(&pgsql_stage_1_st, 0, sizeof(struct pgsql_stage_1_st));
	init_stage_1_st(&pgsql_stage_1_st);

	// perform just the first stage parsing
	stage_1_parsing(&pgsql_shared_st, &pgsql_stage_1_st, &opts, fst_cmnt);

	final_stage(&pgsql_shared_st, &pgsql_stage_1_st, &opts);

	return res;
}

char* pgsql_query_digest_second_stage(const char* const q, int q_len, char** const fst_cmnt, char* const buf) {
	/* buffer to store first comment. */
	// global options
	options opts;
	get_pgsql_options(&opts);

	int d_max_len = get_digest_max_len(q_len, opts.max_query_length);
	// Sized as in pgsql_query_digest_and_first_comment(): with 'keep_comment' the digest
	// can be longer than the query, so the separator spaces need room too.
	const int res_max_len = get_result_buffer_len(d_max_len, &opts);
	char* res = get_result_buffer(res_max_len, buf);

	// state shared between all the parsing states
	struct pgsql_shared_st pgsql_shared_st;
	memset(&pgsql_shared_st, 0, sizeof(struct pgsql_shared_st));
	init_shared_st(&pgsql_shared_st, q, q_len, d_max_len, res);
	pgsql_shared_st.res_max_len = res_max_len;

	struct pgsql_stage_1_st pgsql_stage_1_st;
	memset(&pgsql_stage_1_st, 0, sizeof(struct pgsql_stage_1_st));
	init_stage_1_st(&pgsql_stage_1_st);
	struct pgsql_stage_2_st pgsql_stage_2_st;
	memset(&pgsql_stage_2_st, 0, sizeof(struct pgsql_stage_2_st));

	// perform just the first stage parsing
	stage_1_parsing(&pgsql_shared_st, &pgsql_stage_1_st, &opts, fst_cmnt);

	// second stage parsing
	stage_2_parsing(&pgsql_shared_st, &pgsql_stage_1_st, &pgsql_stage_2_st, &opts);

	final_stage(&pgsql_shared_st, &pgsql_stage_1_st, &opts);

	return res;
}

char* pgsql_query_digest_and_first_comment_2(const char* const q, int q_len, char** const fst_cmnt, char* const buf) {
	// global options
	options opts;
	get_pgsql_options(&opts);
	return pgsql_query_digest_and_first_comment(q, q_len, fst_cmnt, buf, &opts);
}

char* pgsql_query_digest_and_first_comment_one_it(char* q, int q_len, char** fst_cmnt, char* buf) {
	// No DEBUG-only memset of the caller's buffer here: callers may pass a
	// buffer of exactly pgsql_query_digest_buffer_size() bytes, which can be
	// smaller than the 127 bytes a fixed-size clear would write (#6451).

	// global options
	options opts;
	get_pgsql_options(&opts);

	int d_max_len = get_digest_max_len(q_len, opts.max_query_length);
	// Sized as in pgsql_query_digest_and_first_comment(): with 'keep_comment' the digest
	// can be longer than the query, so the separator spaces need room too.
	const int res_max_len = get_result_buffer_len(d_max_len, &opts);
	char* res = get_result_buffer(res_max_len, buf);

	// state shared between all the parsing states
	struct pgsql_shared_st pgsql_shared_st;
	memset(&pgsql_shared_st, 0, sizeof(struct pgsql_shared_st));
	pgsql_shared_st.q = q;
	pgsql_shared_st.q_len = q_len;
	pgsql_shared_st.d_max_len = d_max_len;
	pgsql_shared_st.res_max_len = res_max_len;
	pgsql_shared_st.res_init_pos = res;
	pgsql_shared_st.res_it_init_pos = res;
	pgsql_shared_st.res_cur_pos = res;
	pgsql_shared_st.res_pre_pos = res;

	// state required between different iterations of special parsing states
	struct pgsql_cmnt_type_1_st c_t_1_st;
	struct pgsql_literal_string_st literal_str_st;
	struct pgsql_literal_digit_st pgsql_literal_digit_st;
	struct pgsql_dollar_quote_string_st dollar_str_st;
	struct pgsql_typecast_st typecast_st;
	struct pgsql_array_literal_st array_st;
	struct pgsql_quoted_identifier_st quoted_iden_st;
	memset(&c_t_1_st, 0, sizeof(struct pgsql_cmnt_type_1_st));
	memset(&literal_str_st, 0, sizeof(struct pgsql_literal_string_st));
	memset(&pgsql_literal_digit_st, 0, sizeof(struct pgsql_literal_digit_st));
	memset(&dollar_str_st, 0, sizeof(struct pgsql_dollar_quote_string_st));
	memset(&typecast_st, 0, sizeof(struct pgsql_typecast_st));
	memset(&array_st, 0, sizeof(struct pgsql_array_literal_st));
	memset(&quoted_iden_st, 0, sizeof(struct pgsql_quoted_identifier_st));

	enum pgsql_p_st cur_st = st_no_mark_found;

	// start char consumption
	while (pgsql_shared_st.q_cur_pos < d_max_len) {
		if (cur_st == st_no_mark_found) {
			// update the last position over the return buffer to be the current position
			pgsql_shared_st.res_pre_pos = pgsql_shared_st.res_cur_pos;
			cur_st = get_next_st(&opts, &pgsql_shared_st);

			// if next st isn't 'no_mark_found' transition to it without consuming current char
			if (cur_st != st_no_mark_found) {
				continue;
			}
			else {
				// generic space removal operations
				// ================================
				// Removal of spaces that doesn't belong to any particular parsing state.

				// ignore all the leading spaces
				if (pgsql_shared_st.res_cur_pos == pgsql_shared_st.res_init_pos && is_space_char(*pgsql_shared_st.q)) {
					pgsql_shared_st.q++;
					pgsql_shared_st.q_cur_pos++;
					continue;
				}

				// suppress all the double spaces.
				// ==============================
				//
				// The suppression is performed using the address of the second space found as the
				// pivoting point for further space suppression in the result buffer:
				//
				// ```
				// Q: `SELECT\s\s  1`
				//              ^ address used to be replaced by next char
				// ```
				if (is_space_char(pgsql_shared_st.prev_char) && is_space_char(*pgsql_shared_st.q)) {
					// if current position in result buffer is the first space found, we move to the next
					// position, in order to respect the first space char.
					if (!is_space_char(*(pgsql_shared_st.res_cur_pos - 1))) {
						pgsql_shared_st.res_cur_pos++;
					}

					pgsql_shared_st.prev_char = ' ';
					*pgsql_shared_st.res_cur_pos = ' ';

					pgsql_shared_st.q++;
					pgsql_shared_st.q_cur_pos++;
					continue;
				}

				{
					char* p = pgsql_shared_st.res_cur_pos - 2;

					// suppress spaces before arithmetic operators
					if (p >= pgsql_shared_st.res_init_pos && is_space_char(pgsql_shared_st.prev_char) && is_arithmetic_op(*pgsql_shared_st.q)) {
						if (*p == '?') {
							pgsql_shared_st.prev_char = *pgsql_shared_st.q;
							--pgsql_shared_st.res_cur_pos;
							*pgsql_shared_st.res_cur_pos++ = *pgsql_shared_st.q;

							pgsql_shared_st.q++;
							pgsql_shared_st.q_cur_pos++;
							continue;
						}
					}
					// suppress spaces before and after commas
					if (
						p >= pgsql_shared_st.res_init_pos && is_space_char(pgsql_shared_st.prev_char) &&
						((*pgsql_shared_st.q == ',') || (*p == ','))
						) {
						if (*pgsql_shared_st.q == ',') {
							--pgsql_shared_st.res_cur_pos;
							*pgsql_shared_st.res_cur_pos++ = *pgsql_shared_st.q;

							pgsql_shared_st.prev_char = ',';
							pgsql_shared_st.q++;
							pgsql_shared_st.q_cur_pos++;
						}
						else {
							pgsql_shared_st.prev_char = ',';
							--pgsql_shared_st.res_cur_pos;
						}
						continue;
					}
					// suppress spaces before closing brackets when grouping or mark is present
					if (
						p >= pgsql_shared_st.res_init_pos && (*p == '.' || *p == '?') &&
						is_space_char(pgsql_shared_st.prev_char) && (*pgsql_shared_st.q == ')')
						) {
						pgsql_shared_st.prev_char = *pgsql_shared_st.q;
						--pgsql_shared_st.res_cur_pos;
						*pgsql_shared_st.res_cur_pos++ = *pgsql_shared_st.q;

						pgsql_shared_st.q++;
						pgsql_shared_st.q_cur_pos++;
						continue;
					}
				}

				// copy the current char
				copy_next_char(&pgsql_shared_st, &opts);
			}
		} else {
			if (cur_st == st_cmnt_type_1) {
				// by default, we don't copy the next char for comments
				pgsql_shared_st.copy_next_char = 0;
				cur_st = process_cmnt_type_1(&opts, &pgsql_shared_st, &c_t_1_st, fst_cmnt);
				if (cur_st == st_no_mark_found) {
					pgsql_shared_st.copy_next_char = 1;
					continue;
				}
			} else if (cur_st == st_cmnt_type_2) {
				pgsql_shared_st.copy_next_char = 0;
				cur_st = process_cmnt_type_2(&pgsql_shared_st);
				if (cur_st == st_no_mark_found) {
					pgsql_shared_st.copy_next_char = 1;
					continue;
				}
			} else if (cur_st == st_literal_string) {
				pgsql_shared_st.copy_next_char = 1;
				cur_st = process_literal_string_space_rm(&pgsql_shared_st, &literal_str_st);
				if (cur_st == st_no_mark_found) {
					pgsql_shared_st.copy_next_char = 1;
					continue;
				}
			} else if (cur_st == st_literal_number) {
				pgsql_shared_st.copy_next_char = 1;
				cur_st = process_literal_digit_space_rm(&pgsql_shared_st, &pgsql_literal_digit_st, &opts);
				if (cur_st == st_no_mark_found) {
					pgsql_literal_digit_st.first_digit = 1;
					pgsql_shared_st.copy_next_char = 1;
					continue;
				}
			} else if (cur_st == st_dollar_quote_string) {
				pgsql_shared_st.copy_next_char = 1;
				cur_st = process_dollar_quote_string(&pgsql_shared_st, &dollar_str_st);
				if (cur_st == st_no_mark_found) {
					pgsql_shared_st.copy_next_char = 1;
					continue;
				}
			}

			if (pgsql_shared_st.copy_next_char) {
				copy_next_char(&pgsql_shared_st, &opts);
			}
			else {
				// if we do not copy we skip the next char, but copy it to `prev_char`
				pgsql_shared_st.prev_char = *pgsql_shared_st.q++;
				pgsql_shared_st.q_cur_pos++;
			}
		}
	}

	// remove all trailing whitespaces
	// ===============================
	//
	// Final spaces left by comments which are never collapsed, ex:
	//
	// ```
	// Q: `select 1.1   -- final_comment  \n`
	// D: `select ?  `
	//              ^ never collapsed
	// ```
	if (pgsql_shared_st.res_cur_pos > pgsql_shared_st.res_it_init_pos) {
		char* wspace = pgsql_shared_st.res_cur_pos - 1;
		while (*wspace == ' ') {
			wspace--;
		}
		wspace++;
		*wspace = '\0';
	}

	// place the final null terminator
	*pgsql_shared_st.res_cur_pos = 0;

	return res;
}

bool pgsql_stmt_first_keyword_is(const char* text, const char* keyword) {
	if (text == NULL || keyword == NULL) return false;
	const size_t klen = strlen(keyword);
	if (klen == 0) return false;
	if (strncasecmp(text, keyword, klen) != 0) return false;
	const char c = text[klen];
	return !(isalnum((unsigned char)c) || c == '_' || c == '$');
}

// `p` points at "/*". Returns what follows the matching "*/", or NULL when there is none.
// PostgreSQL nests block comments, so the depth is tracked.
static const char* pgsql_skip_block_comment(const char* p) {
	int depth = 1;
	p += 2;
	while (depth > 0 && *p != '\0') {
		if (p[0] == '/' && p[1] == '*') { depth++; p += 2; }
		else if (p[0] == '*' && p[1] == '/') { depth--; p += 2; }
		else p++;
	}
	return (depth > 0) ? NULL : p;
}

const char* pgsql_stmt_skip_lead(const char* text, const char** lost) {
	if (lost != NULL) *lost = NULL;
	if (text == NULL) return NULL;
	const char* p = text;
	for (;;) {
		while (isspace((unsigned char)*p)) p++;
		if (p[0] == '/' && p[1] == '*') {
			const char* end = pgsql_skip_block_comment(p);
			if (end == NULL) {
				if (lost != NULL) *lost = p;
				return NULL;
			}
			p = end;
		} else if (p[0] == '-' && p[1] == '-') {
			p = strpbrk(p, "\n\r");   // as PostgreSQL's {comment} ends
			if (p == NULL) return NULL;
		} else {
			return (*p != '\0') ? p : NULL;
		}
	}
}

const char* pgsql_digest_next_stmt(const char* stmt, const char** lost) {
	if (lost != NULL) *lost = NULL;
	if (stmt == NULL) return NULL;
	const char* p = stmt;
	while ((p = strpbrk(p, ";\"'/")) != NULL) {
		const char c = *p;
		if (c == ';') {
			return pgsql_stmt_skip_lead(p + 1, lost);
		}
		const char* end = NULL;
		if (c == '/') {
			// Only a block comment hides a ';', and only with query_digests_keep_comment.
			if (p[1] != '*') { p++; continue; }
			end = pgsql_skip_block_comment(p);
		} else {
			// A quoted identifier (kept by the digest) or a literal: a doubled quote inside
			// it simply closes it and opens another, which the next round skips the same way.
			end = strchr(p + 1, c);
			if (end != NULL) end++;
		}
		if (end == NULL) {
			if (lost != NULL) *lost = p;
			return NULL;
		}
		p = end;
	}
	return NULL;
}

bool pgsql_text_has_word(const char* text, const char* keyword) {
	if (text == NULL) return false;
	for (const char* p = text; *p != '\0'; p++) {
		if (p != text) {
			const char b = p[-1];
			if (isalnum((unsigned char)b) || b == '_' || b == '$') continue;
		}
		if (pgsql_stmt_first_keyword_is(p, keyword)) return true;
	}
	return false;
}

// isalnum() of the C locale, without the libc call: this runs at every '_' of every digest.
static inline bool pgsql_ident_char(char c) {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '$';
}

// What pgsql_digest_scan() looks for, in one walk over the digest. Adding a target is adding a
// row. Keywords that begin a statement:
static const struct { const char* word; uint32_t bit; } pgsql_scan_stmt_targets[] = {
	{ "LISTEN", PGSQL_SCAN_LISTEN },
	{ "DO", PGSQL_SCAN_DO },
	{ "PREPARE", PGSQL_SCAN_PREPARE },
	{ "CREATE", PGSQL_SCAN_TEMP_OBJECT | PGSQL_SCAN_SEQUENCE },   // either: pgsql_scan_create() tells which
};
// Keywords that begin a statement after the first, for PGSQL_SCAN_SET_RESET.
static const char* const pgsql_scan_later_keywords[] = {
	"SET", "RESET", "BEGIN", "START", "COMMIT", "END", "ROLLBACK", "ABORT", "SAVEPOINT", "RELEASE", "PREPARE",
};
// Whole words anywhere outside comments and literals (a quoted identifier equal to one counts).
// `prev` and `next` are the letters around the word's first '_': most '_' of a digest (created_at, user_type) are
// let go on them.
// ponytail: a word target must contain '_' -- the digest walk only stops at '_' to look for
// words. A target without one needs another stop character in pgsql_digest_scan().
static constexpr struct { const char* word; size_t len; char prev; char next; uint32_t bit; } pgsql_scan_word_targets[] = {
	{ "set_config", 10, 't', 'c', PGSQL_SCAN_SET_CONFIG },
	{ "pg_settings", 11, 'g', 's', PGSQL_SCAN_PG_SETTINGS },
	{ "pg_advisory_lock", 16, 'g', 'a', PGSQL_SCAN_ADVISORY_LOCK },
	{ "pg_advisory_lock_shared", 23, 'g', 'a', PGSQL_SCAN_ADVISORY_LOCK },
	{ "pg_try_advisory_lock", 20, 'g', 't', PGSQL_SCAN_ADVISORY_LOCK },
	{ "pg_try_advisory_lock_shared", 27, 'g', 't', PGSQL_SCAN_ADVISORY_LOCK },
};

// Two cheap tests settle most words and most '_' without going through the table.
static constexpr size_t pgsql_scan_word_min_len = 10;
static constexpr bool pgsql_scan_word_prev(char c) { return c == 'g' || c == 't'; }
static constexpr bool pgsql_scan_word_targets_pass() {
	for (const auto& t : pgsql_scan_word_targets) {
		if (t.len < pgsql_scan_word_min_len || !pgsql_scan_word_prev(t.prev)) return false;
	}
	return true;
}
static_assert(pgsql_scan_word_targets_pass(), "a word target would be skipped: extend the two tests above");

// Word targets equal to the word [w, w + len), any case.
static uint32_t pgsql_scan_word(const char* w, size_t len) {
	if (len < pgsql_scan_word_min_len) return 0;
	uint32_t bits = 0;
	for (const auto& t : pgsql_scan_word_targets) {
		if (t.len == len && strncasecmp(w, t.word, len) == 0) bits |= t.bit;
	}
	return bits;
}

// Moves `s` past `word`, and past any whitespace and comments after it, when it stands there. For a digest and raw
// query text alike. `s` is NULL at the end of the text.
static bool pgsql_skip_word(const char*& s, const char* word) {
	if (s == NULL || pgsql_stmt_first_keyword_is(s, word) == false) return false;
	s = pgsql_stmt_skip_lead(s + strlen(word), NULL);
	return true;
}

// CREATE [OR REPLACE] [LOCAL|GLOBAL] [TEMP|TEMPORARY] <object>: what it leaves on the connection.
static uint32_t pgsql_scan_create(const char* s) {
	if (pgsql_skip_word(s, "CREATE") == false) return 0;
	if (pgsql_skip_word(s, "OR")) pgsql_skip_word(s, "REPLACE");
	if (pgsql_skip_word(s, "LOCAL") == false) pgsql_skip_word(s, "GLOBAL");
	const uint32_t temp = (pgsql_skip_word(s, "TEMP") || pgsql_skip_word(s, "TEMPORARY")) ? PGSQL_SCAN_TEMP_OBJECT : 0;
	// A temporary sequence is both: DISCARD SEQUENCES clears its cached values, only DISCARD TEMP drops it.
	return pgsql_skip_word(s, "SEQUENCE") ? temp | PGSQL_SCAN_SEQUENCE : temp;
}

// PREPARE TRANSACTION 'id' (two-phase commit) leaves no prepared statement. A statement can be named transaction
// (PREPARE transaction AS ..), so the literal, '?' in a digest, tells.
static bool pgsql_scan_prepare_transaction(const char* s) {
	return pgsql_skip_word(s, "PREPARE") && pgsql_skip_word(s, "TRANSACTION") && s != NULL && (*s == '?' || *s == '\'');
}

uint32_t pgsql_released_state(const char* text, bool* alone) {
	const char* s = pgsql_stmt_skip_lead(text, NULL);
	uint32_t bits = 0;
	if (pgsql_skip_word(s, "DISCARD")) {
		if (pgsql_skip_word(s, "TEMP") || pgsql_skip_word(s, "TEMPORARY")) bits = PGSQL_SCAN_TEMP_OBJECT;
		else if (pgsql_skip_word(s, "SEQUENCES")) bits = PGSQL_SCAN_SEQUENCE;
	} else if (pgsql_skip_word(s, "SELECT")) {
		if (pgsql_skip_word(s, "pg_catalog") && s != NULL && *s == '.') s = pgsql_stmt_skip_lead(s + 1, NULL);
		if (pgsql_skip_word(s, "pg_advisory_unlock_all")) {
			for (const char c : { '(', ')' }) {
				if (s == NULL || *s != c) return 0;
				s = pgsql_stmt_skip_lead(s + 1, NULL);
			}
			bits = PGSQL_SCAN_ADVISORY_LOCK;
		}
	}
	// More words, such as a WHERE or a second column, make it another statement.
	if (s != NULL && *s != ';') return 0;
	*alone = s == NULL || pgsql_stmt_skip_lead(s + 1, NULL) == NULL;
	return bits;
}

// Statement targets the statement at `s` begins with. The first letter is compared before the
// whole keyword (`| 0x20` lowercases an ASCII letter).
static uint32_t pgsql_scan_stmt_start(const char* s) {
	if (s == NULL) return 0;
	uint32_t bits = 0;
	for (const auto& t : pgsql_scan_stmt_targets) {
		if ((s[0] | 0x20) == (t.word[0] | 0x20) && pgsql_stmt_first_keyword_is(s, t.word)) bits |= t.bit;
	}
	if (bits & PGSQL_SCAN_TEMP_OBJECT) return pgsql_scan_create(s);
	return ((bits & PGSQL_SCAN_PREPARE) && pgsql_scan_prepare_transaction(s)) ? 0 : bits;
}

// PGSQL_SCAN_SET_RESET when the statement at `s`, not the first of its query, begins with one of
// pgsql_scan_later_keywords.
static uint32_t pgsql_scan_later_stmt(const char* s) {
	if (s == NULL) return 0;
	for (const char* k : pgsql_scan_later_keywords) {
		if ((s[0] | 0x20) == (k[0] | 0x20) && pgsql_stmt_first_keyword_is(s, k)) return PGSQL_SCAN_SET_RESET;
	}
	return 0;
}

// U&"..." is a name written with escapes: U&"set\005fconfig" is set_config. Its letters cannot
// be compared, so it stands for both names. Not for the advisory lock functions: that bit keeps the
// connection, and any U&"..." name would. `q` points at the '"'.
static uint32_t pgsql_scan_unicode_name(const char* text, const char* q) {
	if (q - text < 2 || q[-1] != '&' || (q[-2] | 0x20) != 'u') return 0;
	return PGSQL_SCAN_SET_CONFIG | PGSQL_SCAN_PG_SETTINGS;
}

uint32_t pgsql_text_find_words(const char* text, size_t len, uint32_t targets) {
	if (text == NULL) return 0;
	uint32_t bits = 0;
	// The offset is checked before the byte: nothing past `len` is read.
	auto more = [&](const char* p) { return (size_t)(p - text) < len && *p != '\0'; };
	// PGSQL_SCAN_SET_RESET: every statement after the first follows a ';'. One inside a literal or a comment
	// counts as well, and the full digest then tells. later_at() looks past the whitespace and comments right
	// after a ';', on a pointer of its own: the walk goes on right after the ';' and still reads every word there.
	// A ';' inside those comments counts too, and ends the lookahead: no lookahead reads past the next ';', so
	// the walk stays linear (";--;--.." or ";/*;/*.." made every ';' skip to the end).
	// PGSQL_SCAN_PREPARE is looked for the same way, and at the start of the text.
	auto later_at = [&](const char* x) -> uint32_t {
		const uint32_t any = PGSQL_SCAN_SET_RESET | PGSQL_SCAN_PREPARE;
		while (more(x)) {
			if (isspace((unsigned char)*x)) {
				x++;
			} else if (*x == '-' && more(x + 1) && x[1] == '-') {
				for (; more(x) && *x != '\n' && *x != '\r'; x++) {
					if (*x == ';') return any;
				}
			} else if (*x == '/' && more(x + 1) && x[1] == '*') {
				for (int depth = 0; more(x);) {
					if (*x == ';') return any;
					if (*x == '/' && more(x + 1) && x[1] == '*') { depth++; x += 2; }
					else if (*x == '*' && more(x + 1) && x[1] == '/') { x += 2; if (--depth == 0) break; }
					else x++;
				}
			} else {
				break;
			}
		}
		const char* w = x;
		while (more(x) && pgsql_ident_char(*x)) x++;
		for (const char* k : pgsql_scan_later_keywords) {
			if ((size_t)(x - w) == strlen(k) && strncasecmp(w, k, x - w) == 0)
				return strcmp(k, "PREPARE") == 0 ? any : (uint32_t)PGSQL_SCAN_SET_RESET;
		}
		return 0;
	};
	// Whether the CREATE that ends at `x` can be one pgsql_scan_create() reports: the word alone is common in data.
	// A comment between the words counts, and the full digest then tells.
	auto creates_state = [&](const char* x) {
		for (;;) {
			while (more(x) && isspace((unsigned char)*x)) x++;
			if (more(x) && more(x + 1) && ((x[0] == '/' && x[1] == '*') || (x[0] == '-' && x[1] == '-'))) return true;
			const char* w = x;
			while (more(x) && pgsql_ident_char(*x)) x++;
			auto is = [&](const char* k) { return (size_t)(x - w) == strlen(k) && strncasecmp(w, k, x - w) == 0; };
			if (is("TEMP") || is("TEMPORARY") || is("SEQUENCE")) return true;
			if (!is("OR") && !is("REPLACE") && !is("LOCAL") && !is("GLOBAL")) return false;
		}
	};
	const uint32_t later = targets & (PGSQL_SCAN_SET_RESET | PGSQL_SCAN_PREPARE);
	if (targets & PGSQL_SCAN_PREPARE) bits |= later_at(text) & PGSQL_SCAN_PREPARE;
	for (const char* p = text; more(p);) {
		if (*p == ';') {
			if (later & ~bits) bits |= later_at(p + 1);
			p++;
			continue;
		}
		if (*p == '"') bits |= pgsql_scan_unicode_name(text, p);
		if (!pgsql_ident_char(*p)) { p++; continue; }
		const char* w = p;
		while (more(p) && pgsql_ident_char(*p)) p++;
		bits |= pgsql_scan_word(w, p - w);
		for (const auto& t : pgsql_scan_stmt_targets) {
			if ((w[0] | 0x20) != (t.word[0] | 0x20) || t.bit == PGSQL_SCAN_PREPARE) continue;   // PREPARE: later_at()
			if ((size_t)(p - w) == strlen(t.word) && strncasecmp(w, t.word, p - w) == 0 &&
				((t.bit & PGSQL_SCAN_TEMP_OBJECT) == 0 || creates_state(p))) bits |= t.bit;
		}
	}
	return bits & targets;
}

uint32_t pgsql_digest_scan(const char* digest) {
	if (digest == NULL) return 0;
	const char* lost = NULL;
	const char* p = pgsql_stmt_skip_lead(digest, &lost);
	uint32_t found = pgsql_scan_stmt_start(p);
	// The walk of pgsql_digest_next_stmt(), stopping at '_' as well to look at the word around it.
	while (p != NULL && (p = strpbrk(p, ";\"'/_")) != NULL) {
		const char c = *p;
		if (c == ';') {
			p = pgsql_stmt_skip_lead(p + 1, &lost);
			// A kept comment cut short hides the start of the statement after the ';': it may be a SET or a reset.
			if (lost != NULL) found |= PGSQL_SCAN_SET_RESET;
			found |= pgsql_scan_stmt_start(p) | pgsql_scan_later_stmt(p);
			continue;
		}
		if (c == '_') {
			const char prev = p > digest ? p[-1] | 0x20 : 0;
			if (!pgsql_scan_word_prev(prev)) { p++; continue; }
			const char next = p[1] | 0x20;
			bool maybe = false;
			for (const auto& t : pgsql_scan_word_targets) maybe |= (prev == t.prev && next == t.next);
			if (!maybe) { p++; continue; }
			const char* w = p;
			while (w > digest && pgsql_ident_char(w[-1])) w--;
			p++;
			while (pgsql_ident_char(*p)) p++;
			found |= pgsql_scan_word(w, p - w);
			continue;
		}
		const char* end = NULL;
		if (c == '/') {
			// Only a block comment hides a word or a ';', and only with query_digests_keep_comment.
			if (p[1] != '*') { p++; continue; }
			end = pgsql_skip_block_comment(p);
		} else {
			// A quoted identifier (kept by the digest) or a literal. A doubled quote inside closes
			// it and opens another, which the next round skips the same way.
			end = strchr(p + 1, c);
			if (end != NULL) {
				if (c == '"') found |= pgsql_scan_word(p + 1, end - p - 1) | pgsql_scan_unicode_name(digest, p);
				end++;
			}
		}
		if (end == NULL) {
			lost = p;
			break;
		}
		p = end;
	}
	// From an unterminated comment or quote on, the statements cannot be told apart, so every
	// target counts wherever it stands as a word -- inside that comment's own kept text as
	// well, since `lost` points at its opening "/*". A false match is the safe side of being wrong.
	if (lost != NULL && pgsql_text_has_word(lost, "PREPARE")) found |= PGSQL_SCAN_PREPARE;
	return found | pgsql_text_find_words(lost);
}

char* pgsql_query_full_digest(const char* query) {
	if (query == NULL) return NULL;
	const size_t len = strlen(query);
	if (len > INT_MAX) return NULL;
	options opts;
	get_pgsql_options(&opts);
	// As long as the query: nothing is cut. Comments are not needed to find statements.
	opts.max_query_length = (int)len;
	opts.keep_comment = false;
	char* fst_cmnt = NULL;
	char* digest = pgsql_query_digest_and_first_comment(query, (int)len, &fst_cmnt, NULL, &opts);
	free(fst_cmnt);
	return digest;
}

uint32_t pgsql_query_scan(const char* digest, const char* query, uint32_t targets) {
	if (digest != NULL && *digest != '\0') {
		// The digest buffer is as long as the query up to query_digests_max_query_length, so
		// only the digest of a longer query can have been cut short.
		if (query == NULL || strnlen(query, (size_t)pgsql_thread___query_digests_max_query_length + 1) <=
			(size_t)pgsql_thread___query_digests_max_query_length) {
			uint32_t found = pgsql_digest_scan(digest) & targets;
			// The digest reads \' as an escaped quote in every string. With standard_conforming_strings (the
			// default) 'C:\' ends at its quote, and the digest swallows the statements after it. The text is read
			// then: a false match costs a classify_multi_stmts() that finds nothing.
			if ((targets & PGSQL_SCAN_SET_RESET) && (found & PGSQL_SCAN_SET_RESET) == 0 && query != NULL &&
				strchr(query, '\\') != NULL)
				found |= pgsql_text_find_words(query, SIZE_MAX, PGSQL_SCAN_SET_RESET);
			return found;
		}
	}
	// No digest, or one that may miss trailing statements. Only a query holding a target word
	// at all is digested in full, so the common case costs one scan of the text.
	const uint32_t words = pgsql_text_find_words(query, SIZE_MAX, targets);
	if (words == 0) return 0;
	// The first statement is also read from the text itself, by pgsql_stmt_skip_lead(), so the
	// gate does not rest on the digest tokenizer alone for it. Before the tokenizer read
	// nested comments the way PostgreSQL does, "/*/*n*/*/LISTEN ch" digested to nothing.
	uint32_t found = pgsql_scan_stmt_start(pgsql_stmt_skip_lead(query, NULL)) & words;
	if (found == words) return found;
	char* full = pgsql_query_full_digest(query);
	if (full == NULL) return words; // cannot be told apart: fail closed
	found |= pgsql_digest_scan(full);
	free(full);
	return found & targets;
}

std::vector<std::string_view> pgsql_split_statements(const char* query, size_t len, bool backslash_escapes,
	bool* atomic_body) {
	std::vector<std::string_view> out;
	if (atomic_body != NULL) *atomic_body = false;
	if (query == NULL) return out;
	out.reserve(8);   // one allocation for the usual query, not one per doubling
	const char* const end = query + strnlen(query, len);
	// A byte of a name, as PostgreSQL's scanner reads one: every byte >= 0x80 is.
	auto ident = [](char c) { return pgsql_ident_char(c) || (unsigned char)c >= 0x80; };
	auto is = [](std::string_view w, const char* k) { return w.size() == strlen(k) && strncasecmp(w.data(), k, w.size()) == 0; };
	// The statement being read: its first and one past its last byte that is no whitespace or comment.
	const char* first = NULL;
	const char* last = NULL;
	// As psql reads it, a ';' ends a statement only outside parentheses (CREATE RULE .. DO (a; b)) and outside
	// the BEGIN ATOMIC .. END body of CREATE [OR REPLACE] FUNCTION|PROCEDURE (`atomic`, which CASE .. END nests in).
	// `head` follows the statement's first words to that CREATE: 1 after CREATE, 2 after OR, 3 after REPLACE,
	// 4 for a routine, -1 for anything else.
	int parens = 0, atomic = 0, head = 0;
	bool after_begin = false;
	// One past the last E'..' literal: a literal that continues it ('a'\n'b') is the same E'..' literal and keeps
	// its escapes. PostgreSQL's {quotecontinue} (scan.l): between the two quotes only spaces and "--" comments,
	// with at least one newline. PostgreSQL 17 counts \v as a space ([ \t\n\r\f\v]); 16 does not, and a \v
	// there is a syntax error (nothing runs), so 17's rule serves both. A comment there ends at a newline (one
	// that ran on to the quote would hold it). A continued plain literal stays plain: only E'..' needs this.
	const char* e_closed = NULL;
	auto continues_e = [&](const char* quote) {
		if (e_closed == NULL) return false;
		bool newline = false;
		for (const char* x = e_closed; x < quote;) {
			if (x[0] == '-' && x + 1 < quote && x[1] == '-') {
				while (x < quote && *x != '\n' && *x != '\r') x++;
			} else if (*x == ' ' || *x == '\t' || *x == '\n' || *x == '\r' || *x == '\f' || *x == '\v') {
				newline |= *x == '\n' || *x == '\r';
				x++;
			} else {
				return false;
			}
		}
		return newline;
	};
	for (const char* p = query; p < end;) {
		const char c = *p;
		if (c == ';' && parens == 0 && atomic == 0) {
			if (first != NULL) out.emplace_back(first, last - first);
			first = last = NULL;
			head = 0;
			after_begin = false;
			p++;
			continue;
		}
		if (isspace((unsigned char)c)) { p++; continue; }
		if (c == '-' && p + 1 < end && p[1] == '-') {
			while (p < end && *p != '\n' && *p != '\r') p++;
			continue;
		}
		if (c == '/' && p + 1 < end && p[1] == '*') {
			// Nested, as PostgreSQL reads it.
			for (int depth = 0; p < end;) {
				if (p + 1 < end && p[0] == '/' && p[1] == '*') { depth++; p += 2; }
				else if (p + 1 < end && p[0] == '*' && p[1] == '/') { p += 2; if (--depth == 0) break; }
				else p++;
			}
			continue;
		}
		if (first == NULL) first = p;
		const char* q = p + 1;
		if (c == '\'' || c == '"') {
			// A doubled quote stays inside. A backslash escapes in an E'..' literal, and in every literal while
			// standard_conforming_strings is off.
			const bool esc = c == '\'' && (backslash_escapes || continues_e(p) ||
				(p > query && (p[-1] | 0x20) == 'e' && (p - 1 == query || !ident(p[-2]))));
			while (q < end) {
				if (esc && *q == '\\' && q + 1 < end) { q += 2; continue; }
				if (*q == c) {
					if (q + 1 < end && q[1] == c) { q += 2; continue; }
					q++;
					break;
				}
				q++;
			}
			if (c == '\'') e_closed = esc ? q : NULL;
		} else if (c == '$' && (p == query || !ident(p[-1]))) {
			// $tag$ ... $tag$, the tag a name that does not start with a digit ($1 is a parameter); an
			// unterminated one runs to the end.
			const char* t = q;
			if (t < end && ident(*t) && *t != '$' && !isdigit((unsigned char)*t)) {
				while (t < end && ident(*t) && *t != '$') t++;
			}
			if (t < end && *t == '$') {
				const std::string_view tag(p, t + 1 - p);
				const size_t close = std::string_view(t + 1, end - t - 1).find(tag);
				q = (close == std::string_view::npos) ? end : t + 1 + close + tag.size();
			}
		} else if (ident(c)) {
			while (q < end && ident(*q)) q++;
			const std::string_view w(p, q - p);
			if (head == 4) {
				if (parens == 0) {
					if (after_begin && is(w, "ATOMIC")) {
						atomic++;
						if (atomic_body != NULL) *atomic_body = true;
					}
					else if (atomic > 0 && is(w, "CASE")) atomic++;
					else if (atomic > 0 && is(w, "END")) atomic--;
					after_begin = is(w, "BEGIN");
				}
			} else if (head >= 0) {
				const bool routine = is(w, "FUNCTION") || is(w, "PROCEDURE");
				if (head == 0) head = is(w, "CREATE") ? 1 : -1;
				else if (head == 1) head = routine ? 4 : is(w, "OR") ? 2 : -1;
				else if (head == 2) head = is(w, "REPLACE") ? 3 : -1;
				else head = routine ? 4 : -1;
			}
		} else if (c == '(') {
			parens++;
		} else if (c == ')' && parens > 0) {
			parens--;
		}
		p = q;
		last = p;
	}
	if (first != NULL) out.emplace_back(first, last - first);
	return out;
}
