#ifndef __CLASS_DIGEST_FAST_PATH_H
#define __CLASS_DIGEST_FAST_PATH_H

/**
 * @file digest_fast_path.h
 * @brief Shortcuts shared by the MySQL (c_tokenizer.cpp) and PostgreSQL (pgsql_tokenizer.cpp) digest tokenizers.
 *
 * A shortcut never decides what a digest looks like: it only covers input for which the regular code of a stage
 * is known to copy bytes (or to skip them, inside a string literal), and leaves everything else to that code. The
 * digest text and hash are visible to users (query rules, stats), so they must be the same with and without the
 * shortcuts. digest_fast_path_unit-t checks it: it compiles both tokenizers a second time with
 * DIGEST_FAST_PATH=0 and compares the results.
 */

#include <cstddef>
#include <cstdint>
#include <cstring>

#if (defined(__x86_64__) || defined(__i386__)) && (defined(__GNUC__) || defined(__clang__))
#include <immintrin.h>
#define DIGEST_HAVE_AVX2 1
#else
#define DIGEST_HAVE_AVX2 0
#endif

#ifndef DIGEST_FAST_PATH
#define DIGEST_FAST_PATH 1
#endif

/** @brief What the shortcuts of 'stage 1' and 'stage 2' can do with a character. No bit: nothing. */
enum digest_char_class : uint8_t {
	DIGEST_CH_PLAIN = 1,  /**< 'stage 1' copies it, whatever the previous character is */
	DIGEST_CH_WORD = 2,   /**< 'stage 1' copies it inside a word; after any other character it may start a literal */
	DIGEST_CH_SPACE = 4,  /**< is_space_char() */
	DIGEST_CH_NORMAL = 8, /**< is_normal_char(): the next character is inside the same word */
	DIGEST_CH_STAGE2 = 16,/**< 'stage 2' looks at it */
	DIGEST_CH_DIGIT = 32
};

struct digest_char_table {
	uint8_t cls[256];
#if DIGEST_HAVE_AVX2
	// For each low nibble, the bits identify matching ASCII high nibbles.
	uint8_t plain[16];
	uint8_t word[16];
	uint8_t normal[16];
	uint8_t space[16];
#endif
};

/**
 * @brief Builds the table of one dialect.
 * @param special Characters that can start a literal, a comment or a cast wherever they are.
 * @param literal_start Letters that can start a literal (or a literal prefix) at the beginning of a word.
 * @details Bytes >= 0x80 get no 'stage 1' class: tolower() decides about them.
 */
constexpr digest_char_table make_digest_char_table(const char* special, const char* literal_start) {
	digest_char_table t {};
	for (int c = 0; c < 128; c++) {
		const bool digit = c >= '0' && c <= '9';
		const bool letter = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
		uint8_t cls = digit ? DIGEST_CH_WORD : DIGEST_CH_PLAIN;
		for (const char* p = literal_start; *p; p++) {
			if (letter && (c | 0x20) == *p) cls = DIGEST_CH_WORD;
		}
		for (const char* p = special; *p; p++) {
			if (c == *p) cls = 0;
		}
		if (c == ' ' || c == '\t' || c == '\n' || c == '\r') cls = DIGEST_CH_SPACE;
		if (digit || letter || c == '$' || c == '_') cls |= DIGEST_CH_NORMAL;
		if (c == ' ' || c == '+' || c == '-') cls |= DIGEST_CH_STAGE2;
		if (digit) cls |= DIGEST_CH_DIGIT;
		t.cls[c] = cls;
#if DIGEST_HAVE_AVX2
		const uint8_t bit = 1u << (c >> 4);
		if (cls & DIGEST_CH_PLAIN) t.plain[c & 15] |= bit;
		if (cls & DIGEST_CH_WORD) t.word[c & 15] |= bit;
		if (cls & DIGEST_CH_NORMAL) t.normal[c & 15] |= bit;
		if (cls & DIGEST_CH_SPACE) t.space[c & 15] |= bit;
#endif
	}
	return t;
}

#if DIGEST_HAVE_AVX2
// GCC/Clang check both the CPU and OS support for AVX2. Keep the rest of the
// tokenizer on the baseline ISA, including the short-query path.
static const bool digest_avx2_available = __builtin_cpu_supports("avx2");

static __attribute__((target("avx2"))) inline __m256i digest_nibble_bits(
	__m256i low, __m256i high_bit, const uint8_t* table) {
	const __m256i masks = _mm256_broadcastsi128_si256(_mm_loadu_si128((const __m128i*)table));
	const __m256i matches = _mm256_and_si256(_mm256_shuffle_epi8(masks, low), high_bit);
	return _mm256_xor_si256(_mm256_cmpeq_epi8(matches, _mm256_setzero_si256()), _mm256_set1_epi8(-1));
}

static __attribute__((target("avx2"))) inline uint32_t digest_mask(__m256i bytes) {
	return static_cast<uint32_t>(_mm256_movemask_epi8(bytes));
}

// The scalar rules expressed as 32 independent byte classes and a one-byte
// dependency on the preceding input. Only store full blocks or a safe prefix.
static __attribute__((target("avx2"))) inline size_t digest_copy_plain_avx2(
	const char* q, char* r, size_t count, const digest_char_table& table,
	bool lowercase, uint8_t prev, bool at_start) {
	const char* const begin = q;
	const __m256i high_bits = _mm256_setr_epi8(1,2,4,8,16,32,64,-128,0,0,0,0,0,0,0,0,
		1,2,4,8,16,32,64,-128,0,0,0,0,0,0,0,0);
	const __m256i nibble = _mm256_set1_epi8(15);
	while (count >= 32) {
		const __m256i bytes = _mm256_loadu_si256((const __m256i*)q);
		const __m256i low = _mm256_and_si256(bytes, nibble);
		const __m256i high = _mm256_and_si256(_mm256_srli_epi16(bytes, 4), nibble);
		const __m256i high_bit = _mm256_shuffle_epi8(high_bits, high);
		const uint32_t plain = digest_mask(digest_nibble_bits(low, high_bit, table.plain));
		const uint32_t word = digest_mask(digest_nibble_bits(low, high_bit, table.word));
		const uint32_t normal = digest_mask(digest_nibble_bits(low, high_bit, table.normal));
		const __m256i spaces = digest_nibble_bits(low, high_bit, table.space);
		const uint32_t space = digest_mask(spaces);
		const uint32_t prev_normal = (normal << 1) | bool(prev & DIGEST_CH_NORMAL);
		const uint32_t prev_space = (space << 1) | bool(prev & DIGEST_CH_SPACE);
		const uint32_t allowed_space = space & ~prev_space & ~(uint32_t)at_start;
		const uint32_t stop = ~(plain | (word & prev_normal) | allowed_space);
		const unsigned copied = stop ? __builtin_ctz(stop) : 32;
		if (copied == 0) break;
		__m256i result = _mm256_blendv_epi8(bytes, _mm256_set1_epi8(' '), spaces);
		if (lowercase) {
			const __m256i upper = _mm256_and_si256(_mm256_cmpgt_epi8(bytes, _mm256_set1_epi8('A' - 1)),
				_mm256_cmpgt_epi8(_mm256_set1_epi8('Z' + 1), bytes));
			result = _mm256_or_si256(result, _mm256_and_si256(upper, _mm256_set1_epi8(0x20)));
		}
		if (copied != 32) {
			char buffer[32];
			_mm256_storeu_si256((__m256i*)buffer, result);
			memcpy(r, buffer, copied);
			return q - begin + copied;
		}
		_mm256_storeu_si256((__m256i*)r, result);
		prev = table.cls[(uint8_t)q[31]];
		at_start = false;
		q += 32;
		r += 32;
		count -= 32;
	}
	return q - begin;
}

static __attribute__((target("avx2"))) inline size_t digest_skip_literal_avx2(
	const char* q, size_t count, char delim) {
	const char* const begin = q;
	const __m256i delimiter = _mm256_set1_epi8(delim);
	const __m256i escape = _mm256_set1_epi8('\\');
	while (count >= 32) {
		const __m256i bytes = _mm256_loadu_si256((const __m256i*)q);
		const uint32_t stop = digest_mask(_mm256_or_si256(_mm256_cmpeq_epi8(bytes, delimiter),
			_mm256_cmpeq_epi8(bytes, escape)));
		if (stop) return q - begin + __builtin_ctz(stop);
		q += 32;
		count -= 32;
	}
	return q - begin;
}

static __attribute__((target("avx2"))) inline size_t digest_stage_2_copy_avx2(
	const char* q, char* r, size_t count, bool replace_number) {
	const char* const begin = q;
	while (count >= 32) {
		const __m256i bytes = _mm256_loadu_si256((const __m256i*)q);
		__m256i stop = _mm256_or_si256(_mm256_cmpeq_epi8(bytes, _mm256_set1_epi8(' ')),
			_mm256_or_si256(_mm256_cmpeq_epi8(bytes, _mm256_set1_epi8('+')),
				_mm256_cmpeq_epi8(bytes, _mm256_set1_epi8('-'))));
		if (replace_number) {
			stop = _mm256_or_si256(stop, _mm256_and_si256(_mm256_cmpgt_epi8(bytes, _mm256_set1_epi8('0' - 1)),
				_mm256_cmpgt_epi8(_mm256_set1_epi8('9' + 1), bytes)));
		}
		const uint32_t mask = digest_mask(stop);
		if (mask) {
			const unsigned copied = __builtin_ctz(mask);
			memmove(r, q, copied);
			return q - begin + copied;
		}
		// These ranges may overlap as stage 2 compacts the buffer. The load
		// precedes the store and the destination never leads the source.
		_mm256_storeu_si256((__m256i*)r, bytes);
		q += 32;
		r += 32;
		count -= 32;
	}
	return q - begin;
}
#endif

/**
 * @brief 'stage 1', state 'st_no_mark_found': copies the characters that get_next_st() would leave in that state
 *   and that are copied as they are (a single space included).
 * @param room Bytes that can still be written to the result.
 * @return True if anything was copied. The caller then checks its loop conditions again.
 */
template <typename SHARED_ST>
static __attribute__((always_inline)) inline
bool digest_copy_plain(SHARED_ST* st, const digest_char_table& table, bool lowercase, ptrdiff_t room) {
	const uint8_t* const cls = table.cls;
	const char* q = st->q;
	char* r = st->res_cur_pos;
	const ptrdiff_t left = st->q_len - st->q_cur_pos;
	const char* const q_end = q + (left < room ? left : room);
	uint8_t prev = cls[(uint8_t)st->prev_char];

#if DIGEST_HAVE_AVX2
	if (q_end - q >= 32 && digest_avx2_available) {
		const size_t copied = digest_copy_plain_avx2(q, r, q_end - q, table, lowercase, prev, r == st->res_init_pos);
		q += copied;
		r += copied;
		if (copied) prev = cls[(uint8_t)q[-1]];
	}
#endif
	while (q < q_end) {
		const char c = *q;
		const uint8_t cur = cls[(uint8_t)c];
		if ((cur & DIGEST_CH_PLAIN) || ((cur & DIGEST_CH_WORD) && (prev & DIGEST_CH_NORMAL))) {
			*r++ = (lowercase && c >= 'A' && c <= 'Z') ? (char)(c | 0x20) : c;
		} else if ((cur & DIGEST_CH_SPACE) && !(prev & DIGEST_CH_SPACE) && r != st->res_init_pos) {
			// Leading and repeated spaces are dropped by the regular code.
			*r++ = ' ';
		} else {
			break;
		}
		prev = cur;
		q++;
	}

	const ptrdiff_t copied = q - st->q;
	if (copied == 0) return false;
	st->prev_char = q[-1];
	st->q = q;
	st->q_cur_pos += (int)copied;
	st->res_cur_pos = r;
	st->res_pre_pos = r - 1; // the regular code sets it before each character
	return true;
}

/**
 * @brief 'stage 1', state 'st_literal_string', after the opening delimiter: skips the characters that neither end
 *   the literal nor take part in an escape.
 * @return True if anything was skipped. The caller then checks its loop conditions again.
 */
template <typename SHARED_ST>
static __attribute__((always_inline)) inline
bool digest_skip_literal(SHARED_ST* st, char delim) {
	const char* q = st->q;
	const char* const q_end = q + (st->q_len - st->q_cur_pos);
#if DIGEST_HAVE_AVX2
	if (q_end - q >= 32 && digest_avx2_available) q += digest_skip_literal_avx2(q, q_end - q, delim);
#endif
	while (q < q_end && *q != delim && *q != '\\') q++;
	const ptrdiff_t skipped = q - st->q;
	if (skipped == 0) return false;
	st->prev_char = q[-1];
	st->q = q;
	st->q_cur_pos += (int)skipped;
	return true;
}

/**
 * @brief 'stage 2': copies the characters up to the next one that the stage looks at.
 * @param end Last character of the digest (inclusive).
 */
template <typename SHARED_ST>
static __attribute__((always_inline)) inline
void digest_stage_2_copy(SHARED_ST* st, const digest_char_table& table, const char* end, bool replace_number) {
	const uint8_t stop = DIGEST_CH_STAGE2 | (replace_number ? DIGEST_CH_DIGIT : 0);
	char* cur = st->res_cur_pos;
	char* pre = st->res_pre_pos;
#if DIGEST_HAVE_AVX2
	if (end - cur >= 31 && digest_avx2_available) {
		const size_t copied = digest_stage_2_copy_avx2(cur, pre, end - cur + 1, replace_number);
		cur += copied;
		pre += copied;
	}
#endif
	while (cur <= end && !(table.cls[(uint8_t)*cur] & stop)) *pre++ = *cur++;
	st->res_cur_pos = cur;
	st->res_pre_pos = pre;
}

/** @brief First "..." that ends at or before 'end' (inclusive), from 'p' on; NULL if there is none. */
static inline const char* digest_find_dots(const char* p, const char* end) {
	while (end - p >= 2) {
		p = (const char*)memchr(p, '.', (end - p) - 1);
		if (p == NULL) return NULL;
		if (p[1] == '.' && p[2] == '.') return p;
		p++;
	}
	return NULL;
}

/**
 * @brief Where 'stage 3' has to start: it copies everything before that position unchanged.
 *
 * @details The stage changes the digest only
 *   - at a run of more than 'grouping_limit' "?," pairs;
 *   - right after a ",...", which can come from a previous iteration (so before 'start') or from the query.
 *   Its only state is whether the last parenthesis was a '(': starting at the last one before the first of
 *   those places sets it again.
 *
 * @param init Start of the result buffer.
 * @param start Position chosen by set_stage_next_start_pos().
 * @param end Last character of the digest (inclusive).
 * @return A position in [start, end + 1]; 'end + 1' when the stage has nothing to do.
 */
static inline char* digest_stage_3_start(char* init, char* start, char* end, int grouping_limit) {
	if (start > end) return start;

	const char* first = NULL;
	for (const char* p = start; (p = (const char*)memchr(p, '?', end - p + 1)) != NULL;) {
		const char* const run = p;
		int pairs = 0;
		while (p < end && p[0] == '?' && p[1] == ',') {
			p += 2;
			pairs++;
		}
		if (pairs > grouping_limit) {
			first = run;
			break;
		}
		if (pairs == 0) p++;
		if (p > end) break;
	}

	const char* const last = first ? first : end;
	for (const char* p = (start - init > 4) ? start - 4 : init; (p = digest_find_dots(p, last)) != NULL; p++) {
		if (p > init && p[-1] == ',') {
			first = p;
			break;
		}
	}

	if (first == NULL) return end + 1;
	if (first <= start) return start;
	char* p = start + (first - start);
	while (p > start && *p != '(' && *p != ')') p--;
	return p;
}

/**
 * @brief Where 'stage 4' has to start: it copies everything before that position unchanged.
 *
 * @details The stage has no state, and changes the digest only at a chain of "(?,?,...)" groups or right after a
 *   "),...": there is nothing to do before the group that holds the first "...".
 *
 * Same parameters and result as digest_stage_3_start().
 */
static inline char* digest_stage_4_start(char* init, char* start, char* end, int grouping_limit) {
	if (start > end) return start;
	const char* const dots = digest_find_dots((start - init > 5) ? start - 5 : init, end);
	if (dots == NULL) return end + 1;
	const ptrdiff_t group_start = (dots - start) - (ptrdiff_t(grouping_limit) * 2 + 1);
	return group_start > 0 ? start + group_start : start;
}

#endif /* __CLASS_DIGEST_FAST_PATH_H */
