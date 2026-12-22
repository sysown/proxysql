/**
 * @file sql_text.h
 * @brief Helpers that build SQL text, shared by the MySQL and PostgreSQL TAP tests.
 *
 * Header-only, so the unit tests can use it without linking the rest of libtap.
 */

#ifndef __TAP_SQL_TEXT_H
#define __TAP_SQL_TEXT_H

#include <string>

/**
 * @brief Renders @p v as a single-quoted SQL string literal, doubling every `'`.
 * @details This is the standard SQL form, accepted by SQLite (the ProxySQL admin interface, on
 *   both protocols) and by PostgreSQL with `standard_conforming_strings` on (the default).
 *   Backslashes are left as they are.
 */
inline std::string sql_literal(const std::string& v) {
	std::string out = "'";
	for (const char c : v) {
		if (c == '\'') { out += '\''; }
		out += c;
	}
	return out + "'";
}

#endif // __TAP_SQL_TEXT_H
