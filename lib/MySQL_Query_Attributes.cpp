#include "MySQL_Query_Attributes.h"

#ifdef PROXYSQL31

#include <cstring>

namespace {

/**
 * @brief Reads a length-encoded integer at @p pos and advances it.
 * 0xfb (the NULL marker of text rows) and 0xff are not valid lengths.
 */
bool read_lenenc(const unsigned char* buf, size_t len, size_t& pos, uint64_t& value) {
	if (pos >= len) return false;
	const unsigned char first = buf[pos];
	size_t width = 0;
	if (first < 0xfb) {
		value = first;
		pos += 1;
		return true;
	} else if (first == 0xfc) {
		width = 2;
	} else if (first == 0xfd) {
		width = 3;
	} else if (first == 0xfe) {
		width = 8;
	} else {
		return false;
	}
	if (len - pos - 1 < width) return false;
	uint64_t v = 0;
	for (size_t i = 0; i < width; i++) {
		v |= static_cast<uint64_t>(buf[pos + 1 + i]) << (8 * i);
	}
	value = v;
	pos += 1 + width;
	return true;
}

/** @brief Skips a length-encoded string at @p pos; @p str_len, if given, receives its length. */
bool skip_lenenc_string(const unsigned char* buf, size_t len, size_t& pos, uint64_t* str_len = nullptr) {
	uint64_t n = 0;
	if (!read_lenenc(buf, len, pos, n)) return false;
	if (n > len - pos) return false;
	pos += static_cast<size_t>(n);
	if (str_len) *str_len = n;
	return true;
}

/**
 * @brief Skips the binary-protocol value of a parameter of type @p type at @p pos.
 * Types the client/server protocol does not define for parameters are rejected, as
 * their length cannot be known.
 */
bool skip_binary_value(uint8_t type, const unsigned char* buf, size_t len, size_t& pos) {
	size_t fixed = 0;
	switch (type) {
		case 6: // MYSQL_TYPE_NULL: no value
			return true;
		case 1: // MYSQL_TYPE_TINY
			fixed = 1;
			break;
		case 2:  // MYSQL_TYPE_SHORT
		case 13: // MYSQL_TYPE_YEAR
			fixed = 2;
			break;
		case 3: // MYSQL_TYPE_LONG
		case 9: // MYSQL_TYPE_INT24
		case 4: // MYSQL_TYPE_FLOAT
			fixed = 4;
			break;
		case 8: // MYSQL_TYPE_LONGLONG
		case 5: // MYSQL_TYPE_DOUBLE
			fixed = 8;
			break;
		case 0:   // MYSQL_TYPE_DECIMAL
		// DATE, TIME, DATETIME, TIMESTAMP and NEWDATE are a length byte plus the
		// value. Every legal length (DATE 0/4, TIME 0/8/12, DATETIME/TIMESTAMP
		// 0/4/7/11) is below 251, so that byte is the whole length. MySQL 8.4 still
		// measures them with get_param_length(), the same length-encoded read as a
		// string (parse_query_bind_params). A raw length byte would split a 0xfc
		// prefix differently from the server, so they stay with the string types.
		case 7:   // MYSQL_TYPE_TIMESTAMP
		case 10:  // MYSQL_TYPE_DATE
		case 11:  // MYSQL_TYPE_TIME
		case 12:  // MYSQL_TYPE_DATETIME
		case 14:  // MYSQL_TYPE_NEWDATE
		case 15:  // MYSQL_TYPE_VARCHAR
		case 16:  // MYSQL_TYPE_BIT
		case 242: // MYSQL_TYPE_VECTOR
		case 245: // MYSQL_TYPE_JSON
		case 246: // MYSQL_TYPE_NEWDECIMAL
		case 247: // MYSQL_TYPE_ENUM
		case 248: // MYSQL_TYPE_SET
		case 249: // MYSQL_TYPE_TINY_BLOB
		case 250: // MYSQL_TYPE_MEDIUM_BLOB
		case 251: // MYSQL_TYPE_LONG_BLOB
		case 252: // MYSQL_TYPE_BLOB
		case 253: // MYSQL_TYPE_VAR_STRING
		case 254: // MYSQL_TYPE_STRING
		case 255: // MYSQL_TYPE_GEOMETRY
			return skip_lenenc_string(buf, len, pos);
		default:
			return false;
	}
	if (len - pos < fixed) return false;
	pos += fixed;
	return true;
}

} // namespace

bool mysql_query_attributes_parse(const unsigned char* payload, size_t len, uint64_t* param_count, size_t* block_len) {
	size_t pos = 0;
	uint64_t count = 0;
	uint64_t sets = 0;
	if (!read_lenenc(payload, len, pos, count)) return false;
	if (!read_lenenc(payload, len, pos, sets)) return false;
	if (sets != 1) return false;
	if (count > 0) {
		// Each parameter takes at least a 2-byte type and a 1-byte name length: bound the
		// client-supplied count by the bytes left before using it for any arithmetic.
		const size_t left = len - pos;
		if (count > left / 3) return false;
		const size_t n = static_cast<size_t>(count);
		const size_t null_bytes = (n + 7) / 8;
		if (left < null_bytes + 1) return false;
		const unsigned char* null_bitmap = payload + pos;
		pos += null_bytes;
		if (payload[pos] != 1) return false; // new_params_bind_flag: always 1 in COM_QUERY
		pos += 1;
		// Types and names come first, values after them: find where the values start.
		size_t values_pos = pos;
		for (size_t i = 0; i < n; i++) {
			if (len - values_pos < 2) return false;
			values_pos += 2;
			if (!skip_lenenc_string(payload, len, values_pos)) return false;
		}
		// Walk the types again, alongside the values.
		size_t types_pos = pos;
		for (size_t i = 0; i < n; i++) {
			const uint8_t type = payload[types_pos];
			types_pos += 2;
			skip_lenenc_string(payload, len, types_pos); // validated by the first pass
			if (null_bitmap[i / 8] & (1 << (i % 8))) continue;
			if (!skip_binary_value(type, payload, len, values_pos)) return false;
		}
		pos = values_pos;
	}
	*param_count = count;
	*block_len = pos;
	return true;
}

mysql_stmt_execute_attrs_rc mysql_stmt_execute_to_legacy_layout(unsigned char* pkt, size_t* pkt_size, uint64_t num_params) {
	const size_t len = *pkt_size;
	if (len < MYSQL_STMT_EXECUTE_FIXED_SIZE) return mysql_stmt_execute_attrs_rc::MALFORMED;
	const unsigned char flags = pkt[9];
	// The count is sent when the statement has parameters or the flag announces it. Bytes
	// after the fixed part of a statement without parameters can only be a count too:
	// libmysqlclient omits the flag when the server version is older than 8.0.26.
	const bool has_count = num_params > 0
		|| (flags & MYSQL_STMT_EXECUTE_PARAMETER_COUNT_AVAILABLE)
		|| len > MYSQL_STMT_EXECUTE_FIXED_SIZE;
	if (!has_count) return mysql_stmt_execute_attrs_rc::OK;

	size_t rd = MYSQL_STMT_EXECUTE_FIXED_SIZE; // next byte to read
	uint64_t count = 0;
	if (!read_lenenc(pkt, len, rd, count)) return mysql_stmt_execute_attrs_rc::MALFORMED;
	if (count > num_params) return mysql_stmt_execute_attrs_rc::HAS_ATTRIBUTES;
	if (count < num_params) return mysql_stmt_execute_attrs_rc::MALFORMED;

	// Validate before moving anything, so a malformed packet is left unchanged.
	const size_t n = static_cast<size_t>(count);
	const size_t null_bytes = (n + 7) / 8;
	const size_t block = rd; // NULL bitmap, or end of the packet when n == 0
	bool has_types = false;
	size_t types_end = rd;
	if (n > 0) {
		if (len - rd < null_bytes + 1) return mysql_stmt_execute_attrs_rc::MALFORMED;
		// new_params_bind_flag is 0 or 1. Anything else is refused here: read as "no types"
		// it would leave the types and names in front of the values.
		const unsigned char bind_flag = pkt[rd + null_bytes];
		if (bind_flag > 1) return mysql_stmt_execute_attrs_rc::MALFORMED;
		has_types = bind_flag == 1;
		types_end = rd + null_bytes + 1;
		if (has_types) {
			bool named = false;
			for (size_t i = 0; i < n; i++) {
				if (len - types_end < 2) return mysql_stmt_execute_attrs_rc::MALFORMED;
				types_end += 2;
				uint64_t name_len = 0;
				if (!skip_lenenc_string(pkt, len, types_end, &name_len)) return mysql_stmt_execute_attrs_rc::MALFORMED;
				if (name_len > 0) named = true;
			}
			// A parameter with a name is a query attribute for the server, even when it also
			// fills a placeholder. The name cannot be forwarded, so the execution is refused
			// like any other attribute on a prepared statement, not run without it.
			if (named) return mysql_stmt_execute_attrs_rc::HAS_ATTRIBUTES;
		}
	}

	size_t wr = MYSQL_STMT_EXECUTE_FIXED_SIZE; // next byte to write; never ahead of rd
	if (n > 0) {
		memmove(pkt + wr, pkt + block, null_bytes + 1);
		wr += null_bytes + 1;
		rd = block + null_bytes + 1;
		if (has_types) {
			for (size_t i = 0; i < n; i++) {
				pkt[wr] = pkt[rd];
				pkt[wr + 1] = pkt[rd + 1];
				wr += 2;
				rd += 2;
				skip_lenenc_string(pkt, len, rd); // the name; validated above
			}
		}
	}
	memmove(pkt + wr, pkt + rd, len - rd);
	pkt[9] = flags & ~MYSQL_STMT_EXECUTE_PARAMETER_COUNT_AVAILABLE;
	*pkt_size = wr + (len - rd);
	return mysql_stmt_execute_attrs_rc::OK;
}

#endif // PROXYSQL31
