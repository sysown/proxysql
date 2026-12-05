#ifndef __CLASS_MYSQL_QUERY_ATTRIBUTES_H
#define __CLASS_MYSQL_QUERY_ATTRIBUTES_H

/**
 * @file MySQL_Query_Attributes.h
 * @brief Wire-format helpers for MySQL query attributes (CLIENT_QUERY_ATTRIBUTES), v3.1+.
 *
 * With CLIENT_QUERY_ATTRIBUTES negotiated (MySQL 8.0.23+), COM_QUERY carries a parameter
 * block between the command byte and the SQL text, and COM_STMT_EXECUTE carries a
 * parameter count and a name after each parameter type. See issue #6762 and
 * doc/mysql-query-attributes.md.
 *
 * These functions only read and rearrange bytes: they allocate nothing and never read
 * past the lengths they are given, so they can run on untrusted client input.
 */

#ifdef PROXYSQL31

#include <cstddef>
#include <cstdint>

#ifndef CLIENT_QUERY_ATTRIBUTES
#define CLIENT_QUERY_ATTRIBUTES (1UL << 27)
#endif

/** @brief COM_STMT_EXECUTE flag: a parameter count follows even when the statement has no parameters. */
#define MYSQL_STMT_EXECUTE_PARAMETER_COUNT_AVAILABLE 0x08

/** @brief Offset of the first byte after the fixed part of COM_STMT_EXECUTE, packet header included. */
#define MYSQL_STMT_EXECUTE_FIXED_SIZE 14

/**
 * @brief Validates the parameter block of a COM_QUERY sent with CLIENT_QUERY_ATTRIBUTES.
 *
 * Layout, from the byte after the command:
 *   int<lenenc> parameter_count, int<lenenc> parameter_set_count (always 1), and, when
 *   parameter_count > 0: NULL bitmap, int<1> new_params_bind_flag (always 1), for each
 *   parameter int<2> type and string<lenenc> name, then the binary-protocol value of
 *   each parameter that is not NULL. The SQL text follows, up to the end of the command.
 *
 * @param payload The command payload after the command byte.
 * @param len Number of bytes in @p payload.
 * @param param_count Set to the number of attributes.
 * @param block_len Set to the size of the block, which is the offset of the SQL text in @p payload.
 * @return false if the block is truncated or malformed; the outputs are then not set.
 */
bool mysql_query_attributes_parse(const unsigned char* payload, size_t len, uint64_t* param_count, size_t* block_len);

enum class mysql_stmt_execute_attrs_rc {
	OK,             ///< The packet now has the legacy layout.
	MALFORMED,      ///< Truncated or inconsistent; the packet is unchanged.
	HAS_ATTRIBUTES  ///< Query attributes: more parameters than the statement has, or a named one; the packet is unchanged.
};

/**
 * @brief Rewrites, in place, a COM_STMT_EXECUTE sent with CLIENT_QUERY_ATTRIBUTES into the
 *        layout used without the capability.
 *
 * Removes the parameter count and the (empty) parameter names, and clears the
 * PARAMETER_COUNT_AVAILABLE flag. A parameter with a name is a query attribute for the
 * server, whether or not it fills a placeholder: such a packet is reported, not rewritten.
 * The NULL bitmap, bind flag, types and values are kept byte for byte. The packet never grows.
 *
 * @param pkt The whole packet, MySQL header included.
 * @param pkt_size In: size of @p pkt. Out: size after the rewrite. The header is not updated.
 * @param num_params Number of parameters of the prepared statement.
 */
mysql_stmt_execute_attrs_rc mysql_stmt_execute_to_legacy_layout(unsigned char* pkt, size_t* pkt_size, uint64_t num_params);

#endif // PROXYSQL31

#endif // __CLASS_MYSQL_QUERY_ATTRIBUTES_H
