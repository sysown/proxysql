#ifndef MYSQL_CONNECTION_REGISTERS_H
#define MYSQL_CONNECTION_REGISTERS_H

// The values that a MySQL server keeps per connection from earlier statements
// (LAST_INSERT_ID(), FOUND_ROWS(), ROW_COUNT()), and how ProxySQL tracks which
// client session set them on a multiplexed backend connection (#6807).
// Standalone: no ProxySQL dependencies, so that MySQL_Session.h can include it.

#include <cstdint>

/**
 * @brief The values that the server keeps per connection from earlier statements, and
 *   that a statement can read (#6807).
 */
enum mysql_connection_register : int {
	MYSQL_REGISTER_LAST_INSERT_ID = 1, ///< LAST_INSERT_ID(), @@IDENTITY, @@LAST_INSERT_ID
	MYSQL_REGISTER_FOUND_ROWS = 2,     ///< FOUND_ROWS()
	MYSQL_REGISTER_ROW_COUNT = 4,      ///< ROW_COUNT()
};

/**
 * @brief How a statement uses the per-connection values (#6807), from its digest.
 */
struct mysql_statement_registers {
	int reads = 0;                    ///< bitmask of mysql_connection_register values it reads
	bool sets_last_insert_id = false; ///< it calls LAST_INSERT_ID(expr)
	bool select = false;              ///< it is a SELECT (from the query processor's command type)
	bool call = false;                ///< it is a CALL (from the query processor's command type)
	bool known = false;               ///< it has a digest: the fields above are meaningful
};

/**
 * @brief Finds the per-connection values a query digest reads, and LAST_INSERT_ID(expr).
 * @details Fills 'reads', 'sets_last_insert_id' and 'known'. Only the text around '@' and
 *   '(' is examined (found with memchr()). 'select' and 'call' are left to the caller.
 * @param digest_text The query digest text, or NULL (the result is then not 'known').
 */
mysql_statement_registers mysql_digest_registers(const char* digest_text);

/**
 * @brief Owner value of a per-connection register that a statement may have set, when the
 *   value may belong to another session: no client session may read it (#6807).
 */
#define MYSQL_REGISTER_OWNER_UNKNOWN UINT64_MAX

#endif // MYSQL_CONNECTION_REGISTERS_H
