#include "mysql.h"
#include "mariadb_com.h"

MARIADB_CHARSET_INFO * proxysql_find_charset_name(const char * const name);
MARIADB_CHARSET_INFO * proxysql_find_charset_collate_names(const char *csname, const char *collatename);
const MARIADB_CHARSET_INFO * proxysql_find_charset_nr(unsigned int nr);
MARIADB_CHARSET_INFO * proxysql_find_charset_collate(const char *collatename);

/**
 * @brief Whether 'SET character_set_results=<character set name>' gives a
 *   backend the collation 'ci'.
 * @details Assigning a character set by name selects the server's primary
 *   collation for it, which depends on the server:
 *   - MySQL 8.0 and later: utf8mb4_0900_ai_ci for utf8mb4;
 *   - MariaDB 11.5 and later: by default (character_set_collations) a
 *     uca1400 collation for utf8mb3, utf8mb4, ucs2, utf16 and utf32, none of
 *     them in the compiled table;
 *   - otherwise, and for the other character sets: the first compiled
 *     collation of the character set.
 * @param server_version The backend's version string (e.g. "8.4.3",
 *   "10.11.9-MariaDB-log").
 * @return False for a NULL 'ci' or an unknown server version.
 */
bool proxysql_charset_name_selects_collation(const MARIADB_CHARSET_INFO* ci, const char* server_version);
