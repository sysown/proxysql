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
 *   collation for it. 'ci' qualifies when it is the collation ProxySQL records
 *   for the name (see proxysql_find_charset_name(), which follows
 *   'mysql-default_collation_connection') and a primary collation: the first
 *   compiled collation of the character set (the primary one on MySQL 5.7 and
 *   MariaDB) or utf8mb4_0900_ai_ci (utf8mb4's primary since MySQL 8.0).
 * @return False for a NULL 'ci'.
 */
bool proxysql_charset_name_selects_collation(const MARIADB_CHARSET_INFO* ci);
