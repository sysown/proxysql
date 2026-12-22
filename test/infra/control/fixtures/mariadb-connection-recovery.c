#include <ma_global.h>
#include <ma_sys.h>
#include <ma_common.h>
#include <errmsg.h>
#include <openssl/sha.h>
#include <assert.h>
#include <stdlib.h>
#include <string.h>

_Static_assert((CLIENT_ALLOWED_FLAGS & CLIENT_MULTI_RESULTS) == CLIENT_MULTI_RESULTS,
               "Allow explicit CLIENT_MULTI_RESULTS");
_Static_assert((CLIENT_ALLOWED_FLAGS & CLIENT_PS_MULTI_RESULTS) == CLIENT_PS_MULTI_RESULTS,
               "Allow explicit CLIENT_PS_MULTI_RESULTS");

static MYSQL_STMT *buffering_stmt;
static unsigned int rows_requested;
static my_bool terminal_error;

extern ulong __real_ma_net_safe_read(MYSQL *, my_bool *);
extern void *__real_ma_alloc_root(MA_MEM_ROOT *, size_t);

/* Supply one ordinary row, then a terminal error or an allocation failure.
   The fixture does not open a socket or depend on a database. */
ulong __wrap_ma_net_safe_read(MYSQL *mysql, my_bool *is_data_packet)
{
  static unsigned char row[] = {0, 0};

  if (!buffering_stmt || mysql != buffering_stmt->mysql)
    return __real_ma_net_safe_read(mysql, is_data_packet);
  if (++rows_requested == 2 && terminal_error)
  {
    mysql->net.last_errno= 3024;
    strcpy(mysql->net.last_error, "Query execution timed out");
    strcpy(mysql->net.sqlstate, "HY000");
    mysql->server_status&= ~SERVER_MORE_RESULTS_EXIST;
    return packet_error;
  }
  mysql->net.read_pos= row;
  *is_data_packet= TRUE;
  return sizeof(row);
}

void *__wrap_ma_alloc_root(MA_MEM_ROOT *root, size_t size)
{
  if (buffering_stmt && root == &buffering_stmt->result.alloc &&
      rows_requested == 2 && !terminal_error)
    return NULL;
  return __real_ma_alloc_root(root, size);
}

static void check_store_result_error(my_bool expect_terminal_error)
{
  MYSQL *mysql= mysql_init(NULL);
  assert(mysql);
  MYSQL_STMT *stmt= mysql_stmt_init(mysql);
  assert(stmt);

  mysql->net.buff= malloc(64);
  assert(mysql->net.buff);
  mysql->status= MYSQL_STATUS_STMT_RESULT;
  mysql->server_status|= SERVER_MORE_RESULTS_EXIST;
  stmt->field_count= 1;
  stmt->state= MYSQL_STMT_WAITING_USE_OR_STORE;
  terminal_error= expect_terminal_error;
  rows_requested= 0;
  buffering_stmt= stmt;

  assert(mysql_stmt_store_result(stmt) == 1);
  assert(rows_requested == 2);
  assert(mysql_stmt_errno(stmt) == (terminal_error ? 3024 : CR_OUT_OF_MEMORY));
  assert(stmt->state == MYSQL_STMT_FETCH_DONE);
  assert(!stmt->result.data && !stmt->result_cursor && !stmt->result.rows);
  assert(!(mysql->server_status & SERVER_MORE_RESULTS_EXIST));
  assert((mysql->net.buff != NULL) == terminal_error);

  buffering_stmt= NULL;
  free(mysql->net.buff);
  mysql->net.buff= NULL;
  mysql_close(mysql);
  assert(mysql_stmt_close(stmt) == 0);
}

static void check_default_charset(void)
{
  MYSQL *mysql= mysql_init(NULL);
  MY_CHARSET_INFO info= {0};
  char escaped[8];
  assert(mysql);

  assert(mysql_character_set_name(mysql));
  assert(mysql_options(mysql, MYSQL_SET_CHARSET_NAME, "utf8mb4") == 0);
  mysql_get_character_set_info(mysql, &info);
  assert(info.csname && info.mbmaxlen > 0);
  assert(mysql_real_escape_string(mysql, escaped, "'", 1) == 2);
  assert(strcmp(escaped, "\\'") == 0);
  mysql_close(mysql);
}

static void check_native_password_modes(void)
{
  const char literal[] = "*0123456789ABCDEF0123456789ABCDEF01234567";
  const unsigned char decoded[] = {
    0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23,
    0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67
  };
  unsigned char digest[SHA_DIGEST_LENGTH], expected[SHA_DIGEST_LENGTH];
  MYSQL *mysql= mysql_init(NULL);
  my_bool enabled= TRUE;
  assert(mysql);
  mysql->passwd= strdup(literal);
  assert(mysql->passwd);
  assert(SHA1((const unsigned char *)literal, strlen(literal), expected));

  assert(ma_native_password_stage1(mysql, digest) == 0);
  assert(memcmp(expected, digest, sizeof(digest)) == 0);
  assert(mysql_options(mysql, MARIADB_OPT_PROXYSQL_NATIVE_PASSWORD_SHA1, &enabled) == 0);
  assert(ma_native_password_stage1(mysql, digest) == 0);
  assert(memcmp(decoded, digest, sizeof(digest)) == 0);
  mysql->passwd[1]= 'x';
  assert(ma_native_password_stage1(mysql, digest) != 0);
  mysql->passwd[1]= literal[1];

  enabled= FALSE;
  assert(mysql_options(mysql, MARIADB_OPT_PROXYSQL_NATIVE_PASSWORD_SHA1, &enabled) == 0);
  assert(ma_native_password_stage1(mysql, digest) == 0);
  assert(memcmp(expected, digest, sizeof(digest)) == 0);
  mysql_close(mysql);
}

static unsigned int handler_closes;
static void close_fixture_handler(MYSQL *mysql)
{
  assert(!mysql->net.pvio);
  ++handler_closes;
}

static void check_close_without_command(void)
{
  MYSQL *mysql= mysql_init(NULL);
  assert(mysql);
  MYSQL_STMT *stmt= mysql_stmt_init(mysql);
  assert(stmt && stmt->mysql == mysql);
  MARIADB_CONNECTION_PLUGIN plugin= { .close= close_fixture_handler };
  MA_CONNECTION_HANDLER *handler= calloc(1, sizeof(*handler));
  assert(handler);
  handler->plugin= &plugin;
  mysql->extension->conn_hdlr= handler;

  mysql_close_no_command(mysql);
  assert(handler_closes == 1);
  assert(stmt->mysql == NULL && mysql_stmt_errno(stmt) == CR_STMT_CLOSED);
  assert(mysql_stmt_close(stmt) == 0);
}

int main(void)
{
  check_close_without_command();
  check_default_charset();
  check_native_password_modes();
  check_store_result_error(TRUE);
  check_store_result_error(FALSE);
  puts("Connector/C charset, native password and prepared-result recovery checks passed");
  return 0;
}
