#include <string_view>
#include "../deps/json/json.hpp"
using json = nlohmann::json;
#define PROXYJSON

#include "MySQL_HostGroups_Manager.h"
#include "query_classification_cache.h"
#include "proxysql.h"
#include "cpp.h"
//#include "SpookyV2.h"
#include <fcntl.h>
#include <sstream>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <errmsg.h>

#include "MySQL_PreparedStatement.h"
#include "MySQL_encode.h"
#include "MySQL_Data_Stream.h"
#include "MySQL_Query_Processor.h"
#include "MySQL_Variables.h"
#include "proxysql_gtid.h"
#include "mysqld_error.h"
#include <atomic>
#include <mutex>
#include <set>

#ifdef PROXYSQLED25519
#include "MySQL_Ed25519.h"
#endif

// some of the code that follows is from mariadb client library memory allocator
typedef int     myf;    // Type of MyFlags in my_funcs
#define MYF(v)      (myf) (v)
#define MY_KEEP_PREALLOC    1
#define MY_ALIGN(A,L)    (((A) + (L) - 1) & ~((L) - 1))
#define ALIGN_SIZE(A)    MY_ALIGN((A),sizeof(double))
static void ma_free_root(MA_MEM_ROOT *root, myf MyFLAGS);
static void *ma_alloc_root(MA_MEM_ROOT *mem_root, size_t Size);
#define MAX(a,b) (((a) > (b)) ? (a) : (b))


static void * ma_alloc_root(MA_MEM_ROOT *mem_root, size_t Size)
{
  size_t get_size;
  void * point;
  MA_USED_MEM *next= 0;
  MA_USED_MEM **prev;

  Size= ALIGN_SIZE(Size);

  if ((*(prev= &mem_root->free)))
  {
    if ((*prev)->left < Size &&
        mem_root->first_block_usage++ >= 16 &&
        (*prev)->left < 4096)
    {
      next= *prev;
      *prev= next->next;
      next->next= mem_root->used;
      mem_root->used= next;
      mem_root->first_block_usage= 0;
    }
    for (next= *prev; next && next->left < Size; next= next->next)
      prev= &next->next;
  }
  if (! next)
  {                     /* Time to alloc new block */
    get_size= MAX(Size+ALIGN_SIZE(sizeof(MA_USED_MEM)),
              (mem_root->block_size & ~1) * ( (mem_root->block_num >> 2) < 4 ? 4 : (mem_root->block_num >> 2) ) );

    if (!(next = (MA_USED_MEM*) malloc(get_size)))
    {
      if (mem_root->error_handler)
    (*mem_root->error_handler)();
      return((void *) 0);               /* purecov: inspected */
    }
    mem_root->block_num++;
    next->next= *prev;
    next->size= get_size;
    next->left= get_size-ALIGN_SIZE(sizeof(MA_USED_MEM));
    *prev=next;
  }
  point= (void *) ((char*) next+ (next->size-next->left));
  if ((next->left-= Size) < mem_root->min_malloc)
  {                     /* Full block */
    *prev=next->next;               /* Remove block from list */
    next->next=mem_root->used;
    mem_root->used=next;
    mem_root->first_block_usage= 0;
  }
  return point;
}


static void ma_free_root(MA_MEM_ROOT *root, myf MyFlags)
{ 
  MA_USED_MEM *next,*old;

  if (!root)
    return; /* purecov: inspected */
  if (!(MyFlags & MY_KEEP_PREALLOC))
    root->pre_alloc=0;

  for ( next=root->used; next ;)
  {
    old=next; next= next->next ;
    if (old != root->pre_alloc)
      free(old);
  }
  for (next= root->free ; next ; )
  {
    old=next; next= next->next ;
    if (old != root->pre_alloc)
      free(old);
  }
  root->used=root->free=0;
  if (root->pre_alloc)
  {
    root->free=root->pre_alloc;
    root->free->left=root->pre_alloc->size-ALIGN_SIZE(sizeof(MA_USED_MEM));
    root->free->next=0;
  }
}

extern char * binary_sha1;

#include "proxysql_find_charset.h"

void Variable::fill_server_internal_session(json &j, int idx) {
	if (idx == SQL_CHARACTER_SET_RESULTS || idx == SQL_CHARACTER_SET_CLIENT || idx == SQL_CHARACTER_SET_DATABASE) {
		const MARIADB_CHARSET_INFO *ci = NULL;
		if (!value) {
			ci = proxysql_find_charset_name(mysql_tracked_variables[idx].default_value);
		} else if (strcasecmp("NULL", value) && strcasecmp("binary", value)) {
			ci = proxysql_find_charset_nr(atoi(value));
		}
		if (!ci) {
			if (idx == SQL_CHARACTER_SET_RESULTS && (!strcasecmp("NULL", value) || !strcasecmp("binary", value))) {
				if (!strcasecmp("NULL", value)) {
					j[mysql_tracked_variables[idx].internal_variable_name] = "";
				} else {
					j[mysql_tracked_variables[idx].internal_variable_name] = value;
				}
			} else {
				// LCOV_EXCL_START
				proxy_error("Cannot find charset [%s] for variables %d\n", value, idx);
				assert(0);
				// LCOV_EXCL_STOP
			}
		} else {
			j[mysql_tracked_variables[idx].internal_variable_name] = std::string((ci && ci->csname)?ci->csname:"");
		}
	} else if (idx == SQL_CHARACTER_SET_CONNECTION) {
		const MARIADB_CHARSET_INFO *ci = NULL;
		if (!value)
			ci = proxysql_find_charset_name(mysql_tracked_variables[idx].default_value);
		else
			ci = proxysql_find_charset_nr(atoi(value));

		j[mysql_tracked_variables[idx].internal_variable_name] = std::string((ci && ci->csname)?ci->csname:"");
	} else if (idx == SQL_COLLATION_CONNECTION) {
		const MARIADB_CHARSET_INFO *ci = NULL;
		if (!value)
			ci = proxysql_find_charset_collate(mysql_tracked_variables[idx].default_value);
		else
			ci = proxysql_find_charset_nr(atoi(value));

		j[mysql_tracked_variables[idx].internal_variable_name] = std::string((ci && ci->name)?ci->name:"");
/*
//	NOTE: it seems we treat SQL_LOG_BIN in a special way
//	it doesn't seem necessary
	} else if (idx == SQL_SQL_LOG_BIN) {
		if (!value)
			j["backends"][conn_num]["conn"][mysql_tracked_variables[idx].internal_variable_name] = mysql_tracked_variables[idx].default_value;
		else
			j["backends"][conn_num]["conn"][mysql_tracked_variables[idx].internal_variable_name] = std::string(!strcmp("1",value)?"ON":"OFF");
*/
	} else {
		j[mysql_tracked_variables[idx].internal_variable_name] = std::string(value?value:"");
	}
}

void Variable::fill_client_internal_session(json &j, int idx) {
	if (idx == SQL_CHARACTER_SET_RESULTS || idx == SQL_CHARACTER_SET_CLIENT || idx == SQL_CHARACTER_SET_DATABASE) {
		const MARIADB_CHARSET_INFO *ci = NULL;
		if (!value) {
			ci = proxysql_find_charset_name(mysql_tracked_variables[idx].default_value);
		} else if (strcasecmp("NULL", value) && strcasecmp("binary", value)) {
			ci = proxysql_find_charset_nr(atoi(value));
		}
		if (!ci) {
			if (idx == SQL_CHARACTER_SET_RESULTS && (!strcasecmp("NULL", value) || !strcasecmp("binary", value))) {
				if (!strcasecmp("NULL", value)) {
					j[mysql_tracked_variables[idx].internal_variable_name] = "";
				} else {
					j[mysql_tracked_variables[idx].internal_variable_name] = value;
				}
			} else {
				// LCOV_EXCL_START
				proxy_error("Cannot find charset [%s] for variables %d\n", value, idx);
				assert(0);
				// LCOV_EXCL_STOP
			}
		} else {
			j[mysql_tracked_variables[idx].internal_variable_name] = (ci && ci->csname)?ci->csname:"";
		}
	} else if (idx == SQL_CHARACTER_SET_CONNECTION) {
		const MARIADB_CHARSET_INFO *ci = NULL;
		if (!value)
			ci = proxysql_find_charset_collate(mysql_tracked_variables[idx].default_value);
		else
			ci = proxysql_find_charset_nr(atoi(value));
		j[mysql_tracked_variables[idx].internal_variable_name] = (ci && ci->csname)?ci->csname:"";
	} else if (idx == SQL_COLLATION_CONNECTION) {
		const MARIADB_CHARSET_INFO *ci = NULL;
		if (!value)
			ci = proxysql_find_charset_collate(mysql_tracked_variables[idx].default_value);
		else
			ci = proxysql_find_charset_nr(atoi(value));
		j[mysql_tracked_variables[idx].internal_variable_name] = (ci && ci->name)?ci->name:"";
/*
//	NOTE: it seems we treat SQL_LOG_BIN in a special way
//	it doesn't seem necessary
	}  else if (idx == SQL_LOG_BIN) {
		if (!value)
			j["conn"][mysql_tracked_variables[idx].internal_variable_name] = mysql_tracked_variables[idx].default_value;
		else
			j["conn"][mysql_tracked_variables[idx].internal_variable_name] = !strcmp("1", value)?"ON":"OFF";
*/
	} else {
		j[mysql_tracked_variables[idx].internal_variable_name] = value?value:"";
	}
}

static int
mysql_status(short event, short cont) {
	int status= 0;
	if (event & POLLIN)
		status|= MYSQL_WAIT_READ;
	if (event & POLLOUT)
		status|= MYSQL_WAIT_WRITE;
//	if (event==0 && cont==true) {
//		status |= MYSQL_WAIT_TIMEOUT;
//	}
//	FIXME: handle timeout
//	if (event & PROXY_TIMEOUT)
//		status|= MYSQL_WAIT_TIMEOUT;
	return status;
}

/* deprecating session_vars[] because we are introducing a better algorithm
// Defining list of session variables for comparison with query digest to disable multiplexing for "SET <variable_name>" commands
static char * session_vars[]= {
	// For issue #555 , multiplexing is disabled if --safe-updates is used
	//(char *)"SQL_SAFE_UPDATES=?,SQL_SELECT_LIMIT=?,MAX_JOIN_SIZE=?",
	// for issue #1832 , we are splitting the above into 3 variables
//	(char *)"SQL_SAFE_UPDATES",
//	(char *)"SQL_SELECT_LIMIT",
//	(char *)"MAX_JOIN_SIZE",
	(char *)"FOREIGN_KEY_CHECKS",
	(char *)"UNIQUE_CHECKS",
	(char *)"AUTO_INCREMENT_INCREMENT",
	(char *)"AUTO_INCREMENT_OFFSET",
	(char *)"TIMESTAMP",
	(char *)"GROUP_CONCAT_MAX_LEN"
};
*/

MySQL_Connection_userinfo::MySQL_Connection_userinfo() {
	username=NULL;
	password=NULL;
	passtype=PASSWORD_TYPE::PRIMARY;
	sha1_pass=NULL;
	schemaname=NULL;
	fe_username=NULL;
	hash=0;
}

MySQL_Connection_userinfo::~MySQL_Connection_userinfo() {
	if (username) free(username);
	if (fe_username) free(fe_username);
	clear_password();
	if (sha1_pass) free(sha1_pass);
	if (schemaname) free(schemaname);
}

void MySQL_Connection_userinfo::clear_password() {
	if (password != nullptr) {
		OPENSSL_cleanse(password, strlen(password));
		free(password);
		password = nullptr;
	}
}

void MySQL_Connection::compute_unknown_transaction_status() {
	// COM_STMT_PREPARE does not execute the statement and its response does not
	// necessarily carry transaction status flags. Keep the existing uncertainty
	// until an execution or another command supplies a transaction verdict.
	if (async_state_machine == ASYNC_STMT_PREPARE_SUCCESSFUL ||
		async_state_machine == ASYNC_STMT_PREPARE_FAILED) {
		return;
	}
	if (mysql) {
		int _myerrno=mysql_errno(mysql);
		if (_myerrno == 0) {
			unknown_transaction_status = false; // no error
			return;
		}
		if (_myerrno >= 2000 && _myerrno < 3000) { // client error
			// do not change it
			return;
		}
		// all other cases are server errors (1xxx, 3xxx, and newer ranges such as 4xxx)
		unknown_transaction_status = true;
	}
}

/**
 * Computes a unique hash value for a user connection.
 * 
 * This function generates a hash based on the concatenation of username, password, and schema name,
 * interspersed with two predefined delimiters. It leverages the SpookyHash algorithm for hashing.
 * The purpose of this hash could be for identifying unique user connections or sessions within ProxySQL.
 * 
 * @return Returns the computed hash value.
 */
uint64_t MySQL_Connection_userinfo::compute_hash() {
	size_t l=0;
	const size_t username_len = username ? strlen(username) : 0;
	const size_t password_len = password ? strlen(password) : 0;
	const size_t schemaname_len = schemaname ? strlen(schemaname) : 0;
// two random seperator
#define _COMPUTE_HASH_DEL1_	"-ujhtgf76y576574fhYTRDF345wdt-"
#define _COMPUTE_HASH_DEL2_	"-8k7jrhtrgJHRgrefgreyhtRFewg6-"
	const size_t delimiter1_len = strlen(_COMPUTE_HASH_DEL1_);
	const size_t delimiter2_len = strlen(_COMPUTE_HASH_DEL2_);
	l = username_len + password_len + schemaname_len + delimiter1_len + delimiter2_len;
	char *buf=(char *)malloc(l+1);
	l=0;
	if (username) {
		memcpy(buf+l, username, username_len);
		l+=username_len;
	}
	memcpy(buf+l, _COMPUTE_HASH_DEL1_, delimiter1_len);
	l+=delimiter1_len;
	if (password) {
		memcpy(buf+l, password, password_len);
		l+=password_len;
	}
	if (schemaname) {
		memcpy(buf+l, schemaname, schemaname_len);
		l+=schemaname_len;
	}
	memcpy(buf+l, _COMPUTE_HASH_DEL2_, delimiter2_len);
	l+=delimiter2_len;
	hash=SpookyHash::Hash64(buf,l,0);
	OPENSSL_cleanse(buf, l);
	free(buf);
	return hash;
}

void MySQL_Connection_userinfo::set(char *u, char *p, char *s, char *sh1) {
	if (u) {
		if (username) {
			if (strcmp(u,username)) {
				free(username);
				username=strdup(u);
			}
		} else {
			username=strdup(u);
		}
	}
	if (p) {
		if (password) {
			if (strcmp(p,password)) {
				clear_password();
				password=strdup(p);
			}
		} else {
			password=strdup(p);
		}
	}
	if (s) {
		if (schemaname) free(schemaname);
		schemaname=strdup(s);
	}
	if (sh1) {
		if (sha1_pass) {
			free(sha1_pass);
		}
		sha1_pass=strdup(sh1);
	}
	compute_hash();
}

void MySQL_Connection_userinfo::set(MySQL_Connection_userinfo *ui) {
	set(ui->username, ui->password, ui->schemaname, ui->sha1_pass);
	schemaname_charset = ui->schemaname_charset;
}


/**
 * Sets the schema name for the current connection.
 * 
 * This function updates the schema name for a connection. If the new schema name differs
 * from the current one, it updates the internal representation and recalculates any related hash or identifier
 * for the session. This is typically used to switch contexts or databases within the same connection.
 * 
 * @param _new The new schema name to be set.
 * @param l Length of the schema name string.
 * @return Returns true if the schema name was changed, false otherwise.
 */
bool MySQL_Connection_userinfo::set_schemaname(char *_new, int l, uint32_t charset) {
	schemaname_charset = l ? charset : 45;
	// Compare the effective default name, including when auth switching has
	// already installed an empty database string in userinfo.
	if (l == 0) {
		_new = mysql_thread___default_schema;
		l = strlen(_new);
	}
	int _l=0;
	if (schemaname) {
		_l=strlen(schemaname); // bug fix for #609
	}
	if ((schemaname==NULL) || (l != _l) || (strncmp(_new,schemaname, l ))) {
		if (schemaname) {
			free(schemaname);
			schemaname=NULL;
		}
		if (l) {
			schemaname=(char *)malloc(l+1);
			memcpy(schemaname,_new,l);
			schemaname[l]=0;
		} else {
			int k=strlen(mysql_thread___default_schema);
			schemaname=(char *)malloc(k+1);
			memcpy(schemaname,mysql_thread___default_schema,k);
			schemaname[k]=0;
		}
		compute_hash();
		return true;
	}
	return false;
}


/**
 * Constructor for MySQL_Connection.
 * 
 * Initializes a new MySQL connection object. Sets up the initial state, allocates necessary resources, 
 * and prepares the connection for use. It initializes member variables to their default values, including
 * setting up default options for the MySQL client library, and prepares the connection for database operations.
 */
MySQL_Connection::MySQL_Connection() {
	mysql=NULL;
	async_state_machine=ASYNC_CONNECT_START;
	ret_mysql=NULL;
	send_quit=true;
	healthy=true;
	myds=NULL;
	inserted_into_pool=0;
	reusable=false;
	parent=NULL;
	userinfo=new MySQL_Connection_userinfo();
	fd=-1;
	status_flags=0;
	last_time_used=0;

	for (auto i = 0; i < SQL_NAME_LAST_HIGH_WM; i++) {
		variables[i].value = NULL;
		var_hash[i] = 0;
	}

	options.client_flag = 0;
	options.compression_min_length=0;
	options.zstd_compression_level=0;
	options.server_version=NULL;
	options.last_set_autocommit=-1;	// -1 = never set
	options.autocommit=true;
	options.compression_zstd=false;
	options.no_backslash_escapes=false;
	options.init_connect=NULL;
	options.init_connect_sent=false;
	options.session_track_gtids = NULL;
	options.session_track_gtids_sent = false;
	options.session_track_variables_sent = false;
	options.session_track_state_sent = false;
	options.ldap_user_variable=NULL;
	options.ldap_user_variable_value=NULL;
	options.ldap_user_variable_sent=false;
	options.session_track_gtids_int=0;
	options.server_capabilities=0;
	options.max_allowed_pkt=0;

	compression_pkt_id=0;
	mysql_result=NULL;
	query.ptr=NULL;
	query.length=0;
	query.stmt=NULL;
	query.stmt_meta=NULL;
	query.stmt_result=NULL;
	largest_query_length=0;
	warning_count=0;
	multiplex_delayed=false;
	MyRS=NULL;
	MyRS_reuse=NULL;
	unknown_transaction_status = false;
	creation_time=0;
	auto_increment_delay_token = 0;
	processing_multi_statement=false;
	proxy_debug(PROXY_DEBUG_MYSQL_CONNPOOL, 4, "Creating new MySQL_Connection %p\n", this);
	local_stmts=new MySQL_STMTs_local_v14(false); // false by default, it is a backend
	bytes_info.bytes_recv = 0;
	bytes_info.bytes_sent = 0;
	statuses.questions = 0;
	statuses.myconnpoll_get = 0;
	statuses.myconnpoll_put = 0;
	memset(gtid_uuid,0,sizeof(gtid_uuid));
	memset(&connected_host_details, 0, sizeof(connected_host_details));
#ifdef PROXYSQLED25519
	// Zero-initialize so an ASAN/MSAN run never reads an uninitialized nonce
	// on the (unreachable in practice) path where it would be read before
	// PPHR_ed25519_switch() first populates it via RAND_bytes().
	memset(ed25519_nonce, 0, sizeof(ed25519_nonce));
#endif
};

MySQL_Connection::~MySQL_Connection() {
	proxy_debug(PROXY_DEBUG_MYSQL_CONNPOOL, 4, "Destroying MySQL_Connection %p\n", this);
#ifdef PROXYSQL40
	clear_aws_iam_handshake_secret();
#endif // PROXYSQL40
	if (options.server_version) free(options.server_version);
	if (options.init_connect) free(options.init_connect);
	if (options.ldap_user_variable) free(options.ldap_user_variable);
	if (options.ldap_user_variable_value) free(options.ldap_user_variable_value);
	if (userinfo) {
		delete userinfo;
		userinfo=NULL;
	}
	if (local_stmts) {
		delete local_stmts;
	}
	if (mysql) {
		// always decrease the counter
		if (ret_mysql) {
			__sync_fetch_and_sub(&MyHGM->status.server_connections_connected,1);
			if (query.stmt_result) {
				if (query.stmt_result->handle) {
					query.stmt_result->handle->status = MYSQL_STATUS_READY; // avoid calling mthd_my_skip_result()
				}
			}
			if (mysql_result) {
				if (mysql_result->handle) {
					mysql_result->handle->status = MYSQL_STATUS_READY; // avoid calling mthd_my_skip_result()
				}
			}
			async_free_result();
		}
		close_mysql(); // this take care of closing mysql connection
		mysql=NULL;
	}
	if (MyRS) {
		delete MyRS;
		MyRS = NULL;
	}
	if (MyRS_reuse) {
		delete MyRS_reuse;
		MyRS_reuse = NULL;
	}
	if (query.stmt) {
		query.stmt=NULL;
	}

	if (options.session_track_gtids) {
		free(options.session_track_gtids);
		options.session_track_gtids=NULL;
	}

	for (auto i = 0; i < SQL_NAME_LAST_HIGH_WM; i++) {
		if (variables[i].value) {
			free(variables[i].value);
			variables[i].value = NULL;
			var_hash[i] = 0;
		}
	}

	if (connected_host_details.hostname)
		free(connected_host_details.hostname);

	if (connected_host_details.ip)
		free(connected_host_details.ip);

	if (ssl_params != NULL) {
		delete ssl_params;
		ssl_params = NULL;
	}
};

#ifdef PROXYSQL40
void MySQL_Connection::set_backend_auth_type(MySQLBackendAuthType type) {
	if (type != MySQLBackendAuthType::AWS_IAM) {
		clear_aws_iam_handshake_secret();
		aws_iam_identity_.reset();
	}
	backend_auth_type_ = type;
}

MySQLBackendAuthType MySQL_Connection::backend_auth_type() const {
	return backend_auth_type_;
}

bool MySQL_Connection::can_reset_for_backend_auth_policy(
	const MySQLBackendAuthPolicy& policy) const
{
	// COM_CHANGE_USER resets a password connection towards a password policy,
	// whether or not the user has a backend row (issue #6413). An AWS IAM
	// connection, or a user whose policy is now AWS IAM or invalid, is
	// destroyed instead.
	return backend_auth_type_ == MySQLBackendAuthType::PASSWORD &&
		policy.type == MySQLBackendAuthType::PASSWORD;
}

void MySQL_Connection::attach_aws_iam_token(
	const AwsIamTokenKey& key, AwsIamTokenResult&& result)
{
	clear_aws_iam_handshake_secret();
	auto identity = std::make_unique<MySQLAwsIamIdentity>();
	identity->key = key;
	identity->token_generation = result.generation;
	identity->handshake_token = std::move(result.token);
	aws_iam_identity_ = std::move(identity);
}

void MySQL_Connection::clear_aws_iam_handshake_secret() {
	if (mysql != nullptr && mysql->passwd != nullptr &&
		aws_iam_connector_secret_active_) {
		OPENSSL_cleanse(mysql->passwd, strlen(mysql->passwd));
		free(mysql->passwd);
		mysql->passwd = nullptr;
	}

	// Connector/C's nonblocking coroutine retains the original passwd pointer
	// across yields. Destroy the suspended operation before cleansing that
	// caller-owned buffer so no later mysql_real_connect_cont() can dereference
	// it. mysql_close_no_command() also destroys the async context without
	// attempting a blocking COM_QUIT.
	if (mysql != nullptr && aws_iam_connector_secret_active_ &&
		aws_iam_async_connect_pending_) {
		mysql_close_no_command(mysql);
		mysql = nullptr;
		ret_mysql = nullptr;
		fd = -1;
	}

	if (aws_iam_identity_) {
		aws_iam_identity_->handshake_token.clear();
	}
	aws_iam_connector_secret_active_ = false;
	aws_iam_async_connect_pending_ = false;
}

bool MySQL_Connection::has_aws_iam_handshake_secret() const {
	return aws_iam_identity_ && !aws_iam_identity_->handshake_token.empty();
}
#endif // PROXYSQL40

bool MySQL_Connection::set_autocommit(bool _ac) {
	proxy_debug(PROXY_DEBUG_MYSQL_CONNPOOL, 4, "Setting autocommit %d\n", _ac);
	options.autocommit=_ac;
	return _ac;
}

bool MySQL_Connection::set_no_backslash_escapes(bool _ac) {
	proxy_debug(PROXY_DEBUG_MYSQL_CONNPOOL, 4, "Setting no_backslash_escapes %d\n", _ac);
	options.no_backslash_escapes=_ac;
	return _ac;
}

void print_backtrace(void);

unsigned int MySQL_Connection::set_charset(unsigned int _c, enum charset_action action) {
	proxy_debug(PROXY_DEBUG_MYSQL_CONNPOOL, 4, "Setting charset %d\n", _c);

	// SQL_CHARACTER_SET should be set befor setting SQL_CHRACTER_ACTION
	std::stringstream ss;
	ss << _c;
	mysql_variables.client_set_value(myds->sess, SQL_CHARACTER_SET, ss.str());

	// When SQL_CHARACTER_ACTION is set character set variables are set according to
	// SQL_CHRACTER_SET value
	ss.str(std::string());
	ss.clear();
	ss << action;
	mysql_variables.client_set_value(myds->sess, SQL_CHARACTER_ACTION, ss.str());

	return _c;
}

void MySQL_Connection::log_warning(MySQL_Session* sess, MYSQL_ROW row) {
	if (mysql_thread___verbose_query_error) {
		MySQL_Data_Stream* client_myds = sess->client_myds;
		const char* username = "";
		const char* schema = "";
		const char* client_addr = "";
		const char* digest_text = sess->CurrentQuery.show_warnings_prev_query_digest.c_str();

		if (client_myds) {
			client_addr = client_myds->addr.addr ? client_myds->addr.addr : (char *)"unknown";

			if (client_myds->myconn && client_myds->myconn->userinfo) {
				username = client_myds->myconn->userinfo->username;
				schema = client_myds->myconn->userinfo->schemaname;
			}
		}

		proxy_warning(
			"Warning during query on (%d,%s,%d,%lu). User '%s@%s', schema '%s', digest_text '%s', level '%s', code '%s', message '%s'\n",
			parent->myhgc->hid, parent->address, parent->port, get_mysql_thread_id(), username, client_addr,
			schema, digest_text, row[0], row[1], row[2]
		);
	} else {
		proxy_warning(
			"Warning during query on (%d,%s,%d,%lu). Level '%s', code '%s', message '%s'\n",
			parent->myhgc->hid, parent->address, parent->port, get_mysql_thread_id(), row[0], row[1],
			row[2]
		);
	}
}

void MySQL_Connection::update_warning_count_from_connection() {
	// if a prepared statement was cached while 'mysql_thread_query_digest' was true, and subsequently, 
	// 'mysql_thread_query_digest' is set to false, fetching that statement from the cache may still contain the digest text.
	// To prevent this, we will check the digest text in conjunction with 'mysql_thread_query_digest' to verify whether it 
	// is enabled or disabled.
	if (myds && myds->sess && myds->sess->CurrentQuery.QueryParserArgs.digest_text) { 
		const char* dig_text = myds->sess->CurrentQuery.QueryParserArgs.digest_text;
		const size_t dig_len = strlen(dig_text);
		// SHOW WARNINGS doesn't have any impact warning count,
		// so we are replication same behaviour here
		if (parent->myhgc->handle_warnings_enabled() && 
			(dig_len != 13 || strncasecmp(dig_text, "SHOW WARNINGS", 13) != 0)) {
			warning_count = mysql_warning_count(mysql);
		}
	}
}

void MySQL_Connection::update_warning_count_from_statement() {
	// if a prepared statement was cached while 'mysql_thread_query_digest' was true, and subsequently, 
	// 'mysql_thread_query_digest' is set to false, fetching that statement from the cache may still contain the digest text.
	// To prevent this, we will check the digest text in conjunction with 'mysql_thread_query_digest' to verify whether it 
	// is enabled or disabled.
	if (myds && myds->sess && myds->sess->CurrentQuery.stmt_info && myds->sess->CurrentQuery.stmt_info->digest_text &&
		mysql_thread___query_digests == true) {
		if (parent->myhgc->handle_warnings_enabled()) {
			warning_count = mysql_stmt_warning_count(query.stmt);
		}
	}
}

void MySQL_Connection::set_status(bool set, uint32_t status_flag) {
	if (set) {
		this->status_flags |= status_flag;
	} else {
		this->status_flags &= ~status_flag;
	}
}

bool MySQL_Connection::get_status(uint32_t status_flag) {
	return this->status_flags & status_flag;
}

void MySQL_Connection::set_status_sql_log_bin0(bool v) {
	if (v) {
		status_flags |= STATUS_MYSQL_CONNECTION_SQL_LOG_BIN0;
	} else {
		status_flags &= ~STATUS_MYSQL_CONNECTION_SQL_LOG_BIN0;
	}
}

bool MySQL_Connection::get_status_sql_log_bin0() {
	return status_flags & STATUS_MYSQL_CONNECTION_SQL_LOG_BIN0;
}

#ifdef PROXYSQL40
bool MySQL_Connection::backend_auth_compatible(
	const char *requested_username, MySQLBackendAuthType) const
{
	// Authentication is established when the connection opens. Its original
	// mode and token lifetime do not change the authenticated username.
	return requested_username != nullptr && userinfo != nullptr &&
		userinfo->username != nullptr &&
		strcmp(userinfo->username, requested_username) == 0;
}
#endif // PROXYSQL40

bool MySQL_Connection::requires_CHANGE_USER(
	const MySQL_Connection *client_conn,
	MySQLBackendAuthType requested_type) const
{
#ifdef PROXYSQL40
	const char *username = client_conn != nullptr && client_conn->userinfo != nullptr
		? client_conn->userinfo->username : nullptr;
	if (!backend_auth_compatible(username, requested_type)) {
		// Different usernames require authentication with the requesting user's
		// policy. The caller chooses CHANGE_USER or a fresh connection.
		return true;
	}
#else
	(void)requested_type;
	if (strcmp(userinfo->username, client_conn->userinfo->username)) {
		// the two connections use different usernames
		// The connection need to be reset with CHANGE_USER
		return true;
	}
#endif // PROXYSQL40
	for (auto i = 0; i < SQL_NAME_LAST_LOW_WM; i++) {
		if (client_conn->var_hash[i] == 0) {
			if (var_hash[i]) {
				// this connection has a variable set that the
				// client connection doesn't have.
				// Since connection cannot be unset , this connection
				// needs to be reset with CHANGE_USER
				return true;
			}
		}
	}
	if (client_conn->dynamic_variables_idx.size() < dynamic_variables_idx.size()) {
		// the server connection has more variables set than the client
		return true;
	}
	if (user_variables.has_names_absent_from(client_conn->user_variables)) {
		// The backend has a user variable that the frontend does not have.
		// User variables cannot be unset, so reset the backend with CHANGE_USER.
		return true;
	}
	std::vector<uint32_t>::const_iterator it_c = client_conn->dynamic_variables_idx.begin(); // client connection iterator
	std::vector<uint32_t>::const_iterator it_s = dynamic_variables_idx.begin();              // server connection iterator
	for ( ; it_s != dynamic_variables_idx.end() ; it_s++) {
		while ( it_c != client_conn->dynamic_variables_idx.end() && ( *it_c < *it_s ) ) {
			it_c++;
		}
		if ( it_c != client_conn->dynamic_variables_idx.end() && *it_c == *it_s) {
			// the backend variable idx matches the frontend variable idx
		} else {
			// we are processing a backend variable but there are
			// no more frontend variables
			return true;
		}
	}
	return false;
}

unsigned int MySQL_Connection::reorder_dynamic_variables_idx() {
	dynamic_variables_idx.clear();
	// note that we are inserting the index already ordered
	for (auto i = SQL_NAME_LAST_LOW_WM + 1 ; i < SQL_NAME_LAST_HIGH_WM ; i++) {
		if (var_hash[i] != 0) {
			dynamic_variables_idx.push_back(i);
		}
	}
	unsigned int r = dynamic_variables_idx.size();
	return r;
}

unsigned int MySQL_Connection::number_of_matching_session_variables(const MySQL_Connection *client_conn, unsigned int& not_matching) {
	unsigned int ret=0;
	for (auto i = 0; i < SQL_NAME_LAST_LOW_WM; i++) {
		if (client_conn->var_hash[i] && i != SQL_CHARACTER_ACTION) { // client has a variable set
			if (var_hash[i] == client_conn->var_hash[i]) { // server conection has the variable set to the same value
				ret++;
			} else {
				not_matching++;
			}
		}
	}
	// increse not_matching y the sum of client and server variables
	// when a match is found the counter will be reduced by 2
	not_matching += client_conn->dynamic_variables_idx.size();
	not_matching += dynamic_variables_idx.size();
	std::vector<uint32_t>::const_iterator it_c = client_conn->dynamic_variables_idx.begin(); // client connection iterator
	std::vector<uint32_t>::const_iterator it_s = dynamic_variables_idx.begin();              // server connection iterator
	for ( ; it_c != client_conn->dynamic_variables_idx.end() && it_s != dynamic_variables_idx.end() ; it_c++) {
		while (it_s != dynamic_variables_idx.end() && *it_s < *it_c) {
			it_s++;
		}
		if (it_s != dynamic_variables_idx.end()) {
			if (*it_s == *it_c) {
				if (var_hash[*it_s] == client_conn->var_hash[*it_c]) { // server conection has the variable set to the same value
					// when a match is found the counter is reduced by 2
					not_matching-=2;
					ret++;
				}
			}
		}
	}
	unsigned int user_variables_not_matching = 0;
	ret += user_variables.count_matches(client_conn->user_variables, user_variables_not_matching);
	not_matching += user_variables_not_matching;
	if (user_variables.size() > client_conn->user_variables.size()) {
		not_matching += user_variables.size() - client_conn->user_variables.size();
	}
	return ret;
}

bool MySQL_Connection::match_ff_req_options(const MySQL_Connection *c) {
	// 'server_capabilities' is empty for backend connections
	const MySQL_Connection* backend { !c->options.server_capabilities ? c : this };
	const MySQL_Connection* frontend { c->options.server_capabilities ? c : this };

	// Only required to be checked for fast_forward sessions
	if (frontend->myds && frontend->myds->sess->session_fast_forward) {
		bool ret = (frontend->options.client_flag & CLIENT_DEPRECATE_EOF) ==
				(backend->mysql->server_capabilities & CLIENT_DEPRECATE_EOF);
#ifdef PROXYSQL31
		// Packets are relayed as they are: COM_QUERY and COM_STMT_EXECUTE are laid out
		// differently with CLIENT_QUERY_ATTRIBUTES, so client and backend must agree (#6762).
		if (((frontend->options.client_flag & CLIENT_QUERY_ATTRIBUTES) != 0) != backend->query_attributes_negotiated()) {
			ret = false;
		}
#endif // PROXYSQL31
		if (ret == false) {
			if (frontend->myds && frontend->myds->PSarrayIN) {
				PtrSizeArray * PSarrayIN = frontend->myds->PSarrayIN;
				if (PSarrayIN->len == 1) {
					PtrSize_t pkt = PSarrayIN->pdata[0];
					if (pkt.size >= 5) {
						unsigned char c = *reinterpret_cast<unsigned char*>(static_cast<char*>(pkt.ptr) + 4);
						switch ((enum_mysql_command)c) {
							case _MYSQL_COM_BINLOG_DUMP:
							case _MYSQL_COM_BINLOG_DUMP_GTID:
							case _MYSQL_COM_REGISTER_SLAVE:
								ret = true;
								break;
							default:
								break;
						};
					}
				}
			}
		}
		return ret;
	} else {
		return true;
	}
}

#ifdef PROXYSQL31
bool MySQL_Connection::query_attributes_negotiated() const {
	return mysql != NULL && mariadb_query_attributes_negotiated(mysql);
}
#endif // PROXYSQL31

bool MySQL_Connection::match_tracked_options(const MySQL_Connection *c) {
	uint32_t cf1 = options.client_flag; // own client flags
	uint32_t cf2 = c->options.client_flag; // other client flags
	// CLIENT_PS_MULTI_RESULTS decides whether the server returns the OUT parameters of a
	// prepared CALL: a client without it must not get a backend connection with it (#6758).
	const uint32_t tracked = CLIENT_FOUND_ROWS | CLIENT_MULTI_STATEMENTS | CLIENT_MULTI_RESULTS |
		CLIENT_PS_MULTI_RESULTS | CLIENT_IGNORE_SPACE;
	return (cf1 & tracked) == (cf2 & tracked);
}

void MySQL_Connection::connect_start_SetAttributes() {
	mysql_options4(mysql, MYSQL_OPT_CONNECT_ATTR_ADD, "program_name", "proxysql");
	mysql_options4(mysql, MYSQL_OPT_CONNECT_ATTR_ADD, "_server_host", parent->address);
	{
		time_t __timer;
		char __buffer[25];
		struct tm __tm_info;
		struct tm *tm_info_ptr;
		time(&__timer);
		tm_info_ptr = localtime_r(&__timer, &__tm_info);
		if (tm_info_ptr == NULL) {
			__buffer[0] = 0;
		} else {
			strftime(__buffer, 25, "%Y-%m-%d %H:%M:%S", tm_info_ptr);
		}
		mysql_options4(mysql, MYSQL_OPT_CONNECT_ATTR_ADD, "connection_creation_time", __buffer);
		unsigned long long t1=monotonic_time();
		snprintf(__buffer,sizeof(__buffer),"%llu",(t1-GloVars.global.start_time)/1000/1000);
		mysql_options4(mysql, MYSQL_OPT_CONNECT_ATTR_ADD, "proxysql_uptime", __buffer);
		snprintf(__buffer, sizeof(__buffer), "%d", parent->myhgc->hid);
		mysql_options4(mysql, MYSQL_OPT_CONNECT_ATTR_ADD, "hostgroup_id", __buffer);
		mysql_options4(mysql, MYSQL_OPT_CONNECT_ATTR_ADD, "compile_time", __TIMESTAMP__);
		mysql_options4(mysql, MYSQL_OPT_CONNECT_ATTR_ADD, "proxysql_version", PROXYSQL_VERSION);
		if (binary_sha1) {
			mysql_options4(mysql, MYSQL_OPT_CONNECT_ATTR_ADD, "proxysql_sha1", binary_sha1);
		} else {
			mysql_options4(mysql, MYSQL_OPT_CONNECT_ATTR_ADD, "proxysql_sha1", "unknown");
		}
		mysql_options4(mysql, MYSQL_OPT_CONNECT_ATTR_ADD, "mysql_bug_102266", "Avoid MySQL bug https://bugs.mysql.com/bug.php?id=102266 , https://github.com/sysown/proxysql/issues/3276");
	}
}

void MySQL_Connection::connect_start_SetCharset() {
	const char *csname = NULL;
	/* Take client character set and use it to connect to backend */
	if (myds && myds->sess) {
		csname = mysql_variables.client_get_value(myds->sess, SQL_CHARACTER_SET);
	}

	MARIADB_CHARSET_INFO * c = NULL;
	if (csname)
		c = (MARIADB_CHARSET_INFO *)proxysql_find_charset_nr(atoi(csname));
	else
		c = (MARIADB_CHARSET_INFO *)proxysql_find_charset_name(mysql_thread___default_variables[SQL_CHARACTER_SET]);

	if (!c) {
		// LCOV_EXCL_START
		proxy_error("Not existing charset number %s\n", mysql_thread___default_variables[SQL_CHARACTER_SET]);
		assert(0);
		// LCOV_EXCL_STOP
	}

	if (c->nr > 255) {
		const char *csname_default = c->csname;
		c = NULL;
		c = (MARIADB_CHARSET_INFO *)proxysql_find_charset_name(csname_default);
		if (!c) {
			// LCOV_EXCL_START
			proxy_error("Not existing charset number %s\n", mysql_thread___default_variables[SQL_CHARACTER_SET]);
			assert(0);
			// LCOV_EXCL_STOP
		}
	}



	{
		/* We are connecting to backend setting charset in mysql_options.
		 * Client already has sent us a character set and client connection variables have been already set.
		 * Now we store this charset in server connection variables to avoid updating this variables on backend.
		 */
		std::stringstream ss;
		ss << c->nr;

		mysql_variables.server_set_value(myds->sess, SQL_CHARACTER_SET, ss.str().c_str());
		mysql_variables.server_set_value(myds->sess, SQL_CHARACTER_SET_RESULTS, ss.str().c_str());
		mysql_variables.server_set_value(myds->sess, SQL_CHARACTER_SET_CLIENT, ss.str().c_str());
		mysql_variables.server_set_value(myds->sess, SQL_CHARACTER_SET_CONNECTION, ss.str().c_str());
		mysql_variables.server_set_value(myds->sess, SQL_COLLATION_CONNECTION, ss.str().c_str());
	}
	//mysql_options(mysql, MYSQL_SET_CHARSET_NAME, c->csname);
	mysql->charset = c;
}

void MySQL_Connection::connect_start_SetClientFlag(unsigned long& client_flags) {
	client_flags = 0;
	if (parent->compression) {
		client_flags |= CLIENT_COMPRESS;
		client_flags |= CLIENT_ZSTD_COMPRESSION_ALGORITHM;
	}

	if (myds) {
		if (myds->sess) {
			if (myds->sess->client_myds) {
				if (myds->sess->client_myds->myconn) {
					uint32_t orig_client_flags = myds->sess->client_myds->myconn->options.client_flag;
					if (orig_client_flags & CLIENT_FOUND_ROWS) {
						client_flags |= CLIENT_FOUND_ROWS;
					}
					if (orig_client_flags & CLIENT_MULTI_STATEMENTS) {
						client_flags |= CLIENT_MULTI_STATEMENTS;
					}
					if (orig_client_flags & CLIENT_MULTI_RESULTS) {
						client_flags |= CLIENT_MULTI_RESULTS;
					}
					// The OUT parameters of a prepared CALL are returned only with it (#6758)
					if (orig_client_flags & CLIENT_PS_MULTI_RESULTS) {
						client_flags |= CLIENT_PS_MULTI_RESULTS;
					}
					if (orig_client_flags & CLIENT_IGNORE_SPACE) {
						client_flags |= CLIENT_IGNORE_SPACE;
					}
				}
			}
		}
	}

	/**
	 * @brief Select the backend CLIENT_DEPRECATE_EOF request for this connect attempt.
	 * @details The local connect-call flags express a client preference only.  Connector/C
	 *          records actual support from the backend greeting in server_capabilities;
	 *          a backend that does not advertise the bit remains a legacy-EOF backend.
	 *
	 * @par Normal backend connections
	 *      Request CLIENT_DEPRECATE_EOF when mysql-enable_server_deprecate_eof is enabled.
	 * @par Enforced session tracking
	 *      Request CLIENT_DEPRECATE_EOF regardless of that setting because session tracking
	 *      requires the deprecate-EOF protocol.
	 * @par Fast-forward connections
	 *      Replace the normal preference with the frontend's negotiated state.  Forward the
	 *      request only when the frontend both requested the capability and saw it advertised.
	 */
	if (mysql_thread___enable_server_deprecate_eof) {
		client_flags |= CLIENT_DEPRECATE_EOF;
	}

	// override 'mysql-enable_server_deprecate_eof' behavior if 'session_track_variables' is set to 'ENFORCED'
	if (mysql_thread___session_track_variables == session_track_variables::ENFORCED) {
		client_flags |= CLIENT_DEPRECATE_EOF;
	}

#ifdef PROXYSQL31
	// Query attributes (#6762): a request only. The connector keeps the flag if the backend
	// advertises it; query_attributes_negotiated() reports the outcome for this connection.
	if (mysql_thread___enable_server_query_attributes) {
		client_flags |= CLIENT_QUERY_ATTRIBUTES;
	}
#endif // PROXYSQL31

	if (myds != NULL) {
		if (myds->sess != NULL) {
			if (myds->sess->session_fast_forward) { // this is a fast_forward connection
				assert(myds->sess->client_myds != NULL);
				MySQL_Connection * c = myds->sess->client_myds->myconn;
				assert(c != NULL);
#ifdef PROXYSQL31
				// Fast forward relays packets unchanged: follow what the client negotiated.
				client_flags &= ~CLIENT_QUERY_ATTRIBUTES;
				if (c->options.client_flag & CLIENT_QUERY_ATTRIBUTES) {
					client_flags |= CLIENT_QUERY_ATTRIBUTES;
				}
#endif // PROXYSQL31
				client_flags &= ~(CLIENT_DEPRECATE_EOF); // we disable it by default
				// if both client_flag and server_capabilities (used for client) , set CLIENT_DEPRECATE_EOF
				if (c->options.client_flag & CLIENT_DEPRECATE_EOF) {
					if (c->options.server_capabilities & CLIENT_DEPRECATE_EOF) {
						client_flags |= CLIENT_DEPRECATE_EOF;
					}
				}
				// In case of 'fast_forward', we only enable compression if both, client and backend matches. Otherwise,
				// we honor the behavior of a regular connection of when a connection doesn't agree on using compression
				// during handshake, and we fallback to an uncompressed connection.
				client_flags &= ~(CLIENT_COMPRESS | CLIENT_ZSTD_COMPRESSION_ALGORITHM); // we disable it by default
				if (c->options.compression_min_length > 0) {
					if (c->options.compression_zstd) {
						if (c->options.server_capabilities & CLIENT_ZSTD_COMPRESSION_ALGORITHM) {
							client_flags |= CLIENT_ZSTD_COMPRESSION_ALGORITHM;
						}
					} else if (c->options.server_capabilities & CLIENT_COMPRESS) {
						client_flags |= CLIENT_COMPRESS;
					}
				}
			}
		}
	}

}

char * MySQL_Connection::connect_start_DNS_lookup() {
	char* host_ip = NULL;
	const std::string& res_ip = MySQL_Monitor::dns_lookup(parent->address, false);

	if (!res_ip.empty()) {
		if (connected_host_details.hostname) {
			if (strcmp(connected_host_details.hostname, parent->address) != 0) {
				free(connected_host_details.hostname);
				connected_host_details.hostname = strdup(parent->address);
			}
		}
		else {
			connected_host_details.hostname = strdup(parent->address);
		}

		if (connected_host_details.ip) {
			if (strcmp(connected_host_details.ip, res_ip.c_str()) != 0) {
				free(connected_host_details.ip);
				connected_host_details.ip = strdup(res_ip.c_str());
			}
		}
		else {
			connected_host_details.ip = strdup(res_ip.c_str());
		}

		host_ip = connected_host_details.ip;
	}
	else {
		host_ip = parent->address;
	}
	return host_ip;
}

void MySQL_Connection::connect_start_SetSslSettings() {
	if (parent->use_ssl) {
		if (ssl_params != NULL) {
			delete ssl_params;
			ssl_params = NULL;
		}
		ssl_params = MyHGM->get_Server_SSL_Params(parent->address, parent->port, userinfo->username);
		MySQL_Connection::set_ssl_params(mysql, ssl_params);
		mysql_options(mysql, MARIADB_OPT_SSL_KEYLOG_CALLBACK, (void*)proxysql_keylog_write_line_callback);
	}
}

// non blocking API
void MySQL_Connection::connect_start() {
	PROXY_TRACE();
	mysql=mysql_init(NULL);
	assert(mysql);
	mysql_options(mysql, MYSQL_OPT_NONBLOCK, 0);
	// The backend had no time to answer when a command was just sent: let poll() report the
	// reply, instead of a read that fails with EAGAIN almost every time.
	mariadb_set_wait_before_read(mysql, 1);

	connect_start_SetAttributes();

	connect_start_SetSslSettings();

	unsigned int timeout= 1;
	mysql_options(mysql, MYSQL_OPT_CONNECT_TIMEOUT, (void *)&timeout);

	connect_start_SetCharset();

	unsigned long client_flags = 0;
	connect_start_SetClientFlag(client_flags);

	char *auth_password=NULL;
	if (userinfo->password) {
		if (userinfo->password[0]=='*') { // we don't have the real password, let's pass sha1
			auth_password=userinfo->sha1_pass;
		} else {
			auth_password=userinfo->password;
		}
	}
#ifdef PROXYSQLED25519
	// Prefix match, not full-validity match: a "$ED$"-prefixed value of the
	// wrong length is just as unusable as cleartext against a backend as a
	// well-formed one -- the "$ED$" marker is reserved and never a real
	// cleartext password either way.
	if (userinfo->password && proxysql_ed25519_has_prefix(userinfo->password)) {
		// connect_start() runs for every backend connect attempt and the pool
		// retries failed connects, so warn once per user rather than flooding
		// the error log; MySQL_Authentication::add() already flags the row at
		// load time. The set is bounded by the number of distinct usernames,
		// and this branch is only entered for misconfigured $ED$ users.
		static std::mutex ed25519_warned_mutex;
		static std::set<std::string> ed25519_warned_users;
		const std::string ed25519_uname { userinfo->username ? userinfo->username : "" };
		bool ed25519_first_warning = false;
		{
			std::lock_guard<std::mutex> lock(ed25519_warned_mutex);
			ed25519_first_warning = ed25519_warned_users.insert(ed25519_uname).second;
		}
		if (ed25519_first_warning) {
			proxy_warning(
				"User '%s' has an ed25519 public-key-only ($ED$) credential;"
				" backend authentication requires the cleartext password and will fail\n",
				ed25519_uname.c_str());
		}
	}
#endif
#ifdef PROXYSQL40
	if (backend_auth_type_ == MySQLBackendAuthType::AWS_IAM) {
		const bool valid_iam_handshake = parent->port != 0 && aws_iam_identity_ &&
			!aws_iam_identity_->handshake_token.empty();
		if (!valid_iam_handshake) {
			mysql->net.last_errno = CR_CONNECTION_ERROR;
			std::snprintf(mysql->net.last_error, sizeof(mysql->net.last_error),
				"AWS IAM backend authentication requires a TCP endpoint and handshake token");
			std::strncpy(mysql->net.sqlstate, "HY000", sizeof(mysql->net.sqlstate));
			mysql->net.sqlstate[sizeof(mysql->net.sqlstate) - 1] = '\0';
			ret_mysql = nullptr;
			async_exit_status = 0;
			fd = mysql_get_socket(mysql);
			return;
		}

		auth_password = const_cast<char *>(aws_iam_identity_->handshake_token.c_str());
		my_bool enabled = 1;
		my_bool reconnect = 0;
		mysql_options(mysql, MYSQL_OPT_SSL_ENFORCE, &enabled);
		mysql_options(mysql, MYSQL_OPT_SSL_VERIFY_SERVER_CERT, &enabled);
		mysql_options(mysql, MYSQL_ENABLE_CLEARTEXT_PLUGIN, &enabled);
		mysql_options(mysql, MYSQL_OPT_RECONNECT, &reconnect);
		mysql_options(mysql, MARIADB_OPT_TLS_SERVER_NAME,
			aws_iam_identity_->key.endpoint.c_str());
		aws_iam_connector_secret_active_ = true;
	}
	const my_bool native_password_sha1 = auth_password && auth_password == userinfo->sha1_pass;
	mysql_options(mysql, MARIADB_OPT_PROXYSQL_NATIVE_PASSWORD_SHA1, &native_password_sha1);
#endif // PROXYSQL40
	if (parent->port) {
		char* host_ip = connect_start_DNS_lookup();
		async_exit_status=mysql_real_connect_start(&ret_mysql, mysql, host_ip, userinfo->username, auth_password, userinfo->schemaname, parent->port, NULL, client_flags);
	} else {
		const bool fast_forward = myds && myds->sess && myds->sess->session_fast_forward;
		if (!fast_forward) {
			client_flags &= ~(CLIENT_COMPRESS | CLIENT_ZSTD_COMPRESSION_ALGORITHM); // disabling compression for regular connections made via Unix socket
		}
		async_exit_status=mysql_real_connect_start(&ret_mysql, mysql, "localhost", userinfo->username, auth_password, userinfo->schemaname, parent->port, parent->address, client_flags);
	}
#ifdef PROXYSQL40
	if (aws_iam_connector_secret_active_) {
		aws_iam_async_connect_pending_ = async_exit_status != 0;
	}
#endif // PROXYSQL40
	fd=mysql_get_socket(mysql);
//	{
//		// FIXME: THIS IS FOR TESTING PURPOSE ONLY
//		// DO NOT ENABLE THIS CODE FOR PRODUCTION USE
//		// we drastically reduce the receive buffer to make sure that
//		// mysql_stmt_store_result_[start|continue] doesn't complete
//		// in a single call
//		int rcvbuf = 10240;
//		if(setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf)) < 0) {
//			proxy_error("Failed to call setsockopt\n");
//			exit(EXIT_FAILURE);
//		}
//	}
}

void MySQL_Connection::connect_cont(short event) {
	proxy_debug(PROXY_DEBUG_MYSQL_PROTOCOL, 6,"event=%d\n", event);
	async_exit_status = mysql_real_connect_cont(&ret_mysql, mysql, mysql_status(event, true));
	// The library tries the addresses of a host one after the other, each on its own socket.
	// It has none after a failure: fd then keeps the last one, for the error messages.
	const int current_fd = mysql_get_socket(mysql);
	if (current_fd > 0) fd = current_fd;
#ifdef PROXYSQL40
	if (aws_iam_connector_secret_active_) {
		aws_iam_async_connect_pending_ = async_exit_status != 0;
	}
#endif // PROXYSQL40
}

void MySQL_Connection::change_user_start() {
	PROXY_TRACE();
	// IAM credentials exist only for the initial TLS handshake. Reaching this
	// path with an IAM identity would turn an ephemeral token into a reusable
	// password; all session/reset callers must replace the connection instead.
#ifdef PROXYSQL40
	assert(backend_auth_type_ != MySQLBackendAuthType::AWS_IAM);
	assert(!has_aws_iam_handshake_secret());
#endif // PROXYSQL40
	//fprintf(stderr,"change_user_start FD %d\n", fd);
	MySQL_Connection_userinfo *_ui = NULL;
	if (myds->sess->client_myds == NULL) {
		// if client_myds is not defined, we are using CHANGE_USER to reset the connection
		_ui = userinfo;
	} else {
		_ui = myds->sess->client_myds->myconn->userinfo;
		userinfo->set(_ui);	// fix for bug #605
	}
	char *auth_password=NULL;
	if (userinfo->password) {
		if (userinfo->password[0]=='*') { // we don't have the real password, let's pass sha1
			auth_password=userinfo->sha1_pass;
		} else {
			auth_password=userinfo->password;
		}
	}
	// we first reset the charset to a default one.
	// this to solve the problem described here:
	// https://github.com/sysown/proxysql/pull/3249#issuecomment-761887970
	if (mysql->charset->nr >= 255)
		mysql_options(mysql, MYSQL_SET_CHARSET_NAME, mysql->charset->csname);
#ifdef PROXYSQL40
	const my_bool native_password_sha1 = auth_password && auth_password == userinfo->sha1_pass;
	mysql_options(mysql, MARIADB_OPT_PROXYSQL_NATIVE_PASSWORD_SHA1, &native_password_sha1);
#endif
	async_exit_status = mysql_change_user_start(&ret_bool,mysql,_ui->username, auth_password, _ui->schemaname);
}

void MySQL_Connection::change_user_cont(short event) {
	proxy_debug(PROXY_DEBUG_MYSQL_PROTOCOL, 6,"event=%d\n", event);
	async_exit_status = mysql_change_user_cont(&ret_bool, mysql, mysql_status(event, true));
}

void MySQL_Connection::ping_start() {
	PROXY_TRACE();
	//fprintf(stderr,"ping_start FD %d\n", fd);
	async_exit_status = mysql_ping_start(&interr,mysql);
}

void MySQL_Connection::ping_cont(short event) {
	proxy_debug(PROXY_DEBUG_MYSQL_PROTOCOL, 6,"event=%d\n", event);
	//fprintf(stderr,"ping_cont FD %d, event %d\n", fd, event);
	async_exit_status = mysql_ping_cont(&interr,mysql, mysql_status(event, true));
}

void MySQL_Connection::initdb_start() {
	PROXY_TRACE();
	MySQL_Connection_userinfo *client_ui=myds->sess->client_myds->myconn->userinfo;
	async_exit_status = mysql_select_db_start(&interr,mysql,client_ui->schemaname);
}

void MySQL_Connection::initdb_cont(short event) {
	proxy_debug(PROXY_DEBUG_MYSQL_PROTOCOL, 6,"event=%d\n", event);
	async_exit_status = mysql_select_db_cont(&interr,mysql, mysql_status(event, true));
}

void MySQL_Connection::set_option_start() {
	PROXY_TRACE();

	enum_mysql_set_option set_option;
	set_option=((options.client_flag & CLIENT_MULTI_STATEMENTS) ? MYSQL_OPTION_MULTI_STATEMENTS_ON : MYSQL_OPTION_MULTI_STATEMENTS_OFF);
	async_exit_status = mysql_set_server_option_start(&interr,mysql,set_option);
}

void MySQL_Connection::set_option_cont(short event) {
	proxy_debug(PROXY_DEBUG_MYSQL_PROTOCOL, 6,"event=%d\n", event);
	async_exit_status = mysql_set_server_option_cont(&interr,mysql, mysql_status(event, true));
}

void MySQL_Connection::set_autocommit_start() {
	PROXY_TRACE();
	async_exit_status = mysql_autocommit_start(&ret_bool, mysql, options.autocommit);
}

void MySQL_Connection::set_autocommit_cont(short event) {
	proxy_debug(PROXY_DEBUG_MYSQL_PROTOCOL, 6,"event=%d\n", event);
	async_exit_status = mysql_autocommit_cont(&ret_bool, mysql, mysql_status(event, true));
}

void MySQL_Connection::set_names_start() {
	PROXY_TRACE();
	const MARIADB_CHARSET_INFO * c = proxysql_find_charset_nr(atoi(mysql_variables.client_get_value(myds->sess, SQL_CHARACTER_SET)));
	if (!c) {
		// LCOV_EXCL_START
		proxy_error("Not existing charset number %u\n", atoi(mysql_variables.client_get_value(myds->sess, SQL_CHARACTER_SET)));
		assert(0);
		// LCOV_EXCL_STOP
	}
	async_exit_status = mysql_set_character_set_start(&interr,mysql, NULL, atoi(mysql_variables.client_get_value(myds->sess, SQL_CHARACTER_SET)));
}

void MySQL_Connection::set_names_cont(short event) {
	proxy_debug(PROXY_DEBUG_MYSQL_PROTOCOL, 6,"event=%d\n", event);
	async_exit_status = mysql_set_character_set_cont(&interr,mysql, mysql_status(event, true));
}

void MySQL_Connection::set_query(char *stmt, unsigned long length) {
	query.length=length;
	query.ptr=stmt;
	if (length > largest_query_length) {
		largest_query_length=length;
	}
	if (query.stmt) {
		query.stmt=NULL;
	}
}

/**
 * @brief Enforce 'mysql-enable_load_data_local_infile' at the connector level.
 *
 * A 'LOAD DATA LOCAL INFILE' request (0xFB) from the backend makes the connector
 * read a file from the ProxySQL host. The textual check in handler_special_queries()
 * only covers canonically spelled COM_QUERY; COM_STMT_PREPARE/EXECUTE and alternate
 * spellings bypass it. The connector refuses file requests when CLIENT_LOCAL_FILES is
 * absent from 'options.client_flag' (checked at request time), so the flag is synced
 * with the current policy before every statement sent to the backend. The capability
 * advertised at handshake is unaffected, so pooled connections follow runtime changes.
 */
void MySQL_Connection::apply_local_infile_policy() {
	if (mysql_thread___enable_load_data_local_infile) {
		mysql->options.client_flag |= CLIENT_LOCAL_FILES;
	} else {
		mysql->options.client_flag &= ~CLIENT_LOCAL_FILES;
	}
}

#if defined(PROXYSQL40) && defined(PROXYSQL_PIPELINE_BENCHMARK)
// Build the header in the reusable buffer. The session can only stream MyRS,
// so it cannot see a partial header if NET yields or a later column fails.
static void stage_text_column(void* arg, unsigned fields, unsigned char* data, unsigned long length) {
	auto& conn = *static_cast<MySQL_Connection*>(arg);
	auto*& rs = conn.MyRS_reuse;
	if (!conn.ordinary.metadata) {
		if (!rs) rs = new MySQL_ResultSet();
		rs->start_result(&conn.myds->sess->client_myds->myprot, nullptr, conn.mysql, nullptr, fields);
		conn.ordinary.metadata = true;
	}
	unsigned int bytes;
	rs->sid = rs->myprot->generate_pkt_row3(rs, &bytes, rs->sid, 0, nullptr, reinterpret_cast<char**>(data), length) + 1;
	rs->resultset_size += bytes;
}

static void prepare_text_result(MySQL_Connection& conn) {
	auto* sess = conn.myds->sess;
	auto& op = conn.ordinary;
	op.metadata = false;
	op.direct = sess->status == PROCESSING_QUERY && !sess->mirror && conn.parent->myhgc->direct_text_rows.load();
	if (op.direct && !sess->client_myds->com_field_list && conn.parent->myhgc->direct_text_metadata.load())
		op.set_column_reader(conn.mysql, stage_text_column, &conn);
}

// Read until NET suspends, the ordinary byte budget is exhausted or the
// terminal packet arrives. Nothing on the parent stack survives a yield.
static void read_direct_rows(void* arg) {
	auto& conn = *static_cast<MySQL_Connection*>(arg);
	auto& op = conn.ordinary;
	while (const auto length = op.read_row()) {
		MYSQL_ROWS raw {};
		raw.data = reinterpret_cast<MYSQL_ROW>(conn.mysql->net.read_pos);
		raw.length = length;
		conn.MyRS->add_row(&raw);
		if (conn.MyRS->resultset_size > op.row_limit) return;
	}
	conn.mysql_result->eof = 1;
	conn.mysql_result->handle = nullptr;
	conn.mysql->status = MYSQL_STATUS_READY;
}

bool MySQL_Connection::dispatch_warning_pair(int events, MYSQL_STMT* stmt) {
	if (!ordinary.companion) return false;
	ordinary.db = mysql;
	ordinary.stmt = stmt;
	ordinary.sql = query.ptr;
	ordinary.length = query.length;
	async_exit_status = ordinary.step(events, mysql_pipeline::Ordinary::send_pair, &ordinary);
	interr = ordinary.error;
	return true;
}
#endif

void MySQL_Connection::real_query_start() {
	PROXY_TRACE();
	apply_local_infile_policy();
#ifdef PROXYSQL31
	// Query attributes (#6762). On a connection that negotiated CLIENT_QUERY_ATTRIBUTES the
	// connector frames every COM_QUERY accordingly, with no attributes unless a block is
	// attached here. Only the client's own query gets its attributes; the connector drops the
	// block once this command is sent, so it cannot reach a later query on this connection.
	if (myds != NULL && myds->sess != NULL) {
		const char* attrs = NULL;
		size_t attrs_len = 0;
		if (myds->sess->query_attributes_for_backend(query.ptr, &attrs, &attrs_len)) {
			mariadb_set_query_attributes(mysql, attrs, attrs_len);
		}
	}
#endif // PROXYSQL31
#if defined(PROXYSQL40) && defined(PROXYSQL_PIPELINE_BENCHMARK)
	prepare_text_result(*this);
	if (dispatch_warning_pair(0, nullptr)) return;
#endif
	async_exit_status = mysql_real_query_start(&interr , mysql, query.ptr, query.length);
}

void MySQL_Connection::real_query_cont(short event) {
	if (event == 0) return;
	proxy_debug(PROXY_DEBUG_MYSQL_PROTOCOL, 6,"event=%d\n", event);
#if defined(PROXYSQL40) && defined(PROXYSQL_PIPELINE_BENCHMARK)
	if (dispatch_warning_pair(mysql_status(event, true), nullptr)) return;
#endif
	async_exit_status = mysql_real_query_cont(&interr ,mysql , mysql_status(event, true));
}

void MySQL_Connection::stmt_prepare_start() {
	PROXY_TRACE();
	apply_local_infile_policy();
	query.stmt=mysql_stmt_init(mysql);
	my_bool my_arg=true;
	mysql_stmt_attr_set(query.stmt, STMT_ATTR_UPDATE_MAX_LENGTH, &my_arg);
	async_exit_status = mysql_stmt_prepare_start(&interr , query.stmt, query.ptr, query.length);
}

void MySQL_Connection::stmt_prepare_cont(short event) {
	proxy_debug(PROXY_DEBUG_MYSQL_PROTOCOL, 6,"event=%d\n", event);
	async_exit_status = mysql_stmt_prepare_cont(&interr , query.stmt , mysql_status(event, true));
}

void MySQL_Connection::stmt_execute_start() {
	PROXY_TRACE();
	int _rc=0;
	assert(query.stmt->mysql); // if we reached here, we hit bug #740
	_rc=mysql_stmt_bind_param(query.stmt, query.stmt_meta->binds); // FIXME : add error handling
	if (_rc) {
		proxy_error("mysql_stmt_bind_param() failed: %s", mysql_stmt_error(query.stmt));
	}
	// if for whatever reason the previous execution failed, state is left to an inconsistent value
	// see bug #3547
	// here we force the state to be MYSQL_STMT_PREPARED
	// it is a nasty hack because we shouldn't change states that should belong to the library
	// I am not sure if this is a bug in the backend library or not
	query.stmt->state= MYSQL_STMT_PREPARED;
	apply_local_infile_policy();
#if defined(PROXYSQL40) && defined(PROXYSQL_PIPELINE_BENCHMARK)
	if (dispatch_warning_pair(0, query.stmt)) return;
#endif
	async_exit_status = mysql_stmt_execute_start(&interr , query.stmt);
}

void MySQL_Connection::stmt_execute_cont(short event) {
	proxy_debug(PROXY_DEBUG_MYSQL_PROTOCOL, 6,"event=%d\n", event);
#if defined(PROXYSQL40) && defined(PROXYSQL_PIPELINE_BENCHMARK)
	if (dispatch_warning_pair(mysql_status(event, true), query.stmt)) return;
#endif
	async_exit_status = mysql_stmt_execute_cont(&interr , query.stmt , mysql_status(event, true));
}

void MySQL_Connection::stmt_execute_store_result_start() {
	PROXY_TRACE();
	async_exit_status = mysql_stmt_store_result_start(&interr, query.stmt);
}

void MySQL_Connection::stmt_execute_store_result_cont(short event) {
	proxy_debug(PROXY_DEBUG_MYSQL_PROTOCOL, 6,"event=%d\n", event);
	async_exit_status = mysql_stmt_store_result_cont(&interr , query.stmt , mysql_status(event, true));
}

#ifndef PROXYSQL_USE_RESULT
void MySQL_Connection::store_result_start() {
	PROXY_TRACE();
	async_exit_status = mysql_store_result_start(&mysql_result, mysql);
}

void MySQL_Connection::store_result_cont(short event) {
	proxy_debug(PROXY_DEBUG_MYSQL_PROTOCOL, 6,"event=%d\n", event);
	async_exit_status = mysql_store_result_cont(&mysql_result , mysql , mysql_status(event, true));
}
#endif // PROXYSQL_USE_RESULT

void MySQL_Connection::set_is_client() {
	local_stmts->set_is_client(myds->sess);
}

#define NEXT_IMMEDIATE(new_st) do { async_state_machine = new_st; goto handler_again; } while (0)

static inline void account_result_bytes(MySQL_Connection& conn, uint64_t bytes) {
	__sync_fetch_and_add(&conn.parent->bytes_recv, bytes);
	conn.myds->sess->thread->status_variables.stvar[st_var_queries_backends_bytes_recv] += bytes;
	conn.myds->bytes_info.bytes_recv += bytes;
	conn.bytes_info.bytes_recv += bytes;
}

static inline uint64_t result_fetch_limit(MySQL_Session* sess) {
	uint64_t limit = overflow_safe_multiply<8,unsigned int>(mysql_thread___threshold_resultset_size);
	if (sess && sess->qpo && sess->qpo->cache_ttl > 0)
		limit = std::max<uint64_t>(limit, uint64_t(mysql_thread___query_cache_size_MB) * 1024 * 1024);
	if (mysql_thread___throttle_ratio_server_to_client && mysql_thread___throttle_max_bytes_per_second_to_client)
		limit = std::min<uint64_t>(limit, uint64_t(mysql_thread___throttle_max_bytes_per_second_to_client) / 10 *
			mysql_thread___throttle_ratio_server_to_client);
	return limit;
}

MDB_ASYNC_ST MySQL_Connection::handler(short event) {
	unsigned long long processed_bytes=0;	// issue #527 : this variable will store the amount of bytes processed during this event
	if (mysql==NULL) {
		// it is the first time handler() is being called
		async_state_machine=ASYNC_CONNECT_START;
		myds->wait_until=myds->sess->thread->curtime+mysql_thread___connect_timeout_server*1000;
		if (myds->max_connect_time) {
			if (myds->wait_until > myds->max_connect_time) {
				myds->wait_until = myds->max_connect_time;
			}
		}
	}
handler_again:
	proxy_debug(PROXY_DEBUG_MYSQL_PROTOCOL, 6,"async_state_machine=%d\n", async_state_machine);
	switch (async_state_machine) {
		case ASYNC_CONNECT_START:
			connect_start();
			if (async_exit_status) {
				next_event(ASYNC_CONNECT_CONT);
			} else {
				NEXT_IMMEDIATE(ASYNC_CONNECT_END);
			}
			break;
		case ASYNC_CONNECT_CONT:
			if (event) {
				connect_cont(event);
			}
			if (async_exit_status) {
					if (myds->sess->thread->curtime >= myds->wait_until) {
						NEXT_IMMEDIATE(ASYNC_CONNECT_TIMEOUT);
					}
      	next_event(ASYNC_CONNECT_CONT);
			} else {
				NEXT_IMMEDIATE(ASYNC_CONNECT_END);
			}
    break;
			break;
		case ASYNC_CONNECT_END:
#ifdef PROXYSQL40
			aws_iam_async_connect_pending_ = false;
			clear_aws_iam_handshake_secret();
#endif // PROXYSQL40
			if (myds) {
				if (myds->sess) {
					if (myds->sess->thread) {
						unsigned long long curtime = monotonic_time();
						myds->sess->thread->atomic_curtime=curtime;
					}
				}
			}
			if (!ret_mysql) {
				int myerr = mysql_errno(mysql);
				if (backend_auth_type() == MySQLBackendAuthType::AWS_IAM) {
					proxy_error("Failed to connect IAM backend on %u:%s:%d , FD (Conn:%d , MyDS:%d) , %d: authentication details redacted.\n",
						parent->myhgc->hid, parent->address, parent->port,
						mysql->net.fd, myds->fd, myerr);
				} else if (ssl_params != NULL && myerr == 2026) {
					proxy_error("Failed to mysql_real_connect() on %u:%s:%d , FD (Conn:%d , MyDS:%d) , %d: %s. SSL Params: %s , %s , %s , %s , %s , %s , %s , %s\n",
						parent->myhgc->hid, parent->address, parent->port, mysql->net.fd , myds->fd, mysql_errno(mysql), mysql_error(mysql),
						ssl_params->ssl_ca.c_str() , ssl_params->ssl_cert.c_str() , ssl_params->ssl_key.c_str() , ssl_params->ssl_capath.c_str() ,
						ssl_params->ssl_crl.c_str() , ssl_params->ssl_crlpath.c_str() , ssl_params->ssl_cipher.c_str() , ssl_params->tls_version.c_str()
					);
				} else {
					proxy_error("Failed to mysql_real_connect() on %u:%s:%d , FD (Conn:%d , MyDS:%d) , %d: %s.\n", parent->myhgc->hid, parent->address, parent->port, mysql->net.fd , myds->fd, mysql_errno(mysql), mysql_error(mysql));
				}
				if (ssl_params != NULL) {
					delete ssl_params;
					ssl_params = NULL;
				}
				NEXT_IMMEDIATE(ASYNC_CONNECT_FAILED);
			} else {
				if (ssl_params != NULL) {
					delete ssl_params;
					ssl_params = NULL;
				}
				NEXT_IMMEDIATE(ASYNC_CONNECT_SUCCESSFUL);
			}
			break;
		case ASYNC_CONNECT_SUCCESSFUL:
			if (mysql && ret_mysql) {
				// PMC-10005
				// we handle encryption for backend
				//
				// we have a similar code in MySQL_Data_Stream::attach_connection()
				// see there for further details
				if (mysql->options.use_ssl == 1)
					if (myds)
						if (myds->sess != NULL)
							if (myds->sess->session_fast_forward) {
								assert(myds->ssl==NULL);
								if (myds->ssl == NULL) {
									// check the definition of P_MARIADB_TLS
									P_MARIADB_TLS * matls = (P_MARIADB_TLS *)mysql->net.pvio->ctls;
									if (matls != NULL) {
										myds->encrypted = true;
										myds->ssl = (SSL *)matls->ssl;
										myds->rbio_ssl = BIO_new(BIO_s_mem());
										myds->wbio_ssl = BIO_new(BIO_s_mem());
										SSL_set_bio(myds->ssl, myds->rbio_ssl, myds->wbio_ssl);
									} else {
										// if mysql->options.use_ssl == 1 but matls == NULL
										// it means that ProxySQL tried to use SSL to connect to the backend
										// but the backend didn't support SSL
									}
								}
							}
			}
			__sync_fetch_and_add(&MyHGM->status.server_connections_connected,1);
			__sync_fetch_and_add(&parent->connect_OK,1);
			options.client_flag = mysql->client_flag;
			//assert(mysql->net.vio->async_context);
			//mysql->net.vio->async_context= mysql->options.extension->async_context;
			//if (parent->use_ssl) {
			{
				// mariadb client library disables NONBLOCK for SSL connections ... re-enable it!
				// CONTEXT: This shouldn't be confused with the previous incompatibility that 'mariadbclient'
				// had between the NONBLOCK flags and SSL connections, and that was reported and solved via
				// CONC-320, our patch for this incompatibility was dropped on connector upgrade for v2.0.9.
				// Setting the socket back to NONBLOCK is SAFE. This is because a connection can be used for
				// BOTH blocking and not blocking calls, as described here:
				// - https://mariadb.com/kb/en/using-the-non-blocking-library/#mixing-blocking-and-non-blocking-operation
				// In case of SSL connections, it's still required to set the socket back to NONBLOCK prior to
				// non-blockig calls.
				mysql_options(mysql, MYSQL_OPT_NONBLOCK, 0);
				int f=fcntl(mysql->net.fd, F_GETFL);
#ifdef FD_CLOEXEC
				// asynchronously set also FD_CLOEXEC , this to prevent then when a fork happens the FD are duplicated to new process
				fcntl(mysql->net.fd, F_SETFL, f|O_NONBLOCK|FD_CLOEXEC);
#else
				fcntl(mysql->net.fd, F_SETFL, f|O_NONBLOCK);
#endif /* FD_CLOEXEC */
			}
			//if (parent->use_ssl) {
				// mariadb client library disables NONBLOCK for SSL connections ... re-enable it!
				//mysql_options(mysql, MYSQL_OPT_NONBLOCK, 0);
				//ioctl_FIONBIO(mysql->net.fd,1);
				//vio_blocking(mysql->net.vio, FALSE, 0);
				//fcntl(mysql->net.vio->sd, F_SETFL, O_RDWR|O_NONBLOCK);
			//}
			MySQL_Monitor::update_dns_cache_from_mysql_conn(mysql);
			break;
		case ASYNC_CONNECT_FAILED:
			MyHGM->p_update_mysql_error_counter(p_mysql_error_type::mysql, parent->myhgc->hid, parent->address, parent->port, mysql_errno(mysql));
			parent->connect_error(mysql_errno(mysql));
			break;
		case ASYNC_CONNECT_TIMEOUT:
			{
			const int myerr = mysql != nullptr ? mysql_errno(mysql) : CR_CONNECTION_ERROR;
#ifdef PROXYSQL40
			clear_aws_iam_handshake_secret();
#endif // PROXYSQL40
			//proxy_error("Connect timeout on %s:%d : %llu - %llu = %llu\n",  parent->address, parent->port, myds->sess->thread->curtime , myds->wait_until, myds->sess->thread->curtime - myds->wait_until);
			proxy_error("Connect timeout on %s:%d : exceeded by %lluus\n", parent->address, parent->port, myds->sess->thread->curtime - myds->wait_until);
			MyHGM->p_update_mysql_error_counter(p_mysql_error_type::mysql, parent->myhgc->hid, parent->address, parent->port, myerr);
			parent->connect_error(myerr);
			}
			break;
		case ASYNC_CHANGE_USER_START:
			change_user_start();
			if (async_exit_status) {
				next_event(ASYNC_CHANGE_USER_CONT);
			} else {
				NEXT_IMMEDIATE(ASYNC_CHANGE_USER_END);
			}
			break;
		case ASYNC_CHANGE_USER_CONT:
			assert(myds->sess->status==CHANGING_USER_SERVER || myds->sess->status==RESETTING_CONNECTION);
			change_user_cont(event);
			if (async_exit_status) {
				if (myds->sess->thread->curtime >= myds->wait_until) {
					NEXT_IMMEDIATE(ASYNC_CHANGE_USER_TIMEOUT);
				} else {
					next_event(ASYNC_CHANGE_USER_CONT);
				}
			} else {
				NEXT_IMMEDIATE(ASYNC_CHANGE_USER_END);
			}
			break;
		case ASYNC_CHANGE_USER_END:
			if (ret_bool) {
				NEXT_IMMEDIATE(ASYNC_CHANGE_USER_FAILED);
			} else {
				NEXT_IMMEDIATE(ASYNC_CHANGE_USER_SUCCESSFUL);
			}
			break;
		case ASYNC_CHANGE_USER_SUCCESSFUL:
			mysql->server_status = SERVER_STATUS_AUTOCOMMIT; // we reset this due to bug https://jira.mariadb.org/browse/CONC-332
			break;
		case ASYNC_CHANGE_USER_FAILED:
			break;
		case ASYNC_CHANGE_USER_TIMEOUT:
			break;
		case ASYNC_PING_START:
			ping_start();
			if (async_exit_status) {
				next_event(ASYNC_PING_CONT);
			} else {
				NEXT_IMMEDIATE(ASYNC_PING_END);
			}
			break;
		case ASYNC_PING_CONT:
			assert(myds->sess->status==PINGING_SERVER);
			if (event) {
				ping_cont(event);
			}
			if (async_exit_status) {
				if (myds->sess->thread->curtime >= myds->wait_until) {
					NEXT_IMMEDIATE(ASYNC_PING_TIMEOUT);
				} else {
					next_event(ASYNC_PING_CONT);
				}
			} else {
				NEXT_IMMEDIATE(ASYNC_PING_END);
			}
			break;
		case ASYNC_PING_END:
			if (interr) {
				NEXT_IMMEDIATE(ASYNC_PING_FAILED);
			} else {
				NEXT_IMMEDIATE(ASYNC_PING_SUCCESSFUL);
			}
			break;
		case ASYNC_PING_SUCCESSFUL:
			break;
		case ASYNC_PING_FAILED:
			break;
		case ASYNC_PING_TIMEOUT:
			break;
		case ASYNC_QUERY_START:
			real_query_start();
			__sync_fetch_and_add(&parent->queries_sent,1);
			__sync_fetch_and_add(&parent->bytes_sent,query.length);
			statuses.questions++;
			myds->sess->thread->status_variables.stvar[st_var_queries_backends_bytes_sent]+=query.length;
			myds->bytes_info.bytes_sent += query.length;
			bytes_info.bytes_sent += query.length;
			if (myds->sess->with_gtid == true) {
				__sync_fetch_and_add(&parent->queries_gtid_sync,1);
			}
			if (async_exit_status) {
				next_event(ASYNC_QUERY_CONT);
			} else {
#ifdef PROXYSQL_USE_RESULT
				NEXT_IMMEDIATE(ASYNC_USE_RESULT_START);
#else
				NEXT_IMMEDIATE(ASYNC_STORE_RESULT_START);
#endif
			}
			break;
		case ASYNC_QUERY_CONT:
			real_query_cont(event);
			if (async_exit_status) {
				next_event(ASYNC_QUERY_CONT);
			} else {
#ifdef PROXYSQL_USE_RESULT
				NEXT_IMMEDIATE(ASYNC_USE_RESULT_START);
#else
				NEXT_IMMEDIATE(ASYNC_STORE_RESULT_START);
#endif
			}
			break;

		case ASYNC_STMT_PREPARE_START:
			stmt_prepare_start();
			__sync_fetch_and_add(&parent->queries_sent,1);
			__sync_fetch_and_add(&parent->bytes_sent,query.length);
			myds->sess->thread->status_variables.stvar[st_var_queries_backends_bytes_sent]+=query.length;
			myds->bytes_info.bytes_sent += query.length;
			bytes_info.bytes_sent += query.length;
			if (async_exit_status) {
				next_event(ASYNC_STMT_PREPARE_CONT);
			} else {
				NEXT_IMMEDIATE(ASYNC_STMT_PREPARE_END);
			}
			break;
		case ASYNC_STMT_PREPARE_CONT:
			stmt_prepare_cont(event);
			if (async_exit_status) {
				next_event(ASYNC_STMT_PREPARE_CONT);
			} else {
				NEXT_IMMEDIATE(ASYNC_STMT_PREPARE_END);
			}
			break;

		case ASYNC_STMT_PREPARE_END:
			if (interr) {
				NEXT_IMMEDIATE(ASYNC_STMT_PREPARE_FAILED);
			} else {
				NEXT_IMMEDIATE(ASYNC_STMT_PREPARE_SUCCESSFUL);
			}
			break;
		case ASYNC_STMT_PREPARE_SUCCESSFUL:
			break;
		case ASYNC_STMT_PREPARE_FAILED:
			break;

		case ASYNC_STMT_EXECUTE_START:
			PROXY_TRACE2();
			stmt_execute_start();
			__sync_fetch_and_add(&parent->queries_sent,1);
			__sync_fetch_and_add(&parent->bytes_sent,query.stmt_meta->size);
			myds->sess->thread->status_variables.stvar[st_var_queries_backends_bytes_sent]+=query.stmt_meta->size;
			myds->bytes_info.bytes_sent += query.stmt_meta->size;
			bytes_info.bytes_sent += query.stmt_meta->size;
			if (async_exit_status) {
				next_event(ASYNC_STMT_EXECUTE_CONT);
			} else {
				NEXT_IMMEDIATE(ASYNC_STMT_EXECUTE_STORE_RESULT_START);
			}
			break;
		case ASYNC_STMT_EXECUTE_CONT:
			PROXY_TRACE2();
			stmt_execute_cont(event);
			if (async_exit_status) {
				next_event(ASYNC_STMT_EXECUTE_CONT);
			} else {
				NEXT_IMMEDIATE(ASYNC_STMT_EXECUTE_STORE_RESULT_START);
			}
			break;

		case ASYNC_STMT_EXECUTE_STORE_RESULT_START:
			PROXY_TRACE2();
#if defined(PROXYSQL40) && defined(PROXYSQL_PIPELINE_BENCHMARK)
			if (ordinary.error) NEXT_IMMEDIATE(ASYNC_STMT_EXECUTE_END);
#endif
			if (mysql_stmt_errno(query.stmt)) {
				NEXT_IMMEDIATE(ASYNC_STMT_EXECUTE_END);
			}
			{
				query.stmt_result=mysql_stmt_result_metadata(query.stmt);
				if (query.stmt_result==NULL) {
					NEXT_IMMEDIATE(ASYNC_STMT_EXECUTE_END);
				} else {
					update_warning_count_from_statement();
					if (myds->sess->mirror==false) {
						if (MyRS_reuse == NULL) {
							MyRS = new MySQL_ResultSet();
							MyRS->init(&myds->sess->client_myds->myprot, query.stmt_result, mysql, query.stmt);
						} else {
							MyRS = MyRS_reuse;
							MyRS_reuse = NULL;
							MyRS->init(&myds->sess->client_myds->myprot, query.stmt_result, mysql, query.stmt);
						}
					} else {
/*
						// we do not support mirroring with prepared statements
						if (MyRS_reuse == NULL) {
							MyRS = new MySQL_ResultSet();
							MyRS->init(NULL, mysql_result, mysql);
						} else {
							MyRS = MyRS_reuse;
							MyRS_reuse = NULL;
							MyRS->init(NULL, mysql_result, mysql);
						}
*/
					}
					//async_fetch_row_start=false;
				}
			}
			stmt_execute_store_result_start();
			if (async_exit_status) {
				next_event(ASYNC_STMT_EXECUTE_STORE_RESULT_CONT);
			} else {
				NEXT_IMMEDIATE(ASYNC_STMT_EXECUTE_END);
			}
			break;
		case ASYNC_STMT_EXECUTE_STORE_RESULT_CONT:
			PROXY_TRACE2();
			{ // this copied mostly from ASYNC_USE_RESULT_CONT
				if (myds->sess && myds->sess->client_myds && myds->sess->mirror==false) {
					unsigned int buffered_data=0;
					buffered_data = myds->sess->client_myds->PSarrayOUT->len * RESULTSET_BUFLEN;
					buffered_data += myds->sess->client_myds->resultset->len * RESULTSET_BUFLEN;
					if (buffered_data > overflow_safe_multiply<8,unsigned int>(mysql_thread___threshold_resultset_size)) {
						next_event(ASYNC_STMT_EXECUTE_STORE_RESULT_CONT); // we temporarily pause . See #1232
						break;
					}
				}
			}
			stmt_execute_store_result_cont(event);
			//if (async_fetch_row_start==false) {
			//	async_fetch_row_start=true;
			//}
			if (async_exit_status) {
				// this copied mostly from ASYNC_USE_RESULT_CONT
				MYSQL_ROWS *r=query.stmt->result.data;
				long long unsigned int rows_read_inner = 0;

				if (r) {
					rows_read_inner++;
					while(rows_read_inner < query.stmt->result.rows) {
						// it is very important to check rows_read_inner FIRST
						// because r->next could point to an invalid memory
						rows_read_inner++;
						r = r->next;
					}
					if (rows_read_inner > 1) {
						process_rows_in_ASYNC_STMT_EXECUTE_STORE_RESULT_CONT(processed_bytes);
						bool suspend_resultset_fetch = (processed_bytes > overflow_safe_multiply<8,unsigned int>(mysql_thread___threshold_resultset_size));

						if (suspend_resultset_fetch == true && myds->sess && myds->sess->qpo && myds->sess->qpo->cache_ttl > 0) {
							suspend_resultset_fetch = (processed_bytes > ((uint64_t)mysql_thread___query_cache_size_MB) * 1024ULL * 1024ULL);
						}

						if (
							suspend_resultset_fetch
							||
							( mysql_thread___throttle_ratio_server_to_client && mysql_thread___throttle_max_bytes_per_second_to_client && (processed_bytes > (unsigned long long)mysql_thread___throttle_max_bytes_per_second_to_client/10*(unsigned long long)mysql_thread___throttle_ratio_server_to_client) )
						) {
							next_event(ASYNC_STMT_EXECUTE_STORE_RESULT_CONT); // we temporarily pause
						} else {
							NEXT_IMMEDIATE(ASYNC_STMT_EXECUTE_STORE_RESULT_CONT); // we continue looping
						}
					}
				}
				next_event(ASYNC_STMT_EXECUTE_STORE_RESULT_CONT);
			} else {
				NEXT_IMMEDIATE(ASYNC_STMT_EXECUTE_END);
			}
			break;
		case ASYNC_STMT_EXECUTE_END:
			PROXY_TRACE2();
			{
				if (query.stmt_result) {
					unsigned long long total_size=0;
					MYSQL_ROWS *r=query.stmt->result.data;
					if (r) {
						total_size+=r->length;
						if (r->length > 0xFFFFFF) {
							total_size+=(r->length / 0xFFFFFF) * sizeof(mysql_hdr);
						}
						total_size+=sizeof(mysql_hdr);
						while(r->next) {
							r=r->next;
							total_size+=r->length;
							if (r->length > 0xFFFFFF) {
								total_size+=(r->length / 0xFFFFFF) * sizeof(mysql_hdr);
							}
							total_size+=sizeof(mysql_hdr);
						}
					}
					__sync_fetch_and_add(&parent->bytes_recv,total_size);
					myds->sess->thread->status_variables.stvar[st_var_queries_backends_bytes_recv]+=total_size;
					myds->bytes_info.bytes_recv += total_size;
					bytes_info.bytes_recv += total_size;
				}
			}
/*
			if (interr) {
				NEXT_IMMEDIATE(ASYNC_STMT_EXECUTE_FAILED);
			} else {
				NEXT_IMMEDIATE(ASYNC_STMT_EXECUTE_SUCCESSFUL);
			}
*/
			update_warning_count_from_statement();
			if (!mysql_stmt_errno(query.stmt) && !mysql_errno(mysql) && mysql_stmt_more_results(query.stmt)) {
				// A CALL returns one result per result set of the procedure, then
				// its final OK (CLIENT_PS_MULTI_RESULTS). Return control to the
				// session (async_query() returns 2) so it sends this result before
				// the next one is read.
				async_state_machine = ASYNC_NEXT_RESULT_START;
			}
			break;
//		case ASYNC_STMT_EXECUTE_SUCCESSFUL:
//			break;
//		case ASYNC_STMT_EXECUTE_FAILED:
//			break;

		case ASYNC_NEXT_RESULT_START:
			if (query.stmt) {
				// The previous result of the prepared statement was already sent.
				if (query.stmt_result) {
					mysql_free_result(query.stmt_result);
					query.stmt_result = NULL;
				}
				mysql_stmt_free_result(query.stmt);
				async_exit_status = mysql_stmt_next_result_start(&interr, query.stmt);
				if (async_exit_status) {
					next_event(ASYNC_NEXT_RESULT_CONT);
				} else {
					NEXT_IMMEDIATE(ASYNC_STMT_EXECUTE_STORE_RESULT_START);
				}
				break;
			}
#if defined(PROXYSQL40) && defined(PROXYSQL_PIPELINE_BENCHMARK)
			prepare_text_result(*this);
#endif
			async_exit_status = mysql_next_result_start(&interr, mysql);
			if (async_exit_status) {
				next_event(ASYNC_NEXT_RESULT_CONT);
			} else {
#ifdef PROXYSQL_USE_RESULT
				NEXT_IMMEDIATE(ASYNC_USE_RESULT_START);
#else
				NEXT_IMMEDIATE(ASYNC_STORE_RESULT_START);
#endif
			}
			break;

		case ASYNC_NEXT_RESULT_CONT:
			if (event) {
				if (query.stmt) {
					async_exit_status = mysql_stmt_next_result_cont(&interr, query.stmt, mysql_status(event, true));
				} else {
					async_exit_status = mysql_next_result_cont(&interr, mysql, mysql_status(event, true));
				}
			}
			if (async_exit_status) {
				next_event(ASYNC_NEXT_RESULT_CONT);
			} else {
				if (query.stmt) {
					NEXT_IMMEDIATE(ASYNC_STMT_EXECUTE_STORE_RESULT_START);
				}
#ifdef PROXYSQL_USE_RESULT
				NEXT_IMMEDIATE(ASYNC_USE_RESULT_START);
#else
				NEXT_IMMEDIATE(ASYNC_STORE_RESULT_START);
#endif
			}
			break;

		case ASYNC_NEXT_RESULT_END:
			break;
#ifndef PROXYSQL_USE_RESULT
		case ASYNC_STORE_RESULT_START:
			if (mysql_errno(mysql)) {
				NEXT_IMMEDIATE(ASYNC_QUERY_END);
			}
			store_result_start();
			if (async_exit_status) {
				next_event(ASYNC_STORE_RESULT_CONT);
			} else {
				NEXT_IMMEDIATE(ASYNC_QUERY_END);
			}
			break;
		case ASYNC_STORE_RESULT_CONT:
			store_result_cont(event);
			if (async_exit_status) {
				next_event(ASYNC_STORE_RESULT_CONT);
			} else {
				NEXT_IMMEDIATE(ASYNC_QUERY_END);
			}
			break;
#endif // PROXYSQL_USE_RESULT
		case ASYNC_USE_RESULT_START:
			if (mysql_errno(mysql)) {
#if defined(PROXYSQL40) && defined(PROXYSQL_PIPELINE_BENCHMARK)
				// A send failure may precede the one-shot header reader.
				ordinary.set_column_reader(mysql, nullptr, nullptr);
				if (ordinary.metadata) {
					delete MyRS_reuse;
					MyRS_reuse = nullptr;
				}
#endif
				NEXT_IMMEDIATE(ASYNC_QUERY_END);
			}
#if defined(PROXYSQL40) && defined(PROXYSQL_PIPELINE_BENCHMARK)
			if (ordinary.metadata) {
				// Preserve the normal unbuffered result lifetime without allocating
				// decoded field, length and row arrays for encoded data.
				mysql_result = static_cast<MYSQL_RES*>(calloc(1, sizeof(MYSQL_RES)));
				if (!mysql_result) {
					delete MyRS_reuse;
					MyRS_reuse = nullptr;
					my_set_error(mysql, CR_OUT_OF_MEMORY, SQLSTATE_UNKNOWN, nullptr);
					NEXT_IMMEDIATE(ASYNC_QUERY_END);
				}
				mysql_result->field_count = mysql->field_count;
				mysql_result->handle = mysql;
				mysql->status = MYSQL_STATUS_USE_RESULT;
			} else
#endif
			{
				mysql_result = mysql_use_result(mysql);
			}
			if (mysql_result==NULL) {
				NEXT_IMMEDIATE(ASYNC_QUERY_END);
			} else {
				// since 'add_eof' utilizes 'warning_count,' we are setting the 'warning_count' here

				// Note: There is a possibility of obtaining inaccurate warning_count and server_status at this point
				// if the backend server has CLIENT_DEPRECATE_EOF enabled, and the client does not support CLIENT_DEPRECATE_EOF,
				// especially when the query generates a warning. This information will be included in the intermediate EOF packet. 
				// Correct information becomes available only after fetching all rows,
				// and the warning_count and status flag details are extracted from the final OK packet.
				update_warning_count_from_connection();
				MyRS = MyRS_reuse ? MyRS_reuse : new MySQL_ResultSet();
				MyRS_reuse = nullptr;
#if defined(PROXYSQL40) && defined(PROXYSQL_PIPELINE_BENCHMARK)
				if (ordinary.metadata) {
					MyRS->result = mysql_result;
					MyRS->finish_metadata();
					myds->sess->thread->status_variables.stvar[st_var_direct_text_metadata] += MyRS->num_fields;
				} else
#endif
				{
					MyRS->init(myds->sess->mirror ? nullptr : &myds->sess->client_myds->myprot, mysql_result, mysql);
				}
#if defined(PROXYSQL40) && defined(PROXYSQL_PIPELINE_BENCHMARK)
				if (ordinary.direct) {
					ordinary.db = mysql;
					ordinary.error = 0;
					ordinary.stmt = nullptr;
				}
#endif
				async_fetch_row_start=false;
				NEXT_IMMEDIATE(ASYNC_USE_RESULT_CONT);
			}
			break;
		case ASYNC_USE_RESULT_CONT:
			{
				if (myds->sess && myds->sess->client_myds && myds->sess->mirror==false &&
					myds->sess->status != SHOW_WARNINGS) { // see issue#4072
					unsigned int buffered_data=0;
					buffered_data = myds->sess->client_myds->PSarrayOUT->len * RESULTSET_BUFLEN;
					buffered_data += myds->sess->client_myds->resultset->len * RESULTSET_BUFLEN;
					if (buffered_data > overflow_safe_multiply<8,unsigned int>(mysql_thread___threshold_resultset_size)) {
						next_event(ASYNC_USE_RESULT_CONT); // we temporarily pause . See #1232
						break;
					}
				}
			}
#if defined(PROXYSQL40) && defined(PROXYSQL_PIPELINE_BENCHMARK)
			if (ordinary.direct) {
				const auto start = MyRS->resultset_size;
				ordinary.row_limit = start + result_fetch_limit(myds->sess);
				async_exit_status = ordinary.step(mysql_status(event, true), read_direct_rows, this);
				auto* stats = myds->sess->thread->status_variables.stvar;
				const auto bytes = MyRS->resultset_size - start;
				if (bytes) {
					stats[st_var_direct_text_rows] += MyRS->num_rows - mysql_result->row_count;
					mysql_result->row_count = MyRS->num_rows;
					account_result_bytes(*this, bytes);
				}
				if (!mysql_result->eof && !ordinary.error) {
					next_event(ASYNC_USE_RESULT_CONT);
					break;
				}
				mysql_row = nullptr; // common EOF/ERR below
			} else
#endif
			if (async_fetch_row_start==false) {
				async_exit_status=mysql_fetch_row_start(&mysql_row,mysql_result);
				async_fetch_row_start=true;
			} else {
				async_exit_status=mysql_fetch_row_cont(&mysql_row,mysql_result, mysql_status(event, true));
			}
			if (async_exit_status) {
				next_event(ASYNC_USE_RESULT_CONT);
			} else {
				async_fetch_row_start=false;
				if (mysql_row) {
					if (myds && myds->sess && myds->sess->status == SHOW_WARNINGS) {
						log_warning(myds->sess, mysql_row);
					}
					unsigned int br=MyRS->add_row(mysql_row);
					account_result_bytes(*this, br);
					processed_bytes+=br;	// issue #527 : this variable will store the amount of bytes processed during this event

					if (processed_bytes > result_fetch_limit(myds->sess)) {
						next_event(ASYNC_USE_RESULT_CONT); // we temporarily pause
					} else {
						NEXT_IMMEDIATE(ASYNC_USE_RESULT_CONT); // we continue looping
					}
				} else {
					if (mysql) {
						int _myerrno=mysql_errno(mysql);
						if (_myerrno) {
							if (myds) {
								MyRS->add_err(myds);
								NEXT_IMMEDIATE(ASYNC_QUERY_END);
							}
						}
					}
					// since 'add_eof' utilizes 'warning_count,' we are setting the 'warning_count' here
					update_warning_count_from_connection();
					// we reach here if there was no error
					// exclude warning_count from the OK/EOF packet for the SHOW WARNINGS statement
					bool is_show_warnings = false;
					if (myds && myds->sess && myds->sess->CurrentQuery.QueryParserArgs.digest_text) {
						const char* dig_text = myds->sess->CurrentQuery.QueryParserArgs.digest_text;
						const size_t dig_len = strlen(dig_text);
						is_show_warnings = (dig_len == 13 && strncasecmp(dig_text, "SHOW WARNINGS", 13) == 0);
					} else {
						// Fallback to raw query when digest is unavailable (digests disabled)
						is_show_warnings = (query.length == 13 && strncasecmp(query.ptr, "SHOW WARNINGS", 13) == 0);
					}
					MyRS->add_eof(is_show_warnings);
					NEXT_IMMEDIATE(ASYNC_QUERY_END);
				}
			}
			break;
		case ASYNC_QUERY_END:
			PROXY_TRACE2();
			if (mysql) {
				int _myerrno=mysql_errno(mysql);
				if (_myerrno == 0) {
					unknown_transaction_status = false;
					update_warning_count_from_connection();
				} else {
					compute_unknown_transaction_status();
				}
				if (_myerrno < 2000) {
					// we can continue only if the error is coming from the backend.
					// (or if zero)
					// if the error comes from the client library, something terribly
					// wrong happened and we cannot continue
					if (mysql->server_status & SERVER_MORE_RESULTS_EXIST) {
						async_state_machine=ASYNC_NEXT_RESULT_START;
					}
				}
			}
			if (mysql_result) {
				mysql_free_result(mysql_result);
				mysql_result=NULL;
			}
			break;
		case ASYNC_SET_AUTOCOMMIT_START:
			set_autocommit_start();
			if (async_exit_status) {
				next_event(ASYNC_SET_AUTOCOMMIT_CONT);
			} else {
				NEXT_IMMEDIATE(ASYNC_SET_AUTOCOMMIT_END);
			}
			break;
		case ASYNC_SET_AUTOCOMMIT_CONT:
			set_autocommit_cont(event);
			if (async_exit_status) {
				next_event(ASYNC_SET_AUTOCOMMIT_CONT);
			} else {
				NEXT_IMMEDIATE(ASYNC_SET_AUTOCOMMIT_END);
			}
			break;
		case ASYNC_SET_AUTOCOMMIT_END:
			if (ret_bool) {
				NEXT_IMMEDIATE(ASYNC_SET_AUTOCOMMIT_FAILED);
			} else {
				NEXT_IMMEDIATE(ASYNC_SET_AUTOCOMMIT_SUCCESSFUL);
			}
			break;
		case ASYNC_SET_AUTOCOMMIT_SUCCESSFUL:
			options.last_set_autocommit = ( options.autocommit ? 1 : 0 ) ; // we successfully set autocommit
			if ((mysql->server_status & SERVER_STATUS_AUTOCOMMIT) && options.autocommit==false) {
				proxy_warning("It seems we are hitting bug http://bugs.mysql.com/bug.php?id=66884\n");
			}
			break;
		case ASYNC_SET_AUTOCOMMIT_FAILED:
			//fprintf(stderr,"%s\n",mysql_error(mysql));
			proxy_error("Failed SET AUTOCOMMIT: %s\n",mysql_error(mysql));
			MyHGM->p_update_mysql_error_counter(p_mysql_error_type::mysql, parent->myhgc->hid, parent->address, parent->port, mysql_errno(mysql));
			break;
		case ASYNC_SET_NAMES_START:
			set_names_start();
			if (async_exit_status) {
				next_event(ASYNC_SET_NAMES_CONT);
			} else {
				NEXT_IMMEDIATE(ASYNC_SET_NAMES_END);
			}
			break;
		case ASYNC_SET_NAMES_CONT:
			set_names_cont(event);
			if (async_exit_status) {
				next_event(ASYNC_SET_NAMES_CONT);
			} else {
				NEXT_IMMEDIATE(ASYNC_SET_NAMES_END);
			}
			break;
		case ASYNC_SET_NAMES_END:
			if (interr) {
				NEXT_IMMEDIATE(ASYNC_SET_NAMES_FAILED);
			} else {
				NEXT_IMMEDIATE(ASYNC_SET_NAMES_SUCCESSFUL);
			}
			break;
		case ASYNC_SET_NAMES_SUCCESSFUL:
			break;
		case ASYNC_SET_NAMES_FAILED:
			//fprintf(stderr,"%s\n",mysql_error(mysql));
			proxy_error("Failed SET NAMES: %s\n",mysql_error(mysql));
			MyHGM->p_update_mysql_error_counter(p_mysql_error_type::mysql, parent->myhgc->hid, parent->address, parent->port, mysql_errno(mysql));
			break;
		case ASYNC_INITDB_START:
			initdb_start();
			if (async_exit_status) {
				next_event(ASYNC_INITDB_CONT);
			} else {
				NEXT_IMMEDIATE(ASYNC_INITDB_END);
			}
			break;
		case ASYNC_INITDB_CONT:
			initdb_cont(event);
			if (async_exit_status) {
				next_event(ASYNC_INITDB_CONT);
			} else {
				NEXT_IMMEDIATE(ASYNC_INITDB_END);
			}
			break;
		case ASYNC_INITDB_END:
			if (interr) {
				NEXT_IMMEDIATE(ASYNC_INITDB_FAILED);
			} else {
				NEXT_IMMEDIATE(ASYNC_INITDB_SUCCESSFUL);
			}
			break;
		case ASYNC_INITDB_SUCCESSFUL:
			break;
		case ASYNC_INITDB_FAILED:
			proxy_error("Failed INITDB: %s\n",mysql_error(mysql));
			MyHGM->p_update_mysql_error_counter(p_mysql_error_type::mysql, parent->myhgc->hid, parent->address, parent->port, mysql_errno(mysql));
			//fprintf(stderr,"%s\n",mysql_error(mysql));
			break;
		case ASYNC_SET_OPTION_START:
			set_option_start();
			if (async_exit_status) {
				next_event(ASYNC_SET_OPTION_CONT);
			} else {
				NEXT_IMMEDIATE(ASYNC_SET_OPTION_END);
			}
			break;
		case ASYNC_SET_OPTION_CONT:
			set_option_cont(event);
			if (async_exit_status) {
				next_event(ASYNC_SET_OPTION_CONT);
			} else {
				NEXT_IMMEDIATE(ASYNC_SET_OPTION_END);
			}
			break;
		case ASYNC_SET_OPTION_END:
			if (interr) {
				NEXT_IMMEDIATE(ASYNC_SET_OPTION_FAILED);
			} else {
				NEXT_IMMEDIATE(ASYNC_SET_OPTION_SUCCESSFUL);
			}
			break;
		case ASYNC_SET_OPTION_SUCCESSFUL:
			break;
		case ASYNC_SET_OPTION_FAILED:
			proxy_error("Error setting MYSQL_OPTION_MULTI_STATEMENTS : %s\n", mysql_error(mysql));
			MyHGM->p_update_mysql_error_counter(p_mysql_error_type::mysql, parent->myhgc->hid, parent->address, parent->port, mysql_errno(mysql));
			break;

		default:
			// LCOV_EXCL_START
			assert(0); //we should never reach here
			break;
			// LCOV_EXCL_STOP
		}
	return async_state_machine;
}

void MySQL_Connection::process_rows_in_ASYNC_STMT_EXECUTE_STORE_RESULT_CONT(unsigned long long& processed_bytes) {
	PROXY_TRACE2();
	// there is more than 1 row
	unsigned long long total_size=0;
	long long unsigned int irs = 0;
	MYSQL_ROWS *ir = query.stmt->result.data;
	for (irs = 0; irs < query.stmt->result.rows -1 ; irs++) {
		// while iterating the rows we also count the bytes
		total_size+=ir->length;
		if (ir->length > 0xFFFFFF) {
			total_size+=(ir->length / 0xFFFFFF) * sizeof(mysql_hdr);
		}
		total_size+=sizeof(mysql_hdr);
		// add the row to the resulset
		unsigned int br=MyRS->add_row(ir);
		// increment counters for the bytes processed
		__sync_fetch_and_add(&parent->bytes_recv,br);
		myds->sess->thread->status_variables.stvar[st_var_queries_backends_bytes_recv]+=br;
		myds->bytes_info.bytes_recv += br;
		bytes_info.bytes_recv += br;
		processed_bytes+=br;	// issue #527 : this variable will store the amount of bytes processed during this event

		// we stop when we 'ir->next' will be pointing to the last row
		if (irs <= query.stmt->result.rows - 2) {
			ir = ir->next;
		}
	}
	// at this point, ir points to the last row
	// next, we create a new MYSQL_ROWS that is a copy of the last row
	MYSQL_ROWS *lcopy = (MYSQL_ROWS *)malloc(sizeof(MYSQL_ROWS) + ir->length);
	lcopy->length = ir->length;
	lcopy->data= (MYSQL_ROW)(lcopy + 1);
	memcpy((char *)lcopy->data, (char *)ir->data, ir->length);
	// next we proceed to reset all the buffer

	// this invalidates the local variables inside the coroutines
	// pointing to the previous allocated memory for 'stmt->result'.
	// For more context see: #3324
	ma_free_root(&query.stmt->result.alloc, MYF(MY_KEEP_PREALLOC));
	query.stmt->result.data= NULL;
	query.stmt->result_cursor= NULL;
	query.stmt->result.rows = 0;

	// we will now copy back the last row and make it the only row available
	MYSQL_ROWS *current = (MYSQL_ROWS *)ma_alloc_root(&query.stmt->result.alloc, sizeof(MYSQL_ROWS) + lcopy->length);
	current->data= (MYSQL_ROW)(current + 1);
	// update 'stmt->result.data' to the new allocated memory and copy the backed last row
	query.stmt->result.data = current;
	memcpy((char *)current->data, (char *)lcopy->data, lcopy->length);
	// update the 'current->length' with the length of the copied row
	current->length = lcopy->length;

	// we free the copy
	free(lcopy);
	// change the rows count to 1
	query.stmt->result.rows = 1;
	// we should also configure the cursor, but because we scan it using our own
	// algorithm, this is not needed

	// now we update bytes counter
	__sync_fetch_and_add(&parent->bytes_recv,total_size);
	myds->sess->thread->status_variables.stvar[st_var_queries_backends_bytes_recv]+=total_size;
	myds->bytes_info.bytes_recv += total_size;
	bytes_info.bytes_recv += total_size;
}

void MySQL_Connection::next_event(MDB_ASYNC_ST new_st) {
#ifdef DEBUG
	int fd;
#endif /* DEBUG */
	wait_events=0;

	if (async_exit_status & MYSQL_WAIT_READ)
		wait_events |= POLLIN;
	if (async_exit_status & MYSQL_WAIT_WRITE)
		wait_events|= POLLOUT;
	if (wait_events)
#ifdef DEBUG
		fd= mysql_get_socket(mysql);
#else
		mysql_get_socket(mysql);
#endif /* DEBUG */
	else
#ifdef DEBUG
		fd= -1;
#endif /* DEBUG */
	if (async_exit_status & MYSQL_WAIT_TIMEOUT) {
	timeout=10000;
	//tv.tv_sec= 0;
	//tv.tv_usec= 10000;
      //ptv= &tv;
	} else {
      //ptv= NULL;
	}
    //event_set(ev_mysql, fd, wait_event, state_machine_handler, this);
    //if (ev_mysql==NULL) {
    //  ev_mysql=event_new(base, fd, wait_event, state_machine_handler, this);
      //event_add(ev_mysql, ptv);
	//}
    //event_del(ev_mysql);
    //event_assign(ev_mysql, base, fd, wait_event, state_machine_handler, this);
    //event_add(ev_mysql, ptv);
	proxy_debug(PROXY_DEBUG_NET, 8, "fd=%d, wait_events=%d , old_ST=%d, new_ST=%d\n", fd, wait_events, async_state_machine, new_st);
	async_state_machine = new_st;
};


int MySQL_Connection::async_connect(short event) {
	PROXY_TRACE();
	if (mysql==NULL && async_state_machine!=ASYNC_CONNECT_START) {
		// LCOV_EXCL_START
		assert(0);
		// LCOV_EXCL_STOP
	}
	if (async_state_machine==ASYNC_IDLE) {
		myds->wait_until=0;
		return 0;
	}
	if (async_state_machine==ASYNC_CONNECT_SUCCESSFUL) {
		compute_unknown_transaction_status();
		async_state_machine=ASYNC_IDLE;
		myds->wait_until=0;
		creation_time = monotonic_time();
		return 0;
	}
	// The thread loop calls handler() directly for a connecting stream, so these final states
	// may already have run: running them again counts the failure twice (ConnERR, shunning).
	if (async_state_machine==ASYNC_CONNECT_FAILED) return -1;
	if (async_state_machine==ASYNC_CONNECT_TIMEOUT) return -2;

	// Abort if the server went offline or was marked unhealthy while waiting to connect.
	// The server status can change (shunned by monitor, AWS BGD switchover, manual OFFLINE)
	// or the connection can be marked unhealthy (AWS BGD drain) between server selection and
	// connection completion.
	if (IsServerOffline()) {
		// Not a failure state of handler(), which counts those: count the abort here.
		MyHGM->p_update_mysql_error_counter(p_mysql_error_type::mysql, parent->myhgc->hid, parent->address, parent->port, mysql_errno(mysql));
		return -1;
	}

	handler(event);
	switch (async_state_machine) {
		case ASYNC_CONNECT_SUCCESSFUL:
			compute_unknown_transaction_status();
			async_state_machine=ASYNC_IDLE;
			myds->wait_until=0;
			creation_time = monotonic_time();
			return 0;
			break;
		case ASYNC_CONNECT_FAILED:
			return -1;
			break;
		case ASYNC_CONNECT_TIMEOUT:
			return -2;
			break;
		default:
			return 1;
	}
	return 1;
}


bool MySQL_Connection::IsServerOffline() {
	bool ret = false;
	if (parent == NULL)
		return ret;

	if (healthy == false)
		return true;

	server_status = parent->get_status(); // we copy it here to avoid race condition. The caller will see this
	bool server_shunned = (server_status == MYSQL_SERVER_STATUS_SHUNNED) || (server_status == MYSQL_SERVER_STATUS_SHUNNED_AWS_BGD);

	if (
		(server_status == MYSQL_SERVER_STATUS_OFFLINE_HARD) // the server is OFFLINE as specific by the user
		||
		(server_shunned && parent->shunned_automatic == true && parent->shunned_and_kill_all_connections == true) // the server is SHUNNED due to a serious issue
		||
		(server_status == MYSQL_SERVER_STATUS_SHUNNED_REPLICATION_LAG)  // slave is lagging! see #774
		||
		(parent->myhgc->online_servers_within_threshold() == false) // number of online servers in a hostgroup exceeds the configured maximum servers
	) {
		ret = true;
	}

	return ret;
}

/**
 * @brief Asynchronously execute a query on the MySQL connection.
 *
 * This function asynchronously executes a query on the MySQL connection.
 * It handles various states of the asynchronous query execution process
 * and returns appropriate status codes indicating the result of the execution.
 *
 * @param event The event associated with the query execution.
 * @param stmt The query statement to be executed.
 * @param length The length of the query statement.
 * @param _stmt Pointer to the MySQL statement handle.
 * @param stmt_meta Metadata associated with the statement execution.
 *
 * @return Returns an integer status code indicating the result of the query execution:
 * - 0: Query execution completed successfully.
 * - -1: Query execution failed.
 * - 1: Query execution in progress.
 * - 2: Processing a multi-statement query, control needs to be transferred to MySQL_Session.
 * - 3: In the middle of processing a multi-statement query.
 */
int MySQL_Connection::async_query(short event, char *stmt, unsigned long length, MYSQL_STMT **_stmt, stmt_execute_metadata_t *stmt_meta) {
	// Trace the entry of the function
	PROXY_TRACE();
	PROXY_TRACE2();

	// Ensure MySQL connection is valid
	assert(mysql);
	assert(ret_mysql);
	server_status=parent->get_status(); // we copy it here to avoid race condition. The caller will see this

	// Check if server is offline
	if (IsServerOffline())
		return -1;

	// Update DSS state if myds is available
	if (myds) {
		if (myds->DSS != STATE_MARIADB_QUERY) {
			myds->DSS = STATE_MARIADB_QUERY;
		}
	}

	// Handle different states of async query execution
	switch (async_state_machine) {
		case ASYNC_QUERY_END:
			processing_multi_statement=false;	// no matter if we are processing a multi statement or not, we reached the end
			return 0;
			break;
		case ASYNC_IDLE:
			if (myds && myds->sess) {
				if (myds->sess->active_transactions == 0) {
					// every time we start a query (no matter if COM_QUERY, STMT_PREPARE or otherwise)
					// also a transaction starts, even if in autocommit mode
					myds->sess->active_transactions = 1;
					myds->sess->transaction_started_at = myds->sess->thread->curtime;
				}
			}
			if (stmt_meta==NULL)
				set_query(stmt,length);
			async_state_machine=ASYNC_QUERY_START;
			if (_stmt) {
				query.stmt=*_stmt;
				if (stmt_meta==NULL) {
					async_state_machine=ASYNC_STMT_PREPARE_START;
				} else {
					if (query.stmt_meta==NULL) {
						query.stmt_meta=stmt_meta;
					}
					async_state_machine=ASYNC_STMT_EXECUTE_START;
				}
			}
		default:
			handler(event);
			break;
	}
	
	// Handle different states after async query execution.
	// That means after hander() was executed.
	if (async_state_machine==ASYNC_QUERY_END) {
		PROXY_TRACE2();
		compute_unknown_transaction_status();
		if (mysql_errno(mysql)) {
			return -1;
		} else {
			return 0;
		}
	}
	if (async_state_machine==ASYNC_STMT_EXECUTE_END) {
		PROXY_TRACE2();
		query.stmt_meta=NULL;
		processing_multi_statement=false; // the last result of a multi-result execute was read
		async_state_machine=ASYNC_QUERY_END;
		compute_unknown_transaction_status();
#if defined(PROXYSQL40) && defined(PROXYSQL_PIPELINE_BENCHMARK)
		if (ordinary.error) return -1;
#endif
		if (mysql_stmt_errno(query.stmt)) {
			return -1;
		} else {
			return 0;
		}
	}
	if (async_state_machine==ASYNC_STMT_PREPARE_SUCCESSFUL || async_state_machine==ASYNC_STMT_PREPARE_FAILED) {
		query.stmt_meta=NULL;
		compute_unknown_transaction_status();
		if (async_state_machine==ASYNC_STMT_PREPARE_FAILED) {
			return -1;
		} else {
			*_stmt=query.stmt;
			return 0;
		}
	}
	if (async_state_machine==ASYNC_NEXT_RESULT_START) {
		// if we reached this point it measn we are processing a multi-statement
		// and we need to exit to give control to MySQL_Session
		processing_multi_statement=true;
		return 2;
	}
	if (processing_multi_statement==true) {
		// we are in the middle of processing a multi-statement
		return 3;
	}
	return 1;
}


// Returns:
// 0 when the ping is completed successfully
// -1 when the ping is completed not successfully
// 1 when the ping is not completed
// -2 on timeout
// the calling function should check mysql error in mysql struct
int MySQL_Connection::async_ping(short event) {
	PROXY_TRACE();
	assert(mysql);
	assert(ret_mysql);
	switch (async_state_machine) {
		case ASYNC_PING_SUCCESSFUL:
			unknown_transaction_status = false;
			async_state_machine=ASYNC_IDLE;
			return 0;
			break;
		case ASYNC_PING_FAILED:
			return -1;
			break;
		case ASYNC_PING_TIMEOUT:
			return -2;
			break;
		case ASYNC_IDLE:
			async_state_machine=ASYNC_PING_START;
		default:
			handler(event);
			break;
	}
	
	// check again
	switch (async_state_machine) {
		case ASYNC_PING_SUCCESSFUL:
			unknown_transaction_status = false;
			async_state_machine=ASYNC_IDLE;
			return 0;
			break;
		case ASYNC_PING_FAILED:
			return -1;
			break;
		case ASYNC_PING_TIMEOUT:
			return -2;
			break;
		default:
			return 1;
			break;
	}
	return 1;
}

int MySQL_Connection::async_change_user(short event) {
	PROXY_TRACE();
	assert(mysql);
	assert(ret_mysql);
	server_status=parent->get_status(); // we copy it here to avoid race condition. The caller will see this
	if (IsServerOffline())
		return -1;

	switch (async_state_machine) {
		case ASYNC_CHANGE_USER_SUCCESSFUL:
			unknown_transaction_status = false;
			async_state_machine=ASYNC_IDLE;
			return 0;
			break;
		case ASYNC_CHANGE_USER_FAILED:
			return -1;
			break;
		case ASYNC_CHANGE_USER_TIMEOUT:
			return -2;
			break;
		case ASYNC_IDLE:
			async_state_machine=ASYNC_CHANGE_USER_START;
		default:
			handler(event);
			break;
	}

	// check again
	switch (async_state_machine) {
		case ASYNC_CHANGE_USER_SUCCESSFUL:
			unknown_transaction_status = false;
			async_state_machine=ASYNC_IDLE;
			return 0;
			break;
		case ASYNC_CHANGE_USER_FAILED:
			return -1;
			break;
		case ASYNC_CHANGE_USER_TIMEOUT:
			return -2;
			break;
		default:
			return 1;
			break;
	}
	return 1;
}

int MySQL_Connection::async_select_db(short event) {
	PROXY_TRACE();
	assert(mysql);
	assert(ret_mysql);
	server_status=parent->get_status(); // we copy it here to avoid race condition. The caller will see this
	if (IsServerOffline())
		return -1;

	switch (async_state_machine) {
		case ASYNC_INITDB_SUCCESSFUL:
			unknown_transaction_status = false;
			async_state_machine=ASYNC_IDLE;
			return 0;
			break;
		case ASYNC_INITDB_FAILED:
			return -1;
			break;
		case ASYNC_IDLE:
			async_state_machine=ASYNC_INITDB_START;
		default:
			handler(event);
			break;
	}

	// check again
	switch (async_state_machine) {
		case ASYNC_INITDB_SUCCESSFUL:
			unknown_transaction_status = false;
			async_state_machine=ASYNC_IDLE;
			return 0;
			break;
		case ASYNC_INITDB_FAILED:
			return -1;
			break;
		default:
			return 1;
			break;
	}
	return 1;
}

int MySQL_Connection::async_set_autocommit(short event, bool ac) {
	PROXY_TRACE();
	assert(mysql);
	assert(ret_mysql);
	server_status=parent->get_status(); // we copy it here to avoid race condition. The caller will see this
	if (IsServerOffline())
		return -1;

	switch (async_state_machine) {
		case ASYNC_SET_AUTOCOMMIT_SUCCESSFUL:
			unknown_transaction_status = false;
			async_state_machine=ASYNC_IDLE;
			return 0;
			break;
		case ASYNC_SET_AUTOCOMMIT_FAILED:
			return -1;
			break;
		case ASYNC_QUERY_END:
		case ASYNC_IDLE:
			set_autocommit(ac);
			async_state_machine=ASYNC_SET_AUTOCOMMIT_START;
		default:
			handler(event);
			break;
	}

	// check again
	switch (async_state_machine) {
		case ASYNC_SET_AUTOCOMMIT_SUCCESSFUL:
			unknown_transaction_status = false;
			async_state_machine=ASYNC_IDLE;
			return 0;
			break;
		case ASYNC_SET_AUTOCOMMIT_FAILED:
			return -1;
			break;
		default:
			return 1;
			break;
	}
	return 1;
}

int MySQL_Connection::async_set_names(short event, unsigned int c) {
	PROXY_TRACE();
	assert(mysql);
	assert(ret_mysql);
	server_status=parent->get_status(); // we copy it here to avoid race condition. The caller will see this
	if (IsServerOffline())
		return -1;

	switch (async_state_machine) {
		case ASYNC_SET_NAMES_SUCCESSFUL:
			unknown_transaction_status = false;
			async_state_machine=ASYNC_IDLE;
			return 0;
			break;
		case ASYNC_SET_NAMES_FAILED:
			return -1;
			break;
		case ASYNC_IDLE:
			/* useless statement. should be removed after thorough testing */
			//set_charset(c, CONNECT_START);
			async_state_machine=ASYNC_SET_NAMES_START;
		default:
			handler(event);
			break;
	}

	// check again
	switch (async_state_machine) {
		case ASYNC_SET_NAMES_SUCCESSFUL:
			unknown_transaction_status = false;
			async_state_machine=ASYNC_IDLE;
			return 0;
			break;
		case ASYNC_SET_NAMES_FAILED:
			return -1;
			break;
		default:
			return 1;
			break;
	}
	return 1;
}

int MySQL_Connection::async_set_option(short event, bool mask) {
	PROXY_TRACE();
	assert(mysql);
	assert(ret_mysql);
	server_status=parent->get_status(); // we copy it here to avoid race condition. The caller will see this
	if (IsServerOffline())
		return -1;

	switch (async_state_machine) {
		case ASYNC_SET_OPTION_SUCCESSFUL:
			unknown_transaction_status = false;
			async_state_machine=ASYNC_IDLE;
			return 0;
			break;
		case ASYNC_SET_OPTION_FAILED:
			return -1;
			break;
		case ASYNC_IDLE:
			if (mask)
				options.client_flag |= CLIENT_MULTI_STATEMENTS;
			else
				options.client_flag &= ~CLIENT_MULTI_STATEMENTS;
			async_state_machine=ASYNC_SET_OPTION_START;
		default:
			handler(event);
			break;
	}

	// check again
	switch (async_state_machine) {
		case ASYNC_SET_OPTION_SUCCESSFUL:
			unknown_transaction_status = false;
			async_state_machine=ASYNC_IDLE;
			return 0;
			break;
		case ASYNC_SET_OPTION_FAILED:
			return -1;
			break;
		default:
			return 1;
			break;
	}
	return 1;
}

void MySQL_Connection::async_free_result() {
	PROXY_TRACE();
	assert(mysql);
	//assert(ret_mysql);
	//assert(async_state_machine==ASYNC_QUERY_END);
	// Compute the transaction status before freeing anything: 'mysql_stmt_free_result()' clears the
	// connection-level error (MADB_RESET_ERROR), which would turn the unknown transaction status left by
	// a failed COM_STMT_EXECUTE into a known 'no transaction'.
	compute_unknown_transaction_status();
	if (query.ptr) {
		query.ptr=NULL;
		query.length=0;
	}
	if (query.stmt_result) {
		mysql_free_result(query.stmt_result);
		query.stmt_result=NULL;
	}
	if (userinfo) {
		// if userinfo is NULL , the connection is being destroyed
		// because it is reset on destructor ( ~MySQL_Connection() )
		// therefore this section is skipped completely
		// this should prevent bug #1046
		if (query.stmt) {
			if (query.stmt->mysql) {
				if (query.stmt->mysql == mysql) { // extra check
					mysql_stmt_free_result(query.stmt);
				}
			}
			// If we reached here from 'ASYNC_STMT_PREPARE_FAILED', the
			// prepared statement was never added to 'local_stmts', thus
			// it will never be freed when 'local_stmts' are purged. If
			// initialized, it must be freed. For more context see #3525.
			if (this->async_state_machine == ASYNC_STMT_PREPARE_FAILED) {
				if (query.stmt != NULL) {
					proxy_mysql_stmt_close(query.stmt);
				}
			}
			query.stmt=NULL;
		}
		if (mysql_result) {
			mysql_free_result(mysql_result);
			mysql_result=NULL;
		}
	}
	async_state_machine=ASYNC_IDLE;
	if (MyRS) {
		if (MyRS_reuse) {
			delete MyRS_reuse;
		}
		MyRS_reuse = MyRS;
		MyRS=NULL;
	}
}

// This function check if autocommit=0 and if there are any savepoint.
// this is an attempt to mitigate MySQL bug https://bugs.mysql.com/bug.php?id=107875
bool MySQL_Connection::AutocommitFalse_AndSavepoint() {
	bool ret=false;
	if (IsAutoCommit() == false) {
		if (get_status(STATUS_MYSQL_CONNECTION_HAS_SAVEPOINT) == true) {
			ret = true;
		}
	}
	return ret;
}

bool MySQL_Connection::IsKnownActiveTransaction() {
	bool in_trx = mysql ? mysql->server_status & SERVER_STATUS_IN_TRANS : false;

	if (in_trx == false) {
		in_trx = mysql_thread___autocommit_false_is_transaction && (IsAutoCommit() == false);
	}

	return in_trx;
}

bool MySQL_Connection::IsActiveTransaction() {
	bool ret=false;
	if (mysql) {
		ret = (mysql->server_status & SERVER_STATUS_IN_TRANS);
		// 'unknown_transaction_status' is latched when a server response is processed; the connection
		// error itself may already be cleared (e.g. by 'mysql_stmt_free_result()').
		if (ret == false && unknown_transaction_status == true) {
			ret = true;
		}
		if (ret == false) {
			//bool r = ( mysql_thread___autocommit_false_is_transaction || mysql_thread___forward_autocommit ); // deprecated , see #3253
			bool r = mysql_thread___autocommit_false_is_transaction;
			if ( r && (IsAutoCommit() == false) ) {
				ret = true;
			}
		}
		// in the past we were incorrectly checking STATUS_MYSQL_CONNECTION_HAS_SAVEPOINT
		// and returning true in case there were any savepoint.
		// Although flag STATUS_MYSQL_CONNECTION_HAS_SAVEPOINT was not reset in
		// case of no transaction, thus the check was incorrect.
		// We can ignore STATUS_MYSQL_CONNECTION_HAS_SAVEPOINT for multiplexing
		// purpose in IsActiveTransaction() because it is also checked
		// in MultiplexDisabled()
	}
	return ret;
}


bool MySQL_Connection::IsAutoCommit() {
	bool ret=false;
	if (mysql) {
		ret = (mysql->server_status & SERVER_STATUS_AUTOCOMMIT);
		if (ret) {
			if (options.last_set_autocommit==0) {
				// it seems we hit bug http://bugs.mysql.com/bug.php?id=66884
				// we last sent SET AUTOCOMMIT = 0 , but the server says it is 1
				// we assume that what we sent last is correct .  #873
				ret = false;
			}
		} else {
			if (options.last_set_autocommit==-1) {
				// if a connection was reset (thus last_set_autocommit==-1)
				// the information related to SERVER_STATUS_AUTOCOMMIT is lost
				// therefore we fall back on the safe assumption that autocommit==1
				ret = true;
			}
		}
	}
	return ret;
}

bool MySQL_Connection::MultiplexDisabled(bool check_delay_token) {
// status_flags stores information about the status of the connection
// can be used to determine if multiplexing can be enabled or not
	bool ret=false;
	if (status_flags & (STATUS_MYSQL_CONNECTION_USER_VARIABLE | STATUS_MYSQL_CONNECTION_PREPARED_STATEMENT |
		STATUS_MYSQL_CONNECTION_LOCK_TABLES | STATUS_MYSQL_CONNECTION_TEMPORARY_TABLE | STATUS_MYSQL_CONNECTION_GET_LOCK | STATUS_MYSQL_CONNECTION_NO_MULTIPLEX |
		STATUS_MYSQL_CONNECTION_SQL_LOG_BIN0 | STATUS_MYSQL_CONNECTION_FOUND_ROWS | STATUS_MYSQL_CONNECTION_NO_MULTIPLEX_HG |
		STATUS_MYSQL_CONNECTION_HAS_SAVEPOINT | STATUS_MYSQL_CONNECTION_HAS_WARNINGS) ) {
		ret=true;
	}
	if (check_delay_token && auto_increment_delay_token) return true;
	return ret;
}

bool MySQL_Connection::IsKeepMultiplexEnabledVariables(char *query_digest_text) {
	if (query_digest_text==NULL) return true;

	constexpr char select_prefix[] = "SELECT ";
	if (strncasecmp(query_digest_text, select_prefix, sizeof(select_prefix) - 1) != 0) {
		return false;
	}
	std::string_view input(query_digest_text + sizeof(select_prefix) - 1);
	std::string select_list;
	select_list.reserve(input.size());
	while (!input.empty()) {
		if (input.substr(0, 2) != "@@") {
			select_list.push_back(input.front());
			input.remove_prefix(1);
			continue;
		}
		input.remove_prefix(2);
		constexpr std::string_view session_scope = "session.";
		constexpr std::string_view local_scope = "local.";
		if (input.size() >= session_scope.size() &&
			strncasecmp(input.data(), session_scope.data(), session_scope.size()) == 0) {
			input.remove_prefix(session_scope.size());
		} else if (input.size() >= local_scope.size() &&
			strncasecmp(input.data(), local_scope.data(), local_scope.size()) == 0) {
			input.remove_prefix(local_scope.size());
		}
	}

	std::vector<char*>query_digest_text_filter_select_v;
	char* save_query_digest_text_ptr = nullptr;
	char* query_digest_text_filter_select_tok = strtok_r(select_list.data(), ",", &save_query_digest_text_ptr);
	while(query_digest_text_filter_select_tok){
		//filter "as"/space/alias,such as select @@version as a, @@version b
		while (1){
			char c = *query_digest_text_filter_select_tok;
			if (!isspace(c)){
				break;
			}
			query_digest_text_filter_select_tok++;
		}
		char* match_as;
		match_as=strcasestr(query_digest_text_filter_select_tok," ");
		if(match_as){
			query_digest_text_filter_select_tok[match_as-query_digest_text_filter_select_tok]='\0';
			query_digest_text_filter_select_v.push_back(query_digest_text_filter_select_tok);
		}else{
			query_digest_text_filter_select_v.push_back(query_digest_text_filter_select_tok);
		}
		query_digest_text_filter_select_tok=strtok_r(NULL, ",", &save_query_digest_text_ptr);
	}

	std::vector<char*>keep_multiplexing_variables_v;
	char* keep_multiplexing_variables_tmp;
	char* save_keep_multiplexing_variables_ptr = NULL;
	unsigned long keep_multiplexing_variables_len=strlen(mysql_thread___keep_multiplexing_variables);
	keep_multiplexing_variables_tmp=(char*)malloc(keep_multiplexing_variables_len+1);
	memcpy(keep_multiplexing_variables_tmp, mysql_thread___keep_multiplexing_variables, keep_multiplexing_variables_len);
	keep_multiplexing_variables_tmp[keep_multiplexing_variables_len]='\0';
	char* keep_multiplexing_variables_tok=strtok_r(keep_multiplexing_variables_tmp, " ,", &save_keep_multiplexing_variables_ptr);
	while (keep_multiplexing_variables_tok){
		keep_multiplexing_variables_v.push_back(keep_multiplexing_variables_tok);
		keep_multiplexing_variables_tok=strtok_r(NULL, " ,", &save_keep_multiplexing_variables_ptr);
	}

	for (std::vector<char*>::iterator it=query_digest_text_filter_select_v.begin();it!=query_digest_text_filter_select_v.end();it++){
		bool is_match=false;
		for (std::vector<char*>::iterator it1=keep_multiplexing_variables_v.begin();it1!=keep_multiplexing_variables_v.end();it1++){
			//printf("%s,%s\n",*it,*it1);
			if (strncasecmp(*it,*it1,strlen(*it1))==0){
				is_match=true;
				break;
			}
		}
		if(is_match){
			is_match=false;
			continue;
		}else{
			free(keep_multiplexing_variables_tmp);
			return false;
		}
	}
	free(keep_multiplexing_variables_tmp);
	return true;
}

void MySQL_Connection::ProcessQueryAndSetStatusFlags_Warnings(char *query_digest_text) {
	// checking warnings and disabling multiplexing will be effective only when the mysql-query_digests is enabled
	if (get_status(STATUS_MYSQL_CONNECTION_HAS_WARNINGS) == false) {
		if (warning_count > 0) {
			// 'warning_in_hg' will be used if the next query is 'SHOW WARNINGS' or
			// 'SHOW COUNT(*) WARNINGS'
			if (myds && myds->sess)
				myds->sess->warning_in_hg = myds->sess->current_hostgroup;
			// enabling multiplexing
			set_status(true, STATUS_MYSQL_CONNECTION_HAS_WARNINGS);
		}
	} else { // reset warning_in_hg 
		const char* dig = query_digest_text;
		const size_t dig_len = strlen(dig);
		// disable multiplexing and reset the 'warning_in_hg' flag only when the current executed query is not 
		// 'SHOW WARNINGS' or 'SHOW COUNT(*) WARNINGS', as these queries do not clear the warning message list
		// on backend.
		if (!((dig_len == 22 && strncasecmp(dig, "SHOW COUNT(*) WARNINGS", 22) == 0) ||
			(dig_len == 13 && strncasecmp(dig, "SHOW WARNINGS", 13) == 0))) {
			if (myds && myds->sess)
				myds->sess->warning_in_hg = -1;
			warning_count = 0;
			// disabling multiplexing
			set_status(false, STATUS_MYSQL_CONNECTION_HAS_WARNINGS);
		}
	}
}


enum Mysql_Digest_Fact : uint32_t {
	MYSQL_FACT_PREPARE = 1u << 0,
	MYSQL_FACT_TEMP_TABLE = 1u << 1,
	MYSQL_FACT_LOCK_TABLE = 1u << 2,
	MYSQL_FACT_FLUSH_LOCK = 1u << 3,
	MYSQL_FACT_UNLOCK_TABLE = 1u << 4,
	MYSQL_FACT_GET_LOCK = 1u << 5,
	MYSQL_FACT_FOUND_ROWS = 1u << 6,
	MYSQL_FACT_SET = 1u << 7,
	MYSQL_FACT_AT_SIGN = 1u << 8,
};

uint32_t MySQL_Connection::classify_digest_facts(const char* query_digest_text) {
	uint32_t facts = 0;
	if (!strncasecmp(query_digest_text,"PREPARE ", strlen("PREPARE "))) facts |= MYSQL_FACT_PREPARE;
	if (!strncasecmp(query_digest_text,"CREATE TEMPORARY TABLE ", strlen("CREATE TEMPORARY TABLE "))) facts |= MYSQL_FACT_TEMP_TABLE;
	if (!strncasecmp(query_digest_text,"LOCK TABLE", strlen("LOCK TABLE"))) facts |= MYSQL_FACT_LOCK_TABLE;
	if (!strncasecmp(query_digest_text,"FLUSH TABLES WITH READ LOCK", strlen("FLUSH TABLES WITH READ LOCK"))) facts |= MYSQL_FACT_FLUSH_LOCK;
	if (!strncasecmp(query_digest_text,"UNLOCK TABLES", strlen("UNLOCK TABLES"))) facts |= MYSQL_FACT_UNLOCK_TABLE;
	if (strcasestr(query_digest_text,"GET_LOCK(")) facts |= MYSQL_FACT_GET_LOCK;
	if (strcasestr(query_digest_text,"SQL_CALC_FOUND_ROWS")) facts |= MYSQL_FACT_FOUND_ROWS;
	if (strncasecmp(query_digest_text, "SET ", 4) == 0) facts |= MYSQL_FACT_SET;
	if (strchr(query_digest_text, '@')) facts |= MYSQL_FACT_AT_SIGN;
	return facts;
}

static uint32_t mysql_digest_facts(const char* query_digest_text) {
#ifdef PROXYSQL31
	return mysql_query_classification_cache().get_text(QC_CONNECTION_FACTS, query_digest_text, 0,
		[&] { return MySQL_Connection::classify_digest_facts(query_digest_text); });
#else
	return MySQL_Connection::classify_digest_facts(query_digest_text);
#endif
}

#ifdef PROXYSQL40
// Share the multiplexing classifier and its cache with RequestEnd.
bool MySQL_Connection::has_session_dependent_read_facts(const char* digest_text, const MySQL_STMT_Global_info* stmt) {
	const uint32_t facts = stmt ? stmt->digest_facts : mysql_digest_facts(digest_text);
	return facts & (MYSQL_FACT_AT_SIGN | MYSQL_FACT_GET_LOCK | MYSQL_FACT_FOUND_ROWS);
}
#endif

void MySQL_Connection::ProcessQueryAndSetStatusFlags_UserVariables(char *query_digest_text, int mul, uint32_t facts) {
	if (get_status(STATUS_MYSQL_CONNECTION_USER_VARIABLE)==false) { // we search for variables only if not already set
//			if (
//				strncasecmp(query_digest_text,"SELECT @@tx_isolation", strlen("SELECT @@tx_isolation"))
//				&&
//				strncasecmp(query_digest_text,"SELECT @@version", strlen("SELECT @@version"))
		if (facts & MYSQL_FACT_SET) {
			// For issue #555 , multiplexing is disabled if --safe-updates is used (see session_vars definition)
			int sqloh = mysql_thread___set_query_lock_on_hostgroup;
			switch (sqloh) {
				case 0: // old algorithm
					if (mul!=2) {
						if ((facts & MYSQL_FACT_AT_SIGN)) { // mul = 2 has a special meaning : do not disable multiplex for variables in THIS QUERY ONLY
							if (!IsKeepMultiplexEnabledVariables(query_digest_text)) {
								set_status(true, STATUS_MYSQL_CONNECTION_USER_VARIABLE);
							}
/* deprecating session_vars[] because we are introducing a better algorithm
						} else {
							for (unsigned int i = 0; i < sizeof(session_vars)/sizeof(char *); i++) {
								if (strcasestr(query_digest_text,session_vars[i])!=NULL)  {
									set_status(true, STATUS_MYSQL_CONNECTION_USER_VARIABLE);
									break;
								}
							}
*/
						}
					}
					break;
				case 1: // new algorithm
					if (myds->sess->locked_on_hostgroup > -1) {
						// locked_on_hostgroup was set, so some variable wasn't parsed
						set_status(true, STATUS_MYSQL_CONNECTION_USER_VARIABLE);
					}
					break;
				default:
					break;
			}
		} else {
			if (mul!=2 && (facts & MYSQL_FACT_AT_SIGN)) { // mul = 2 has a special meaning : do not disable multiplex for variables in THIS QUERY ONLY
				if (!IsKeepMultiplexEnabledVariables(query_digest_text)) {
					set_status(true, STATUS_MYSQL_CONNECTION_USER_VARIABLE);
				}
			}
		}
	}
}

void MySQL_Connection::ProcessQueryAndSetStatusFlags_Savepoint(char *query_digest_text) {
	if (get_status(STATUS_MYSQL_CONNECTION_HAS_SAVEPOINT)==false) {
		if (mysql) {
			if (
				(mysql->server_status & SERVER_STATUS_IN_TRANS)
				||
				((mysql->server_status & SERVER_STATUS_AUTOCOMMIT) == 0)
			) {
				if (!strncasecmp(query_digest_text,"SAVEPOINT ", strlen("SAVEPOINT "))) {
					set_status(true, STATUS_MYSQL_CONNECTION_HAS_SAVEPOINT);
				}
			}
		}
	} else {
		if ( // get_status(STATUS_MYSQL_CONNECTION_HAS_SAVEPOINT) == true
			(
				// make sure we don't have a transaction running
				// checking just for COMMIT and ROLLBACK is not enough, because `SET autocommit=1` can commit too
				(mysql->server_status & SERVER_STATUS_AUTOCOMMIT)
				&&
				( (mysql->server_status & SERVER_STATUS_IN_TRANS) == 0 )
			)
			||
			(strcasecmp(query_digest_text,"COMMIT") == 0)
			||
			(strcasecmp(query_digest_text,"ROLLBACK") == 0)
		) {
			set_status(false, STATUS_MYSQL_CONNECTION_HAS_SAVEPOINT);
		}
	}
}

void MySQL_Connection::ProcessQueryAndSetStatusFlags_SetBackslashEscapes() {
	if (mysql) {
		if (myds && myds->sess) {
			if (myds->sess->client_myds && myds->sess->client_myds->myconn) {
				// if SERVER_STATUS_NO_BACKSLASH_ESCAPES is changed it is likely
				// because of sql_mode was changed
				// we set the same on the client connection
				unsigned int ss = mysql->server_status & SERVER_STATUS_NO_BACKSLASH_ESCAPES;
				myds->sess->client_myds->myconn->set_no_backslash_escapes(ss);
			}
		}
	}
}

bool mysql_user_variable_tracking_can_stage(
	int mode, int set_parser_algorithm, int query_processor_parser,
	bool plain_text_com_query, bool connection_bound_fallback) {
	return mode == 1 && (set_parser_algorithm == 3 || query_processor_parser == 1) &&
		plain_text_com_query && !connection_bound_fallback;
}

bool mysql_user_variable_set_uses_qpo_epilogue(
	UserVariableSetStatus analysis_status,
	MySQL_User_Variable_Apply_Result preflight_result) {
	return analysis_status == UserVariableSetStatus::SUPPORTED &&
		preflight_result == MySQL_User_Variable_Apply_Result::OK;
}

#ifndef PROXYSQL31
bool mysql_user_variable_commit_post_ok(
	MySQL_User_Variable_State& frontend,
	MySQL_User_Variable_State& backend,
	const std::vector<UserVariableAssignment>& assignments) {
	MySQL_User_Variable_State staged_frontend;
	MySQL_User_Variable_State staged_backend;
	const MySQL_User_Variable_Apply_Result frontend_result =
		frontend.stage(assignments, staged_frontend);
	const MySQL_User_Variable_Apply_Result backend_result =
		backend.stage(assignments, staged_backend);
	if (frontend_result != MySQL_User_Variable_Apply_Result::OK ||
		backend_result != MySQL_User_Variable_Apply_Result::OK) {
		return false;
	}
	frontend = std::move(staged_frontend);
	backend = std::move(staged_backend);
	return true;
}

#endif

unsigned int mysql_user_variable_replay_error_code(unsigned int backend_error_code) {
	return backend_error_code == 0 ? ER_UNKNOWN_ERROR : backend_error_code;
}

void MySQL_Connection::ProcessQueryAndSetStatusFlags(
	char *query_digest_text, bool user_variable_usage_is_safe) {
	if (query_digest_text == nullptr) return;
	ProcessQueryAndSetStatusFlags(query_digest_text, user_variable_usage_is_safe, mysql_digest_facts(query_digest_text));
}

void MySQL_Connection::ProcessQueryAndSetStatusFlags(
	char *query_digest_text, bool user_variable_usage_is_safe, uint32_t facts) {
	if (query_digest_text == nullptr) return;
	// unknown what to do with multiplex
	int mul=-1;
	if (myds) {
		if (myds->sess) {
			if (myds->sess->qpo) {
				mul=myds->sess->qpo->multiplex;
				if (mul==0) {
					set_status(true, STATUS_MYSQL_CONNECTION_NO_MULTIPLEX);
				} else {
					if (mul==1) {
						set_status(false, STATUS_MYSQL_CONNECTION_NO_MULTIPLEX);
					}
				}
			}
		}
	}

	ProcessQueryAndSetStatusFlags_Warnings(query_digest_text);

	if (!user_variable_usage_is_safe) {
		ProcessQueryAndSetStatusFlags_UserVariables(query_digest_text, mul, facts);
	}

	if (get_status(STATUS_MYSQL_CONNECTION_PREPARED_STATEMENT)==false) { // we search if prepared was already executed
		if (facts & MYSQL_FACT_PREPARE) {
			set_status(true, STATUS_MYSQL_CONNECTION_PREPARED_STATEMENT);
		}
	}
	if (get_status(STATUS_MYSQL_CONNECTION_TEMPORARY_TABLE)==false) { // we search for temporary if not already set
		if (facts & MYSQL_FACT_TEMP_TABLE) {
			set_status(true, STATUS_MYSQL_CONNECTION_TEMPORARY_TABLE);
		}
	}
	if (get_status(STATUS_MYSQL_CONNECTION_LOCK_TABLES)==false) { // we search for lock tables only if not already set
		if (facts & MYSQL_FACT_LOCK_TABLE) {
			set_status(true, STATUS_MYSQL_CONNECTION_LOCK_TABLES);
		}
	}
	if (get_status(STATUS_MYSQL_CONNECTION_LOCK_TABLES)==false) { // we search for lock tables only if not already set
		if (facts & MYSQL_FACT_FLUSH_LOCK) { // issue 613
			set_status(true, STATUS_MYSQL_CONNECTION_LOCK_TABLES);
		}
	}
	if (get_status(STATUS_MYSQL_CONNECTION_LOCK_TABLES)==true) {
		if (facts & MYSQL_FACT_UNLOCK_TABLE) {
			set_status(false, STATUS_MYSQL_CONNECTION_LOCK_TABLES);
		}
	}
	if (get_status(STATUS_MYSQL_CONNECTION_GET_LOCK)==false) { // we search for get_lock if not already set
		if (facts & MYSQL_FACT_GET_LOCK) {
			set_status(true, STATUS_MYSQL_CONNECTION_GET_LOCK);
		}
	}
	if (get_status(STATUS_MYSQL_CONNECTION_FOUND_ROWS)==false) { // we search for SQL_CALC_FOUND_ROWS if not already set
		if (facts & MYSQL_FACT_FOUND_ROWS) {
			set_status(true, STATUS_MYSQL_CONNECTION_FOUND_ROWS);
		}
	}

	ProcessQueryAndSetStatusFlags_Savepoint(query_digest_text);

	ProcessQueryAndSetStatusFlags_SetBackslashEscapes();

}

void MySQL_Connection::optimize() {
	if (mysql->net.max_packet > 65536) { // FIXME: temporary, maybe for very long time . This needs to become a global variable
		if ( ( mysql->net.buff == mysql->net.read_pos ) &&  ( mysql->net.read_pos == mysql->net.write_pos ) ) {
			free(mysql->net.buff);
			mysql->net.max_packet=8192;
			mysql->net.buff=(unsigned char *)malloc(mysql->net.max_packet);
			memset(mysql->net.buff,0,mysql->net.max_packet);
			mysql->net.read_pos=mysql->net.buff;
			mysql->net.write_pos=mysql->net.buff;
			mysql->net.buff_end=mysql->net.buff+mysql->net.max_packet;
		}
	}
}

// proxy_mysql_send_com_quit() writes a COM_QUIT packet directly on the socket
// of a backend connection, bypassing mysql_close() because the latter is
// blocking.
//
// Backends increment Aborted_clients and log a warning like
//   Aborted connection NNN to db: ... (Got an error reading communication packets)
// for every connection closed without a COM_QUIT , so the packet is sent on a
// best effort basis: if it cannot be written the connection is closed anyway.
//
// See issue #2800 : on a TLS connection the packet must go through the SSL
// layer. Writing it in clear text on the socket corrupts the TLS stream and
// makes the backend drop the connection abruptly, which is what PR #5096 was
// working around by not sending anything at all when use_ssl was set.
//
// FIXME: compression is still unsupported, see below.
void proxy_mysql_send_com_quit(MYSQL *mysql) {
	if (mysql->net.pvio == NULL)
		return;
	// a COM_QUIT written uncompressed on a compressed stream is as invalid as
	// one written in clear text on a TLS stream. Until the compressed framing
	// is implemented we rather skip it than corrupt the stream: the backend
	// will log the aborted connection, but nothing worse than that
	if (mysql->net.compress)
		return;

	char buff[5];
	mysql_hdr myhdr;
	myhdr.pkt_id=0;
	myhdr.pkt_length=1;
	memcpy(buff, &myhdr, sizeof(mysql_hdr));
	buff[4]=0x01;

	if (mysql->options.use_ssl) {
		// check the definition of P_MARIADB_TLS
		P_MARIADB_TLS * matls = (P_MARIADB_TLS *)mysql->net.pvio->ctls;
		if (matls != NULL && matls->ssl != NULL) {
			// SIGPIPE is ignored process wide , see ProxySQL_GloVars.cpp .
			// The socket is non-blocking, thus SSL_write() can fail with
			// SSL_ERROR_WANT_WRITE : we do not retry, a COM_QUIT that wasn't
			// sent leaves us exactly where we were before this was implemented
			if (SSL_write((SSL *)matls->ssl, buff, sizeof(buff)) <= 0) {
				// do not leave errors behind in the thread's SSL error queue,
				// they would pollute the next operation performed by this
				// thread . See also #4556
				ERR_clear_error();
			}
			return;
		}
		// if mysql->options.use_ssl == 1 but matls == NULL it means that
		// ProxySQL tried to use SSL to connect to the backend but the backend
		// didn't support SSL: the socket carries clear text, fall through
	}

	int fd=mysql->net.fd;
#ifdef __APPLE__
	int arg_on=1;
	setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, (char *) &arg_on, sizeof(int));
	send(fd, buff, sizeof(buff), 0);
#else
	send(fd, buff, sizeof(buff), MSG_NOSIGNAL);
#endif
}

// close_mysql() is a replacement for mysql_close()
// if avoids that a QUIT command stops forever
void MySQL_Connection::close_mysql() {
	// note: in a 'fast_forward' session send_quit is set to false as soon as the
	// backend connection is established , see MySQL_Session.cpp . That matters
	// here because such a connection has its SSL object hijacked by the
	// MySQL_Data_Stream , that replaces its BIOs with memory BIOs : writing on
	// it would never reach the socket. The check on myds->encrypted is a
	// defensive double check for that same condition
	if (send_quit && ret_mysql && (myds == NULL || myds->encrypted == false)) {
		proxy_mysql_send_com_quit(mysql);
	}
//	int rc=0;
	mysql_close_no_command(mysql);
}


const char* mysql_simple_command_log_text(const char* stmt, bool redact_statement) {
	return redact_statement ? "<redacted>" : stmt;
}

int MySQL_Connection::async_query_buffered(short event, const std::string& stmt, MYSQL_RES*& result) {
	if (IsServerOffline()) return -1;
	if (buffered_query_stage == 0) {
		assert(async_state_machine == ASYNC_IDLE && mysql_result == nullptr && MyRS == nullptr);
		buffered_query_sql = stmt;
		buffered_query_stage = 1;
#if defined(PROXYSQL40) && defined(PROXYSQL_PIPELINE_BENCHMARK)
		if (ordinary.companion) {
			ordinary.start_companion();
			async_exit_status = mysql_read_query_result_start(&ret_bool, mysql);
			if (!async_exit_status) interr = ret_bool;
		} else
#endif
		async_exit_status = mysql_real_query_start(&interr, mysql, buffered_query_sql.data(), buffered_query_sql.size());
		__sync_fetch_and_add(&parent->queries_sent, 1);
		__sync_fetch_and_add(&parent->bytes_sent, buffered_query_sql.size());
		statuses.questions++;
		myds->sess->thread->status_variables.stvar[st_var_queries_backends_bytes_sent] += buffered_query_sql.size();
		myds->bytes_info.bytes_sent += buffered_query_sql.size();
		bytes_info.bytes_sent += buffered_query_sql.size();
	} else if (buffered_query_stage == 1) {
#if defined(PROXYSQL40) && defined(PROXYSQL_PIPELINE_BENCHMARK)
		if (ordinary.companion) {
			async_exit_status = mysql_read_query_result_cont(&ret_bool, mysql, mysql_status(event, true));
			if (!async_exit_status) interr = ret_bool;
		} else
#endif
		async_exit_status = mysql_real_query_cont(&interr, mysql, mysql_status(event, true));
	} else {
		async_exit_status = mysql_store_result_cont(&mysql_result, mysql, mysql_status(event, true));
	}
	if (async_exit_status) {
		next_event(buffered_query_stage == 1 ? ASYNC_QUERY_CONT : ASYNC_STORE_RESULT_CONT);
		return 1;
	}
#if defined(PROXYSQL40) && defined(PROXYSQL_PIPELINE_BENCHMARK)
	ordinary.companion = false;
#endif
	if (buffered_query_stage == 1 && !interr) {
		buffered_query_stage = 2;
		async_exit_status = mysql_store_result_start(&mysql_result, mysql);
		if (async_exit_status) {
			next_event(ASYNC_STORE_RESULT_CONT);
			return 1;
		}
	}
	const bool valid = !mysql_errno(mysql) && !interr && mysql_result;
	if (valid) result = mysql_result;
	else if (mysql_result) mysql_free_result(mysql_result);
	mysql_result = nullptr;
	buffered_query_stage = 0;
	buffered_query_sql.clear();
	async_state_machine = ASYNC_IDLE;
	compute_unknown_transaction_status();
	return valid ? 0 : -1;
}

int MySQL_Connection::async_query_scalar(short event, const std::string& stmt, std::string& value) {
	MYSQL_RES* result = nullptr;
	const int rc = async_query_buffered(event, stmt, result);
	if (rc != 0) return rc;
	bool valid = mysql_num_fields(result) == 1 && mysql_num_rows(result) == 1;
	if (valid) {
		MYSQL_ROW row = mysql_fetch_row(result);
		valid = row && row[0];
		if (valid) value.assign(row[0], mysql_fetch_lengths(result)[0]);
	}
	mysql_free_result(result);
	return valid ? 0 : -1;
}

#ifdef PROXYSQL40
void MySQL_Connection::account_captured_warnings(MYSQL_RES* result, MySQL_Session* sess, unsigned long long* stats) {
	uint64_t bytes = 0;
	while (auto row = mysql_fetch_row(result)) {
		const auto* lengths = mysql_fetch_lengths(result);
		bytes += 4;
		for (unsigned i = 0; i < 3; ++i) bytes += row[i] ? lengths[i] + mysql_encode_length(lengths[i], nullptr) : 1;
		if (sess && mysql_thread___log_mysql_warnings_enabled) log_warning(sess, row);
	}
	__sync_fetch_and_add(&parent->bytes_recv, bytes);
	bytes_info.bytes_recv += bytes;
	if (myds) myds->bytes_info.bytes_recv += bytes;
	stats[st_var_queries_backends_bytes_recv] += bytes;
}
#endif

// this function is identical to async_query() , with the only exception that MyRS should never be set
int MySQL_Connection::async_send_simple_command(
	short event, char *stmt, unsigned long length, bool redact_statement) {
	PROXY_TRACE();
	assert(mysql);
	assert(ret_mysql);
	server_status=parent->get_status(); // we copy it here to avoid race condition. The caller will see this
	bool server_shunned = (server_status == MYSQL_SERVER_STATUS_SHUNNED) || (server_status == MYSQL_SERVER_STATUS_SHUNNED_AWS_BGD);
	if (
		(healthy == false)
		||
		(server_status==MYSQL_SERVER_STATUS_OFFLINE_HARD) // the server is OFFLINE as specific by the user
		||
		(server_shunned && parent->shunned_automatic == true && parent->shunned_and_kill_all_connections==true) // the server is SHUNNED due to a serious issue
	) {
		return -1;
	}
	switch (async_state_machine) {
		case ASYNC_QUERY_END:
			processing_multi_statement=false;	// no matter if we are processing a multi statement or not, we reached the end
			//return 0; <= bug. Do not return here, because we need to reach the if (async_state_machine==ASYNC_QUERY_END) few lines below
			break;
		case ASYNC_IDLE:
			set_query(stmt,length);
			async_state_machine=ASYNC_QUERY_START;
		default:
			handler(event);
			break;
	}
	if (MyRS) {
		// this is a severe mistake, we shouldn't have reach here
		// for now we do not assert but report the error
		// PMC-10003: Retrieved a resultset while running a simple command using async_send_simple_command() .
		// async_send_simple_command() is used by ProxySQL to configure the connection, thus it
		// shouldn't retrieve any resultset.
		// A common issue for triggering this error is to have configure mysql-init_connect to
		// run a statement that returns a resultset.
		proxy_error2(
			10003,
			"PMC-10003: Retrieved a resultset while running a simple command. This is an error!! Simple command: %s\n",
			mysql_simple_command_log_text(stmt, redact_statement)
		);
		return -2;
	}
	if (async_state_machine==ASYNC_QUERY_END) {
		compute_unknown_transaction_status();
		if (mysql_errno(mysql)) {
			return -1;
		} else {
			async_state_machine=ASYNC_IDLE;
			return 0;
		}
	}
	if (async_state_machine==ASYNC_NEXT_RESULT_START) {
		// if we reached this point it measn we are processing a multi-statement
		// and we need to exit to give control to MySQL_Session
		processing_multi_statement=true;
		return 2;
	}
	if (processing_multi_statement==true) {
		// we are in the middle of processing a multi-statement
		return 3;
	}
	return 1;
}

void MySQL_Connection::reset() {
	bool old_no_multiplex_hg = get_status(STATUS_MYSQL_CONNECTION_NO_MULTIPLEX_HG);
	bool old_compress = get_status(STATUS_MYSQL_CONNECTION_COMPRESSION);
	status_flags=0;
	// reconfigure STATUS_MYSQL_CONNECTION_NO_MULTIPLEX_HG
	set_status(old_no_multiplex_hg,STATUS_MYSQL_CONNECTION_NO_MULTIPLEX_HG);
	// reconfigure STATUS_MYSQL_CONNECTION_COMPRESSION
	set_status(old_compress,STATUS_MYSQL_CONNECTION_COMPRESSION);
	reusable=true;
	options.last_set_autocommit=-1; // never sent
	warning_count=0;
	delete local_stmts;
	local_stmts=new MySQL_STMTs_local_v14(false);

	for (auto i = 0; i < SQL_NAME_LAST_HIGH_WM; i++) {
		var_hash[i] = 0;
		if (variables[i].value) {
			free(variables[i].value);
			variables[i].value = NULL;
			var_hash[i] = 0;
		}
	}
	dynamic_variables_idx.clear();
	user_variables.clear();
	user_variable_charset_schema = std::string{};
	user_variable_charset_database_charset = 0;
	user_variable_charset_schema_charset = 45;
	user_variable_database_charset_explicit = false;

	if (options.init_connect) {
		free(options.init_connect);
		options.init_connect = NULL;
		options.init_connect_sent = false;
	}
	auto_increment_delay_token = 0;
	if (options.ldap_user_variable) {
		if (options.ldap_user_variable_value) {
			free(options.ldap_user_variable_value);
			options.ldap_user_variable_value = NULL;
		}
		options.ldap_user_variable = NULL;
		options.ldap_user_variable_sent = false;
	}
	options.session_track_gtids_int = 0;
	if (options.session_track_gtids) {
		free (options.session_track_gtids);
		options.session_track_gtids = NULL;
	}
	options.session_track_gtids_sent = false;
	options.session_track_variables_sent = false;
	options.session_track_state_sent = false;
}

bool MySQL_Connection::is_expired(unsigned long long now) const {
	const unsigned long long max_age_ms = mysql_thread___connection_max_age_ms;
	if (max_age_ms == 0) {
		return false;
	}
	return now > creation_time + max_age_ms * 1000ULL;
}

bool MySQL_Connection::collect_gtid_to_buff(char *buff) {
	// gtid_uuid is a fixed-size member that is only ever filled by the bounded
	// select_* helpers, so the length is taken within the member's own bounds.
	const size_t length = strnlen(gtid_uuid, sizeof(gtid_uuid)) + 1;
	memcpy(buff, gtid_uuid, length);
	__sync_fetch_and_add(&myds->sess->thread->status_variables.stvar[st_var_gtid_session_collected], 1);
	return true;
}

// Finds the value of the tracked system variable 'last_gtid' in the OK packet
// (the last occurrence, as get_variables() would keep). The tracked variables
// come as alternating name/value entries. Scanning them in place avoids building
// a map of every tracked variable on each OK packet (issue #6337).
static bool find_tracked_last_gtid(MYSQL *mysql, const char **value, size_t *value_len) {
	static const char LAST_GTID[] = "last_gtid";
	const char *data = nullptr;
	size_t length = 0;
	bool found = false;
	if (mysql_session_track_get_first(mysql, SESSION_TRACK_SYSTEM_VARIABLES, &data, &length) != 0) {
		return false;
	}
	bool is_last_gtid = (length == sizeof(LAST_GTID) - 1 && memcmp(data, LAST_GTID, length) == 0);
	bool expect_value = true;
	while (mysql_session_track_get_next(mysql, SESSION_TRACK_SYSTEM_VARIABLES, &data, &length) == 0) {
		if (expect_value) {
			if (is_last_gtid) {
				*value = data;
				*value_len = length;
				found = true;
			}
		} else {
			is_last_gtid = (length == sizeof(LAST_GTID) - 1 && memcmp(data, LAST_GTID, length) == 0);
		}
		expect_value = !expect_value;
	}
	return found;
}

bool MySQL_Connection::get_gtid_from_session_tracking(char *buff) {
	const char *gtids = nullptr;
	size_t gtids_len = 0;
	if (mysql_session_track_get_first(mysql, SESSION_TRACK_GTIDS, &gtids, &gtids_len) != 0) {
		gtids = nullptr;
		gtids_len = 0;
	}
	const char *last_gtid = nullptr;
	size_t last_gtid_len = 0;
	// Only MariaDB reports its own GTID as 'last_gtid'; MySQL uses SESSION_TRACK_GTIDS.
	if (gtids_len == 0 && mysql->server_version != nullptr
			&& strstr(mysql->server_version, "MariaDB") != nullptr) {
		find_tracked_last_gtid(mysql, &last_gtid, &last_gtid_len);
	}
	if (!select_session_gtid(gtids, gtids_len, last_gtid, last_gtid_len, gtid_uuid, sizeof(gtid_uuid))) {
		return false;
	}
	if (strcmp(gtid_uuid, SESSION_GTID_UNTRACKABLE) == 0) {
		// The value did not fit and was not a reducible single-UUID set: the
		// previous GTID is dropped instead of kept (#6465). One CAS per 10 s
		// window so a burst of such OK packets logs once.
		static std::atomic<time_t> untrackable_warn_ts{0};
		const time_t now = time(nullptr);
		time_t prev = untrackable_warn_ts.load(std::memory_order_relaxed);
		if (now - prev >= 10 && untrackable_warn_ts.compare_exchange_strong(prev, now,
				std::memory_order_relaxed)) {
			proxy_warning(
				"GTID tracking: the session GTID reported by the backend (%zu bytes) does not fit the %zu-byte tracking buffer and is not a single-UUID GTID set; it is not tracked, and causal reads that depend on it are not served from replicas\n",
				gtids_len > 0 ? gtids_len : last_gtid_len, sizeof(gtid_uuid));
		}
	}
	return collect_gtid_to_buff(buff);
}

bool MySQL_Connection::get_gtid(char *buff, uint64_t *trx_id) {
	// note: current implementation for for OWN GTID only!
	if (buff == NULL || trx_id == NULL) {
		return false;
	}
	// Collection must not depend on mysql-update_gtid_from_ok or
	// mysql-client_session_track_gtid: those only control what is done with
	// the GTID afterwards. The collected value is also what query rules with
	// gtid_from_hostgroup read for causal routing (issue #6328). Collection is
	// passive: it only parses the session-tracking data of the OK packet.
	if (mysql == NULL || mysql->net.last_errno != 0) { // only if there is no error
		return false;
	}
	if ((mysql->server_status & SERVER_SESSION_STATE_CHANGED) == 0) { // only if status changed
		return false;
	}
	return get_gtid_from_session_tracking(buff);
}

bool MySQL_Connection::get_variables(std::unordered_map<string, string>& variables) {
	bool ret = false;

	if ((mysql != nullptr)
		&& (mysql->net.last_errno == 0)
		&& (mysql->server_status & SERVER_SESSION_STATE_CHANGED)) {
		// when there is no error and status changed
		const char *data;
		size_t length;

		if (mysql_session_track_get_first(mysql, SESSION_TRACK_SYSTEM_VARIABLES, &data, &length) == 0) {
			string var_name(data, length);
			string val;

			// get_first() returns a variable_name
			// get_next() will return the value
			bool expect_value = true;

			while (mysql_session_track_get_next(mysql, SESSION_TRACK_SYSTEM_VARIABLES, &data, &length) == 0) {
				if (expect_value) {
					val = string(data, length);
					variables[var_name] = val;
					// got a value in this iteration
					// in the next iteration, we have to expect a variable_name
					expect_value = false;
				} else {
					var_name = string(data, length);
					// got a variable_name in this iteration
					// in the next iteration, we have to expect the value of this variable
					expect_value = true;
				}
			}

			ret = true;
		}
	}

	return ret;
}

void MySQL_Connection::set_ssl_params(MYSQL *mysql, MySQLServers_SslParams *ssl_params) {
	if (ssl_params == NULL) {
		mysql_ssl_set(mysql,
				mysql_thread___ssl_p2s_key,
				mysql_thread___ssl_p2s_cert,
				mysql_thread___ssl_p2s_ca,
				mysql_thread___ssl_p2s_capath,
				mysql_thread___ssl_p2s_cipher);
		mysql_options(mysql, MYSQL_OPT_SSL_CRL, mysql_thread___ssl_p2s_crl);
		mysql_options(mysql, MYSQL_OPT_SSL_CRLPATH, mysql_thread___ssl_p2s_crlpath);
	} else {
		mysql_ssl_set(mysql,
				( ssl_params->ssl_key.length()    > 0 ? ssl_params->ssl_key.c_str()    : NULL ) ,
				( ssl_params->ssl_cert.length()   > 0 ? ssl_params->ssl_cert.c_str()   : NULL ) ,
				( ssl_params->ssl_ca.length()     > 0 ? ssl_params->ssl_ca.c_str()     : NULL ) ,
				( ssl_params->ssl_capath.length() > 0 ? ssl_params->ssl_capath.c_str() : NULL ) ,
				( ssl_params->ssl_cipher.length() > 0 ? ssl_params->ssl_cipher.c_str() : NULL )
		);
		mysql_options(mysql, MYSQL_OPT_SSL_CRL,
			( ssl_params->ssl_crl.length() > 0 ? ssl_params->ssl_crl.c_str() : NULL ) );
		mysql_options(mysql, MYSQL_OPT_SSL_CRLPATH,
			( ssl_params->ssl_crlpath.length() > 0 ? ssl_params->ssl_crlpath.c_str() : NULL ) );
	}
}

void MySQL_Connection::get_mysql_info_json(json& j) {
	char buff[32];
	snprintf(buff, sizeof(buff), "%p", static_cast<void*>(mysql));
	j["address"] = buff;
	j["host"] = ( mysql->host ? mysql->host : "" );
	j["host_info"] = ( mysql->host_info ? mysql->host_info : "" );
	j["port"] = mysql->port;
	j["server_version"] = ( mysql->server_version ? mysql->server_version : "" );
	j["user"] = ( mysql->user ? mysql->user : "" );
	j["unix_socket"] = (mysql->unix_socket ? mysql->unix_socket : "");
	j["db"] = (mysql->db ? mysql->db : "");
	j["affected_rows"] = mysql->affected_rows;
	j["insert_id"] = mysql->insert_id;
	j["thread_id"] = mysql->thread_id;
	j["server_status"] = mysql->server_status;
	j["charset"] = mysql->charset->nr;
	j["charset_name"] = mysql->charset->csname;
	j["options"]["charset_name"] = ( mysql->options.charset_name ? mysql->options.charset_name : "" );
	j["options"]["use_ssl"] = mysql->options.use_ssl;
	j["net"]["last_errno"] = mysql->net.last_errno;
	j["net"]["fd"] = mysql->net.fd;
	j["net"]["max_packet_size"] = mysql->net.max_packet_size;
	j["net"]["sqlstate"] = mysql->net.sqlstate;
}

void MySQL_Connection::get_backend_conn_info_json(json& j) {
	for (auto idx = 0; idx < SQL_NAME_LAST_LOW_WM; idx++) {
		variables[idx].fill_server_internal_session(j, idx);
	}
	for (std::vector<uint32_t>::const_iterator it_c = dynamic_variables_idx.begin(); it_c != dynamic_variables_idx.end(); it_c++) {
		variables[*it_c].fill_server_internal_session(j, *it_c);
	}
	char buff[32];
	snprintf(buff, sizeof(buff), "%p", static_cast<void*>(this));
	j["address"] = buff;
	j["auto_increment_delay_token"] = auto_increment_delay_token;
	j["bytes_recv"] = bytes_info.bytes_recv;
	j["bytes_sent"] = bytes_info.bytes_sent;
	j["questions"] = statuses.questions;
	j["myconnpoll_get"] = statuses.myconnpoll_get;
	j["myconnpoll_put"] = statuses.myconnpoll_put;
	j["session_track_gtids"] = ( options.session_track_gtids ? options.session_track_gtids : "") ;
	j["init_connect"] = ( options.init_connect ? options.init_connect : "");
	j["init_connect_sent"] = options.init_connect_sent;
	j["autocommit"] = ( options.autocommit ? "ON" : "OFF" );
	j["last_set_autocommit"] = options.last_set_autocommit;
	j["no_backslash_escapes"] = options.no_backslash_escapes;
	j["warning_count"] = warning_count;
	json& user_variables_json = j["user_variables"];
	user_variables_json["count"] = user_variables.size();
	user_variables_json["stored_bytes"] = user_variables.stored_bytes();
	const std::string user_variables_fingerprint = user_variables.diagnostic_fingerprint();
	if (!user_variables_fingerprint.empty()) {
		user_variables_json["fingerprint"] = user_variables_fingerprint;
	}
	json& js = j["status"];
	js["get_lock"] = get_status(STATUS_MYSQL_CONNECTION_GET_LOCK);
	js["lock_tables"] = get_status(STATUS_MYSQL_CONNECTION_LOCK_TABLES);
	js["has_savepoint"] = get_status(STATUS_MYSQL_CONNECTION_HAS_SAVEPOINT);
	js["temporary_table"] = get_status(STATUS_MYSQL_CONNECTION_TEMPORARY_TABLE);
	js["user_variable"] = get_status(STATUS_MYSQL_CONNECTION_USER_VARIABLE);
	js["found_rows"] = get_status(STATUS_MYSQL_CONNECTION_FOUND_ROWS);
	js["no_multiplex"] = get_status(STATUS_MYSQL_CONNECTION_NO_MULTIPLEX);
	js["no_multiplex_HG"] = get_status(STATUS_MYSQL_CONNECTION_NO_MULTIPLEX_HG);
	js["compression"] = get_status(STATUS_MYSQL_CONNECTION_COMPRESSION);
	js["prepared_statement"] = get_status(STATUS_MYSQL_CONNECTION_PREPARED_STATEMENT);
	js["has_warnings"] = get_status(STATUS_MYSQL_CONNECTION_HAS_WARNINGS);
	{
		// MultiplexDisabled : status returned by MySQL_Connection::MultiplexDisabled();
		// MultiplexDisabled_ext : status returned by MySQL_Connection::MultiplexDisabled() || MySQL_Connection::isActiveTransaction()
		bool multiplex_disabled = MultiplexDisabled();
		j["MultiplexDisabled"] = multiplex_disabled;
		if (multiplex_disabled == false) {
			if (IsActiveTransaction() == true) {
				multiplex_disabled = true;
			}
		}
		j["MultiplexDisabled_ext"] = multiplex_disabled;
	}
	j["ps"]["backend_stmt_to_global_ids"] = local_stmts->backend_stmt_to_global_ids;
	j["ps"]["global_stmt_to_backend_ids"] = local_stmts->global_stmt_to_backend_ids;
	j["client_flag"]["value"] = options.client_flag;
	j["client_flag"]["client_found_rows"] = (options.client_flag & CLIENT_FOUND_ROWS ? 1 : 0);
	j["client_flag"]["client_multi_statements"] = (options.client_flag & CLIENT_MULTI_STATEMENTS ? 1 : 0);
	j["client_flag"]["client_deprecate_eof"] = (options.client_flag & CLIENT_DEPRECATE_EOF ? 1 : 0);
#ifdef PROXYSQL31
	// What this backend connection negotiated, not what was requested (#6762).
	j["client_flag"]["client_query_attributes"] = (query_attributes_negotiated() ? 1 : 0);
#endif
	if (mysql && ret_mysql) {
		json& jcm = j["mysql"];
		get_mysql_info_json(jcm);
	}
}
