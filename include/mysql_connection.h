#ifndef PROXYSQL_MYSQL_CONNECTION_H
#define PROXYSQL_MYSQL_CONNECTION_H

#include "proxysql.h"
#include "cpp.h"
#include "MySQL_User_Variables.h"

//#include "../deps/json/json.hpp"
//using json = nlohmann::json;

#ifndef PROXYJSON
#define PROXYJSON
#include "../deps/json/json_fwd.hpp"
#endif // PROXYJSON

//#define STATUS_MYSQL_CONNECTION_TRANSACTION          0x00000001 // DEPRECATED
#define STATUS_MYSQL_CONNECTION_COMPRESSION          0x00000002
#define STATUS_MYSQL_CONNECTION_USER_VARIABLE        0x00000004
#define STATUS_MYSQL_CONNECTION_PREPARED_STATEMENT   0x00000008
#define STATUS_MYSQL_CONNECTION_LOCK_TABLES          0x00000010
#define STATUS_MYSQL_CONNECTION_TEMPORARY_TABLE      0x00000020
#define STATUS_MYSQL_CONNECTION_GET_LOCK             0x00000040
#define STATUS_MYSQL_CONNECTION_NO_MULTIPLEX         0x00000080
#define STATUS_MYSQL_CONNECTION_SQL_LOG_BIN0         0x00000100
#define STATUS_MYSQL_CONNECTION_FOUND_ROWS           0x00000200
#define STATUS_MYSQL_CONNECTION_NO_MULTIPLEX_HG      0x00000400
#define STATUS_MYSQL_CONNECTION_HAS_SAVEPOINT        0x00000800
#define STATUS_MYSQL_CONNECTION_HAS_WARNINGS         0x00001000

#include "Servers_SslParams.h"
#include "Aws_Iam_Provider.h"
#include "MySQL_Backend_Auth.h"

#ifdef PROXYSQLED25519
#include "MySQL_Ed25519.h"
#endif

// Sends a COM_QUIT packet on a backend connection without using the blocking
// mysql_close() . Supports both clear text and TLS connections.
// See the implementation in mysql_connection.cpp for the details.
void proxy_mysql_send_com_quit(MYSQL *mysql);

class Variable {
public:
	char *value = (char*)"";
	void fill_server_internal_session(nlohmann::json &j, int idx);
	void fill_client_internal_session(nlohmann::json &j, int idx);
};

#ifdef PROXYSQL40
struct MySQLAwsIamIdentity {
	AwsIamTokenKey key;
	uint64_t token_generation{0};
	uint8_t fresh_token_retries{0};
	SecureString handshake_token;
};
#endif // PROXYSQL40

enum charset_action {
	UNKNOWN,
	NAMES,
	CHARSET,
	CONNECT_START
};

class MySQL_Connection_userinfo {
	private:
	uint64_t compute_hash();
  public:
	uint64_t hash;
	char *username;
	char *password;
	PASSWORD_TYPE::E passtype;
	char *schemaname;
	uint32_t schemaname_charset {45};
	char *sha1_pass;
	char *fe_username;
	MySQL_Connection_userinfo();
	~MySQL_Connection_userinfo();
	/** @brief Cleanse and release the owned cleartext password, if present. */
	void clear_password();
	void set(char *, char *, char *, char *);
	void set(MySQL_Connection_userinfo *);
	bool set_schemaname(char *, int, uint32_t charset = 45);
};

const char* mysql_simple_command_log_text(const char* stmt, bool redact_statement);
bool mysql_user_variable_tracking_can_stage(
	int mode, int set_parser_algorithm, int query_processor_parser,
	bool plain_text_com_query, bool connection_bound_fallback);
bool mysql_user_variable_set_uses_qpo_epilogue(
	UserVariableSetStatus analysis_status,
	MySQL_User_Variable_Apply_Result preflight_result);
#ifndef PROXYSQL31
bool mysql_user_variable_commit_post_ok(
	MySQL_User_Variable_State& frontend,
	MySQL_User_Variable_State& backend,
	const std::vector<UserVariableAssignment>& assignments);
#endif
unsigned int mysql_user_variable_replay_error_code(unsigned int backend_error_code);

#include "MySQL_Connection_Registers.h"

class MySQL_Connection {
	private:
#ifdef PROXYSQL40
	MySQLBackendAuthType backend_auth_type_{MySQLBackendAuthType::PASSWORD};
	std::unique_ptr<MySQLAwsIamIdentity> aws_iam_identity_;
	bool aws_iam_connector_secret_active_{false};
	bool aws_iam_async_connect_pending_{false};
#endif // PROXYSQL40
	void update_warning_count_from_connection();
	void update_warning_count_from_statement();
	unsigned long long inserted_into_pool;
	void connect_start_SetAttributes();
	void connect_start_SetCharset();
	void connect_start_SetClientFlag(unsigned long&);
	char * connect_start_DNS_lookup();
	void connect_start_SetSslSettings();
	void ProcessQueryAndSetStatusFlags_Warnings(char *);
	void ProcessQueryAndSetStatusFlags_UserVariables(char *, int);
	void ProcessQueryAndSetStatusFlags_Savepoint(char *);
	void ProcessQueryAndSetStatusFlags_SetBackslashEscapes();
	uint8_t scalar_query_stage { 0 };
	std::string scalar_query_sql;
	// GTID collection steps, split out of get_gtid() to keep each one within the
	// nesting and complexity budgets. They all assume get_gtid()'s preconditions
	// (a live connection with no error and a changed session state) hold.
	bool collect_gtid_to_buff(char *buff);
	bool get_gtid_from_session_tracking(char *buff);
	public:
	struct {
		char *server_version;
		uint32_t session_track_gtids_int;
		uint32_t max_allowed_pkt;
		uint32_t server_capabilities;
		uint32_t client_flag;
		unsigned int compression_min_length;
		uint8_t zstd_compression_level;
		char *init_connect;
		bool init_connect_sent;
		char * session_track_gtids;
		char *ldap_user_variable;
		char *ldap_user_variable_value;
		bool session_track_gtids_sent;		///< Flag indicating if GTID session tracking has been configured on this connection
		bool session_track_variables_sent;	///< Flag indicating if session_track_system_variables has been configured on this connection
		bool session_track_state_sent;		///< Flag indicating if session_track_state_change has been configured on this connection
		bool ldap_user_variable_sent;
		uint8_t protocol_version;
		int8_t last_set_autocommit;
		bool autocommit;
		bool compression_zstd;
		bool no_backslash_escapes;
	} options;

	Variable variables[SQL_NAME_LAST_HIGH_WM];
	// SET CHARACTER SET derives connection collation from the database selected
	// at that moment, even if USE changes the current database afterwards.
	std::optional<std::string> user_variable_charset_schema {std::string{}};
	uint32_t user_variable_charset_database_charset {0};
	uint32_t user_variable_charset_schema_charset {45};
	bool user_variable_database_charset_explicit {false};
	uint32_t var_hash[SQL_NAME_LAST_HIGH_WM];
	MySQL_User_Variable_State user_variables;
	// for now we store possibly missing variables in the lower range
	// we may need to fix that, but this will cost performance
	bool var_absent[SQL_NAME_LAST_HIGH_WM] = {false};

	std::vector<uint32_t> dynamic_variables_idx;
	unsigned int reorder_dynamic_variables_idx();

	struct {
		unsigned long length;
		char *ptr;
		MYSQL_STMT *stmt;
		MYSQL_RES *stmt_result;
		stmt_execute_metadata_t *stmt_meta;
	} query;
	char scramble_buff[40];
#ifdef PROXYSQLED25519
	// Challenge for the client_ed25519 Auth Switch. Kept separate from
	// scramble_buff: the native scramble lives for the whole client
	// connection and is consumed by later COM_CHANGE_USER / caching_sha2
	// verifications, so the 32-byte binary nonce must not overwrite it.
	unsigned char ed25519_nonce[ED25519_NONCE_LEN];
#endif
	unsigned long long creation_time;
	unsigned long long last_time_used;
	unsigned long long timeout;
	int auto_increment_delay_token;
	/**
	 * @brief The client sessions (MySQL_Session::register_owner_id) whose statements set the values that the
	 *   server keeps on this connection: LAST_INSERT_ID(), FOUND_ROWS() and ROW_COUNT() (#6807).
	 * @details 0 if no client statement set the value since the connection was created or
	 *   reset; MYSQL_REGISTER_OWNER_UNKNOWN if a statement may have set it, and the value
	 *   may belong to another session. Updated by update_register_owners().
	 */
	uint64_t last_insert_id_owner;
	uint64_t found_rows_owner;
	uint64_t row_count_owner;
	int fd;
	MySQL_STMTs_local_v14 *local_stmts;	// local view of prepared statements
	MYSQL *mysql;
	MYSQL *ret_mysql;
	MYSQL_RES *mysql_result;
	MYSQL_ROW mysql_row;
	MySQL_ResultSet *MyRS;
	MySQL_ResultSet *MyRS_reuse;
	MySrvC *parent;
	MySQL_Connection_userinfo *userinfo;
	MySQL_Data_Stream *myds;

	struct {
		char* hostname;
		char* ip;
	} connected_host_details;
	/**
	 * @brief Keeps tracks of the 'server_status'. Do not confuse with the 'server_status' from the
	 *  'MYSQL' connection itself. This flag keeps track of the configured server status from the
	 *  parent 'MySrvC'.
	 */
	enum MySerStatus server_status; // this to solve a side effect of #774

	bytes_stats_t bytes_info; // bytes statistics
	struct {
		unsigned long long questions;
		unsigned long long myconnpoll_get;
		unsigned long long myconnpoll_put;
	} statuses;

	unsigned long largest_query_length;
	unsigned int warning_count;
	/**
	 * @brief This represents the internal knowledge of ProxySQL about the connection. It keeps track of those
	 *  states which *are not reflected* into 'server_status', but are relevant for connection handling.
	 */
	uint32_t status_flags;
	int async_exit_status; // exit status of MariaDB Client Library Non blocking API
	int interr;	// integer return
	MDB_ASYNC_ST async_state_machine;	// Async state machine
	short wait_events;
	uint8_t compression_pkt_id;
	my_bool ret_bool;
	bool async_fetch_row_start;
	bool send_quit;
	bool healthy;
	bool reusable;
	bool processing_multi_statement;
	bool multiplex_delayed;
	bool unknown_transaction_status;
	void compute_unknown_transaction_status();
	char gtid_uuid[128];

	MySQLServers_SslParams * ssl_params = NULL;

	MySQL_Connection();
	~MySQL_Connection();
#ifdef PROXYSQL40
	void set_backend_auth_type(MySQLBackendAuthType);
	MySQLBackendAuthType backend_auth_type() const;
	/** Check whether the current resolved policy permits password reset/reuse. */
	bool can_reset_for_backend_auth_policy(const MySQLBackendAuthPolicy&) const;
	void attach_aws_iam_token(const AwsIamTokenKey&, AwsIamTokenResult&&);
	void clear_aws_iam_handshake_secret();
	bool has_aws_iam_handshake_secret() const;
	/** @brief Region of the IAM token this connection authenticated with, '' if none. */
	std::string aws_iam_region() const {
		return aws_iam_identity_ ? aws_iam_identity_->key.region : std::string();
	}
#else
	// AWS IAM backend authentication is a v4.0 feature: on v3.0/v3.1 every
	// backend connection authenticates with a password, and checks of the
	// connection's auth type fold away at compile time.
	MySQLBackendAuthType backend_auth_type() const { return MySQLBackendAuthType::PASSWORD; }
#endif // PROXYSQL40
	bool set_autocommit(bool);
	bool set_no_backslash_escapes(bool);
	unsigned int set_charset(unsigned int, enum charset_action);

	void set_status(bool set, uint32_t status_flag);
	void set_status_sql_log_bin0(bool);
	bool get_status(uint32_t status_flag);
	bool get_status_sql_log_bin0();
	void connect_start();
	void connect_cont(short event);
	void change_user_start();
	void change_user_cont(short event);
	void ping_start();
	void ping_cont(short event);
	void set_autocommit_start();
	void set_autocommit_cont(short event);
	void set_names_start();
	void set_names_cont(short event);
	void apply_local_infile_policy();
	void real_query_start();
	void real_query_cont(short event);
#ifndef PROXYSQL_USE_RESULT
	void store_result_start();
	void store_result_cont(short event);
#endif // PROXYSQL_USE_RESULT
	void initdb_start();
	void initdb_cont(short event);
	void set_option_start();
	void set_option_cont(short event);
	void set_query(char *stmt, unsigned long length);
	MDB_ASYNC_ST handler(short event);
	void next_event(MDB_ASYNC_ST new_st);

	int async_connect(short event);
	int async_change_user(short event);
	int async_select_db(short event);
	int async_set_autocommit(short event, bool);
	int async_set_names(short event, unsigned int nr);
	int async_send_simple_command(short event, char *stmt, unsigned long length, bool redact_statement=false); // no result set expected
	/** @brief Fetch one internal scalar without generating client result packets. */
	int async_query_scalar(short event, const std::string& query, std::string& value);
	int async_query(short event, char *stmt, unsigned long length, MYSQL_STMT **_stmt=NULL, stmt_execute_metadata_t *_stmt_meta=NULL);
	int async_ping(short event);
	int async_set_option(short event, bool mask);

	void stmt_prepare_start();
	void stmt_prepare_cont(short event);
	void stmt_execute_start();
	void stmt_execute_cont(short event);
	void stmt_execute_store_result_start();
	void stmt_execute_store_result_cont(short event);

	/**
	 * @brief Process the rows returned by 'async_stmt_execute_store_result'. Extracts all the received
	 *   rows from 'query.stmt->result.data' but the last one, adds them to 'MyRS', frees the buffer
	 *   used by 'query.stmt' and allocates a new one with the last row, leaving it ready for being filled
	 *   with the new rows to be received.
	 * @param processed_bytes Reference to the already processed bytes to be updated with the rows
	 *   that are being read and added to 'MyRS'.
	 */
	void process_rows_in_ASYNC_STMT_EXECUTE_STORE_RESULT_CONT(unsigned long long& processed_bytes);

	void async_free_result();
	/**
	 * @brief Returns if the connection is **for sure**, known to be in an active transaction.
	 * @details The function considers two things:
	 *   1. If 'server_status' is flagged with 'SERVER_STATUS_IN_TRANS'.
	 *   2. If the connection has 'autcommit=0' and 'autocommit_false_is_transaction' is set.
	 * @return True if the connection is known to be in a transaction, or equivalent state.
	 */
	bool IsKnownActiveTransaction();
	/**
	 * @brief Returns if the connection is in a **potential transaction**.
	 * @details This function is a more strict version of 'IsKnownActiveTransaction', which also considers
	 *  connections which holds 'unknown_transaction_status' as potentially active transactions.
	 * @return True if the connection is in potentially in an active transaction.
	 */
	bool IsActiveTransaction();
	bool IsServerOffline();
	bool IsAutoCommit();
	bool AutocommitFalse_AndSavepoint();
	bool MultiplexDisabled(bool check_delay_token = true);
	bool IsKeepMultiplexEnabledVariables(char *query_digest_text);
	void ProcessQueryAndSetStatusFlags(char *query_digest_text, bool user_variable_usage_is_safe);
	/**
	 * @brief Records which client session set the per-connection values (LAST_INSERT_ID(),
	 *   FOUND_ROWS(), ROW_COUNT()) after one of its statements completed here (#6807).
	 * @param statement The statement, as mysql_digest_registers() classified it.
	 * @param owner_id The MySQL_Session::register_owner_id of the session that ran it.
	 * @param failed Whether the statement returned an error: it then may not have set the
	 *   values a successful one sets.
	 */
	void update_register_owners(const mysql_statement_registers& statement, uint64_t owner_id, bool failed);
	/**
	 * @brief Checks if this connection holds a value of @p registers that another client
	 *   session set, or may have set (#6807).
	 * @param registers A bitmask of mysql_connection_register values.
	 * @param owner_id The MySQL_Session::register_owner_id of the session that wants to read them.
	 */
	bool has_foreign_registers(int registers, uint64_t owner_id) const;
	/**
	 * @brief Whether the session @p owner_id set all three per-connection values: then no
	 *   statement of that session changes the ownership (#6807).
	 */
	bool owns_all_registers(uint64_t owner_id) const {
		return last_insert_id_owner == owner_id && found_rows_owner == owner_id && row_count_owner == owner_id;
	}
	void optimize();
	void close_mysql();

	void set_is_client(); // used for local_stmts

	void reset();
	bool is_expired(unsigned long long now) const;

	bool get_gtid(char *buff, uint64_t *trx_id);
	/**
	 * @brief Extract session variable changes from MySQL's session tracking system.
	 *
	 * === PR 5166: Backend Variable Extraction ===
	 *
	 * This method is the interface to MySQL's native session tracking protocol and
	 * extracts system variable changes that occurred during the last query execution.
	 *
	 * TECHNICAL DETAILS:
	 * - Uses mysql_session_track_get_first/next() to iterate through SESSION_TRACK_SYSTEM_VARIABLES
	 * - Only processes when SERVER_SESSION_STATE_CHANGED flag is set and no errors occurred
	 * - Handles the variable/value pairing protocol where variables and values are returned alternately
	 * - Populates a map with variable names as keys and their new values as values
	 *
	 * PROTOCOL FLOW:
	 * 1. Check if session state changed and no errors occurred
	 * 2. Get first tracked system variable (name)
	 * 3. Iterate to get corresponding value, next variable name, etc.
	 * 4. Build variable_name → value mappings in the provided map
	 *
	 * INTEGRATION POINT:
	 * This is called by handler_rc0_Process_Variables() which then processes the
	 * extracted changes to update ProxySQL's internal state. The separation allows
	 * for testing and potential future extensions of the tracking protocol.
	 *
	 * @param variables Reference to unordered_map that will be populated with
	 *                 variable names as keys and their new values as values
	 * @return true if session variable changes were found and extracted, false otherwise
	 */
	bool get_variables(std::unordered_map<std::string, std::string>&);
	void reduce_auto_increment_delay_token() { if (auto_increment_delay_token) auto_increment_delay_token--; };

	bool match_ff_req_options(const MySQL_Connection *c);
#ifdef PROXYSQL31
	/**
	 * @brief Whether this backend connection negotiated CLIENT_QUERY_ATTRIBUTES (#6762).
	 * @details True only if ProxySQL requested the capability when connecting and the server
	 *   advertised it. It is a property of the connection, not of the server version, and it
	 *   does not change for the life of the connection: pooled connections keep what they
	 *   negotiated when they were created.
	 */
	bool query_attributes_negotiated() const;
#endif
	bool match_tracked_options(const MySQL_Connection *c);
#ifdef PROXYSQL40
	bool backend_auth_compatible(
		const char *requested_username,
		MySQLBackendAuthType requested_type) const;
#endif // PROXYSQL40
	bool requires_CHANGE_USER(
		const MySQL_Connection *client_conn,
		MySQLBackendAuthType requested_type = MySQLBackendAuthType::PASSWORD) const;
	unsigned int number_of_matching_session_variables(const MySQL_Connection *client_conn, unsigned int& not_matching);
	unsigned long get_mysql_thread_id() { return mysql ? mysql->thread_id : 0; }
	static void set_ssl_params(MYSQL *mysql, MySQLServers_SslParams *ssl_params);

	void get_mysql_info_json(nlohmann::json&);
	void get_backend_conn_info_json(nlohmann::json&);
};
#endif /* PROXYSQL_MYSQL_CONNECTION_H */
