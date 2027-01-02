#ifndef PROXYSQL_MYSQL_PROTOCOL_H
#define PROXYSQL_MYSQL_PROTOCOL_H

#include "proxysql.h"
#include "cpp.h"
#include "MySQL_Variables.h"
#include "MySQL_Prepared_Stmt_info.h"

#include <vector>

#ifdef PROXYSQL31
#include <memory>

class MySQL_Caching_Sha2_RSA_Key_Snapshot;

/** @brief Frontend authentication failures that require a specific client-facing diagnostic. */
enum class MySQLFrontendAuthError : uint8_t {
	NONE = 0,
	CACHING_SHA2_RSA_UNAVAILABLE
};
#endif

#ifdef PROXYSQL31
// Result slabs. 32 KiB stays in the jemalloc tcache (lg_tcache_max=16).
// A slab larger than the output ring is sent in place, so this is not copied again.
#define RESULTSET_BUFLEN (32 * 1024)
#else
#define RESULTSET_BUFLEN 16300
#endif // PROXYSQL31

extern MySQL_Variables mysql_variables;

/** @brief Forward declaration. */
typedef struct _account_details_t account_details_t;

/* The default mariadb-connecter 3.1.4 does not yet implement CLIENT_DEPRECATE_EOF
 * flag.
 */
#ifndef CLIENT_DEPRECATE_EOF
#define CLIENT_DEPRECATE_EOF     (1UL << 24)
#endif


enum proxysql_auth_plugins {
	AUTH_UNKNOWN_PLUGIN = -1,
	AUTH_MYSQL_NATIVE_PASSWORD = 0,
	AUTH_MYSQL_CLEAR_PASSWORD,
	AUTH_MYSQL_CACHING_SHA2_PASSWORD,
#ifdef PROXYSQLED25519
	AUTH_MYSQL_ED25519, // MariaDB client_ed25519 (value 3)
#endif
};

class StmtLongDataHandler;

class MySQL_ResultSet {
	private:
	bool deprecate_eof_active;
	/**
	 * @brief The result set of a prepared CALL holds the values of its OUT and INOUT
	 *   parameters (the server flags it SERVER_PS_OUT_PARAMS, see init_with_stmt()).
	 */
	bool ps_out_params;
	/**
	 * @brief Location of the EOF that ends prepared statement column definitions.
	 *   An index equal to PSarrayOUT.len refers to the current accumulation buffer.
	 *   Once that buffer is queued the same index and offset identify its EOF.
	 */
	int stmt_metadata_eof_idx;
	unsigned int stmt_metadata_eof_offset;
	void set_stmt_metadata_eof_status(uint16_t status);
	public:
	bool transfer_started;
	bool resultset_completed;
	//bool reset_pid;
	uint8_t sid;
	MySQL_Data_Stream *myds;
	MySQL_Protocol *myprot;
	MYSQL *mysql;
	MYSQL_RES *result;
	MYSQL_STMT *stmt;
	unsigned int num_fields;
	unsigned long long num_rows;
	unsigned long long resultset_size;
	PtrSizeArray PSarrayOUT;
	//PtrSizeArray *PSarrayOUT;
	MySQL_ResultSet();
	void init(MySQL_Protocol *_myprot, MYSQL_RES *_res, MYSQL *_my, MYSQL_STMT *_stmt=NULL);
	void start_result(MySQL_Protocol*, MYSQL_RES*, MYSQL*, MYSQL_STMT*, unsigned int fields);
	void add_encoded_column(unsigned char* data, unsigned long length);
	void finish_metadata();
	void init_with_stmt(MySQL_Connection *myconn);
	/**
	 * @brief Simple initialization of resulset of 'MySQL_ResultSet' without a resulset.
	 * @details This initialization allows to reuse the logic from function 'generate_pkt_row3' for filling
	 *   the resulset for later extracting the generated 'PtrSizeArray' via 'buffer_to_PSarrayOut' and
	 *   'get_resultset'.
	 *
	 *   IMPORTANT-NOTE: Other member functions are not safe to be used after this initialization.
	 * @param myproto Used to initialize internal 'MySQL_Protocol' field.
	 */
	void buffer_init(MySQL_Protocol* myproto);
	~MySQL_ResultSet();
	unsigned int add_row(MYSQL_ROWS *rows);
	unsigned int add_row(MYSQL_ROW row);
	unsigned int add_row2(MYSQL_ROWS *row, unsigned char *offset);
	void add_eof(bool suppress_warning_count=false, bool metadata=false);
	void remove_last_eof();
	void add_err(MySQL_Data_Stream *_myds);
	void stream_resultset(PtrSizeArray *PSarrayFinal, const MySQL_STMT_Global_info *stmt_info);
	bool get_resultset(PtrSizeArray *PSarrayFinal);
	//bool generate_COM_FIELD_LIST_response(PtrSizeArray *PSarrayFinal);
	unsigned char *buffer;
	unsigned int buffer_used;
	void buffer_to_PSarrayOut(bool _last=false);
	unsigned long long current_size();
};


uint8_t mysql_decode_length(unsigned char *ptr, size_t avail, uint32_t *len);
uint8_t mysql_decode_length_ll(unsigned char *ptr, size_t avail, uint64_t *len);

/**
 * @brief ProxySQL replacement function for 'mysql_stmt_close'. Closes a
 *   MYSQL_STMT avoiding any blocking commands that are sent by default
 *   'mysql_stmt_close'.
 *
 *   NOTE: This function is not safe, caller must check that the supplied
 *   argument is not NULL.
 *
 * @param mysql_stmt An already initialized 'MYSQL_STMT'. Caller must ensure
 *   that the supplied argument is not NULL.
 *
 * @return The result of calling 'mysql_stmt_close' function over the internally
 *   modified 'MYSQL_STMT'.
 */
my_bool proxy_mysql_stmt_close(MYSQL_STMT* mysql_stmt);

class MyProt_tmp_auth_vars {
	public:
	unsigned char *user = NULL;
	char *db = NULL;
	char *db_tmp = NULL;
	unsigned char *pass = NULL;
	char* password { nullptr };
	PASSWORD_TYPE::E passtype = PASSWORD_TYPE::PRIMARY;
	unsigned char *auth_plugin = NULL;
	void *sha1_pass=NULL;
	unsigned char *_ptr = NULL;;
	unsigned int charset = 0;
	uint32_t  capabilities = 0;
	uint32_t  max_pkt;
	uint32_t  pass_len = 0;
	uint8_t zstd_compression_level = 0;
	bool use_ssl = false;
	bool use_zstd_compression = false;
#ifdef PROXYSQL31
	bool pass_is_sensitive = false;
#endif
	enum proxysql_session_type session_type;
};

class MyProt_tmp_auth_attrs {
	public:
	char *default_schema = NULL;
	char *attributes = NULL;
	int default_hostgroup=-1;
	int max_connections;
	bool schema_locked;
	bool transaction_persistent = true;
	bool fast_forward = false;
	bool _ret_use_ssl = false;
};

class MySQL_Protocol {
	private:
	MySQL_Connection_userinfo *userinfo;
	MySQL_Session *sess;
	public:
	MySQL_Data_Stream **myds;
#ifdef DEBUG
	bool dump_pkt;
#endif
	MySQL_Prepared_Stmt_info *current_PreStmt;
	enum proxysql_auth_plugins sent_auth_plugin_id;
	enum proxysql_auth_plugins auth_plugin_id;
	uint16_t prot_status;
	bool more_data_needed;
#ifdef PROXYSQL31
	std::shared_ptr<const MySQL_Caching_Sha2_RSA_Key_Snapshot> caching_sha2_rsa_snapshot_;
	MySQLFrontendAuthError frontend_auth_error_ { MySQLFrontendAuthError::NONE };
#endif
	MySQL_Data_Stream *get_myds() { return *myds; }
	MySQL_Protocol()
	  : userinfo(nullptr), sess(nullptr), myds(nullptr), current_PreStmt(nullptr)
	{
		sent_auth_plugin_id = AUTH_MYSQL_NATIVE_PASSWORD;
		auth_plugin_id = AUTH_UNKNOWN_PLUGIN;
		prot_status=0;
		more_data_needed = false;
	}
	void init(MySQL_Data_Stream **, MySQL_Connection_userinfo *, MySQL_Session *);

	// members get as arguments:
	// - a data stream (optionally NULL for some)
	// - a boolean variable to indicate whatever the packet needs to be sent directly in the data stream
	// - a pointer to void pointer, used to return the packet if not NULL
	// - a pointer to unsigned int, used to return the size of the packet if not NULL 
	// for now,  they all return true
	bool generate_pkt_OK(bool send, void **ptr, unsigned int *len, uint8_t sequence_id, unsigned int affected_rows, uint64_t last_insert_id, uint16_t status, uint16_t warnings, char *msg, bool eof_identifier=false);
	bool generate_pkt_OK64(bool send, void **ptr, unsigned int *len, uint8_t sequence_id, uint64_t affected_rows, uint64_t last_insert_id, uint16_t status, uint16_t warnings, char *msg, bool eof_identifier=false);
	bool generate_pkt_ERR(bool send, void **ptr, unsigned int *len, uint8_t sequence_id, uint16_t error_code, const char *sql_state, const char *sql_message, bool track=false);
	bool generate_pkt_EOF(bool send, void **ptr, unsigned int *len, uint8_t sequence_id, uint16_t warnings, uint16_t status, MySQL_ResultSet *myrs=NULL);
//	bool generate_COM_INIT_DB(bool send, void **ptr, unsigned int *len, char *schema);
	//bool generate_COM_PING(bool send, void **ptr, unsigned int *len);

	bool generate_pkt_auth_switch_request(bool send, void **ptr, unsigned int *len);
	bool process_pkt_auth_swich_response(unsigned char *pkt, unsigned int len);

//	bool generate_pkt_column_count(MySQL_Data_Stream *myds, bool send, void **ptr, unsigned int *len, uint8_t sequence_id, uint64_t count);
	bool generate_pkt_column_count(bool send, void **ptr, unsigned int *len, uint8_t sequence_id, uint64_t count, MySQL_ResultSet *myrs=NULL);
//	bool generate_pkt_field(MySQL_Data_Stream *myds, bool send, void **ptr, unsigned int *len, uint8_t sequence_id, char *schema, char *table, char *org_table, char *name, char *org_name, uint16_t charset, uint32_t column_length, uint8_t type, uint16_t flags, uint8_t decimals, bool field_list, uint64_t defvalue_length, char *defvalue);
	bool generate_pkt_field2(void **ptr, unsigned int *len, uint8_t sequence_id, MYSQL_FIELD *field, MySQL_ResultSet *myrs);
	bool generate_pkt_field(bool send, void **ptr, unsigned int *len, uint8_t sequence_id, char *schema, char *table, char *org_table, char *name, char *org_name, uint16_t charset, uint32_t column_length, uint8_t type, uint16_t flags, uint8_t decimals, bool field_list, uint64_t defvalue_length, char *defvalue, MySQL_ResultSet *myrs=NULL);
	bool generate_pkt_row(bool send, void **ptr, unsigned int *len, uint8_t sequence_id, int colnums, unsigned long *fieldslen, char **fieldstxt);
	uint8_t generate_pkt_row3(MySQL_ResultSet *myrs, unsigned int *len, uint8_t sequence_id, int colnums, unsigned long *fieldslen, char **fieldstxt, unsigned long rl);
	virtual bool generate_pkt_initial_handshake(bool send, void **ptr, unsigned int *len, uint32_t *thread_id, bool deprecate_eof_active);
//	bool generate_statistics_response(MySQL_Data_Stream *myds, bool send, void **ptr, unsigned int *len);
	bool generate_statistics_response(bool send, void **ptr, unsigned int *len);

	// process_* members get a arguments:
	// - a data stream (optionally NULL for some)
	// - pointer to the packet
	// - size of the packet 
	bool process_pkt_handshake_response(unsigned char *pkt, unsigned int len);

	// all the following functions were inline inside process_pkt_handshake_response() , but it was split for readibility
	int PPHR_1(unsigned char *pkt, unsigned int len, bool& ret, MyProt_tmp_auth_vars& vars1);
#ifdef PROXYSQL31
	void PPHR_keep_compression(MyProt_tmp_auth_vars& vars1);
#endif // PROXYSQL31
	bool PPHR_2(unsigned char *pkt, unsigned int len, bool& ret, MyProt_tmp_auth_vars& vars1);
	void PPHR_3(MyProt_tmp_auth_vars& vars1);
	bool PPHR_4auth0(unsigned char *pkt, unsigned int len, bool& ret, MyProt_tmp_auth_vars& vars1);
	bool PPHR_4auth1(unsigned char *pkt, unsigned int len, bool& ret, MyProt_tmp_auth_vars& vars1);
	void PPHR_5passwordTrue(bool& ret, MyProt_tmp_auth_vars& vars1, char * reply, account_details_t& attr1);
	void PPHR_5passwordFalse_0(bool& ret, MyProt_tmp_auth_vars& vars1, char * reply, account_details_t& attr1);
	void PPHR_5passwordFalse_auth2(bool& ret, MyProt_tmp_auth_vars& vars1, char * reply, account_details_t& attr1);
	void PPHR_6auth2(bool& ret, MyProt_tmp_auth_vars& vars1);
	bool PPHR_verify_sha2(MyProt_tmp_auth_vars& vars1, enum proxysql_auth_plugins passformat, PASSWORD_TYPE::E passtype);
	void PPHR_sha2full(bool& ret, MyProt_tmp_auth_vars& vars1, enum proxysql_auth_plugins passformat, PASSWORD_TYPE::E passtype);
#ifdef PROXYSQLED25519
	void PPHR_ed25519_switch(bool& ret, MyProt_tmp_auth_vars& vars1);
	void PPHR_ed25519_verify(bool& ret, MyProt_tmp_auth_vars& vars1);
#endif
	/**
	 * @brief Drive caching_sha2_password full authentication for pass-through users.
	 * @details At stage 0 this sends AuthMoreData{0x04}; at stage 5 it transfers the
	 * cleartext to the data stream and schedules the backend credential probe.
	 * @return False when the request packet could not be allocated; no auth state is advanced.
	 */
	bool PPHR_passthrough_init(MyProt_tmp_auth_vars& vars1);
	void PPHR_7auth1(bool& ret, MyProt_tmp_auth_vars& vars1, char * reply, account_details_t& attr1);
	void PPHR_7auth2(bool& ret, MyProt_tmp_auth_vars& vars1, char * reply, account_details_t& attr1);
	void PPHR_next_auth_stage(MyProt_tmp_auth_vars& vars1, PASSWORD_TYPE::E passtype);
	void PPHR_SetConnAttrs(MyProt_tmp_auth_vars& vars1, account_details_t& attr1);
	bool PPHR_verify_password(MyProt_tmp_auth_vars& vars1, account_details_t& account_details);
	bool PPHR_verify_password_2(MyProt_tmp_auth_vars& vars1, account_details_t& account_details);

#ifdef PROXYSQL31
	private:
	/** @brief Retain the active RSA key pair for the caching SHA-2 full-auth challenge. */
	void capture_caching_sha2_rsa_snapshot();
	/** @brief Decrypt an RSA full-auth response using the retained challenge key pair. */
	int PPHR_decrypt_caching_sha2_rsa_response(
		unsigned char *pkt, unsigned int len, bool& ret, MyProt_tmp_auth_vars& vars1
	);
	public:
#endif

	/** @brief Queue a one-byte auth packet, leaving the queue and sequence unchanged on failure. */
	bool generate_one_byte_pkt(unsigned char b);
#ifdef PROXYSQL31
	/** @brief Queue AuthMoreData atomically; false means no packet or sequence update occurred. */
	bool generate_auth_more_data(const unsigned char *data, size_t data_len);
	/** @brief Return and clear the pending frontend authentication diagnostic. */
	MySQLFrontendAuthError consume_frontend_auth_error();
#endif

	bool process_pkt_COM_CHANGE_USER(unsigned char *pkt, unsigned int len);
	void * Query_String_to_packet(uint8_t sid, std::string *s, unsigned int *l);
	/**
	 * @brief Verifies the supplied 'user' and 'password' in order to authenticate an user. For
	 *  doing so, it takes into account:
	 *     * Current session type.
	 *     * Current 'sha1' password for the user, reported by 'GloMyAuth' or 'GloClickHouseAuth'.
	 *     * Current 'auth_plugin' being used for the session.
	 *     * Username received sent by the client.
	 *     * Password received sent by the client.
	 *
	 * @param session_type The session type inn which the authentication is taking place.
	 * @param password Pointer to the stored password for the supplied user.
	 * @param user Pointer to the user supplied by the client.
	 * @param pass Pointer to the password supplied by the client.
	 * @param pass_len Length of the supplied password received from the client.
	 * @param sha1_pass Pointer to sha1_pass returned by auth cache.
	 * @param auth_plugin Auth plugin supplied by client in the COM_CHANGE_USER packet. If
	 *   the packet doesn't hold any, 'mysql_native_password' should be supplied
	 *   as default.
	 *
	 * @details TODO: This function holds the same authentication block that can be seen in
	 *   "MySQL_Protocol::process_pkt_handshake_response". That portion of the function should be
	 *   refactored into using this very same function.
	 * @return Returns 'true' if the user password was correctly verified, 'false' otherwise.
	 */
	bool verify_user_pass(enum proxysql_session_type session_type, const char* password, const char* user, const char* pass, int pass_len, const char* sha1_pass, const char* auth_plugin);

	// prepared statements
	bool generate_STMT_PREPARE_RESPONSE(uint8_t sequence_id, MySQL_STMT_Global_info *stmt_info, uint32_t _stmt_id=0);
	// Fields and their NUL-terminated db, table, org_table, name and org_name
	// strings remain caller-owned and valid for this synchronous call.
	bool generate_STMT_PREPARE_RESPONSE(uint8_t sequence_id, uint32_t stmt_id,
		uint16_t num_params, uint16_t num_columns, MYSQL_FIELD *const *fields,
		uint16_t warnings, uint16_t server_status);
	void generate_STMT_PREPARE_RESPONSE_OK(uint8_t sequence_id, uint32_t stmt_id);

	// On success the returned metadata owns pkt.ptr; binds can borrow its bytes
	// or long_data buffers. On failure the caller retains the packet and any
	// cached metadata. Release old packet/temporal buffers before reuse.
	// effective_types, when supplied, must have 2 * num_params bytes.
	// A cached metadata object must have the same parameter count. A fresh
	// execution must supply packet types or effective_types when parameters exist.
	// long_data may be null; the cache pointer itself must not be null.
	static stmt_execute_metadata_t *decode_stmt_execute(
		PtrSize_t& pkt, uint16_t num_params, StmtLongDataHandler *long_data,
		stmt_execute_metadata_t **stmt_meta, const unsigned char *effective_types = nullptr,
		const char *query = "", const char *username = "", const char *schemaname = ""
	);

	stmt_execute_metadata_t * get_binds_from_pkt(
		PtrSize_t& pkt, MySQL_STMT_Global_info *stmt_info, stmt_execute_metadata_t **stmt_meta,
		const unsigned char *effective_types = nullptr
	);

	/**
	 * @brief Parameter types for a COM_STMT_EXECUTE that sends none and whose parameters are all NULL.
	 * @details A client may send a statement's first execution with new_params_bound_flag=0, and so
	 *   without parameter types. When the NULL bitmap marks every parameter NULL there is no value
	 *   to decode, and MySQL (5.7, 8.4) executes it. MySQL Connector/J sends this after setNull() on
	 *   every parameter (#6779).
	 * @param pkt The whole COM_STMT_EXECUTE packet, header included.
	 * @param size Its size in bytes.
	 * @param num_params The statement's parameter count.
	 * @param types Set to MYSQL_TYPE_VAR_STRING for each parameter (2 bytes each) when true is
	 *   returned: the type MySQL 5.7 assumes for a parameter sent without one.
	 * @return True when every parameter is NULL; false otherwise, or when the bitmap is truncated.
	 */
	static bool stmt_execute_all_null_types(const unsigned char *pkt, size_t size, uint16_t num_params,
		std::vector<unsigned char>& types);

	bool generate_COM_QUERY_from_COM_FIELD_LIST(PtrSize_t *pkt);

	bool verify_user_attributes(int calling_line, const char *calling_func, const unsigned char *user);
#ifndef PROXYSQL31
	bool user_attributes_has_spiffe(int calling_line, const char *calling_func, const unsigned char *user);
#endif
};
#endif /* PROXYSQL_MYSQL_PROTOCOL_H */
