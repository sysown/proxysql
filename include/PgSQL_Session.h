#ifdef CLASS_BASE_SESSION_H

#ifndef PROXYSQL_PGSQL_SESSION_H
#define PROXYSQL_PGSQL_SESSION_H

#include <functional>
#include <vector>
#include <variant>
#include <deque>
#include <map>
#include <memory>
#include <string>
#include "proxysql.h"
#include "Base_Session.h"
#include "cpp.h"
#include "PgSQL_Error_Helper.h"
#include "PgSQL_Variables.h"
#include "PgSQL_Variables_Validator.h"
#include "PgSQL_Extq_Batch.h"
#include "PgSQL_Scheduler.h"
#include "Hostgroup_Strings.h"
#ifdef PROXYSQL31
#include "PgSQL_Relay.h"
#include "PgSQL_Waiter_List.h"
#endif // PROXYSQL31

class PgSQL_Query_Result;
class PgSQL_ExplicitTxnStateMgr;
class PgSQL_Parse_Message;
class PgSQL_Describe_Message;
class PgSQL_Close_Message;
class PgSQL_Bind_Message;
class PgSQL_Execute_Message;
struct PgSQL_Param_Value;

#ifndef PROXYJSON
#define PROXYJSON
#include "../deps/json/json_fwd.hpp"
#endif // PROXYJSON

extern class PgSQL_Variables pgsql_variables;

enum PgSQL_Extended_Query_Type : uint8_t {
	PGSQL_EXTENDED_QUERY_TYPE_NOT_SET			 = 0x00,
	PGSQL_EXTENDED_QUERY_TYPE_PARSE				 = 0x01,
	PGSQL_EXTENDED_QUERY_TYPE_DESCRIBE			 = 0x02,
	PGSQL_EXTENDED_QUERY_TYPE_EXECUTE			 = 0x04,
	PGSQL_EXTENDED_QUERY_TYPE_BIND				 = 0x08,
	PGSQL_EXTENDED_QUERY_TYPE_CLOSE				 = 0x10,
	PGSQL_EXTENDED_QUERY_TYPE_BATCH				 = 0x20,
};

/* Enumerated types for output format and date order */
typedef enum {
	DATESTYLE_FORMAT_NONE = 0,
	DATESTYLE_FORMAT_ISO,
	DATESTYLE_FORMAT_SQL,
	DATESTYLE_FORMAT_POSTGRES,
	DATESTYLE_FORMAT_GERMAN
} PgSQL_DateStyleFormat_t;

typedef enum {
	DATESTYLE_ORDER_NONE = 0,
	DATESTYLE_ORDER_MDY,
	DATESTYLE_ORDER_DMY,
	DATESTYLE_ORDER_YMD
} PgSQL_DateStyleOrder_t;

/* Structure to hold the parsed DateStyle */
typedef struct {
	PgSQL_DateStyleFormat_t format;
	PgSQL_DateStyleOrder_t order;
} PgSQL_DateStyle_t;

// Utility class for handling PostgreSQL DateStyle
class PgSQL_DateStyle_Util {
private:
	/**
	  * @brief Splits DateStyle string into tokens
	  *
	  * This function takes a DateStyle string as input and splits it into tokens.
	  * It trims leading and trailing whitespace from each token and returns a vector containing the tokens.
	  * If the input string contains more than one comma, an error is logged, and an empty vector is returned.
	  *
	  * @param input A string_view representing the DateStyle input to be split.
	  * @return A vector of strings containing the split tokens. If the input is invalid, an empty vector is returned.
	  *
	  */
	static std::vector<std::string> split_datestyle(std::string_view input);

public:
	/**
	  * @brief Parses the given DateStyle string and returns the corresponding DateStyle format and order.
	  *
	  * This function splits the input string into tokens and processes
	  * each token to identify the DateStyle format and order. If conflicting styles or orders are found, the
	  * function returns a default DateStyle with none format and order.
	  *
	  * @param input A string_view representing the DateStyle input to be parsed.
	  * @param reset_datestyle The session's reset value, used for the word DEFAULT; when null, DEFAULT is refused.
	  * @return A PgSQL_DateStyle_t structure containing the parsed DateStyle format and order.
	  *
	  */
	static PgSQL_DateStyle_t parse_datestyle(std::string_view input, const PgSQL_DateStyle_t* reset_datestyle = nullptr);

	// Whether the word DEFAULT is in the DateStyle list `input`: PostgreSQL reads it as the session's reset value.
	static bool holds_default(std::string_view input);

	/**
	  * @brief Converts a PgSQL_DateStyle_t structure to a string representation.
	  *
	  * This function takes PgSQL_DateStyle_t structure and converts it to a string representation.
	  * If the format or order in the provided datestyle is not set (DATESTYLE_FORMAT_NONE or DATESTYLE_ORDER_NONE),
	  * it uses the corresponding values from the default_datestyle.
	  *
	  * @param datestyle The PgSQL_DateStyle_t structure to be converted to a string.
	  * @param default_datestyle The default PgSQL_DateStyle_t structure to use if the provided datestyle is incomplete.
	  * @return A string representation of the PgSQL_DateStyle_t structure.
	  *
	  */
	static std::string datestyle_to_string(PgSQL_DateStyle_t datestyle, const PgSQL_DateStyle_t& default_datestyle);

	/**
	  * @brief Converts a DateStyle string to its string representation using a default DateStyle.
	  *
	  * This function takes a DateStyle string as input, parses it, and converts it to a string representation.
	  * If the input DateStyle string is incomplete, the function uses the provided default DateStyle
	  * to fill in the missing parts.
	  *
	  * @param input A string_view representing the DateStyle input to be converted.
	  * @param default_datestyle A PgSQL_DateStyle_t structure representing the default DateStyle to use if the input is incomplete.
	  * @return A string representation of DateStyle.
	  *
	  */
	static std::string datestyle_to_string(std::string_view input, const PgSQL_DateStyle_t& default_datestyle);
};

class PgSQL_STMT_Global_info;
using Parse_Param_Types = std::vector<uint32_t>; // Vector of parameter types for prepared statements

enum PgSQL_Extended_Query_Flags : uint8_t {
	PGSQL_EXTENDED_QUERY_FLAG_NONE				= 0x00,
	PGSQL_EXTENDED_QUERY_FLAG_DESCRIBE_PORTAL	= 0x01,
	PGSQL_EXTENDED_QUERY_FLAG_SYNC				= 0x02,
	PGSQL_EXTENDED_QUERY_FLAG_IMPLICIT_PREPARE  = 0x04,
	// Named-portal Execute/resume (Task P2): the portal is ALREADY bound on the
	// backend (a prior named Bind registered it), so the native Execute drive emits
	// ONLY Execute(portal, max_rows) (+ a folded Describe('P', portal) iff requested),
	// NOT a fresh Bind. Native-mode + named-portal only.
	PGSQL_EXTENDED_QUERY_FLAG_PORTAL_ALREADY_BOUND = 0x08,
};

enum ExtendedQueryPhase : uint8_t {
	EXTQ_PHASE_IDLE						= 0x00,	// No extended query activity
	EXTQ_PHASE_BUILDING					= 0x01,	// Collecting extended query messages (Parse/Bind/etc.)
	EXTQ_PHASE_EXECUTING_SYNC_CLIENT	= 0x02,	// Executing after client-initiated Sync
	EXTQ_PHASE_PROCESSING_PARSE			= 0x08,	// Processing Parse message after Sync
	EXTQ_PHASE_PROCESSING_DESCRIBE		= 0x10,	// Processing Describe message after Sync
	EXTQ_PHASE_PROCESSING_CLOSE			= 0x20,	// Processing Close message after Sync
	EXTQ_PHASE_PROCESSING_BIND			= 0x40,	// Processing Bind message after Sync
	EXTQ_PHASE_PROCESSING_EXECUTE		= 0x80	// Processing Execute message after Sync
};

// What a handler did with a message ProxySQL may answer itself: nothing (it goes on to the backend),
// sent a reply, or sent an error. An error ends an extended-query unit, so the caller has to know.
enum class PgSQL_Local_Reply : uint8_t { NONE, SENT, SENT_ERROR };

// What PgSQL_Session::apply_tracked_variable() did with a value. UNCHANGED: DateStyle '' (PostgreSQL
// keeps the current one). LOCK: a TimeZone value starting with INTERVAL. ERROR_SENT: the validator
// refused the value and the 22023 packet is queued. FAILED: client_set_value() failed.
enum class PgSQL_Apply_Result : uint8_t { APPLIED, UNCHANGED, LOCK, ERROR_SENT, FAILED };

// D8: one statement of a simple Query that holds a SET, a reset form or transaction control after its
// first statement, or that starts with SET or RESET and holds more (classify_multi_stmts()). LOCK is
// only ever returned by the classifier: the query then locks the hostgroup instead.
struct PgSQL_Multi_Stmt {
	enum Kind : uint8_t { OTHER, CLEANUP, TXN, SET, RESET, LOCK } kind = OTHER;
	size_t off = 0;                   // its text, NUL-terminated: PgSQL_Multi_Query::text.c_str() + off. An offset,
	                                  // not a pointer, so a copied or moved PgSQL_Multi_Query stays valid
	int idx = -1;                     // SET, RESET: the setting (RESET ALL: unused)
	bool all = false;                 // RESET ALL
	bool datestyle_default = false;   // SET: DateStyle with DEFAULT in its list (PgSQL_Pending_Var)
	std::string value;                // SET: the value to record
};
struct PgSQL_Multi_Query {
	std::string text;                     // the query, with a NUL after each statement
	std::vector<PgSQL_Multi_Stmt> stmts;  // empty: no such query in flight
	unsigned int done = 0;                // statements the backend completed (one CommandComplete each)
	// A BEGIN ATOMIC body: stmts holds one placeholder, nothing is applied, and apply_multi_stmts() decides from
	// PostgreSQL's count alone (Ruling 35).
	bool atomic_body = false;
	// Must stay in step with stmts: true exactly when it is not empty. The one test every statement pays
	// for D8. Set only by classify_multi_stmts(); cleared with the whole struct (multi_query = {}).
	bool active = false;
};

// A tracked setting an extended SET/RESET changes once its Execute succeeds on the backend. Until
// then both copies keep their value, so the variable sync sends nothing for it.
struct PgSQL_Pending_Var {            // one per Execute; SET/RESET never take the batch path
	int idx = -1;                     // -1: nothing pending
	bool reset = false;               // a reset form (RESET, SET .. TO DEFAULT)
	bool all = false;                 // RESET ALL
	std::string value;                // SET value; empty with unset == true means "unset"
	bool unset = false;
	// SET DateStyle with DEFAULT in its list: value is the client's reading (DEFAULT is its login value), while
	// the backend reads DEFAULT as its own start value. Where the two differ the server copy becomes unknown.
	bool datestyle_default = false;
};

#define EXTQ_PHASE_PROCESSING_MASK \
    (EXTQ_PHASE_PROCESSING_PARSE | EXTQ_PHASE_PROCESSING_DESCRIBE | \
     EXTQ_PHASE_PROCESSING_CLOSE | EXTQ_PHASE_PROCESSING_BIND | \
     EXTQ_PHASE_PROCESSING_EXECUTE)

struct PgSQL_Extended_Query_Info {
	const char* stmt_client_name;
	const char* stmt_client_portal_name;
	const PgSQL_Bind_Message* bind_msg;
	const PgSQL_STMT_Global_info* stmt_info;
	uint64_t stmt_global_id;
	uint32_t stmt_backend_id;
	// Row limit for an Execute. Honored on the wire ONLY for NAMED portals
	// (PGSQL_EXTENDED_QUERY_FLAG_PORTAL_ALREADY_BOUND); the unnamed portal always
	// emits max_rows 0 (invariant 2 — inherited libpq-parity behavior). Task P2.
	uint32_t max_rows;
	uint8_t stmt_type;
	uint8_t flags;
	Parse_Param_Types parse_param_types;
	// A batch only: the bytes to send and the replies they expect.
	std::string* batch_out = nullptr;
	PgSQL_Extq_Registry* batch_registry = nullptr;
};

// Named-portal registry entry (native-mode only). A named Bind is dispatched to
// the backend immediately (unlike the single unnamed slot which is deferred),
// and its real BindComplete is forwarded to the client. The entry owns the raw
// Bind message bytes so a later Execute/Describe can re-read the bound params,
// and holds a shared reference to the global statement so it survives the
// extended-query frame that created it (portals outlive frames inside a txn).
// Registered/cleared in lib/PgSQL_Session.cpp. See docs/superpowers/specs/
// 2026-07-07-pgsql-native-extq-stmt-pipeline-design.md §4.
struct PgSQL_Portal_Entry {
	std::unique_ptr<const PgSQL_Bind_Message> bind_msg;  // owns raw bytes (param re-readers work)
	std::shared_ptr<const PgSQL_STMT_Global_info> stmt_info;
	bool bound_on_backend = false;   // real backend Bind completed
	bool suspended = false;          // last Execute ended with PortalSuspended
	// The backend connection the portal was bound on, recorded at BindComplete. Compared
	// for identity only, never dereferenced: it says which connection's teardown takes
	// this entry down with it.
	const PgSQL_Connection* bound_conn = nullptr;
};

// A portal as a message being handled finds it: opened by a Bind earlier in the unit being
// buffered, or held in named_portals. 'name' is the map's key, which outlives the message.
struct PgSQL_Portal_Ref {
	const char* name = nullptr;
	const PgSQL_Bind_Message* bind = nullptr;
	std::shared_ptr<const PgSQL_STMT_Global_info> stmt;
};

class PgSQL_Query_Info {
public:
	unsigned long long start_time;
	unsigned long long end_time;
	uint64_t affected_rows;
	uint64_t rows_sent;
	uint64_t waiting_since;

	PgSQL_Extended_Query_Info extended_query_info;
#ifdef PROXYSQL31
	uint64_t stmt_cache_key[4] {};
	bool stmt_cache_valid { false };
#endif
	// Simple-query cache seed, computed at lookup and reused when the result is stored.
	// 0 means not computed for this query; begin() clears it so no query uses another's.
	uint64_t simple_cache_seed {};
	// PGSQL_SCAN_* targets found in this query by pgsql_query_scan(); begin() clears them.
	uint32_t scan_found {};
	PgSQL_Session* sess;
	unsigned char* QueryPointer;
	SQP_par_t QueryParserArgs;
	int QueryLength;
	enum PGSQL_QUERY_command PgQueryCmd;

	bool have_affected_rows;

	PgSQL_Query_Info();
	~PgSQL_Query_Info();
	
	void query_parser_init();
	enum PGSQL_QUERY_command query_parser_command_type();
	void query_parser_free();
	unsigned long long query_parser_update_counters();
	// 'cached' is a statement with the same text: its digest is copied instead of parsing the text again.
	void begin(unsigned char* _p, int len, bool header = false, const PgSQL_STMT_Global_info* cached = nullptr);
	void end();
	char* get_digest_text();
	void set_end_time(unsigned long long time);
	// Exchanges everything but sess with o. A buffered statement keeps its own query info until
	// its reply arrives and swaps it into CurrentQuery to log it; copying would free the parser
	// strings twice.
	void swap(PgSQL_Query_Info& o) noexcept;

private:
	void reset_extended_query_info();
	void init(unsigned char* _p, int len, bool header = false);
};

/**
 * @brief Assigns query end time.
 * @details In addition to being a setter for end_time member variable, this
 * method ensures that end_time is always greater than or equal to start_time.
 * Refer https://github.com/sysown/proxysql/issues/4950 for more details.
 * @param time query end time
 */
inline void PgSQL_Query_Info::set_end_time(unsigned long long time) {
	end_time = time;

#ifndef CLOCK_MONOTONIC_RAW
	if (start_time <= end_time)
		return;

	// If start_time is greater than end_time, assign current monotonic time
	end_time = monotonic_time();
	if (start_time <= end_time)
		return;

	// If start_time is still greater than end_time, set the difference to 0
	end_time = start_time;
#endif // CLOCK_MONOTONIC_RAW
}

class TrafficObserver;

class PgSQL_Session : public Base_Session<PgSQL_Session, PgSQL_Data_Stream, PgSQL_Backend, PgSQL_Thread> {
private:
#if defined(PROXYSQL31) && PROXYSQL_PGSQL_DIRECT_RELAY
	bool try_direct_relay();
	bool relay_complete_batch(PgSQL_Data_Stream *src, PgSQL_Data_Stream *dst);
#endif
	using PktType = std::variant<std::unique_ptr<PgSQL_Parse_Message>,std::unique_ptr<PgSQL_Describe_Message>,
		std::unique_ptr<PgSQL_Close_Message>, std::unique_ptr<PgSQL_Bind_Message>, std::unique_ptr<PgSQL_Execute_Message>>;

	bool extended_query_exec_qp { false };
	// Whether a statement in the current unsynced batch has already run on the backend,
	// which is when PostgreSQL opens the batch's implicit transaction block. Cleared
	// everywhere extended_query_phase goes back to IDLE: miss one and the next batch's
	// lone DISCARD ALL is refused for work an already-finished batch did.
	bool extq_backend_used { false };
	// The batch built by extq_sync_step(false): its ReadyForQuery is not the client's.
	bool extq_sync_drop_ready { false };
	// A client Flush splits the messages between two Syncs (a "group") into segments. The segment
	// being run ends with a Flush: the backend gets a Flush, the client no ReadyForQuery.
	bool extq_flush_segment { false };
	// A Flush was served since the group started: its Bind, routing and portals carry over to the
	// next segment, and the connection stays with the session until the group ends.
	bool extq_group_open { false };
	// The held connection carries this group's work that no Sync concluded. Kept by the session
	// because the connection's own flag does not survive everything (leaving libpq pipeline mode).
	bool extq_group_holds_work { false };
	// Something beyond a Parse or a statement's Describe went to a backend in this segment.
	bool extq_segment_effects { false };
#if PROXYSQL_PGSQL_TRANSACTION_POOLING
	// Relay: messages pass between the client and a backend as they are, one transaction at a time.
	PgSQL_Relay relay;
	// Whether nothing is left to answer or to send, on a backend that is not in a transaction.
	bool relay_backend_idle() const;
	void begin_relay_transaction();
	void end_relay_request();
	void reset_relay();
	// A checkout that failed before anything was forwarded: drop the unsent request.
	void abandon_relay_checkout();
	bool relay_checkout_is_extended() const;
	bool release_relay_backend(PgSQL_Data_Stream *server);
	bool attach_relay_local_backend();
	bool can_start_relay();
	// The request waits, unsent, until there is a backend with the settings of the client.
	bool relay_checkout_pending { false };
	const std::string* relay_client_messages(const char* data, unsigned int size);
	void relay_client_packet(PtrSize_t& pkt);
	void relay_track_parameter_status(const unsigned char* payload, uint32_t len);
	void finish_relay_ready(char ready);
	// Settings that differ are applied to the backend, before the request is sent.
	enum class Relay_Sync { WAIT, DONE, FAILED };
	Relay_Sync relay_sync_backend();
	void relay_sync_failed(const std::string& message, PGSQL_ERROR_CODES code);
	std::string relay_settings_query();
	void relay_settings_applied();
	std::string application_name_literal() const;
	bool sync_application_name(int& _rc);
	enum : uint8_t { RELAY_SYNC_NONE, RELAY_SYNC_INIT_CONNECT, RELAY_SYNC_SETTINGS } relay_sync { RELAY_SYNC_NONE };
	std::string relay_sync_error;
	PGSQL_ERROR_CODES relay_sync_error_code {};
	// 'transaction_tracked': SET and RESET.
	PgSQL_Relay_Changes_Ptr relay_parse_changes(const char* query);
	void relay_apply_cycles();
	void relay_apply_changes(const PgSQL_Relay_Changes& changes, bool in_transaction);
	void relay_change_setting(int idx, bool reset, const std::string& value, bool in_transaction);
	void relay_hold_backend(bool identity, bool uncertain);
	bool relay_setting_is_reported(int idx) const;
	void relay_client_takes_reported(int idx);
	struct Relay_Saved_Setting { bool client_set, server_set; std::string client, server; };
	std::map<int, Relay_Saved_Setting> relay_saved_settings; // as they were before the open transaction
	bool relay_identity_changed { false }; // SET ROLE or SET SESSION AUTHORIZATION, which RESET ALL keeps
	uint64_t relay_unknown_settings { 0 }; // see PgSQL_Relay::unknown_settings(), 0 if they are known
	bool relay_unhold_at_commit { false }; // the open transaction reset all that the backend is held for
	// Everything was answered, but bytes for the backend are still queued. Release it once sent.
	bool relay_release_pending { false };
	// Select the relay pool-return policy while finishing a raw query cycle.
	bool relay_exiting { false };
#endif
	// A simple Query went to the connection holding the group's work: it runs in the group's
	// transaction and ends it, and the group with it once the Query is over (RequestEnd).
	bool extq_query_ends_group { false };
	// An error ended the group before the client's Sync. PostgreSQL ignores everything up to that
	// Sync, then answers it with one ReadyForQuery; extq_discard_status is its transaction state.
	bool extq_discard_until_sync { false };
	char extq_discard_status { 'I' };
#ifdef PROXYSQL31
	// Candidate frame: Bind, optional Describe(portal), Execute, client Sync.
	uint8_t extended_cache_frame_stage { 0 };
	bool extended_cache_frame_eligible { false };
	bool try_extended_query_cache(PgSQL_Execute_Message* execute_msg);
#endif
	uint8_t extended_query_phase { EXTQ_PHASE_IDLE };
	// ADMIN/STATS sessions reject the extended-query protocol. Set once the
	// rejection ErrorResponse was sent: further extended-query messages are
	// discarded until Sync, which is answered with a single ReadyForQuery.
	bool admin_extq_rejected { false };
#ifdef PROXYSQL40
	bool admin_prepared_registered { false };
#endif
	std::queue<PktType> extended_query_frame;
	std::unique_ptr<const PgSQL_Bind_Message> bind_waiting_for_execute;

	// --- Buffered extended-query units (native protocol) ---
	// From the first message of a unit bound for the backend, each such message is added to one
	// batch instead of being sent with a Flush; at the Sync the batch goes out in one write and the
	// registry matches the replies. Replies ProxySQL gives itself meanwhile wait in the registry, and
	// what they change waits until they settle.
	struct PgSQL_Extq_Entry {
		char type = 0;                    // 'P', 'B', 'D', 'E' or 'C' when sent; 0 for ProxySQL's own reply
		char target = 0;                  // Describe: 'S' or 'P'
		char commit = 0;                  // once it succeeds: 'I' adds name to the client's statements, 'C' removes it
		bool describe_portal = false;     // Execute: the client's Describe('P') goes with it
		bool logged = false;
		std::string local;                // ProxySQL's own reply, or its error when 'error' is set
		bool error = false;               // made the backend's error too, by a Parse that fails there
		std::string name;                 // the client's statement name
		std::string portal;               // a named portal: its Bind, Close, Execute or Describe
		bool portal_bound = false;        // the unnamed portal, already bound on the backend: used by name
		uint32_t max_rows = 0;            // an Execute: its row limit
		std::shared_ptr<const PgSQL_STMT_Global_info> stmt;
		std::unique_ptr<const PgSQL_Bind_Message> bind;  // Execute: the client's Bind, which it carries
		std::string bind_bytes;           // Describe('P'): the Bind of the portal, sent before it
		PtrSize_t pkt { 0, nullptr };     // the client's packet, which info points into
		uint32_t parse_id = 0;            // a Parse sent for this entry creates proxysql_ps_<parse_id>
		enum session_status log_status = session_status___NONE;
		int qpo_log = -1;
		int qpo_multiplex = -1;
		int qpo_timeout = -1;
		int qpo_retries = -1;
		PgSQL_Query_Info info;            // CurrentQuery as the handler left it
		PgSQL_Extq_Entry() = default;
		~PgSQL_Extq_Entry();
	};
	struct PgSQL_Extq_Commit {
		char commit = 0;
		std::string name;
		std::shared_ptr<const PgSQL_STMT_Global_info> stmt;
	};
	bool extq_allowed = false;            // this unit may be buffered; decided at its Sync
	bool extq_buffering = false;
	bool extq_in_handler = false;         // a message's handler is running; its errors end the unit
	bool extq_sync = false;               // the batch ends in a Sync; false when cut short (ends in Flush)
	bool extq_resume = false;             // cut short by its size: the rest of the unit is buffered again
	std::deque<PgSQL_Extq_Entry> extq_entries;
	PgSQL_Extq_Registry extq_registry;
	std::string extq_out;
	PgSQL_Extended_Query_Info extq_eqi {};
	std::map<std::string, std::shared_ptr<const PgSQL_STMT_Global_info>> extq_names;  // Parsed in this unit (null: closed)
	std::map<uint64_t, std::shared_ptr<const PgSQL_STMT_Global_info>> extq_new_stmts; // texts no backend had, by hash
	std::map<std::string, PgSQL_Extq_Entry*> extq_portals;  // opened (the Bind's entry) or closed (null) in this unit
	PgSQL_Extq_Commit extq_pending;       // what the reply a handler just gave commits once it settles
	unsigned long long extq_last_settle = 0;
	int extq_swapped = -1;                // entry whose query info the error path is holding in CurrentQuery

	// --- Named-portal registry (native-mode only, Task P1) ---
	// portal name -> bound entry. Populated on a successful named-Bind BindComplete;
	// cleared when a completed cycle's ReadyForQuery carried txn-state 'I' (backend
	// destroyed all portals at txn end / implicit-txn Sync), and in reset()/destructor.
	std::map<std::string, PgSQL_Portal_Entry> named_portals;
	// Portals whose backend connection was taken away before the registry could be
	// freed. The entries own the Bind bytes that CurrentQuery -- and the event logger
	// reading it in RequestEnd() -- still points at, so they are parked here instead of
	// destroyed, and released at the end of RequestEnd() once that read is done.
	std::map<std::string, PgSQL_Portal_Entry> detached_portals;
	// In-flight named Bind: holds the released Bind message + resolved global stmt
	// while PROCESSING_STMT_BIND dispatches to the backend. Committed into
	// named_portals only on a successful BindComplete (rc0), so a Bind that the
	// backend rejects (e.g. 42P03 duplicate portal) leaves any existing entry intact.
	struct {
		std::string portal_name;
		std::unique_ptr<const PgSQL_Bind_Message> bind_msg;
		std::shared_ptr<const PgSQL_STMT_Global_info> stmt_info;
		bool active = false;
	} pending_named_bind;
	// Portal name of an in-flight named Close('P') round-trip (PROCESSING_STMT_CLOSE):
	// set before dispatch, consumed by the rc0 epilogue to evict the registry entry
	// once the backend's CloseComplete '3' is forwarded. Task P2.
	std::string closing_portal_name;
	// Discard all named portals (backend already destroyed them at txn end).
	void clear_named_portals();
	// Move the in-flight named Bind into named_portals, marked bound_on_backend.
	void commit_pending_named_bind();

	//int handler_ret;
	void handler___status_CONNECTING_CLIENT___STATE_SERVER_HANDSHAKE(PtrSize_t*, bool*);

	//	void handler___status_CHANGING_USER_CLIENT___STATE_CLIENT_HANDSHAKE(PtrSize_t *, bool *);

	void handler___client_DSS_QUERY_SENT___server_DSS_NOT_INITIALIZED__get_connection();

	bool is_multi_statement_command(const char* cmd);
	// "Unable to parse multi-statements command with <what>": the hostgroup locks.
	void warn_multi_statement_lock(const char* what);
	// D8: the simple Query in flight, when it holds a SET, a reset form or transaction control after its
	// first statement. Classified when it arrives, checked when it is sent, applied after its
	// ReadyForQuery; cleared at RequestEnd().
	PgSQL_Multi_Query multi_query;
	bool is_ambiguous_client_text(const char* query, size_t len);
	// is_ambiguous_client_text(): whether client_encoding, last seen with hash multi_enc_hash, is a client-only encoding.
	uint32_t multi_enc_hash = 0;
	bool multi_enc_client_only = false;
	// Fills multi_query from CurrentQuery. Returns what locks the hostgroup instead (for
	// warn_multi_statement_lock()), or nullptr.
	const char* classify_multi_stmts();
	// after_txn: a transaction statement came before it in the query, so the DateStyle it may have undone is unknown.
	PgSQL_Multi_Stmt::Kind classify_multi_set(const char* text, int& idx, std::string& value, bool& datestyle_default,
		bool after_txn);
	// Whether a reset form leaves the client's login value and `backend`'s start value different.
	bool reset_differs(PgSQL_Connection* backend, bool all, int idx);
	// The single check: after the first reset that differs on `backend`, only another reset form, a
	// tracked SET or a pool-cleanup statement may follow. Transaction control before it is allowed.
	bool multi_stmts_refused(PgSQL_Connection* backend);
	// After the ReadyForQuery: the completed statements, in order, as an extended frame's (D3/D5). A count of
	// completed statements the split cannot explain locks the hostgroup on `backend` instead.
	void apply_multi_stmts(PgSQL_Connection* backend);
	// The guard's lock: the session locks on its hostgroup with all variables set, and `backend` is kept out of
	// the pool. `what` names the cause in the warning; nullptr when the caller already warned.
	void lock_multi_stmts(PgSQL_Connection* backend, const char* what);
	PgSQL_Local_Reply handler___status_WAITING_CLIENT_DATA___STATE_SLEEP___handle_SET_command(const char* dig, bool* lock_hostgroup);
	// Records `value` (already unquoted or decoded) as the client's tracked variable `idx`, the way
	// SET does: validator and transform, then the stored value when it changed, plus any
	// ParameterStatus that is owed, appended to `param_status`. SET and set_config() both use it.
	// pending: an extended SET, recorded with extq_record_pending_set() instead.
	PgSQL_Apply_Result apply_tracked_variable(int idx, std::string value,
		std::vector<std::pair<std::string, std::string>>& param_status, bool pending = false);
	// apply_tracked_variable()'s checks, with no reply: `value` after the validator's transform, or LOCK,
	// UNCHANGED, FAILED (the validator refused it).
	PgSQL_Apply_Result check_tracked_value(int idx, std::string& value);
	// set_config(): records the calls ProxySQL can follow (answered locally in the simple
	// protocol), locks the hostgroup for any other one, answers PostgreSQL's predictable errors.
	// Reads the PGSQL_SCAN_* bits of the query, or at Execute of the statement being executed.
	PgSQL_Local_Reply handle_set_config(const char* dig, bool* lock_hostgroup);
	// reset_all / reset_idx: what pgsql_classify_reset_form() found; neither: read from the text.
	PgSQL_Local_Reply handler___status_WAITING_CLIENT_DATA___STATE_SLEEP___handle_RESET_command(const char* dig, bool* lock_hostgroup,
		bool reset_all = false, int reset_idx = PGSQL_NAME_LAST_HIGH_WM);
	PgSQL_Local_Reply handler___status_WAITING_CLIENT_DATA___STATE_SLEEP___handle_DISCARD_command(const char* dig);
	PgSQL_Local_Reply handler___status_WAITING_CLIENT_DATA___STATE_SLEEP___handle_DEALLOCATE_command(const char* dig);
	PgSQL_Local_Reply handler___status_WAITING_CLIENT_DATA___STATE_SLEEP___handle_special_commands(const char* dig, bool* lock_hostgroup);
	PgSQL_Local_Reply handler___status_WAITING_CLIENT_DATA___STATE_SLEEP___PGSQL_QUERY_qpo(PtrSize_t*, bool* lock_hostgroup, 
		PgSQL_Extended_Query_Type stmt_type = PGSQL_EXTENDED_QUERY_TYPE_NOT_SET);
	bool handler___status_WAITING_CLIENT_DATA___STATE_SLEEP___PGSQL_PARSE(PtrSize_t& pkt);
	bool handler___status_WAITING_CLIENT_DATA___STATE_SLEEP___PGSQL_DESCRIBE(PtrSize_t& pkt);
	bool handler___status_WAITING_CLIENT_DATA___STATE_SLEEP___PGSQL_CLOSE(PtrSize_t& pkt);
	bool handler___status_WAITING_CLIENT_DATA___STATE_SLEEP___PGSQL_BIND(PtrSize_t& pkt);
	bool handler___status_WAITING_CLIENT_DATA___STATE_SLEEP___PGSQL_EXECUTE(PtrSize_t& pkt);
	int handler___status_WAITING_CLIENT_DATA___STATE_SLEEP___PGSQL_SYNC();
	bool handler___rc0_PROCESSING_STMT_PREPARE(enum session_status& st, PgSQL_Data_Stream* myds);
	// FIXME: unused. Remove in next iteration
	//void handler___rc0_PROCESSING_STMT_DESCRIBE_PREPARE(PgSQL_Data_Stream* myds);
	int handler___status_PROCESSING_EXTENDED_QUERY_SYNC();
	bool extq_can_buffer();
	bool extq_must_stop(const PktType& msg);
	std::shared_ptr<const PgSQL_STMT_Global_info> extq_find_stmt(const char* name);
	bool extq_find_portal(const char* name, PgSQL_Portal_Ref& ref);
	void extq_buffer_message();
	std::string extq_take_replies(unsigned int out_before, bool& error);
	int extq_after_message(int rc, unsigned int out_before, enum session_status st_before);
	PgSQL_Backend* extq_error_holder();
	int extq_fail_on_backend(unsigned int out_before);
	int extq_finish(bool synced);
	bool extq_render(PgSQL_Connection* myconn);
	bool extq_settle(PgSQL_Data_Stream* myds);
	void extq_commit(PgSQL_Extq_Entry& e);
	void extq_log(PgSQL_Extq_Entry& e, const Extq_Event& ev, PgSQL_Data_Stream* myds);
	void extq_arm_timeout();
	int extq_unit_done(PgSQL_Data_Stream* myds);
	void extq_unit_failed(PgSQL_Data_Stream* myds);
	void extq_clear();
	// Whether a backend connection held by this session still owes a ReadyForQuery: it carries
	// extended-query work that no Sync has concluded yet.
	bool extq_held_unsynced() const;
	// A connection that holds such work has a tracked setting other than the client's: a reset in the
	// frame left it at its start value.
	bool extq_held_backend_stale() const;
	// Whether a reply ProxySQL gives itself may end with a ReadyForQuery. Not while a held backend
	// still has unsynced work: the client's ReadyForQuery must come from the Sync that concludes it.
	bool local_reply_gets_ready() const;
	// Sends a Sync to the held connection with unsynced work and returns the status that runs it.
	// relay: the client's own Sync, whose reply (a ReadyForQuery, or the error of a failed commit)
	// goes to the client; otherwise ProxySQL's, whose ReadyForQuery is dropped.
	enum session_status extq_sync_step(bool relay);
	// Whether the message being handled, the last one queued, ends the group with a Sync.
	bool extq_last_message_gets_sync(bool has_effects);
	// A segment the client ended with Flush that leaves nothing on the backend worth keeping: it can
	// end with a Sync instead, and its connection go back to the pool.
	bool extq_segment_releasable();
	// A segment ended by the client's Flush is done: the group stays open, the session waits for
	// the client.
	void extq_segment_done();
	// The group is over (its Sync answered): what carried over between segments is reset.
	void extq_group_end();
	// From now until the client's Sync every message is dropped; the Sync gets ReadyForQuery(status).
	void extq_enter_discard(char status);
	// The backend whose connection holds extended-query work no Sync concluded, or nullptr.
	PgSQL_Backend* extq_held_backend() const;
	// A simple Query ProxySQL answered or refused itself while a connection holds the group's work.
	void extq_end_group_after_local_query(unsigned int out_before);
	// A simple Query that joined a group needs a tracked variable set first: refused instead.
	void extq_refuse_query_variable_sync(PgSQL_Data_Stream* myds);
	int handle_post_sync_parse_message(PgSQL_Parse_Message* parse_msg);
	int handle_post_sync_describe_message(PgSQL_Describe_Message* describe_msg);
	int handle_post_sync_close_message(PgSQL_Close_Message* close_msg);
	int handle_post_sync_bind_message(PgSQL_Bind_Message* bind_msg);
	int handle_post_sync_execute_message(PgSQL_Execute_Message* execute_msg);
	void handle_post_sync_error(PGSQL_ERROR_CODES errcode, const char* errmsg, bool fatal);
	void handle_post_sync_locked_on_hostgroup_error(const char* query, int query_len);
	void reset_extended_query_frame(bool backend_saw_error = false);


	//void return_proxysql_internal(PtrSize_t*);
	bool handler_special_queries(PtrSize_t*, bool* lock_hostgroup);
	//bool handler_special_queries_STATUS(PtrSize_t*);
	/**
	 * @brief Handles 'COMMIT|ROLLBACK' commands.
	 * @details Forwarding the packet is required when there are active transactions. Since we are limited to
	 *  forwarding just one 'COMMIT|ROLLBACK', we work under the assumption that we only have one active
	 *  transaction. If more transactions are simultaneously open for the session, more 'COMMIT|ROLLBACK'.
	 *  commands are required to be issued by the client, so they could be forwarded to the corresponding
	 *  backend connections.
	 * @param The received packet to be handled.
	 * @return 'true' if the packet is intercepted and never forwarded to the client, 'false' otherwise.
	 */
	bool handler_CommitRollback(PtrSize_t*);
	/**
	 * @brief Should execute most of the commands executed when a request is finalized.
	 * @details Cleanup of current session state, and required operations to the supplied 'PgSQL_Data_Stream'
	 *   for further queries processing. Takes care of the following actions:
	 *   - Update the status of the backend connection (if supplied), with previous query actions.
	 *   - Log the query for the required statuses.
	 *   - Cleanup the previous Query_Processor output.
	 *   - Free the resources of the backend connection (if supplied).
	 *   - Reset all the required session status flags. E.g:
	 *       + status
	 *       + client_myds::DSS
	 *       + started_sending_data_to_client
	 *       + previous_hostgroup
	 *   NOTE: Should become the place to hook other functions.
	 * @param myds If not null, should point to a PgSQL_Data_Stream (backend connection) which connection status
	 *   should be updated, and previous query resources cleanup.
	 */
	void RequestEnd(PgSQL_Data_Stream*, bool called_on_failure);
	void LogQuery(PgSQL_Data_Stream*);

	int handler_again___status_PINGING_SERVER();
	int handler_again___status_RESETTING_CONNECTION();
	int handler_again___status_RESYNCHRONIZING_CONNECTION();

	/**
	 * @brief Initiates a new thread to kill current running query.
	 *
	 * The handler_again___new_thread_to_cancel_query() method creates a new thread to initiate 
	 * the cancellation of the current running query.
	 *
	 */
	void handler_again___new_thread_to_cancel_query();

	bool handler_again___verify_init_connect();
	bool handler_again___verify_backend_user_db();
#ifdef PROXYSQL31
	bool handler_again___status_SETTING_INIT_CONNECT(int*);
#endif // PROXYSQL31
	bool handler_again___status_CONNECTING_SERVER(int*);
	bool handler_again___status_RESETTING_CONNECTION(int*);
	//bool handler_again___status_CHANGING_AUTOCOMMIT(int*);
	bool handler_again___multiple_statuses(int* rc);
	//void init();
	void reset();
#if 0
	void add_ldap_comment_to_pkt(PtrSize_t*);
	/**
	 * @brief Performs the required housekeeping operations over the session and its connections before
	 *  performing any processing on received client packets.
	 */
	void housekeeping_before_pkts();
#endif // 0
	int get_pkts_from_client(bool&, PtrSize_t&);
	// these functions have code that used to be inline, and split into functions for readibility
	int handler_ProcessingQueryError_CheckBackendConnectionStatus(PgSQL_Data_Stream* myds);
	void SetQueryTimeout();
	// Whether the statement whose backend connection just failed may be run again on
	// a fresh one. Shared by every path that offers a retry so they cannot drift.
	bool query_retry_allowed(PgSQL_Data_Stream* myds);
	bool handler_minus1_ClientLibraryError(PgSQL_Data_Stream* myds);
	// Synthesize ErrorResponse(25P02) + NoticeResponse(backend text, no 57P01) +
	// ReadyForQuery('E') to the client, destroy the backend pool connection, set
	// tx_poisoned=true. Returns true if poison was applied; false means the
	// caller must fall back to the current terminate-the-session flow (e.g.
	// admin var off, result transfer already started, or a preflight failed).
	bool handler_minus1_PoisonTransaction(PgSQL_Data_Stream* myds);
	// Whether the work a failed backend left unfinished holds a COMMIT whose reply never reached
	// the client: it may have taken effect before the backend died. The client is then
	// disconnected, as PostgreSQL does.
	bool commit_unanswered();
	// While tx_poisoned, classify a 'Q' packet and either clear the poison
	// and synthesize a ROLLBACK response (for plain whole-transaction
	// ROLLBACK / COMMIT / ABORT / END) or reject with ERROR 25P02
	// (anything else, including ROLLBACK TO SAVEPOINT).
	// Returns true if the packet was handled here. Increments the
	// pgsql_tx_poisoned_{recovered,rejected_statements}_total counters.
	bool handler_poisoned_simple_query(PtrSize_t* pkt);
	// The extended-query counterpart, called for each Parse/Bind/Describe/Close/Execute
	// queued while tx_poisoned: may the frame end the transaction? (see poisoned_extq)
	void classify_poisoned_extq_message();
	// A client Flush while tx_poisoned. True when the Flush was answered; false when the segment
	// runs as for any Flush.
	bool poisoned_flush();
	// The client ended a poisoned transaction (ROLLBACK/COMMIT, either protocol): roll it
	// back -- tracked SET variables, then any backend still holding it -- and clear the poison.
	void end_poisoned_transaction();
	// A backend that holds session state is not dropped when a poisoned transaction ends: it is
	// sent a ROLLBACK instead, as soon as the session is idle. Starts that rollback; returns true
	// if the session changed status to run it.
	bool start_poison_rollback();
	void handler_minus1_LogErrorDuringQuery(PgSQL_Connection* myconn);
	bool handler_minus1_HandleErrorCodes(PgSQL_Data_Stream* myds, int& handler_ret);
	void handler_minus1_GenerateErrorMessage(PgSQL_Data_Stream* myds);
	void handler_minus1_HandleBackendConnection(PgSQL_Data_Stream* myds);
	int RunQuery(PgSQL_Data_Stream* myds, PgSQL_Connection* myconn);
	void handler___status_WAITING_CLIENT_DATA();
	void handler___status_WAITING_CLIENT_DATA___STATE_SLEEP___MYSQL_COM_QUERY___not_mysql(PtrSize_t& pkt);
	bool handler___status_WAITING_CLIENT_DATA___STATE_SLEEP___MYSQL_COM_QUERY_detect_SQLi();
	void handler___status_WAITING_CLIENT_DATA___default();
	void handler___status_NONE_or_default(PtrSize_t& pkt);

	void handler_WCD_SS_MCQ_qpo_QueryRewrite(PtrSize_t* pkt);
	void handler_WCD_SS_MCQ_qpo_OK_msg(PtrSize_t* pkt);
	void handler_WCD_SS_MCQ_qpo_error_msg(PtrSize_t* pkt);
	void handler_refuse_listen(PtrSize_t* pkt);
	bool listen_can_be_supported();
	// Set when a LISTEN was allowed past the gate. The gate can only inspect a backend
	// connection this session already holds; when it acquires one afterwards, that
	// connection has to be re-checked before the LISTEN runs on it.
	// Both gates assign it for every statement they see, so one that ends before the
	// re-check -- served from the cache, refused by a rule -- leaves it set no longer
	// than until the next statement arrives.
	bool listen_pending = false;
	void handler_WCD_SS_MCQ_qpo_LargePacket(PtrSize_t* pkt);

	/**
	 * @brief Switches session from normal mode to fast forward mode.
	 *
	 * This method transitions the session to fast forward mode based on session type.
	 * (Currently only supports SESSION_FORWARD_TYPE_TEMPORARY and extended types)
	 *
	 * @param pkt Used solely to push the packet back to client_myds PSarrayIN,
	 *			allowing it to be forwarded to the backend via the fast forward session
	 * @param command Command that causes the session to switch to fast forward mode.
	 * @param session_type SESSION_FORWARD_TYPE indicating the type of session.
	 *
	 * @return bool.
	 */
	bool switch_normal_to_fast_forward_mode(PtrSize_t& pkt, std::string_view command, SESSION_FORWARD_TYPE session_type);

	/**
	 * @brief Switches session from fast forward mode to normal mode.
	 *
	 * This method is used to revert session from fast forward mode back to normal mode.
	 * 
	 */
	void switch_fast_forward_to_normal_mode();

public:
	PgSQL_Pooling_Mode pooling_mode { PgSQL_Pooling_Mode::Normal };
	unsigned int pooling_config_version { 0 };
	bool transaction_pooling() const {
#if PROXYSQL_PGSQL_TRANSACTION_POOLING
		return pooling_mode != PgSQL_Pooling_Mode::Normal;
#else
		return false;
#endif
	}
	bool untracked_transaction_pooling() const {
		return transaction_pooling() && pooling_mode == PgSQL_Pooling_Mode::Transaction;
	}
	bool pooling_mode_matches_hostgroup(unsigned int hid) const;
	void resolve_pooling_mode();

	void handle_transaction_state();

	// Called when a backend connection is severed from this session. Named portals live
	// on one specific connection, so the registry must stop describing the ones bound
	// on this one.
	void backend_connection_detached(const PgSQL_Connection* conn);

	inline bool is_extended_query_frame_empty() const {
		return extended_query_frame.empty();
	}

	inline uint8_t get_extended_query_phase() const {
		return extended_query_phase;
	}

#if PROXYSQL_PGSQL_TRANSACTION_POOLING
	inline bool is_relay_exiting() const { return relay_exiting; }
	bool can_reset_relay_backend() const;
#endif

	inline bool is_extended_query_ready_for_query() const {
		return extended_query_frame.empty() && extq_flush_segment == false;
	}

	inline bool is_extq_flush_segment() const {
		return extq_flush_segment;
	}

	// The change the extended SET being executed makes, applied only when the backend accepts it.
	PgSQL_Pending_Var extq_pending_var;
	void extq_record_pending_set(int idx, const char* value, bool datestyle_default = false);
	// A reset form (pgsql_classify_reset_form()) goes to the backend as written. On success the client
	// copy becomes the client's login value and the server copy this backend's start value; the next
	// frame's sync fixes the backend when they differ.
	void extq_record_pending_reset(bool all, int idx);
	// After a reset that left the copies different, the rest of the frame may only carry another reset
	// form, a Close, a Flush or its Sync: whether the message being sent is one (D2's strict rule).
	bool extq_may_follow_reset();
	// The hash (as var_hash is) of the last value the client was told for each reported setting, by a
	// ParameterStatus ProxySQL forwarded or wrote, at login included; 0 when it was told none.
	uint32_t reported_hash[PGSQL_NAME_LAST_LOW_WM] = {};
	// The settings a reset covered in the current frame: the backend's ParameterStatus for them carries
	// its start value, so it is dropped and ProxySQL reports the client copy at the frame's ReadyForQuery.
	uint64_t frame_reset_mask = 0;
	static_assert(PGSQL_NAME_LAST_HIGH_WM <= 64, "frame_reset_mask has one bit per tracked setting");
	// A client copy may have changed since the last ReadyForQuery the client got: the only case in which
	// report_settings_at_ready() does any work. Set where a client copy changes outside the simple-mode
	// handlers that write their own ParameterStatus.
	bool settings_report_pending = false;
	// The text of the statement being run (simple Query or the Execute's prepared statement); empty when
	// there is none. Read by the transaction tracker for savepoint names only.
	std::string_view current_statement_text() const;
	// The packet of client_myds->PSarrayOUT whose last bytes are the ReadyForQuery a backend result just
	// queued for the client (PGSQL_QUERY_RESULT_READY), recorded by note_ready_queued(); nullptr when the
	// result had none (a Flush-ended part, an error before the client's Sync), or was not recorded because
	// nothing can be reported before it (ready_may_get_settings()).
	const void* ready_queued_ptr = nullptr;
	unsigned int ready_queued_size = 0;
	void note_ready_queued(bool ready);
	inline bool ready_may_get_settings(const PgSQL_Connection* backend) const;   // defined in PgSQL_Session.cpp, its only user
	void note_reported_setting(const char* name, const char* value);
	// The reported settings in `mask` whose client copy differs from what the client was last told, as
	// (name, client copy), each noted as told. Only those `backend` reports (PostgreSQL 16 does not report
	// search_path); with no backend, those the client was told of.
	std::vector<std::pair<std::string, std::string>> changed_settings(PgSQL_Connection* backend, uint64_t mask);
	// A ParameterStatus from the backend, in native mode: false when it must not reach the client.
	bool relay_backend_parameter_status(const unsigned char* payload, uint32_t len);
	// At the ReadyForQuery the client is owed, already queued: the ParameterStatus PostgreSQL would send
	// before it. Ordinary statements stop at this test (no client copy changed since the last
	// ReadyForQuery); inline, as the out-of-line body runs its prologue before any test.
	void report_settings_at_ready(PgSQL_Connection* myconn) { if (settings_report_pending) report_pending_settings(myconn); }
	// See the definition.
	void report_pending_settings(PgSQL_Connection* myconn);
	// On the Execute's success (rc 0), before handle_transaction_state(): both copies take the value.
	void extq_apply_pending_var();
	// The Execute failed, or the backend skipped it: nothing changes.
	void extq_drop_pending_var();

	bool handler_again___status_SETTING_GENERIC_VARIABLE(int* _rc, const char* var_name, const char* var_value, bool no_quote = false, bool set_transaction = false);
	std::stack<enum session_status> previous_status;

	PgSQL_Query_Info CurrentQuery;
	PtrSize_t pkt;
	std::string untracked_option_parameters;
	PgSQL_DateStyle_t current_datestyle = {};
	uint32_t cancel_secret_key;

	// Describe mode state for \d tablename meta command
	bool describe_mode{ false };
	char describe_table_name[256]{ 0 };

	// When a backend connection breaks mid-transaction AND the admin var
	// pgsql-preserve_client_on_broken_backend_in_tx is on, we synthesize an
	// ERROR 25P02 (current transaction is aborted) + ReadyForQuery('E') to
	// the client, destroy the backend pool connection, and set this flag
	// true instead of tearing down the client session. While this is true,
	// the query intake path short-circuits before query rules:
	//   plain ROLLBACK / ABORT -> synthesize
	//     CommandComplete('ROLLBACK') + ReadyForQuery('I'), clear flag.
	//   plain COMMIT / END -> the same ROLLBACK response (PostgreSQL turns a COMMIT in
	//     an aborted transaction into a silent rollback), clear flag.
	//   anything else (including ROLLBACK TO SAVEPOINT and RELEASE SAVEPOINT)
	//     -> reply ERROR 25P02 + ReadyForQuery('E'), stay poisoned.
	// The same holds over the extended protocol (poisoned_extq). An error ProxySQL
	// raises itself inside a transaction poisons the session too
	// (txn_state_for_local_error()).
	bool tx_poisoned{ false };
	// A backend of the session is owed a ROLLBACK (PgSQL_Connection::rollback_pending).
	bool poison_rollback_pending{ false };
	// An extended-query frame received while tx_poisoned, classified message by message
	// by classify_poisoned_extq_message(). A frame that only prepares, binds to the
	// unnamed portal and executes plain ROLLBACK / COMMIT / ABORT / END (plus Describe and
	// Close) ends the transaction at Sync, as the simple-query ROLLBACK does; any other
	// frame is answered with 25P02 + ReadyForQuery('E') and the session stays poisoned.
	struct Poisoned_Extq_Frame {
		// Statements Parsed or Closed in this frame (name, kind), in order; kind is 'R' for
		// ROLLBACK/ABORT, 'C' for COMMIT/END, 0 for a Close. The latest entry for a name wins.
		std::vector<std::pair<std::string, char>> stmts;
		char portal = 0;          // kind of the statement bound to the unnamed portal
		bool executes = false;    // an Execute of a transaction end was queued
		bool refused = false;     // something else was: the frame does not end the txn
		void reset() { stmts.clear(); portal = 0; executes = false; refused = false; }
	} poisoned_extq;
	// Backend administrative removal: drain the FATAL response before closing.
	bool offline_fatal_pending = false;
	// The backend ended a COPY while client data it had started to receive was still being sent: its
	// reply waits in the FAST_FORWARD case until that is out.
	bool copy_end_pending = false;
#ifdef PROXYSQL31
	PgSQL_Waiter_Node waiter_node;
	PgSQL_Pool_Acquire_Mode pool_acquire_mode = PgSQL_Pool_Acquire_Mode::Normal;
	bool established_checkout_unavailable = false;
	bool scheduler_managed = false;
	bool yield_after_release = false;
	bool continuation_queued = false;
	bool last_pool_ff{ false };
	bool last_pool_gtid{ false };
	int last_pool_max_lag_ms{ -1 };
#endif // PROXYSQL31

#ifdef DEBUG
	PgSQL_Connection* dbg_extended_query_backend_conn = nullptr;
#endif

#if 0
	// uint64_t
	unsigned long long start_time;
	unsigned long long pause_until;

	unsigned long long idle_since;
	unsigned long long transaction_started_at;

	// pointers
	PgSQL_Thread* thread;
#endif // 0
	PgSQL_Query_Processor_Output* qpo;
	StatCounters* command_counters;
#if 0
	PgSQL_Backend* mybe;
	PtrArray* mybes;
	PgSQL_Data_Stream* client_myds;
#endif // 0
	PgSQL_Data_Stream* server_myds;
	PgSQL_ExplicitTxnStateMgr* transaction_state_manager;
#if 0
	/*
	 * @brief Store the hostgroups that hold connections that have been flagged as 'expired' by the
	 *  maintenance thread. These values will be used to release the retained connections in the specific
	 *  hostgroups in housekeeping operations, before client packet processing. Currently 'housekeeping_before_pkts'.
	 */
	std::vector<int32_t> hgs_expired_conns{};
	char* default_schema;
	char* user_attributes;

	//this pointer is always initialized inside handler().
	// it is an attempt to start simplifying the complexing of handler()

	uint32_t thread_session_id;
	unsigned long long last_insert_id;
	int last_HG_affected_rows;
	enum session_status status;
	int healthy;
	int user_max_connections;
	int current_hostgroup;
	int default_hostgroup;
	int previous_hostgroup;
	int locked_on_hostgroup;
	int next_query_flagIN;
	int mirror_hostgroup;
	int mirror_flagOUT;
	unsigned int active_transactions;
	int transaction_persistent_hostgroup;
	int to_process;
	enum proxysql_session_type session_type;
	

	// bool
	bool autocommit;
	bool autocommit_handled;
	bool sending_set_autocommit;
	bool killed;
	bool locked_on_hostgroup_and_all_variables_set;
	//bool admin;
	bool max_connections_reached;
	bool client_authenticated;
	bool connections_handler;
	bool mirror;
	//bool stats;
	bool schema_locked;
	bool transaction_persistent;
	bool session_fast_forward;
	//bool started_sending_data_to_client; // this status variable tracks if some result set was sent to the client, or if proxysql is still buffering everything
	bool use_ssl;
#endif // 0

//	MySQL_STMTs_meta* sess_STMTs_meta;
//	StmtLongDataHandler* SLDH;

	Session_Regex** match_regexes;
#ifdef PROXYSQLFFTO
	std::unique_ptr<TrafficObserver> m_ffto;
	bool ffto_bypassed { false };
	void observe_ffto_client_packet(const PtrSize_t& pkt);
	void observe_ffto_server_packet(const PtrSize_t& pkt);
#endif
	CopyCmdMatcher* copy_cmd_matcher;

	ProxySQL_Node_Address* proxysql_node_address; // this is used ONLY for Admin, and only if the other party is another proxysql instance part of a cluster
	bool use_ldap_auth;

	// this variable is relevant only if status == SETTING_VARIABLE
	enum pgsql_variable_name changing_variable_idx;

	PgSQL_Session();
	~PgSQL_Session();

	//void set_unhealthy();

	void set_status(enum session_status e);
#ifdef PROXYSQL31
	// io_only drains deferred readiness for a parked connection waiter without
	// retrying pool checkout or advancing its query state machine.
	int handler(bool io_only = false);
	PgSQL_Session_Run_Result run_step(PgSQL_Pool_Acquire_Mode mode = PgSQL_Pool_Acquire_Mode::Normal,
		bool io_only = false);
	void note_backend_release(unsigned int hostgroup);
#else
	int handler();
#endif

	void (*handler_function) (PgSQL_Session* sess, void*, PtrSize_t* pkt);
	//PgSQL_Backend* find_backend(int);
	//PgSQL_Backend* create_backend(int, PgSQL_Data_Stream* _myds = NULL);
	//PgSQL_Backend* find_or_create_backend(int, PgSQL_Data_Stream* _myds = NULL);

	void SQLite3_to_MySQL(SQLite3_result*, char*, int, MySQL_Protocol*, bool in_transaction = false, bool deprecate_eof_active = false) override;
	void PgSQL_Result_to_PgSQL_wire(PgSQL_Connection* conn, PgSQL_Data_Stream* _myds = nullptr);
	
	//unsigned int NumActiveTransactions(bool check_savpoint = false);
	//bool HasOfflineBackends();
	//bool SetEventInOfflineBackends();
	/**
	 * @brief Finds one active transaction in the current backend connections.
	 * @details Since only one connection is returned, if the session holds multiple backend connections with
	 *  potential transactions, the priority is:
	 *   1. Connections flagged with 'SERVER_STATUS_IN_TRANS', or 'autocommit=0' in combination with
	 *      'autocommit_false_is_transaction'.
	 *   2. Connections with 'autocommit=0' holding a 'SAVEPOINT'.
	 *   3. Connections with 'unknown transaction status', e.g: connections with errors.
	 * @param check_savepoint Used to also check for connections holding savepoints. See MySQL bug
	 *  https://bugs.mysql.com/bug.php?id=107875.
	 * @returns The hostgroup in which the connection was found, -1 in case no connection is found.
	 */
	//int FindOneActiveTransaction(bool check_savepoint = false);
	unsigned long long IdleTime();

	//void reset_all_backends();
	//void writeout();
	void Memory_Stats();
	void create_new_session_and_reset_connection(PgSQL_Data_Stream* _myds) override;
	PgSQL_Local_Reply handle_command_query_kill(PtrSize_t*);

	//void update_expired_conns(const std::vector<std::function<bool(PgSQL_Connection*)>>&);
	/**
	 * @brief Performs the final operations after current query has finished to be executed. It updates the session
	 *  'transaction_persistent_hostgroup', and updates the 'PgSQL_Data_Stream' and 'PgSQL_Connection' before
	 *  returning the connection back to the connection pool. After this operation the session should be ready
	 *  for handling new client connections.
	 *
	 * @param myds The 'PgSQL_Data_Stream' which status should be updated.
	 * @param myconn The 'PgSQL_Connection' which status should be updated, and which should be returned to
	 *   the connection pool.
	 * @param prepared_stmt_with_no_params specifies if the processed query was a prepared statement with no
	 *   params.
	 */
	void finishQuery(PgSQL_Data_Stream* myds, PgSQL_Connection* myconn, bool sticky_backend_connection);
	void generate_proxysql_internal_session_json(nlohmann::json&) override;
	bool known_query_for_locked_on_hostgroup(uint64_t);
	// known: a SET ProxySQL forwards on purpose because it cannot track it (an INTERVAL time zone).
	// It locks the hostgroup all the same, but is not logged as a parse failure.
	void unable_to_parse_set_statement(bool* lock_hostgroup, bool known = false);
	//bool has_any_backend();
	void detected_broken_connection(const char* file, unsigned int line, const char* func, const char* action, PgSQL_Connection* myconn, bool verbose = false);
	void generate_status_one_hostgroup(int hid, std::string& s);
	void set_previous_status_mode3(bool allow_execute = true);
	char* get_current_query(int max_length = -1);
	bool is_in_transaction() const;
	// Transaction status for the ReadyForQuery that follows an ErrorResponse raised by
	// ProxySQL itself, which the backend never saw: 'E' inside a transaction block, 'I'
	// otherwise. Poisons the session when the backend still holds the transaction open.
	// Call it before anything that discards the backend connection.
	char txn_state_for_local_error(bool backend_lost = false);
	bool txn_failed_on_backend();
	// Put the tracked SET variables back to their values at BEGIN (as ROLLBACK does)
	// for a transaction ProxySQL ends itself; drops the snapshot if no backend is attached.
	void rollback_tracked_txn_state();

private:
	// Make the transaction keyword tracker agree with the status 'myconn' reported at a
	// true cycle boundary (nothing left of the batch): no transaction when it is idle,
	// one when it is in a transaction block. Mid-batch the tracker is then the only
	// up-to-date answer, the status byte predating the batch (#6417).
	// 'failed': the statement just run failed (it never reached the tracker).
	void sync_txn_tracker_with_backend(PgSQL_Connection* myconn, bool mid_batch, bool failed = false);
	int32_t extract_pid_from_param(const PgSQL_Param_Value& param, uint16_t format) const;
	void send_parameter_error_response(const char* error_message, PGSQL_ERROR_CODES code = PGSQL_ERROR_CODES::ERRCODE_INVALID_TEXT_REPRESENTATION);
	bool handle_kill_success(int32_t pid, int tki, const char* digest_text, PgSQL_Connection* mc, PtrSize_t* pkt);
	bool handle_literal_kill_query(PtrSize_t* pkt, PgSQL_Connection* mc);

	friend class PgSQL_Session_PortalTeardownTest;  // test/tap/tests/unit/pgsql_named_portal_teardown_unit-t.cpp
	friend class PgSQL_Session_MultiStmtGuardTest;  // test/tap/tests/unit/pgsql_txn_state_unit-t.cpp
	friend class PgSQL_Session_RequestEndTest;      // test/tap/tests/unit/pgsql_txn_state_unit-t.cpp

#if defined(__clang__)
	template<typename SESS, typename DS, typename BE, typename THD>
	friend class Base_Session;
#else
	friend class Base_Session<PgSQL_Session, PgSQL_Data_Stream, PgSQL_Backend, PgSQL_Thread>;
#endif
};



#endif /* PROXYSQL_PGSQL_SESSION_H */
#endif // CLASS_BASE_SESSION_H
