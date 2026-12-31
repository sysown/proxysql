#ifndef PGSQL_EXPLICIT_TRANSACTION_STATE_MANAGER_H
#define PGSQL_EXPLICIT_TRANSACTION_STATE_MANAGER_H
#include <string>
#include <vector>
#include <algorithm>
#include "proxysql.h"
#include "cpp.h"
#include "PgSQL_Connection.h"

#ifndef PROXYJSON
#define PROXYJSON
#include "../deps/json/json_fwd.hpp"
#endif // PROXYJSON

/**
 * @struct PgSQL_Variable_Snapshot
 * @brief Represents a snapshot of PostgreSQL variables during a transaction.
 *
 * This structure is used to store the state of PostgreSQL variables, including
 * their values and hash representations, at a specific point in time during a transaction.
 */
struct PgSQL_Variable_Snapshot {
	char* var_value[PGSQL_NAME_LAST_HIGH_WM] = {}; // Not using smart pointers because we need fine-grained control over hashing when values change
	uint32_t var_hash[PGSQL_NAME_LAST_HIGH_WM] = {};
	// The values are the client's, and the backend's too but for an application_name kept in ProxySQL: a reset
	// earlier in the same frame or Query left the backend at its start value, and no sync has replaced it yet.
	bool backend_name_reset = false;
};

/**
 * @struct TxnCmd
 * @brief Represents a transaction command type begin executed and its associated metadata.
 *
 */
struct TxnCmd {
    /**
     * @enum Type
     * @brief Enumerates the types of transaction commands.
     */
    enum Type { 
        UNKNOWN = -1, 
        BEGIN, 
        COMMIT, 
        ROLLBACK, 
        SAVEPOINT, 
        RELEASE, 
        ROLLBACK_TO,
        ROLLBACK_AND_CHAIN,
        COMMIT_AND_CHAIN
    } type = Type::UNKNOWN;
    std::string savepoint; //< The name of the savepoint, if applicable.
};

/**
 * @class PgSQL_TxnCmdParser
 * @brief Parses transaction-related commands for PostgreSQL.
 *
 * This class is responsible for tokenizing and interpreting transaction-related
 * commands such as BEGIN, COMMIT, ROLLBACK, SAVEPOINT, etc.
 */
class PgSQL_TxnCmdParser {
public:
    PgSQL_TxnCmdParser() noexcept { tokens.reserve(16); }
    ~PgSQL_TxnCmdParser() noexcept = default;

    TxnCmd parse(std::string_view input) noexcept;

    // Whether parse() reads `text` (one statement, NUL-terminated) as it reads its digest, so the digest can be
    // skipped: no comment (the digest drops it) and no literal (the digest turns E'', $$ .. $$ or U&'' into the
    // '?' parse() expects).
    static bool reads_as_digest(const char* text) noexcept;

    // False when parse() of the digest of `text` is UNKNOWN for sure, told from the first word of the query alone:
    // without a digest (query_digests off) it saves building one for each statement. Anything unclear is true.
    static bool may_be_txn_command(std::string_view text) noexcept;

private:
    std::vector<std::string_view> tokens;

    TxnCmd parse_rollback(size_t& pos) noexcept;
    TxnCmd parse_savepoint(size_t& pos) noexcept;
    TxnCmd parse_release(size_t& pos) noexcept;
    TxnCmd parse_start(size_t& pos) noexcept;

    // Helpers
    inline static bool iequals(std::string_view a, std::string_view b) noexcept {
        if (a.size() != b.size()) return false;
        for (size_t i = 0; i < a.size(); ++i) {
            char ca = a[i];
            char cb = b[i];
            if (ca >= 'A' && ca <= 'Z') ca += 32;
            if (cb >= 'A' && cb <= 'Z') cb += 32;
            if (ca != cb) return false;
        }
        return true;
    }

    inline static bool contains(std::vector<std::string_view>&& list, std::string_view value) noexcept {
        for (const auto& item : list) if (iequals(item, value)) return true;
        return false;
    }
};

/**
 * @class PgSQL_ExplicitTxnStateMgr
 * @brief Manages the state of explicit transactions in PostgreSQL.
 *
 * This class is responsible for handling explicit transaction commands such as
 * BEGIN, COMMIT, ROLLBACK, SAVEPOINT, and managing the associated state.
 */
class PgSQL_ExplicitTxnStateMgr {
public:
	PgSQL_ExplicitTxnStateMgr(PgSQL_Session* sess);
	~PgSQL_ExplicitTxnStateMgr();

    // input: the statement's digest. raw: its own text, which savepoint names are read from (a digest
    // can lowercase them or turn their digits into '?'); empty: the session's current statement
    // (PgSQL_Session::current_statement_text()), and failing that input.
    bool handle_transaction(std::string_view input);
    bool handle_transaction(std::string_view input, std::string_view raw);
	int get_savepoint_count() const { return savepoint.size(); }
    // An explicit transaction: BEGIN seen, or the backend reported one. Not the implicit snapshot.
    bool is_in_transaction() const { return !transaction_state.empty() && implicit == false; }
    // PostgreSQL runs an extended frame's statements in one implicit transaction: a later error in
    // the frame rolls back a SET it ran. Taken when an extended SET is applied outside a transaction,
    // so only frames that change a tracked setting pay for it. A BEGIN later in the frame makes it the
    // transaction's own snapshot, as PostgreSQL makes the earlier statements part of that transaction;
    // a COMMIT or ROLLBACK in the frame ends it, and the next SET takes a new one.
    // No-op inside a transaction or while an implicit snapshot exists.
    void begin_implicit();
    bool has_implicit() const { return implicit; }
    // Any snapshot, explicit or implicit: a statement can then put the settings back.
    bool has_snapshot() const { return !transaction_state.empty(); }
    // At the frame's end with the backend idle. failed: both copies go back to the snapshot, only the client's
    // without backend_too (no backend ran the frame's statements, or its connection is dropped).
    void resolve_implicit(bool failed, bool backend_too = true);
    // At the frame's end with the backend in a transaction: it becomes that transaction's snapshot.
    void adopt_implicit() { implicit = false; }
    // The backend reported the transaction aborted ('E') at a cycle boundary. PostgreSQL answers a
    // COMMIT, END or PREPARE TRANSACTION there with ROLLBACK, so the tracker rolls back instead.
    // A successful ROLLBACK TO clears the aborted state, as in PostgreSQL.
    // Entering it, both copies take the innermost snapshot, as PostgreSQL's abort puts the settings back.
    void set_aborted(bool aborted) {
        if (aborted && this->aborted == false) restore_innermost();
        this->aborted = aborted;
    }
    // Cleared as soon as the backend runs a COMMIT, ROLLBACK or ROLLBACK TO, also mid-frame.
    bool is_aborted() const { return aborted; }
    void reset_state();
    // Make the tracker agree with the backend's own transaction status, read at a
    // cycle boundary: end the tracked transaction when it is idle, open one the keywords
    // never showed ('SELECT 1; BEGIN', COMMIT AND CHAIN) when it is in one.
    // 'ended_by' says how a tracked transaction the backend no longer has came to end:
    // 'R' rolled back (the tracked SET variables go back to their values at BEGIN, as
    // PostgreSQL put them back), 'C' committed (they are kept), 0 unknown (they are kept,
    // and the ones changed since BEGIN are re-sent to the backend before its next use,
    // since its own values cannot be known).
    void sync_with_backend(bool backend_in_txn, char ended_by = 0);
    // How the statements of `digest` last end a transaction: 'R' for ROLLBACK / ABORT,
    // 'C' for COMMIT / END, 0 for neither or when the digest cannot be followed to its
    // end. ROLLBACK TO SAVEPOINT and the PREPARED forms end no transaction block.
    static char txn_end_in_digest(const char* digest);
    // Whether running the statements of `digest` could have made a transaction's work durable:
    // a COMMIT (any form), END, or PREPARE TRANSACTION. A digest that cannot be followed to its
    // end counts as one, so a caller asking about a COMMIT that got no reply errs on the safe side.
    static bool commit_in_digest(const char* digest);
    /**
     * @brief Like commit_in_digest(), for a statement's own text.
     *
     * A stored digest may be missing or cut short, even under the current
     * query_digests_max_query_length, so the query text is digested in full here. If that cannot
     * be done the answer is true: a COMMIT that may have taken effect must not be reported as an
     * aborted transaction.
     *
     * @param query The statement's own text (NUL-terminated), or NULL.
     */
    static bool commit_in_query(const char* query);
    void fill_internal_session(nlohmann::json& j);

private:
	PgSQL_Session* session;
	std::vector<PgSQL_Variable_Snapshot> transaction_state;
	std::vector<std::string> savepoint;
	bool implicit = false; // transaction_state holds only the implicit snapshot (begin_implicit())
	bool aborted = false;
	PgSQL_TxnCmdParser tx_parser;
	std::string_view savepoint_raw;   // handle_transaction(input, raw) only: raw, for handle_savepoint_cmd()
	// handle_transaction(input, raw) only, a statement of a multi-statement query (D8): there `X; COMMIT` with no
	// transaction in progress is valid (PostgreSQL warns the client), so ProxySQL logs it at debug level.
	bool in_multi_stmt = false;

    void start_transaction();
    void commit();
    void rollback(bool rollback_and_chain);
    void restore_snapshot(const PgSQL_Variable_Snapshot& var_snapshot, bool backend_too = true);
    void restore_innermost();
    __attribute__((noinline)) bool handle_savepoint_cmd(TxnCmd& cmd);
    bool add_savepoint(std::string_view name);
    bool rollback_to_savepoint(std::string_view name);
    bool release_savepoint(std::string_view name);
    int find_savepoint(std::string_view name) const;

	static void reset_variable_snapshot(PgSQL_Variable_Snapshot& var_snapshot) noexcept;
};

#endif // PGSQL_EXPLICIT_TRANSACTION_STATE_MANAGER_H
