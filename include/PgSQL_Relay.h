#ifndef __CLASS_PGSQL_RELAY_H
#define __CLASS_PGSQL_RELAY_H

#include <functional>
#include <list>
#include <memory>
#include <string>
#include <unordered_map>
#include <vector>

/**
 * @brief The messages of a client that shares backends one transaction at a time.
 * @details Messages are passed on as they are, with one exception: named prepared statements. A client
 *   prepares a statement once and can then execute it on any backend, so its name is replaced with one that
 *   depends only on the statement, and the statement is prepared on a backend that does not have it yet.
 *   This class has no I/O and knows nothing of sessions: see PgSQL_Session::relay_*.
 */

/** @brief A prepared statement, shared by every client that prepared the same text. */
struct PgSQL_Relay_Stmt {
	std::string name; ///< Its name on the backends.
	std::string body; ///< The Parse message after the name: query and parameter types.
	~PgSQL_Relay_Stmt();
};
using PgSQL_Relay_Stmt_Ptr = std::shared_ptr<const PgSQL_Relay_Stmt>;

/**
 * @brief The relayed statements that exist on one backend connection, least recently used first.
 * @details The backend skips what follows an error, up to the end of the cycle (the next Sync). So a change made in
 *   a cycle that is still to be answered is certain for the rest of that cycle only: messages of a later cycle
 *   cannot rely on it.
 */
class PgSQL_Relay_Backend_Stmts {
public:
	enum State : char { ABSENT, PRESENT, UNSURE };
	/// Whether the backend has the statement when it reads the next message. It becomes the most recently used.
	State use(const std::string& name);
	void prepared(const PgSQL_Relay_Stmt_Ptr& stmt);
	void closed(const std::string& name);
	/// The backend skipped a change that was made in that cycle.
	void skipped(const PgSQL_Relay_Stmt_Ptr& stmt, uint64_t cycle);
	/// The least recently used statement. Null if there is none.
	PgSQL_Relay_Stmt_Ptr oldest() const;
	/// How many the backend can have.
	size_t size() const { return kept; }
	void clear();

	uint64_t cycle() const { return sent; }
	void cycle_sent() { ++sent; }
	void cycle_answered(bool idle);
private:
	struct Entry {
		PgSQL_Relay_Stmt_Ptr stmt;
		State state;
		uint64_t changed; // the cycle of the last change
	};
	std::list<Entry> lru; // PRESENT and UNSURE ones, and those closed in a cycle that is still to be answered
	std::unordered_map<std::string, std::list<Entry>::iterator> by_name;
	size_t kept { 0 };
	uint64_t sent { 1 }, answered { 0 };
	void set(const PgSQL_Relay_Stmt_Ptr& stmt, State state, uint64_t changed);
	void erase(std::list<Entry>::iterator entry);
};

/** @brief What the SET and RESET statements of one message change, see PgSQL_Session::relay_parse_changes(). */
struct PgSQL_Relay_Changes {
	struct Setting { int idx; bool reset; std::string value; };
	std::vector<Setting> settings;
	bool reset_application_name { false };
	bool reset_all { false };
	bool reset_identity { false };  ///< DISCARD ALL also undoes SET ROLE and SET SESSION AUTHORIZATION.
	bool untracked { false };       ///< Changes something that cannot be applied to another backend.
	bool untracked_identity { false };
};
using PgSQL_Relay_Changes_Ptr = std::shared_ptr<const PgSQL_Relay_Changes>;

class PgSQL_Relay {
public:
	/// A cycle, up to its ReadyForQuery, that can have changed settings.
	struct Cycle {
		char status;
		bool error;
		bool rollback; ///< A ROLLBACK ran, or a COMMIT that ended as one.
		std::vector<PgSQL_Relay_Changes_Ptr> changes;
	};
	/// Finds the changes in the text of a query. Null when they are not tracked.
	using Parse_Changes = std::function<PgSQL_Relay_Changes_Ptr(const char* query)>;

	/**
	 * @brief Takes complete messages on their way to the backend.
	 * @param max_stmts The most statements to keep prepared on a backend.
	 * @param out Set to what must be sent instead, only when the function returns true.
	 * @return False if the messages can be sent as they are.
	 */
	bool client_messages(const char* data, unsigned size, PgSQL_Relay_Backend_Stmts& backend, unsigned max_stmts,
		const Parse_Changes& parse_changes, std::string& out);
	/// Takes complete messages on their way to the client, and edits them in place. It never makes them longer.
	void backend_messages(char* data, unsigned& size, PgSQL_Relay_Backend_Stmts& backend);
	/// Whether backend_messages() must see a message other than ReadyForQuery. Without one of these a
	/// ReadyForQuery only needs cycle_ended().
	bool concerns(const char* message, unsigned length) const;
	void cycle_ended(char status, PgSQL_Relay_Backend_Stmts& backend);

	/// Nothing sent to the backend is still to be answered, or belongs to a transaction with no Sync yet.
	bool idle() const { return !pending_replies && !unsynced; }
	/// Messages sent that the backend can still answer with a ReadyForQuery: Query, FunctionCall and Sync.
	/// It can be too high (after an error the backend skips to the next Sync), which only keeps the backend
	/// with this client. It must never be too low: the backend would be released with replies still to come,
	/// and the next client gets them.
	unsigned pending() const { return pending_replies; }

	/// The cycles that ended, oldest first. The caller takes them.
	std::vector<Cycle> cycles;
	/// Report every cycle, not only those with changes: a rollback has something to undo.
	bool report_cycles { false };

	/// Forgets what was sent. The statements of the client stay.
	void reset();

private:
	enum Action : char { KEEP, DROP, AS_PARSE_COMPLETE };
	struct Client_Stmt {
		PgSQL_Relay_Stmt_Ptr stmt;
		PgSQL_Relay_Changes_Ptr changes;
	};
	/// What to undo if the backend skipped the message, because one before it failed.
	struct Undo {
		PgSQL_Relay_Stmt_Ptr backend_stmt; // prepared or closed
		uint64_t backend_cycle { 0 };
		std::string client_name;
		Client_Stmt client_prepared, client_closed;
		std::vector<PgSQL_Relay_Changes_Ptr> changes;
	};
	/// A reply that must come, in order: ParseComplete, CloseComplete or ReadyForQuery.
	struct Expected {
		char reply;
		Action action;
		std::unique_ptr<Undo> undo;
	};
	std::vector<Expected> expected;
	size_t first { 0 }; // of the ones still to come in 'expected'
	std::unordered_map<std::string, Client_Stmt> client_stmts;

	unsigned pending_replies { 0 };
	// Extended-query messages were sent after the last of those: their work and their replies belong to
	// this client until its next Sync.
	bool unsynced { false };
	// The last cycle is one Execute directly followed by its Sync, and that Execute started a
	// COPY FROM STDIN. See copy_started().
	bool execute_sync { false };
	bool copy_sync { false };
	unsigned executes { 0 };
	char last_message { 0 };
	bool error { false }, rollback { false };

	PgSQL_Relay_Changes_Ptr unnamed_changes;
	std::vector<PgSQL_Relay_Changes_Ptr> bound_changes, cycle_changes;

	Undo* expect(char reply, Action action, bool undo);
	void close(const PgSQL_Relay_Stmt_Ptr& stmt, PgSQL_Relay_Backend_Stmts& backend, std::string& out);
	Action take(char reply);
	/// Makes sure that the backend has a statement. 'action' is for the reply, if there is one.
	/// Returns whether it was prepared now.
	bool prepare(const PgSQL_Relay_Stmt_Ptr& stmt, Action action, PgSQL_Relay_Backend_Stmts& backend,
		unsigned max_stmts, std::string& out);
	void revert(Undo& undo, PgSQL_Relay_Backend_Stmts& backend);
	void all_statements_gone(PgSQL_Relay_Backend_Stmts& backend);
};

#endif // __CLASS_PGSQL_RELAY_H
