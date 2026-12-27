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

/** @brief A prepared statement, shared by every client that prepared the same text with the same settings. */
struct PgSQL_Relay_Stmt {
	std::string name; ///< Its name on the backends.
	std::string body; ///< The Parse message after the name: query and parameter types.
	uint64_t settings; ///< See PgSQL_Relay::parse_settings.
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
	/// The backend was told to drop all of them and can still refuse, or it has some that it cannot use any more.
	void may_be_gone();
	/// A setting that matters to Parse can have changed in the cycle that is answered now. What was sent since then
	/// was prepared for the old value, and the backend can have read it with the new one.
	void settings_changed();
	/// The least recently used statement. Null if there is none.
	PgSQL_Relay_Stmt_Ptr oldest() const { return lru.empty() ? nullptr : lru.front().stmt; }
	/// How many the backend can have.
	size_t size() const { return lru.size(); }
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
	std::list<Entry> lru;     // PRESENT and UNSURE
	std::list<Entry> closing; // ABSENT, closed in a cycle that is still to be answered, oldest first
	std::unordered_map<std::string, std::list<Entry>::iterator> by_name;
	uint64_t sent { 1 }, answered { 0 };
};

/** @brief What the SET and RESET statements of one message change, see PgSQL_Session::relay_parse_changes(). */
struct PgSQL_Relay_Changes {
	struct Setting { int idx; bool reset; std::string value; };
	std::vector<Setting> settings;
	bool reset_application_name { false };
	bool set_application_name { false }; ///< After any reset of it.
	bool reset_all { false };
	bool reset_identity { false };  ///< DISCARD ALL also undoes SET ROLE and SET SESSION AUTHORIZATION.
	bool untracked { false };       ///< Changes something that cannot be applied to another backend.
	bool untracked_identity { false };
	bool uncertain { false };       ///< With 'untracked': which changes of the tracked settings stay is not known.
};
using PgSQL_Relay_Changes_Ptr = std::shared_ptr<const PgSQL_Relay_Changes>;

class PgSQL_Relay {
public:
	/// A cycle, up to its ReadyForQuery, that can have changed settings.
	struct Cycle {
		char status;
		bool error;
		bool rollback; ///< A ROLLBACK ran, or a COMMIT that ended as one.
		bool commit;
		bool several;  ///< It had more than one statement.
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

	/// A hash of the settings of the backend that change how PostgreSQL parses a statement: when it prepares it, it
	/// reads the literals in it, such as dates, and looks up the tables. Set before client_messages().
	uint64_t parse_settings { 0 };
	/// Stands for settings that are not known: what is prepared with them is not shared with other settings.
	static uint64_t unknown_settings();

	/// Forgets what was sent. The statements of the client stay.
	void reset();

private:
	enum Action : char { KEEP, DROP, AS_PARSE_COMPLETE };
	/// What executing a statement does, besides what the backend does with it.
	struct Execution {
		PgSQL_Relay_Changes_Ptr changes;
		bool drops_all { false }; // DISCARD ALL or DEALLOCATE ALL
		bool sets { false };      // SET or RESET of one of 'parse_settings'
		bool undoes_set { false }; // COMMIT, which ends a SET LOCAL, or ROLLBACK
		bool path_unclear { false }; // whether a SET LOCAL search_path is still in effect, such as after a ROLLBACK TO
		uint64_t local_path { 0 }; // a hash of a SET LOCAL search_path
	};
	struct Client_Stmt {
		PgSQL_Relay_Stmt_Ptr stmt; // null: there is no such statement
		Execution execution;
	};
	/// What a statement name of the client stands for. The backend skips a Parse or Close that follows an error,
	/// and by then the client can have sent more of them for the same name.
	struct Client_Name {
		Client_Stmt latest;    // once the backend has done all that was sent
		Client_Stmt confirmed; // by the replies so far
		uint64_t pending { 0 }; // the last Parse or Close that is still to be answered, 0 if there is none
	};
	/// What a message changes. It is undone if the backend skipped the message.
	struct Effect {
		PgSQL_Relay_Stmt_Ptr backend_stmt; // prepared or closed
		uint64_t backend_cycle { 0 };
		uint64_t client_change { 0 }; // number of a Parse or Close of 'client_name', which then is 'client_stmt'
		std::string client_name;
		Client_Stmt client_stmt;
		// Of a whole cycle:
		bool sets { false }; // one of 'parse_settings' can have changed
		bool several { false }; // see Cycle
		uint64_t all_dropped { 0 }; // number of a change that dropped all the statements of the client
		std::vector<PgSQL_Relay_Changes_Ptr> changes;
	};
	/// A reply that must come, in order: ParseComplete, CloseComplete or ReadyForQuery.
	struct Expected {
		char reply;
		Action action;
		std::unique_ptr<Effect> effect;
	};
	std::vector<Expected> expected;
	size_t first { 0 }; // of the ones still to come in 'expected'
	std::unordered_map<std::string, Client_Name> client_stmts;
	uint64_t client_changes { 0 };
	uint64_t cycle_dropped { 0 }; // see Effect::all_dropped
	bool cycle_sets { false };    // see Effect::sets
	bool transaction_sets { false }; // the same for the transaction so far
	uint64_t local_path { 0 };       // of this transaction. It is not in 'parse_settings', as it is not reported
	unsigned pending_sets { 0 };  // cycles with those that are still to be answered

	unsigned pending_replies { 0 };
	// Extended-query messages were sent after the last of those: their work and their replies belong to
	// this client until its next Sync.
	bool unsynced { false };
	// The last cycle is one Execute directly followed by its Sync, and that Execute started a
	// COPY FROM STDIN. See backend_messages().
	bool execute_sync { false };
	bool copy_sync { false };
	unsigned executes { 0 };
	char last_message { 0 };
	bool error { false }, rollback { false }, commit { false };

	Execution unnamed; // the unnamed statement
	std::unordered_map<std::string, Execution> portals; // the ones with something to note when they are executed
	std::vector<PgSQL_Relay_Changes_Ptr> cycle_changes; // executed

	Effect* expect(char reply, Action action, bool effect);
	void change_client_stmt(const std::string& name, const Client_Stmt& stmt);
	void client_change_answered(const Effect& effect, bool done);
	void drop_all_sent(PgSQL_Relay_Backend_Stmts& backend);
	void change_local_path(uint64_t path, bool undoes_set, bool unclear);
	void drop_all_answered(uint64_t change);
	void sets_answered(const Effect& effect, PgSQL_Relay_Backend_Stmts& backend);
	void close(const PgSQL_Relay_Stmt_Ptr& stmt, PgSQL_Relay_Backend_Stmts& backend, std::string& out);
	Action take(char reply);
	/// Makes sure that the backend has a statement, or prepares it 'again'. 'action' is for the reply, if there is one.
	/// Returns whether it was prepared now.
	bool prepare(const PgSQL_Relay_Stmt_Ptr& stmt, Action action, PgSQL_Relay_Backend_Stmts& backend,
		unsigned max_stmts, std::string& out, bool again = false);
	void all_statements_gone(PgSQL_Relay_Backend_Stmts& backend);
};

#endif // __CLASS_PGSQL_RELAY_H
