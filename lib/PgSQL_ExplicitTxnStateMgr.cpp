#include "PgSQL_ExplicitTxnStateMgr.h"
#include "proxysql.h"
#include "PgSQL_Session.h"
#include "PgSQL_Data_Stream.h"
#include "PgSQL_Connection.h"
#include "c_tokenizer.h"

extern class PgSQL_Variables pgsql_variables;

PgSQL_ExplicitTxnStateMgr::PgSQL_ExplicitTxnStateMgr(PgSQL_Session* sess) : session(sess) {
	
}

PgSQL_ExplicitTxnStateMgr::~PgSQL_ExplicitTxnStateMgr() {
    reset_state();
}

void PgSQL_ExplicitTxnStateMgr::reset_variable_snapshot(PgSQL_Variable_Snapshot& var_snapshot) noexcept {
	for (int idx = 0; idx < PGSQL_NAME_LAST_HIGH_WM; idx++) {
		if (var_snapshot.var_value[idx]) {
			free(var_snapshot.var_value[idx]);
			var_snapshot.var_value[idx] = nullptr;
		}
		var_snapshot.var_hash[idx] = 0;
	}
}

static bool backend_name_is_reset(const PgSQL_Session* session) {
	const PgSQL_Data_Stream* server = session->mybe ? session->mybe->server_myds : nullptr;
	return server && server->myconn &&
		server->myconn->var_hash[PGSQL_APPLICATION_NAME] == server->myconn->startup_parameters_hash[PGSQL_APPLICATION_NAME];
}

void verify_server_variables(PgSQL_Session* session) {
#ifdef DEBUG
    for (int idx = 0; idx < PGSQL_NAME_LAST_LOW_WM; idx++) {
        const char* conn_param_status = session->mybe->server_myds->myconn->get_pg_parameter_status(pgsql_tracked_variables[idx].set_variable_name);
        const char* param_value = session->mybe->server_myds->myconn->variables[idx].value;
        if (conn_param_status && param_value) {
            //assert(strcmp(conn_param_status, param_value) == 0);
            if (strcmp(conn_param_status, param_value) != 0) {
				// This isn’t actually a bug, but it can occur in an edge case — for example, when a COPY FROM STDIN fails.
				// In that situation, the ParameterStatus message sent from the server is received and forwarded to the client
				// via fast-forwarding, so the internal ParameterStatus in libpq isn’t updated.
				proxy_warning("Server variable '%s' mismatch. Parameter status value: '%s', Expected value: '%s'\n",
                    pgsql_tracked_variables[idx].set_variable_name,
                    conn_param_status,
                    param_value);
            }
        }
    }
#endif
}

// Whether a transaction is open is recorded here from the FIRST WORD of each query, so it is a
// guess. The backend's own answer can legitimately differ: a client sending "SELECT 1; BEGIN;"
// leaves a transaction this never saw, and tracking is skipped entirely for a hostgroup-pinned
// session and when query digests are off. The handlers below warn and give up when the two
// disagree; they must not assert that they agree, because that aborts the proxy on ordinary SQL.
void PgSQL_ExplicitTxnStateMgr::start_transaction() {
    if (transaction_state.empty() == false) {
        if (implicit) {
            // The frame's statements before the BEGIN belong to the transaction it opens.
            implicit = false;
            return;
        }
        // Transaction already started, do nothing and return
		proxy_warning("Received BEGIN command. There is already a transaction in progress\n");
        return;
    }

    assert(session->client_myds && session->client_myds->myconn);

    PgSQL_Variable_Snapshot var_snapshot{};

    // check if already in transaction, if yes then do nothing
    for (int idx = 0; idx < PGSQL_NAME_LAST_HIGH_WM; idx++) {
        
		uint32_t hash = pgsql_variables.client_get_hash(session, idx);
        if (hash != 0) {
            var_snapshot.var_hash[idx] = hash;
            var_snapshot.var_value[idx] = strdup(pgsql_variables.client_get_value(session, idx));
        } else {
            assert(idx >= PGSQL_NAME_LAST_LOW_WM); // Critical parameters/variables cannot be null
			// no need to store the value
            //var_snapshot.var_hash[idx] = 0;
            //var_snapshot.var_value[idx] = NULL;
        }
    }
    var_snapshot.backend_name_reset = backend_name_is_reset(session);
    transaction_state.emplace_back(std::move(var_snapshot));
}

void PgSQL_ExplicitTxnStateMgr::begin_implicit() {
	if (transaction_state.empty() == false) return;
	start_transaction();
	implicit = true;
}

void PgSQL_ExplicitTxnStateMgr::resolve_implicit(bool failed, bool backend_too) {
	if (implicit == false) return;
	if (failed) {
		if (backend_too && session->mybe && session->mybe->server_myds && session->mybe->server_myds->myconn) {
			rollback(false);
			return;
		}
		restore_snapshot(transaction_state.front(), false);
	}
	reset_state();
}

void PgSQL_ExplicitTxnStateMgr::commit() {
    if (aborted) {
        // PostgreSQL ends an aborted transaction with a rollback (tag ROLLBACK), AND CHAIN included:
        // handle_transaction() then opens the chained transaction's snapshot.
        rollback(false);
        return;
    }
    if (transaction_state.empty()) {
        if (in_multi_stmt) {
            proxy_debug(PROXY_DEBUG_MYSQL_COM, 5, "COMMIT in a multi-statement query with no transaction in progress\n");
        } else {
            proxy_warning("Received COMMIT command. There is no transaction in progress\n");
        }
        return;
    }

    assert(session->client_myds && session->client_myds->myconn);
	
    for (auto& tran_state : transaction_state) {
        reset_variable_snapshot(tran_state);
    }
    transaction_state.clear();
    savepoint.clear();
    implicit = false;
    verify_server_variables(session);
}

// Both copies take the snapshot's values: what ROLLBACK, ROLLBACK TO and an abort leave on the backend.
// backend_too: false when no backend, or none attached now, ran the transaction.
void PgSQL_ExplicitTxnStateMgr::restore_snapshot(const PgSQL_Variable_Snapshot& var_snapshot, bool backend_too) {
    for (int idx = 0; idx < PGSQL_NAME_LAST_HIGH_WM; idx++) {
        uint32_t hash = var_snapshot.var_hash[idx];
        if (hash != 0) {
            uint32_t client_hash = pgsql_variables.client_get_hash(session, idx);
            uint32_t server_hash = backend_too ? pgsql_variables.server_get_hash(session, idx) : hash;

            // A partial DateStyle SET takes the part it lacks from current_datestyle: it follows the client copy.
            if (idx == PGSQL_DATESTYLE)
                session->current_datestyle = PgSQL_DateStyle_Util::parse_datestyle(var_snapshot.var_value[idx]);

            // The two can differ here: a connection reset is put off while a transaction is
            // open. ROLLBACK puts the backend back to its value at BEGIN, which is the snapshot,
            // so both take it.
            if (hash == client_hash && hash == server_hash)
                continue;

            pgsql_variables.client_set_hash_and_value(session, idx, var_snapshot.var_value[idx], hash);
            if (backend_too) pgsql_variables.server_set_hash_and_value(session, idx, var_snapshot.var_value[idx], hash);
        } else {
            assert(idx >= PGSQL_NAME_LAST_LOW_WM); // Critical parameters/variables cannot be null
            pgsql_variables.client_reset_value(session, idx, false);
            if (backend_too) pgsql_variables.server_reset_value(session, idx, false);
        }
    }
    // Where that is not the client's name, the next sync sends it again.
    if (backend_too && var_snapshot.backend_name_reset) session->mybe->server_myds->myconn->record_start_value(PGSQL_APPLICATION_NAME);
    // ROLLBACK, ROLLBACK TO, the abort restore, an aborted COMMIT and resolve_implicit(true) all land
    // here: the client copy changed, and libpq mode reports it at the next ReadyForQuery.
    session->settings_report_pending = true;
    // reuse of connection that has extra param set in connection
    session->client_myds->myconn->reorder_dynamic_variables_idx();
	if (backend_too && session->mybe) {
		session->mybe->server_myds->myconn->reorder_dynamic_variables_idx();

        verify_server_variables(session);
	}
}

void PgSQL_ExplicitTxnStateMgr::restore_innermost() {
	// PostgreSQL puts the settings back at the abort itself (AbortTransaction, AbortSubTransaction): to
	// the newest savepoint's values, else to BEGIN's. Nothing is popped: ROLLBACK [TO] or COMMIT repeat it.
	if (transaction_state.empty() || session->client_myds == NULL || session->client_myds->myconn == NULL ||
		session->mybe == NULL || session->mybe->server_myds == NULL || session->mybe->server_myds->myconn == NULL) {
		return;
	}
	restore_snapshot(transaction_state.back());
}

void PgSQL_ExplicitTxnStateMgr::rollback(bool rollback_and_chain) {
    aborted = false;

    if (transaction_state.empty()) {
        if (in_multi_stmt) {
            proxy_debug(PROXY_DEBUG_MYSQL_COM, 5, "ROLLBACK in a multi-statement query with no transaction in progress\n");
        } else {
            proxy_warning("Received ROLLBACK command. There is no transaction in progress\n");
        }
        return;
    }

    assert(session->client_myds && session->client_myds->myconn);

    restore_snapshot(transaction_state.front());

    // Handle transaction state cleanup based on rollback type
    if (rollback_and_chain) {
        // For ROLLBACK AND CHAIN: keep only initial snapshot, remove savepoint snapshots
        while (transaction_state.size() > 1) {
            reset_variable_snapshot(transaction_state.back());
            transaction_state.pop_back();
        }
    }
    else {
        // For regular ROLLBACK: clear all snapshots
        for (auto& tran_state : transaction_state) {
            reset_variable_snapshot(tran_state);
        }
        transaction_state.clear();
    }

    savepoint.clear();
    implicit = false; // AND CHAIN opens an explicit transaction
}

// The newest savepoint of that name, as PostgreSQL searches; names are already folded (parser).
int PgSQL_ExplicitTxnStateMgr::find_savepoint(std::string_view name) const {
	for (size_t idx = savepoint.size(); idx-- > 0;) {
		if (savepoint[idx] == name) return idx;
	}
	return -1;
}

bool PgSQL_ExplicitTxnStateMgr::rollback_to_savepoint(std::string_view name) {
	
    if (transaction_state.empty()) {
        proxy_warning("Received ROLLBACK TO SAVEPOINT '%s' command. There is no transaction in progress\n", name.data());
        return false;
    }
    
    assert(session && session->client_myds && session->client_myds->myconn);

    const int tran_state_idx = find_savepoint(name);
	if (tran_state_idx == -1) {
        proxy_warning("Savepoint '%s' not found.\n", name.data());
		return false;
    };

    assert(tran_state_idx + 1 < (int)transaction_state.size());

	// The copies can differ while a connection reset is put off; see restore_snapshot().
	restore_snapshot(transaction_state[tran_state_idx+1]);

	// PostgreSQL keeps the savepoint rolled back to (a new one of the same name, at the same values).
    for (size_t idx = tran_state_idx + 2; idx < transaction_state.size(); idx++) {
        reset_variable_snapshot(transaction_state[idx]);
    }
	transaction_state.resize(tran_state_idx + 2);
	savepoint.resize(tran_state_idx + 1);

    return true;
}

bool PgSQL_ExplicitTxnStateMgr::release_savepoint(std::string_view name) {

    if (transaction_state.empty()) {
        proxy_warning("Received RELEASE SAVEPOINT '%s' command. There is no transaction in progress\n", name.data());
        return false;
    }

    assert(session->client_myds && session->client_myds->myconn);

    const int tran_state_idx = find_savepoint(name);
    if (tran_state_idx == -1) {
        proxy_warning("SAVEPOINT '%s' not found.\n", name.data());
        return false;
    };
    
    for (size_t idx = tran_state_idx + 1; idx < transaction_state.size(); idx++) {
        reset_variable_snapshot(transaction_state[idx]);
    }
    transaction_state.resize(tran_state_idx + 1);
    savepoint.resize(tran_state_idx);

    return true;
}

bool PgSQL_ExplicitTxnStateMgr::add_savepoint(std::string_view name) {

    if (transaction_state.empty()) {
        proxy_warning("Received SAVEPOINT '%s' command. There is no transaction in progress\n", name.data());
        return false;
    }

    assert(session && session->client_myds && session->client_myds->myconn);

    // A name already in use is pushed again, as PostgreSQL does: the newest one is found first.
    PgSQL_Variable_Snapshot var_snapshot{};

	for (int idx = 0; idx < PGSQL_NAME_LAST_HIGH_WM; idx++) {
		uint32_t hash = pgsql_variables.client_get_hash(session, idx);
		if (hash != 0) {
            var_snapshot.var_hash[idx] = hash;
            var_snapshot.var_value[idx] = strdup(pgsql_variables.client_get_value(session, idx));
		}
	}
    var_snapshot.backend_name_reset = backend_name_is_reset(session);
    transaction_state.emplace_back(std::move(var_snapshot));
	savepoint.emplace_back(name);
    assert((transaction_state.size() - 1) == savepoint.size());

    return true;
}

void PgSQL_ExplicitTxnStateMgr::fill_internal_session(nlohmann::json& j) {
    if (transaction_state.empty()) return;

    auto& initial_state = j["initial_state"];

    for (int idx = 0; idx < PGSQL_NAME_LAST_HIGH_WM; idx++) {
		uint32_t hash = transaction_state[0].var_hash[idx];
		if (hash != 0) {
            initial_state[pgsql_tracked_variables[idx].set_variable_name] = transaction_state[0].var_value[idx];
		}
    }

    if (savepoint.empty()) return;

    for (size_t idx = 0; idx < savepoint.size(); idx++) {
        // A name used twice shows its newest snapshot alone, the one ROLLBACK TO uses: nothing of the older one.
        auto& savepoint_json = j["savepoints"][savepoint[idx]];
        savepoint_json = nlohmann::json::object();
        int tran_state_idx = idx + 1;
        for (int idx2 = 0; idx2 < PGSQL_NAME_LAST_HIGH_WM; idx2++) {
            uint32_t hash = transaction_state[tran_state_idx].var_hash[idx2];
            if (hash != 0) {
                savepoint_json[pgsql_tracked_variables[idx2].set_variable_name] = transaction_state[tran_state_idx].var_value[idx2];
            }
        }
    }
}

// raw is parked in a member rather than passed down, so the one-argument call every statement makes
// keeps nothing alive across parse().
bool PgSQL_ExplicitTxnStateMgr::handle_transaction(std::string_view input, std::string_view raw) {
	savepoint_raw = raw;
	in_multi_stmt = true;
	const bool r = handle_transaction(input);
	savepoint_raw = {};
	in_multi_stmt = false;
	return r;
}

bool PgSQL_ExplicitTxnStateMgr::handle_transaction(std::string_view input) {
	TxnCmd cmd = tx_parser.parse(input);
    switch (cmd.type) {
    case TxnCmd::BEGIN:
        start_transaction();
        break;
    case TxnCmd::COMMIT:
        commit();
        break;
    case TxnCmd::COMMIT_AND_CHAIN: {
        // PostgreSQL is in the next transaction at once: a SAVEPOINT after it in the same frame needs its snapshot.
        const bool open = transaction_state.empty() == false;
        commit();
        if (open) start_transaction();
        break;
    }
    case TxnCmd::ROLLBACK:
        rollback(false);
        break;
	case TxnCmd::ROLLBACK_AND_CHAIN:
        rollback(true);
        break;
    case TxnCmd::SAVEPOINT:
    case TxnCmd::RELEASE:
    case TxnCmd::ROLLBACK_TO:
        return handle_savepoint_cmd(cmd);
	default:
		// Unknown command
        return false;
    }
	return true;
}

// Out of line (noinline): its string locals would otherwise enlarge handle_transaction()'s frame,
// which every statement pays.
bool PgSQL_ExplicitTxnStateMgr::handle_savepoint_cmd(TxnCmd& cmd) {
    const std::string_view raw = savepoint_raw.empty() && session ? session->current_statement_text() : savepoint_raw;
    if (raw.empty() == false) {
        // The name as written. NUL-terminated copy (the text may not be), past leading comments.
        const std::string text(raw);
        const char* stmt = pgsql_stmt_skip_lead(text.c_str(), NULL);
        TxnCmd from_text = stmt ? tx_parser.parse(stmt) : TxnCmd{};
        if (from_text.type == cmd.type) cmd.savepoint = std::move(from_text.savepoint);
    }
    if (cmd.type == TxnCmd::SAVEPOINT) return add_savepoint(cmd.savepoint);
    if (cmd.type == TxnCmd::RELEASE) return release_savepoint(cmd.savepoint);
    aborted = false; // it reached here because the backend ran it: no longer aborted
    return rollback_to_savepoint(cmd.savepoint);
}

void PgSQL_ExplicitTxnStateMgr::reset_state() {

    for (auto& tran_state : transaction_state) {
        reset_variable_snapshot(tran_state);
    }
    transaction_state.clear();
    savepoint.clear();
    implicit = false;
    aborted = false;
}

char PgSQL_ExplicitTxnStateMgr::txn_end_in_digest(const char* digest) {
	char kind = 0;
	const char* lost = NULL;
	for (const char* stmt = pgsql_stmt_skip_lead(digest, &lost); stmt != NULL;
		stmt = pgsql_digest_next_stmt(stmt, &lost)) {
		size_t len = 0;
		char k = 0;
		if (pgsql_stmt_first_keyword_is(stmt, "ROLLBACK")) { k = 'R'; len = sizeof("ROLLBACK") - 1; }
		else if (pgsql_stmt_first_keyword_is(stmt, "ABORT")) { k = 'R'; len = sizeof("ABORT") - 1; }
		else if (pgsql_stmt_first_keyword_is(stmt, "COMMIT")) { k = 'C'; len = sizeof("COMMIT") - 1; }
		else if (pgsql_stmt_first_keyword_is(stmt, "END")) { k = 'C'; len = sizeof("END") - 1; }
		if (k == 0) continue;
		const char* next = pgsql_stmt_skip_lead(stmt + len, NULL);
		if (next != NULL && (pgsql_stmt_first_keyword_is(next, "PREPARED") ||
			(k == 'R' && pgsql_stmt_first_keyword_is(next, "TO")))) {
			continue;
		}
		kind = k;
	}
	return lost != NULL ? 0 : kind;
}

bool PgSQL_ExplicitTxnStateMgr::commit_in_digest(const char* digest) {
	const char* lost = NULL;
	for (const char* stmt = pgsql_stmt_skip_lead(digest, &lost); stmt != NULL;
		stmt = pgsql_digest_next_stmt(stmt, &lost)) {
		if (pgsql_stmt_first_keyword_is(stmt, "COMMIT") || pgsql_stmt_first_keyword_is(stmt, "END")) return true;
		// PREPARE alone is SQL PREPARE, which only creates a statement.
		if (pgsql_stmt_first_keyword_is(stmt, "PREPARE") &&
			pgsql_stmt_first_keyword_is(pgsql_stmt_skip_lead(stmt + sizeof("PREPARE") - 1, NULL), "TRANSACTION")) {
			return true;
		}
	}
	return lost != NULL;
}

bool PgSQL_ExplicitTxnStateMgr::commit_in_query(const char* query) {
	// A stored digest can be cut without showing it: a prepared statement's was built under the
	// query_digests_max_query_length of the moment it was parsed. This runs only after a backend
	// failed, so the query is digested again in full rather than trusting one.
	if (query == NULL) return true; // nothing to read: fail closed
	char* full = pgsql_query_full_digest(query);
	if (full == NULL) return true; // cannot be told apart: fail closed
	const bool found = commit_in_digest(full);
	free(full);
	return found;
}

void PgSQL_ExplicitTxnStateMgr::sync_with_backend(bool backend_in_txn, char ended_by) {
	if (backend_in_txn == false) {
		if (transaction_state.empty()) return;
		const bool backend_attached = session->mybe && session->mybe->server_myds &&
			session->mybe->server_myds->myconn;
		if (ended_by == 'R' && backend_attached) {
			rollback(false);
			return;
		}
		// An implicit snapshot's end is known: its frame's outcome resolves it (resolve_implicit()).
		if (ended_by != 'C' && backend_attached && implicit == false) {
			// Unknown end: a tracked SET since BEGIN may or may not have been put back on the
			// backend. Its value there is unknown, so it is re-sent before the next use, and
			// the connection cannot carry it unseen to another session.
			const PgSQL_Variable_Snapshot& var_snapshot = transaction_state.front();
			bool changed = false;
			for (int idx = 0; idx < PGSQL_NAME_LAST_HIGH_WM; idx++) {
				if (var_snapshot.var_hash[idx] != pgsql_variables.client_get_hash(session, idx)) {
					pgsql_variables.server_reset_value(session, idx, false);
					changed = true;
				}
			}
			if (changed) session->mybe->server_myds->myconn->reorder_dynamic_variables_idx();
		}
		reset_state();
	} else if (transaction_state.empty()) {
		// The snapshot is taken now, not at the unseen BEGIN: the closest this gets.
		start_transaction();
	}
}

// Index just past the comment at i: "--" to the end of the line (a CR or a LF, as PostgreSQL's scanner
// reads it), or "/*" nested as PostgreSQL reads it.
static size_t skip_comment(std::string_view s, size_t i) {
	if (s[i] == '-') {
		const size_t nl = s.find_first_of("\r\n", i);
		return nl == std::string_view::npos ? s.size() : nl;
	}
	int depth = 0;
	while (i + 1 < s.size()) {
		if (s[i] == '/' && s[i + 1] == '*') { depth++; i += 2; }
		else if (s[i] == '*' && s[i + 1] == '/') { i += 2; if (--depth == 0) return i; }
		else i++;
	}
	return s.size();
}

static int hex_digit(char c) {
	if (c >= '0' && c <= '9') return c - '0';
	c |= 0x20;
	return c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
}

// `n` hex digits at s[i], or -1.
static long hex_at(std::string_view s, size_t i, int n) {
	if (i + n > s.size()) return -1;
	long v = 0;
	for (int k = 0; k < n; k++) {
		const int d = hex_digit(s[i + k]);
		if (d < 0) return -1;
		v = v * 16 + d;
	}
	return v;
}

static void append_utf8(std::string& out, uint32_t cp) {
	if (cp < 0x80) {
		out += (char)cp;
	} else if (cp < 0x800) {
		out += (char)(0xC0 | (cp >> 6));
		out += (char)(0x80 | (cp & 0x3F));
	} else if (cp < 0x10000) {
		out += (char)(0xE0 | (cp >> 12));
		out += (char)(0x80 | ((cp >> 6) & 0x3F));
		out += (char)(0x80 | (cp & 0x3F));
	} else {
		out += (char)(0xF0 | (cp >> 18));
		out += (char)(0x80 | ((cp >> 12) & 0x3F));
		out += (char)(0x80 | ((cp >> 6) & 0x3F));
		out += (char)(0x80 | (cp & 0x3F));
	}
}

// The escapes of a U&"..." identifier, as PostgreSQL's str_udeescape(): esc + 4 hex digits, esc + '+' + 6 hex
// digits, a doubled esc is esc itself, and a UTF-16 surrogate pair is one character. Written as UTF-8. False on a
// malformed escape, which PostgreSQL refuses: the statement then fails and the name is never used.
static bool decode_uescape(std::string_view in, char esc, std::string& out) {
	out.clear();
	long hi = -1;   // a high surrogate waiting for its low half
	for (size_t i = 0; i < in.size(); i++) {
		if (in[i] != esc) {
			if (hi >= 0) return false;
			out += in[i];
			continue;
		}
		if (i + 1 < in.size() && in[i + 1] == esc) {
			if (hi >= 0) return false;
			out += esc;
			i++;
			continue;
		}
		long cp;
		if (i + 1 < in.size() && in[i + 1] == '+') {
			cp = hex_at(in, i + 2, 6);
			i += 7;
		} else {
			cp = hex_at(in, i + 1, 4);
			i += 4;
		}
		if (cp < 0) return false;
		if (cp >= 0xD800 && cp <= 0xDBFF) {
			if (hi >= 0) return false;
			hi = cp;
			continue;
		}
		if (cp >= 0xDC00 && cp <= 0xDFFF) {
			if (hi < 0) return false;
			cp = 0x10000 + ((hi - 0xD800) << 10) + (cp - 0xDC00);
			hi = -1;
		} else if (hi >= 0) {
			return false;
		}
		if (cp == 0 || cp > 0x10FFFF) return false;
		append_utf8(out, (uint32_t)cp);
	}
	return hi < 0;
}

// A savepoint name as PostgreSQL resolves it: quoted is exact (a doubled quote is one), U&"..." also has its
// escapes decoded (`esc`, from a UESCAPE clause), unquoted folds to lowercase, then all are cut to NAMEDATALEN-1
// bytes. Then names compare exactly.
// shortcut: decoded and cut as UTF-8, the database encoding is not read; read it if a client is seen using
// such names in a database with another encoding.
static std::string savepoint_name(std::string_view tok, char esc = '\\') {
	std::string name;
	const bool u_amp = tok.size() > 2 && (tok[0] | 0x20) == 'u' && tok[1] == '&' && tok[2] == '"';
	if (u_amp) tok.remove_prefix(2);
	if (tok.empty() == false && tok[0] == '"') {
		tok.remove_prefix(1);
		if (tok.empty() == false && tok.back() == '"') tok.remove_suffix(1);
		for (size_t i = 0; i < tok.size(); i++) {
			name += tok[i];
			if (tok[i] == '"' && i + 1 < tok.size() && tok[i + 1] == '"') i++;
		}
		std::string decoded;
		if (u_amp && decode_uescape(name, esc, decoded)) name = std::move(decoded);
	} else {
		name.assign(tok);
		for (char& c : name) if (c >= 'A' && c <= 'Z') c += 32;
	}
	// PostgreSQL's truncate_identifier(): 63 bytes, never inside a character.
	if (name.size() > 63) {
		size_t n = 63;
		while (n > 0 && (static_cast<unsigned char>(name[n]) & 0xC0) == 0x80) n--;
		name.resize(n);
	}
	return name;
}

// The savepoint name at tokens[pos], with the UESCAPE 'x' clause that may follow a U&"..." name; pos moves past
// both.
static std::string savepoint_name_at(const std::vector<std::string_view>& tokens, size_t& pos) {
	const std::string_view tok = tokens[pos++];
	char esc = '\\';
	if (pos + 1 < tokens.size() && tokens[pos].size() == 7 && strncasecmp(tokens[pos].data(), "uescape", 7) == 0 &&
		tokens[pos + 1].size() == 3 && tokens[pos + 1][0] == '\'' && tokens[pos + 1][2] == '\'') {
		esc = tokens[pos + 1][1];
		pos += 2;
	}
	return savepoint_name(tok, esc);
}

// pos past whitespace and comments. With pgsql-query_digests_keep_comment the digest keeps comments
// between words: read as words, COMMIT /* c */ AND CHAIN would be a plain COMMIT.
static size_t skip_space(std::string_view s, size_t pos) {
    while (pos < s.size()) {
        if (fast_isspace(s[pos])) {
            pos++;
        } else if (pos + 1 < s.size() && ((s[pos] == '/' && s[pos + 1] == '*') || (s[pos] == '-' && s[pos + 1] == '-'))) {
            pos = skip_comment(s, pos);
        } else {
            break;
        }
    }
    return pos;
}

// The word after pos, past whitespace and comments; pos moves to its end. A quote, ';', '/' or '-'
// ends the word: no word read here holds them, and a comment can follow a word directly (AND/* c */CHAIN).
static std::string_view next_word(std::string_view input, size_t& pos) {
    pos = skip_space(input, pos);
    const size_t s = pos;
    while (pos < input.size() && fast_isspace(input[pos]) == false && input[pos] != ';' && input[pos] != '\'' &&
        input[pos] != '/' && input[pos] != '-') pos++;
    return input.substr(s, pos - s);
}

bool PgSQL_TxnCmdParser::reads_as_digest(const char* text) noexcept {
    return strstr(text, "--") == nullptr && strstr(text, "/*") == nullptr && strpbrk(text, "'$") == nullptr;
}

bool PgSQL_TxnCmdParser::may_be_txn_command(std::string_view text) noexcept {
    const size_t start = skip_space(text, 0);
    size_t end = start;
    while (end < text.size() && ((text[end] | 0x20) >= 'a' && (text[end] | 0x20) <= 'z')) end++;
    if (end == start) return true; // not a word: what the digest starts with is not known
    // Every first word that parse() knows.
    const std::string_view word = text.substr(start, end - start);
    for (const char* cmd : { "begin", "start", "savepoint", "release", "prepare", "rollback", "abort", "commit", "end" }) {
        if (iequals(word, cmd)) return true;
    }
    return false;
}

TxnCmd PgSQL_TxnCmdParser::parse(std::string_view input) noexcept {
    TxnCmd cmd;

    if (input.empty()) return cmd;

    // Extract first word without full tokenization
    size_t start = 0;
    size_t end = 0;

    // Past whitespace and comments: with query_digests_keep_comment the digest keeps a leading one.
    start = skip_space(input, start);

    if (start >= input.size()) return cmd;

    // Find end of first word
    end = start;
    bool in_quote = false;
    char quote_char = 0;

    while (end < input.size()) {
        char c = input[end];

        if (!in_quote && (c == '"' || c == '\'')) {
            // If we hit a quote at the start, this isn't a transaction command
            if (end == start) return cmd;
            break; // SAVEPOINT"a": the quote ends the word
        }

        // A comment ends the word too: SAVEPOINT/* c */a.
        if (fast_isspace(c) || c == ';' ||
            (end + 1 < input.size() && ((c == '/' && input[end + 1] == '*') || (c == '-' && input[end + 1] == '-')))) {
            break;
        }

        end++;
    }

    std::string_view first_word = input.substr(start, end - start);

    // Check if this is a transaction command we care about
	TxnCmd::Type cmd_type = TxnCmd::UNKNOWN;

    // Parse transaction commands regardless of current transaction state.
    // This is required for pipeline mode where multiple commands are sent
    // before ReadyForQuery packets return the actual transaction status.
    if (iequals(first_word, "begin")) {
        cmd.type = TxnCmd::BEGIN;
        return cmd;
    } else if (iequals(first_word, "start")) {
        cmd_type = TxnCmd::BEGIN;
    } else if (iequals(first_word, "savepoint")) {
        cmd_type = TxnCmd::SAVEPOINT;
    } else if (first_word.size() == sizeof("release") - 1) {
        // RELEASE and PREPARE have the same length: this one test stands in for the length test
        // iequals("release") made, so any other statement makes the same comparisons as before.
        if (iequals(first_word, "release")) {
            cmd_type = TxnCmd::RELEASE;
        } else if (iequals(first_word, "prepare")) {
            // PREPARE TRANSACTION keeps the session's SETs as COMMIT does (a rollback if aborted).
            // Plain PREPARE creates a statement: only the next word is read.
            size_t e = end;
            if (iequals(next_word(input, e), "transaction")) {
                // Only with a literal (a digest's '?') after it: else it is a statement named "transaction".
                e = skip_space(input, e);
                if (e < input.size() && (input[e] == '\'' || input[e] == '?')) cmd.type = TxnCmd::COMMIT;
            }
            return cmd;
        }
    } else if (iequals(first_word, "rollback") || iequals(first_word, "abort")) {
        // ABORT is a synonym for ROLLBACK (including ABORT AND CHAIN = ROLLBACK AND CHAIN)
        cmd_type = TxnCmd::ROLLBACK;
    } else if (iequals(first_word, "commit") || iequals(first_word, "end")) {
        // COMMIT PREPARED finishes a prepared transaction, not the session's: it changes no setting.
        size_t e = end;
        std::string_view w = next_word(input, e);
        if (iequals(w, "prepared")) return cmd;
        if (iequals(w, "work") || iequals(w, "transaction")) w = next_word(input, e);
        // AND CHAIN opens the next transaction at once; AND NO CHAIN does not.
        cmd.type = iequals(w, "and") && iequals(next_word(input, e), "chain") ? TxnCmd::COMMIT_AND_CHAIN : TxnCmd::COMMIT;
        return cmd;
    }

    // If not a transaction command, return early
    if (cmd_type == TxnCmd::UNKNOWN) {
        return cmd;
    }

    // Continue tokenization from where we left off
    tokens.clear();

    // Continue tokenizing the rest of the input
    in_quote = false;
    quote_char = 0;
    start = end; // Continue from after the first word

    while (start < input.size() && fast_isspace(input[start])) {
        start++;
    }

    // Tokenize the remaining input
    for (size_t i = start; i <= input.size(); ++i) {
        const bool at_end = i == input.size();
        const char c = at_end ? 0 : input[i];

        if (in_quote) {
            // A doubled quote is one quote inside the quoted text.
            if (c == quote_char && i + 1 < input.size() && input[i + 1] == quote_char) {
                i++;
                continue;
            }
            if (c == quote_char || at_end) {
                // Quotes kept: a quoted name is exact and never a keyword (savepoint_name()).
                tokens.emplace_back(input.substr(start, i + 1 - start));
                in_quote = false;
                start = i + 1;
            }
            continue;
        }

        const char next = i + 1 < input.size() ? input[i + 1] : 0;
        if (c == '"' || c == '\'') {
            // The quote ends the word before it (TO"a"), except U&, which belongs to the quoted name.
            const bool u_amp = c == '"' && i - start == 2 && (input[start] | 0x20) == 'u' && input[start + 1] == '&';
            if (u_amp == false) {
                if (start < i) tokens.emplace_back(input.substr(start, i - start));
                start = i;
            }
            in_quote = true;
            quote_char = c;
        }
        else if ((c == '/' && next == '*') || (c == '-' && next == '-')) {
            // The statement's own text can hold comments anywhere.
            if (start < i) tokens.emplace_back(input.substr(start, i - start));
            i = skip_comment(input, i) - 1;
            start = i + 1;
        }
        else if (fast_isspace(c) || c == ';' || at_end) {
            if (start < i) tokens.emplace_back(input.substr(start, i - start));
            if (c == ';') break; // the statement ends here
            start = i + 1;
        }
    }

    size_t pos = 0;

	switch (cmd_type) {
	case TxnCmd::BEGIN:
		cmd = parse_start(pos);
        break;
	case TxnCmd::SAVEPOINT:
        cmd = parse_savepoint(pos);
		break;
    case TxnCmd::RELEASE:
		cmd = parse_release(pos);
        break;
	case TxnCmd::ROLLBACK:
        cmd = parse_rollback(pos);
		break;
	default:
		break;
	}

    return cmd;
}

TxnCmd PgSQL_TxnCmdParser::parse_rollback(size_t& pos) noexcept {
    // ROLLBACK PREPARED finishes a prepared transaction, not the session's: it changes no setting.
    if (pos < tokens.size() && iequals(tokens[pos], "prepared")) return TxnCmd{ TxnCmd::UNKNOWN };
    TxnCmd cmd{ TxnCmd::ROLLBACK };
    while (pos < tokens.size() && contains({ "work", "transaction" }, tokens[pos])) pos++;

    if (pos < tokens.size() && iequals(tokens[pos], "to")) {
        cmd.type = TxnCmd::ROLLBACK_TO;
        pos++;
        // SAVEPOINT is a keyword only before a name: alone it is the name.
        if (pos + 1 < tokens.size() && iequals(tokens[pos], "savepoint")) pos++;
        if (pos < tokens.size()) cmd.savepoint = savepoint_name_at(tokens, pos);
    } else if (pos < tokens.size() && iequals(tokens[pos], "and")) {
        if (++pos < tokens.size() && iequals(tokens[pos], "chain")) {
            cmd.type = TxnCmd::ROLLBACK_AND_CHAIN;
			pos++;
        }
    }
    return cmd;
}

TxnCmd PgSQL_TxnCmdParser::parse_savepoint(size_t& pos) noexcept {
    TxnCmd cmd{ TxnCmd::SAVEPOINT };
    if (pos < tokens.size()) cmd.savepoint = savepoint_name_at(tokens, pos);
    return cmd;
}

TxnCmd PgSQL_TxnCmdParser::parse_release(size_t& pos) noexcept {
    TxnCmd cmd{ TxnCmd::RELEASE };
    if (pos + 1 < tokens.size() && iequals(tokens[pos], "savepoint")) pos++;
    if (pos < tokens.size()) cmd.savepoint = savepoint_name_at(tokens, pos);
    return cmd;
}

TxnCmd PgSQL_TxnCmdParser::parse_start(size_t& pos) noexcept {
    TxnCmd cmd{ TxnCmd::UNKNOWN };
    if (pos < tokens.size() && iequals(tokens[pos], "transaction")) {
        cmd.type = TxnCmd::BEGIN;
		pos++;
    }
    return cmd;
}
