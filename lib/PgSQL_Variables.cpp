#include "PgSQL_Variables.h"
#include "proxysql.h"

#include "PgSQL_Session.h"
#include "PgSQL_Data_Stream.h"
#ifndef SPOOKYV2
#include "SpookyV2.h"
#define SPOOKYV2
#endif

#include "c_tokenizer.h"

#include <cstring>
#include <sstream>

pgsql_verify_var PgSQL_Variables::verifiers[PGSQL_NAME_LAST_HIGH_WM];
pgsql_update_var PgSQL_Variables::updaters[PGSQL_NAME_LAST_HIGH_WM];

PgSQL_Variables::PgSQL_Variables() {
	// add here all the variables we want proxysql to recognize, but ignore
	// NOTE: This variable has been temporarily ignored. Check issues #3442 and #3441.
	//ignore_vars.push_back("session_track_schema");
	variables_regexp = "";

	/*
	   NOTE:
		make special ATTENTION that the order in pgsql_variable_name
		and pgsqll_tracked_variables[] is THE SAME
	   NOTE:
		PgSQL_Variables::PgSQL_Variables() has a built-in check to make sure that the order is correct,
		and that variables are in alphabetical order
	*/
	for (auto i = 0; i < PGSQL_NAME_LAST_HIGH_WM; i++) {
		//Array index and enum value (idx) should be same
		assert(i == pgsql_tracked_variables[i].idx);

		if (i > PGSQL_NAME_LAST_LOW_WM + 1) {
			assert(strcmp(pgsql_tracked_variables[i].set_variable_name, pgsql_tracked_variables[i - 1].set_variable_name) > 0);
		}

		// internal_variable_name should not be null
		assert(pgsql_tracked_variables[i].internal_variable_name != NULL);

		PgSQL_Variables::verifiers[i] = verify_server_variable;
		PgSQL_Variables::updaters[i] = update_server_variable;

		if (pgsql_tracked_variables[i].status == SETTING_VARIABLE) {
			variables_regexp += pgsql_tracked_variables[i].set_variable_name;
			variables_regexp += "|";

			int idx = 0;
			while (pgsql_tracked_variables[i].alias[idx]) {
				variables_regexp += pgsql_tracked_variables[i].alias[idx];
				variables_regexp += "|";
				idx++;
			}
		}
	}

	for (std::vector<std::string>::iterator it=ignore_vars.begin(); it != ignore_vars.end(); it++) {
		variables_regexp += *it;
		variables_regexp += "|";
	}

	// Check if the last character is '|'
	if (!variables_regexp.empty() && variables_regexp.back() == '|') {
		variables_regexp.pop_back(); // Remove the last character
	}
}

PgSQL_Variables::~PgSQL_Variables() {}

std::string PgSQL_Variables::build_set_tracked_vars_regexp(const std::string& vars_regexp) {
	return "^SET(?: +)(|SESSION +)`?(" + vars_regexp + ")`?(?:$|[\\s=])";
}

// After a word of 'SET [LOCAL|SESSION] TRANSACTION': PostgreSQL ends a keyword at whitespace
// or at the start of a comment. Anything else ('_', '.', '=', a quote, ...) makes it part of
// another token, such as the custom setting 'transaction.foo'.
static bool pgsql_set_trx_word_ends(const char* p) {
	return isspace((unsigned char)*p) || (p[0] == '/' && p[1] == '*') || (p[0] == '-' && p[1] == '-');
}

bool PgSQL_Variables::is_set_transaction_stmt(const char* text) {
	// pgsql_stmt_skip_lead() skips whitespace, line comments and nested block comments, and
	// returns NULL at the end of the text or on a block comment with no terminator.
	const char* p = pgsql_stmt_skip_lead(text, NULL);
	if (!pgsql_stmt_first_keyword_is(p, "SET")) return false;
	p += 3;
	if (!pgsql_set_trx_word_ends(p)) return false;
	p = pgsql_stmt_skip_lead(p, NULL);
	for (const char* scope : { "LOCAL", "SESSION" }) {
		if (pgsql_stmt_first_keyword_is(p, scope)) {
			p += strlen(scope);
			if (!pgsql_set_trx_word_ends(p)) return false;
			p = pgsql_stmt_skip_lead(p, NULL);
			break;
		}
	}
	if (!pgsql_stmt_first_keyword_is(p, "TRANSACTION")) return false;
	p += 11;
	if (*p != '\0' && *p != ';' && !pgsql_set_trx_word_ends(p)) return false;
	// One statement only: whatever follows a ';' must be whitespace or comments. Quotes are
	// deliberately not read, so no quoting form (E'', $$, ...) can hide a second statement;
	// a ';' inside a literal or a comment only costs the lock-free path.
	for (const char* q = strchr(p, ';'); q != NULL; q = strchr(q + 1, ';')) {
		const char* lost = NULL;
		if (pgsql_stmt_skip_lead(q + 1, &lost) != NULL || lost != NULL) return false;
	}
	return true;
}

bool PgSQL_Variables::is_set_transaction(const char* digest, const char* query) {
	return is_set_transaction_stmt(digest) && is_set_transaction_stmt(query);
}

// Whitespace and comments, then `p`; nullptr at the end of the text or in an unterminated comment.
static const char* reset_form_lead(const char* p) {
	return p ? pgsql_stmt_skip_lead(p, NULL) : nullptr;
}

// `p` points after the last word: only whitespace, comments and one ';' may follow.
static bool reset_form_ends(const char* p) {
	const char* lost = NULL;
	p = pgsql_stmt_skip_lead(p, &lost);
	if (p && *p == ';') p = pgsql_stmt_skip_lead(p + 1, &lost);
	return p == nullptr && lost == nullptr;
}

// The keyword at `p`, then the text after it; nullptr when `p` does not start with it.
static const char* reset_form_kw(const char* p, const char* keyword) {
	return (p && pgsql_stmt_first_keyword_is(p, keyword)) ? p + strlen(keyword) : nullptr;
}

// A setting name, plain (a custom one has a '.') or double-quoted; nullptr when there is none.
static const char* reset_form_name(const char* p, std::string& name) {
	name.clear();
	if (p == nullptr) return nullptr;
	if (*p == '"') {
		for (p++; *p; p++) {
			if (*p == '"') {
				if (p[1] != '"') return name.empty() ? nullptr : p + 1;
				p++;
			}
			name += *p;
		}
		return nullptr;
	}
	if (!isalpha((unsigned char)*p) && *p != '_') return nullptr;
	while (isalnum((unsigned char)*p) || *p == '_' || *p == '$' || *p == '.') name += *p++;
	return p;
}

bool pgsql_classify_reset_form(const char* text, bool& all, int& idx) {
	all = false;
	idx = PGSQL_NAME_LAST_HIGH_WM;
	const char* p = reset_form_lead(text);
	std::string name;
	const char* q = nullptr;
	if ((q = reset_form_kw(p, "RESET")) != nullptr) {
		p = reset_form_lead(q);
		if ((q = reset_form_kw(p, "ALL")) != nullptr) {
			all = true;
			return reset_form_ends(q);
		}
		if ((q = reset_form_kw(reset_form_lead(reset_form_kw(p, "TIME")), "ZONE")) != nullptr) {
			idx = PGSQL_TIMEZONE;
			return reset_form_ends(q);
		}
		q = reset_form_name(p, name);
	} else if ((q = reset_form_kw(p, "SET")) != nullptr) {
		p = reset_form_lead(q);
		// SET SESSION AUTHORIZATION / CHARACTERISTICS are not settings; SET LOCAL ends with the transaction.
		if ((q = reset_form_kw(p, "SESSION")) != nullptr) {
			p = reset_form_lead(q);
			if (reset_form_kw(p, "AUTHORIZATION") || reset_form_kw(p, "CHARACTERISTICS")) return false;
		}
		if ((q = reset_form_kw(reset_form_lead(reset_form_kw(p, "TIME")), "ZONE")) != nullptr) {
			q = reset_form_lead(q);
			const char* e = reset_form_kw(q, "DEFAULT");
			if (e == nullptr) e = reset_form_kw(q, "LOCAL");
			idx = PGSQL_TIMEZONE;
			return e && reset_form_ends(e);
		}
		if ((q = reset_form_kw(p, "NAMES")) != nullptr) {
			idx = PGSQL_CLIENT_ENCODING;
			if (reset_form_ends(q)) return true;
			q = reset_form_kw(reset_form_lead(q), "DEFAULT");
			return q && reset_form_ends(q);
		}
		q = reset_form_lead(reset_form_name(p, name));
		if (q && *q == '=') {
			q++;
		} else {
			q = reset_form_kw(q, "TO");
		}
		q = reset_form_kw(reset_form_lead(q), "DEFAULT");
	} else {
		return false;
	}
	if (q == nullptr || name.empty() || !reset_form_ends(q)) return false;
	for (int i = 0; i < PGSQL_NAME_LAST_HIGH_WM; i++) {
		if (i != PGSQL_NAME_LAST_LOW_WM && strcasecmp(pgsql_tracked_variables[i].set_variable_name, name.c_str()) == 0) {
			idx = i;
			break;
		}
	}
	return true;
}

bool pgsql_is_pool_cleanup(const char* text) {
	const char* p = reset_form_lead(text);
	// SELECT first, and decided alone: it is the statement D8 most often asks about, and only
	// SELECT pg_advisory_unlock_all() is a cleanup. pg_catalog. may name the built-in; any other
	// schema holds a user function, which can do anything.
	const char* q = reset_form_kw(p, "SELECT");
	if (q != nullptr) {
		q = reset_form_lead(q);
		const char* dot = reset_form_lead(reset_form_kw(q, "pg_catalog"));
		if (dot && *dot == '.') q = reset_form_lead(dot + 1);
		q = reset_form_lead(reset_form_kw(q, "pg_advisory_unlock_all"));
		if (q == nullptr || *q != '(') return false;
		q = reset_form_lead(q + 1);
		return q && *q == ')' && reset_form_ends(q + 1);
	}
	if (reset_form_kw(p, "CLOSE") || reset_form_kw(p, "UNLISTEN") || reset_form_kw(p, "DEALLOCATE")) return true;
	q = reset_form_lead(reset_form_kw(p, "DISCARD"));
	for (const char* what : { "SEQUENCES", "TEMP", "TEMPORARY", "PLANS" }) {
		const char* e = reset_form_kw(q, what);
		if (e && reset_form_ends(e)) return true;
	}
	q = reset_form_lead(reset_form_kw(reset_form_lead(reset_form_kw(p, "SET")), "SESSION"));
	q = reset_form_kw(reset_form_lead(reset_form_kw(q, "AUTHORIZATION")), "DEFAULT");
	return q && reset_form_ends(q);
}

PgSQL_App_Name_Set pgsql_read_set_application_name(const char* text, bool scs_off, std::string& name) {
	name.clear();
	const char* p = reset_form_lead(reset_form_kw(reset_form_lead(text), "SET"));
	if (const char* q = reset_form_kw(p, "SESSION")) p = reset_form_lead(q);
	std::string setting;
	p = reset_form_lead(reset_form_name(p, setting));
	if (strcasecmp(setting.c_str(), "application_name") != 0) return PgSQL_App_Name_Set::OTHER;
	p = reset_form_lead((p && *p == '=') ? p + 1 : reset_form_kw(p, "TO"));
	if (p == nullptr) return PgSQL_App_Name_Set::UNREADABLE;

	const bool e_literal = (*p == 'E' || *p == 'e') && p[1] == '\'';
	if (e_literal) p++;
	const char quote = *p;
	if (quote == '\'' || quote == '"') {
		for (p++; *p != quote || p[1] == quote; p++) {
			// Of the escapes only '\\' is read, the one PQescapeLiteral() writes.
			const bool escape = *p == '\\' && quote == '\'' && (e_literal || scs_off);
			if (*p == '\0' || (escape && p[1] != '\\')) return PgSQL_App_Name_Set::UNREADABLE;
			if (*p == quote || escape) p++;
			name += *p;
		}
		p++;
	} else if (isdigit((unsigned char)*p)) {
		while (isdigit((unsigned char)*p)) name += *p++;
		if (name[0] == '0' && name.size() > 1) return PgSQL_App_Name_Set::UNREADABLE;   // PostgreSQL stores 7 for 007
	} else {
		if (!isalpha((unsigned char)*p) && *p != '_') return PgSQL_App_Name_Set::UNREADABLE;
		while (isalnum((unsigned char)*p) || *p == '_' || *p == '$') name += tolower((unsigned char)*p++);
	}
	// PostgreSQL refuses an empty identifier.
	if ((quote == '"' && name.empty()) || !reset_form_ends(p)) return PgSQL_App_Name_Set::UNREADABLE;
	return (quote != '\'' && quote != '"' && name == "default") ? PgSQL_App_Name_Set::OTHER : PgSQL_App_Name_Set::NAME;
}

bool pgsql_is_show_application_name(const char* text) {
	std::string setting;
	const char* p = reset_form_name(reset_form_lead(reset_form_kw(reset_form_lead(text), "SHOW")), setting);
	return p && strcasecmp(setting.c_str(), "application_name") == 0 && reset_form_ends(p);
}

std::string pgsql_clean_application_name(const char* name) {
	std::string clean;
	for (const unsigned char* p = (const unsigned char*)name; *p; p++) {
		if (*p >= 32 && *p <= 126) {
			clean += (char)*p;
		} else {
			char hex[5];
			snprintf(hex, sizeof(hex), "\\x%02x", *p);
			clean += hex;
		}
	}
	return clean.substr(0, 63);   // NAMEDATALEN - 1
}

std::string pgsql_quote_literal(const std::string& value) {
	const bool escape = value.find('\\') != std::string::npos;
	std::string literal = escape ? "E'" : "'";
	for (const char c : value) {
		if (c == '\'' || c == '\\') literal += c;
		literal += c;
	}
	return literal + "'";
}

bool PgSQL_Variables::client_set_hash_and_value(PgSQL_Session* session, int idx, const std::string& value, uint32_t hash) {
	if (!session || !session->client_myds || !session->client_myds->myconn) {
		proxy_warning("Session validation failed\n");
		return false;
	}

	session->client_myds->myconn->var_hash[idx] = hash;
	if (session->client_myds->myconn->variables[idx].value) {
		free(session->client_myds->myconn->variables[idx].value);
	}
	session->client_myds->myconn->variables[idx].value = strdup(value.c_str());

	return true;
}

void PgSQL_Variables::client_reset_value(PgSQL_Session* session, int idx, bool reorder_dynamic_variables_idx) {
	if (!session || !session->client_myds || !session->client_myds->myconn) {
		proxy_warning("Session validation failed\n");
		return;
	}

	PgSQL_Connection *client_conn = session->client_myds->myconn;

	if (client_conn->var_hash[idx] != 0) {
		client_conn->var_hash[idx] = 0;
		if (client_conn->variables[idx].value) {
			free(client_conn->variables[idx].value);
			client_conn->variables[idx].value = NULL;
		}
		if (reorder_dynamic_variables_idx && idx > PGSQL_NAME_LAST_LOW_WM) {
			// we now regererate dynamic_variables_idx
			client_conn->reorder_dynamic_variables_idx();
		}
	}
}
void PgSQL_Variables::server_set_hash_and_value(PgSQL_Session* session, int idx, const char* value, uint32_t hash) {
	if (!session || !session->mybe || !session->mybe->server_myds || !session->mybe->server_myds->myconn || !value) {
		proxy_warning("Session validation failed\n");
		return;
	}
	if (session->client_myds->myconn->is_local_name(idx)) return;   // PostgreSQL was not given it

	session->mybe->server_myds->myconn->var_hash[idx] = hash;
	if (session->mybe->server_myds->myconn->variables[idx].value) {
		free(session->mybe->server_myds->myconn->variables[idx].value);
	}
	session->mybe->server_myds->myconn->variables[idx].value = strdup(value);
}

bool PgSQL_Variables::client_set_value(PgSQL_Session* session, int idx, const std::string& value, bool reorder_dynamic_variables_idx) {
	if (!session || !session->client_myds || !session->client_myds->myconn) {
		proxy_warning("Session validation failed\n");
		return false;
	}

	session->client_myds->myconn->var_hash[idx] = SpookyHash::Hash32(value.c_str(),strlen(value.c_str()),10);
	if (session->client_myds->myconn->variables[idx].value) {
		free(session->client_myds->myconn->variables[idx].value);
	}
	session->client_myds->myconn->variables[idx].value = strdup(value.c_str());

	if (reorder_dynamic_variables_idx && idx > PGSQL_NAME_LAST_LOW_WM) {
		// we now regererate dynamic_variables_idx
		session->client_myds->myconn->reorder_dynamic_variables_idx();
	}
	return true;
}

const char* PgSQL_Variables::client_get_value(PgSQL_Session* session, int idx) const {
	assert(session);
	assert(session->client_myds);
	assert(session->client_myds->myconn);
	return session->client_myds->myconn->variables[idx].value;
}

uint32_t PgSQL_Variables::client_get_hash(PgSQL_Session* session, int idx) const {
	assert(session);
	assert(session->client_myds);
	assert(session->client_myds->myconn);
	return session->client_myds->myconn->var_hash[idx];
}

void PgSQL_Variables::server_set_value(PgSQL_Session* session, int idx, const char* value, bool reorder_dynamic_variables_idx) {
	assert(session);
	assert(session->mybe);
	assert(session->mybe->server_myds);
	assert(session->mybe->server_myds->myconn);
	if (!value) return; // FIXME: I am not sure about this implementation . If value == NULL , show the variable be reset?
	if (session->client_myds->myconn->is_local_name(idx)) return;   // PostgreSQL was not given it
	session->mybe->server_myds->myconn->var_hash[idx] = SpookyHash::Hash32(value,strlen(value),10);

	if (session->mybe->server_myds->myconn->variables[idx].value) {
		free(session->mybe->server_myds->myconn->variables[idx].value);
	}
	session->mybe->server_myds->myconn->variables[idx].value = strdup(value);

	if (reorder_dynamic_variables_idx && idx > PGSQL_NAME_LAST_LOW_WM) {
		// we now regererate dynamic_variables_idx
		session->mybe->server_myds->myconn->reorder_dynamic_variables_idx();
	}
}

void PgSQL_Variables::server_reset_value(PgSQL_Session* session, int idx, bool reorder_dynamic_variables_idx) {
	assert(session);
	assert(session->mybe);
	assert(session->mybe->server_myds);
	assert(session->mybe->server_myds->myconn);

	PgSQL_Connection *backend_conn = session->mybe->server_myds->myconn;
	
	if (backend_conn->var_hash[idx] != 0) {
		backend_conn->var_hash[idx] = 0;
		if (backend_conn->variables[idx].value) {
			free(backend_conn->variables[idx].value);
			backend_conn->variables[idx].value = NULL;
		}
		if (reorder_dynamic_variables_idx && idx > PGSQL_NAME_LAST_LOW_WM) {
			// we now regererate dynamic_variables_idx
			backend_conn->reorder_dynamic_variables_idx();
		}
	}
}

const char* PgSQL_Variables::server_get_value(PgSQL_Session* session, int idx) const {
	assert(session);
	assert(session->mybe);
	assert(session->mybe->server_myds);
	assert(session->mybe->server_myds->myconn);
	return session->mybe->server_myds->myconn->variables[idx].value;
}

uint32_t PgSQL_Variables::server_get_hash(PgSQL_Session* session, int idx) const {
	assert(session);
	assert(session->mybe);
	assert(session->mybe->server_myds);
	assert(session->mybe->server_myds->myconn);
	return session->mybe->server_myds->myconn->var_hash[idx];
}

bool PgSQL_Variables::update_variable(PgSQL_Session* session, session_status status, int &_rc) {
	int idx = PGSQL_NAME_LAST_HIGH_WM;
	if (session->status == SETTING_VARIABLE) {
		// if status is SETTING_VARIABLE , what variable needs to be changed is defined in changing_variable_idx
		idx = session->changing_variable_idx;
	} else {
		for (int i=0; i<PGSQL_NAME_LAST_HIGH_WM; i++) {
			if (pgsql_tracked_variables[i].status == status) {
				idx = i;
				break;
			}
		}
	}
	assert(idx != PGSQL_NAME_LAST_HIGH_WM);
	return updaters[idx](session, idx, _rc);
}

bool PgSQL_Variables::verify_variable(PgSQL_Session* session, int idx) const {
	auto ret = false;
	if (likely(verifiers[idx])) {
		auto client_hash = session->client_myds->myconn->var_hash[idx];
		auto server_hash = session->mybe->server_myds->myconn->var_hash[idx];
		if (client_hash && client_hash != server_hash) {
			ret = verifiers[idx](session, idx, client_hash, server_hash);
		}
	}
	return ret;
}

bool update_server_variable(PgSQL_Session* session, int idx, int &_rc) {
	bool no_quote = true;
	if (IS_PGTRACKED_VAR_OPTION_SET_QUOTE(pgsql_tracked_variables[idx])) no_quote = false;
	bool st = IS_PGTRACKED_VAR_OPTION_SET_SET_TRANSACTION(pgsql_tracked_variables[idx]);
	const char *set_var_name = pgsql_tracked_variables[idx].set_variable_name;
	bool ret = false;

	// A name kept local counts as no value: whatever led here, DEFAULT is all PostgreSQL can be sent.
	const char* value = session->client_myds->myconn->is_local_name(idx) ? NULL : pgsql_variables.client_get_value(session, idx);
	if (value == NULL) {
		// The client has no value: handler_again___verify_backend_user_db() unsets the setting.
		// Like a value, the backend copy changes before the SET runs; a failing SET drops the
		// connection, or (42704) marks the setting absent.
		pgsql_variables.server_reset_value(session, idx, true);
		return session->handler_again___status_SETTING_GENERIC_VARIABLE(&_rc, set_var_name, "DEFAULT", true, false);
	}
	pgsql_variables.server_set_value(session, idx, value, true);
	std::string literal;
	if (idx == PGSQL_APPLICATION_NAME) {   // any text: the quoting below does not escape
		literal = pgsql_quote_literal(value);
		value = literal.c_str();
		no_quote = true;
	}
	ret = session->handler_again___status_SETTING_GENERIC_VARIABLE(&_rc, set_var_name, value, no_quote, st);
	return ret;
}

inline bool verify_server_variable(PgSQL_Session* session, int idx, uint32_t client_hash, uint32_t server_hash) {
	if (client_hash && client_hash != server_hash) {
		// Edge case for set charset command, because we do not know database character set
		// for now we are setting connection and collation to empty
		//if (idx == SQL_CHARACTER_SET_CONNECTION || idx == SQL_COLLATION_CONNECTION ) {
		//	if (pgsql_variables.client_get_hash(session, idx) == 0) {
		//			pgsql_variables.server_set_hash_and_value(session, idx, "", 0);
		//			return false;
		//	}
		//}
		// this variable is relevant only if status == SETTING_VARIABLE
		session->changing_variable_idx = (enum pgsql_variable_name)idx;
		switch(session->status) { // this switch can be replaced with a simple previous_status.push(status), but it is here for readibility
			case PROCESSING_QUERY:
			case PROCESSING_STMT_PREPARE:
			case PROCESSING_STMT_DESCRIBE:
			case PROCESSING_STMT_EXECUTE:
			case PROCESSING_STMT_BIND:
			case PROCESSING_STMT_CLOSE:
			case PROCESSING_EXTQ_BATCH:
				session->previous_status.push(session->status);
				break;
			default:
				// LCOV_EXCL_START
				proxy_error("Wrong status %d\n", session->status);
				assert(0);
				break;
				// LCOV_EXCL_STOP
		}
		session->set_status(pgsql_tracked_variables[idx].status);
		pgsql_variables.server_set_value(session, idx, pgsql_variables.client_get_value(session, idx), true);
		return true;
	}
	return false;
}
