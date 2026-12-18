#include "PgSQL_Set_Stmt_Parser.h"
#include "gen_utils.h"
#include <string>
#include <vector>
#include <map>
#include <cassert>
#include <utility> // for std::pair
//#ifdef PARSERDEBUG
#include <iostream>
//#endif

#ifdef DEBUG
//#define VALGRIND_ENABLE_ERROR_REPORTING
//#define VALGRIND_DISABLE_ERROR_REPORTING
#include "valgrind.h"
#else
#define VALGRIND_ENABLE_ERROR_REPORTING
#define VALGRIND_DISABLE_ERROR_REPORTING
#endif // DEBUG

using namespace std;

#ifdef PARSERDEBUG
PgSQL_Set_Stmt_Parser::PgSQL_Set_Stmt_Parser(std::string nq, int verb) {
	verbosity = verb;
#else
PgSQL_Set_Stmt_Parser::PgSQL_Set_Stmt_Parser(std::string nq) {
#endif
	parse1v2_init = false;
	set_query(nq);
}

PgSQL_Set_Stmt_Parser::~PgSQL_Set_Stmt_Parser() {
	if (parse1v2_init == true) {
		delete parse1v2_opt2;
		delete parse1v2_re;
	}
}

void PgSQL_Set_Stmt_Parser::set_query(const std::string& nq) {
	int query_no_space_length = nq.length();
	char *query_no_space=(char *)malloc(query_no_space_length+1);
	memcpy(query_no_space,nq.c_str(),query_no_space_length);
	query_no_space[query_no_space_length]='\0';
	query_no_space_length=remove_spaces(query_no_space);
	query = std::string(query_no_space);
	free(query_no_space);
}

void PgSQL_Set_Stmt_Parser::generateRE_parse1v2() {
	
#ifdef DEBUG
	proxy_debug(PROXY_DEBUG_MYSQL_QUERY_PROCESSOR, 4, "Parsing query %s\n", query.c_str());
#endif // DEBUG

	// Function Call: Check if Group 3 is populated.
	// Literal: Check if Group 4 is populated.
	const std::string pattern = R"(^\s*(?:(?:(SESSION)\s+)?((?:TIME\s+ZONE|TRANSACTION\s+ISOLATION\s+LEVEL|XML\s+OPTION|(?:(?:[^\s=]{1,4}|[^\s=]{6}|[^\s=]{8,}|(?:[^lL][^\s=]{4}|[lL][^oO][^\s=]{3}|[lL][oO][^cC][^\s=]{2}|[lL][oO][cC][^aA][^\s=]|[lL][oO][cC][aA][^lL])|(?:[^sS][^\s=]{6}|[sS][^eE][^\s=]{5}|[sS][eE][^sS][^\s=]{4}|[sS][eE][sS][^sS][^\s=]{3}|[sS][eE][sS][sS][^iI][^\s=]{2}|[sS][eE][sS][sS][iI][^oO][^\s=]|[sS][eE][sS][sS][iI][oO][^nN])))))(?:\s*(=)\s*|\s+(TO)\s+|\s+())(?:([A-Za-z_][\w$\.]*)\s*\(\s*('(?:''|[^'])*'|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?|[^\s();]+)\s*\)|('(?:''|[^'])*'|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?|(?:(?:[^\s= T;()][^;()]*|\s+[^=T;()][^;()]*)|=[^;()]+|TO[^;()]+|T[^O;()][^;()]*|T)))\s*;?)\s*$)";

#ifdef DEBUG
VALGRIND_DISABLE_ERROR_REPORTING;
#endif // DEBUG
#ifdef PARSERDEBUG
	if (verbosity > 0) {
		cout << pattern << endl;
	}
#endif
	parse1v2_opt2 = new re2::RE2::Options(RE2::Quiet);
	parse1v2_opt2->set_case_sensitive(false);
	parse1v2_opt2->set_longest_match(false);

	parse1v2_pattern = pattern;
	parse1v2_re = new re2::RE2(parse1v2_pattern, *parse1v2_opt2);
	
	if (!parse1v2_re->ok()) {
		proxy_error("Error in RE2 regex pattern: %s\n", parse1v2_re->error().c_str());
		assert(false);
	}

	parse1v2_init = true;
}

void PgSQL_Set_Stmt_Parser::unquote_if_quoted(std::string& v) {
	if (v.length() >= 2) {
		char firstChar = v[0];
		char lastChar = v[v.length() - 1];
		if (firstChar == lastChar) {
			if (firstChar == '\'' || firstChar == '"' || firstChar == '`') {
				v.erase(v.length() - 1, 1);
				v.erase(0, 1);
			}
		}
	}
}

PgSQL_Set_Stmt_Parser::GucListResult PgSQL_Set_Stmt_Parser::guc_list_to_set_list(const std::string& raw, std::string* out) {
	// PostgreSQL's SplitIdentifierString() with ',' as the separator.
	auto space = [](char c) { return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v'; };
	out->clear();
	size_t p = 0;
	const size_t n = raw.size();
	while (p < n && space(raw[p])) p++;
	if (p == n) return GucListResult::OK; // an empty list
	// A name SET cannot write is reported only once the whole list is read: a list PostgreSQL
	// refuses gets PostgreSQL's error locally instead of locking the session.
	bool unsupported = false;
	for (;;) {
		std::string name;
		if (raw[p] == '"') {
			for (p++;; p++) {
				if (p >= n) return GucListResult::INVALID; // no closing quote
				if (raw[p] == '"') {
					if (p + 1 < n && raw[p + 1] == '"') { name += '"'; p++; continue; }
					p++;
					break;
				}
				name += raw[p];
			}
		} else {
			const size_t start = p;
			while (p < n && raw[p] != ',' && !space(raw[p])) p++;
			if (p == start) return GucListResult::INVALID; // empty unquoted name
			name = raw.substr(start, p - start);
			for (char& c : name) {
				if (c >= 'A' && c <= 'Z') c = c - 'A' + 'a';
			}
		}
		if (name.empty() || name.size() > 63) unsupported = true;
		if (out->empty() == false) *out += ", ";
		*out += '"';
		for (char c : name) {
			*out += c;
			if (c == '"') *out += '"';
		}
		*out += '"';
		while (p < n && space(raw[p])) p++;
		if (p == n) return unsupported ? GucListResult::UNSUPPORTED : GucListResult::OK;
		if (raw[p] != ',') return GucListResult::INVALID;
		p++;
		while (p < n && space(raw[p])) p++;
	}
}

std::map<std::string,std::vector<std::string>> PgSQL_Set_Stmt_Parser::parse1v2() {

	std::map<std::string,std::vector<std::string>> result = {};

	if (parse1v2_init == false) {
		generateRE_parse1v2();
	}

	// Compiled once: building a RE2 costs far more than matching this short text. The options are
	// parse1v2_opt2's (quiet, case-insensitive).
	static const re2::RE2::Options opt = [] { re2::RE2::Options o(RE2::Quiet); o.set_case_sensitive(false); return o; }();
	static const re2::RE2 re0("^\\s*SET\\s+", opt);
	re2::RE2::Replace(&query, re0, "");
	static const re2::RE2 re1("(\\s|;)+$", opt); // remove trailing spaces and semicolon
	re2::RE2::Replace(&query, re1, "");

#ifdef DEBUG
VALGRIND_ENABLE_ERROR_REPORTING;
#endif // DEBUG
	std::string var;
	std::string scope, unknown, param_name, param_val_func, equal, to, empty, param_val_func_args, param_val;
	re2::StringPiece input(query);
	while (re2::RE2::Consume(&input, *parse1v2_re, &scope, &param_name, &equal, &to, &empty, &param_val_func, &param_val_func_args, &param_val)) {
		// FIXME: verify if we reached end of query. Did we parse everything?
		std::vector<std::string> op;
#ifdef DEBUG
		std::string oper;
		if (!equal.empty()) oper = "=";
		else if (!to.empty()) oper = "TO";
		else oper = "";
		proxy_debug(PROXY_DEBUG_MYSQL_QUERY_PROCESSOR, 4, "SET parsing: scope='%s', parameter name='%s' , operator='%s' , parameter value='%s' , parameter_value_func='%s' , parameter_value_func_args='%s'\n", scope.c_str(), param_name.c_str(), oper.c_str(), param_val.c_str(), param_val_func.c_str(), param_val_func_args.c_str());
#endif // DEBUG

		if (param_val_func.empty() == false) return {};

		unquote_if_quoted(param_name);

		size_t pos = param_val.find_last_not_of(" \n\r\t,");
		if (pos != param_val.npos) {
			param_val.erase(pos + 1);
		}

		if (param_name.empty() || param_val.empty()) {
			continue;
		}
		
		op.emplace_back(param_val);

		std::transform(param_name.begin(), param_name.end(), param_name.begin(), ::tolower);
		result[param_name] = op;
	}
	if (input.size() != 0) {
#ifdef PARSERDEBUG
		if (verbosity > 0) {
			cout << "Failed to parse: " << input << endl;
		}
#endif
		result = {};
	}
	return result;
}

std::string PgSQL_Set_Stmt_Parser::remove_comments(const std::string& q) {
    std::string result = "";
    bool in_multiline_comment = false;

    for (size_t i = 0; i < query.size(); ++i) {
        char current_char = query[i];

        // Check for multiline comment start
        if (current_char == '/' && i + 1 < query.size() && query[i + 1] == '*') {
            in_multiline_comment = true;
            i++; // Skip the '*'
            continue;
        }   

        // Check for multiline comment end
        if (in_multiline_comment && current_char == '*' && i + 1 < query.size() && query[i + 1] == '/') {
            in_multiline_comment = false;
            i++; // Skip the '/'
            continue;
        }   

        // Skip characters inside multiline comment
        if (in_multiline_comment) {
            continue;
        }

        // Check for single-line comments
        if (current_char == '#' || (current_char == '-' && i + 1 < query.size() && query[i + 1] == '-')) {
            // Skip until the end of the line
            while (i < query.size() && query[i] != '\n') {
                i++;
            }
            continue;
        }

        // Append the character to the result if it's not a comment
        result += current_char;
    }

    return result;
}
