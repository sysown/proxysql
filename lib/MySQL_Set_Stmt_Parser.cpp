#include "MySQL_Set_Stmt_Parser.h"
#include "gen_utils.h"
#include <string>
#include <vector>
#include <map>
#include <cassert>
#include <utility> // for std::pair
#include <cctype>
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

#define MULTI_STATEMENTS_USE "Unable to parse multi-statements command with USE statement"

static void remove_quotes(string& v) {
	if (v.length() > 2) {
		char firstChar = v[0];
		char lastChar = v[v.length()-1];
		if (firstChar == lastChar) {
			if (firstChar == '\'' || firstChar == '"' || firstChar == '`') {
				v.erase(v.length()-1, 1);
				v.erase(0, 1);
			}
		}
	}
}

namespace {

const re2::RE2::Options case_insensitive_options = [] {
	re2::RE2::Options options(RE2::Quiet);
	options.set_case_sensitive(false);
	options.set_longest_match(false);
	return options;
}();

/**
 * @brief Returns the narrow recogniser for the Connector/J tracking expression.
 *
 * Narrow recogniser for the MariaDB Connector/J 3.5.11+ initialization value
 * of session_track_system_variables (issue #6562).
 *
 * This is intentionally not a general expression parser. Only the
 * side-effect-free builtins CONCAT/IF/LOCATE/FIND_IN_SET/LOWER/REPLACE in the
 * connector's fixed arrangement are accepted, with the connector's own string
 * literals and @@session_track_system_variables references. The assignment is
 * matched only at a real, monotonically valid assignment boundary. An
 * unsupported RHS is never partially consumed, so the existing fallback path
 * is unchanged: some unsupported forms take the hostgroup-locking path, while
 * @-free forms are forwarded to the backend without local tracking.
 *
 * session_track_system_variables is an ignored variable: the value is preserved
 * verbatim in the parse result and is neither evaluated nor replayed. ProxySQL
 * configures backend session tracking (including MariaDB last_gtid) separately.
 *
 * @return Compiled case-insensitive RE2 recogniser.
 */
static re2::RE2& session_track_expression_re() {
	static re2::RE2 re(
		" *"
		"(?:(?:SESSION|LOCAL) +|@@session\\.|@@local\\.|@@)?"
		"(?:`session_track_system_variables`|session_track_system_variables)"
		" *(?::=|=) *"
		"(CONCAT\\( *'[A-Za-z0-9_, ]*' *, *"
			"IF\\( *"
				"LOCATE\\( *'\\*' *, *@@(?:session\\.)?session_track_system_variables *\\) *> *0 +"
				"OR +"
				"FIND_IN_SET\\( *'last_gtid' *, *"
					"LOWER\\( *REPLACE\\( *@@(?:session\\.)?session_track_system_variables *, *' ' *, *'' *\\) *\\) *\\) *> *0 *"
				" *, *',last_gtid' *, *'' *\\) *\\))"
		// The connector always pairs the tracking expression with
		// session_track_schema=1. Consume it here when it immediately follows
		// the expression so parse1's legacy comma-in-value grammar cannot
		// swallow the following NAMES assignment.
		"((?:(?: *, *)(?:(?:SESSION|LOCAL) +|@@session\\.|@@local\\.|@@)?"
			"(?:`session_track_schema`|session_track_schema) *(?::=|=) *1))?",
		case_insensitive_options);
	return re;
}

/**
 * @brief Tests whether an ordinary parse step consumed an assignment delimiter.
 * @details The legacy SET grammars end each assignment with ` *,? *`, so a
 *   consumed comma is the only evidence that the next token starts a new
 *   assignment. Looking only at the current StringPiece position is not enough:
 *   a missing comma leaves the next token adjacent after a RHS.
 * @param before Input position before the ordinary parser consumed a match.
 * @param after Input position after the ordinary parser consumed a match.
 * @return True when the consumed text ends with a comma after trailing spaces.
 */
static bool consumed_assignment_delimiter(
	re2::StringPiece before, re2::StringPiece after)
{
	if (after.size() >= before.size()) return false;
	const char* begin = before.data();
	const char* end = begin + (before.size() - after.size());
	while (end > begin && isspace(static_cast<unsigned char>(end[-1]))) {
		--end;
	}
	return end > begin && end[-1] == ',';
}

// Bound legacy ordinary matches after a connector assignment. Its value grammar
// allows commas and can otherwise swallow the following assignment's name.
// Only commas outside quoted values and function arguments are delimiters.
static re2::StringPiece first_assignment(re2::StringPiece input) {
	char quote = 0;
	unsigned depth = 0;
	for (size_t i = 0; i < input.size(); ++i) {
		const char c = input[i];
		if (quote) {
			if (c == '\\' && i + 1 < input.size()) ++i;
			else if (c == quote) {
				if (i + 1 < input.size() && input[i + 1] == quote) ++i;
				else quote = 0;
			}
		} else if (c == '\'' || c == '"' || c == '`') quote = c;
		else if (c == '(') ++depth;
		else if (c == ')' && depth) --depth;
		else if (c == ',' && depth == 0) {
			size_t end = i + 1;
			while (end < input.size() && isspace(static_cast<unsigned char>(input[end]))) ++end;
			return input.substr(0, end);
		}
	}
	return input;
}

/**
 * Consumes one connector-shaped session_track_system_variables assignment from
 * @p input. On success advances @p input past the assignment and its optional
 * trailing comma/spaces and stores the verbatim RHS in @p value. Reports
 * whether the connector's adjacent session_track_schema=1 was consumed too and
 * whether a comma started another assignment.
 *
 * A comma must be followed by another non-empty assignment; a dangling comma
 * is rejected without consuming anything. Callers must only invoke this helper
 * at a real assignment boundary and must keep that permission monotonic for the
 * whole statement: once the legacy grammar consumes a step that leaves adjacent
 * input without a comma, malformed SQL must not be repaired by a later comma.
 * This keeps missing-delimiter inputs in the existing forward/lock fallback.
 *
 * @param input Remaining SET input; advanced on success only.
 * @param value Receives the verbatim session_track_system_variables RHS.
 * @param has_schema Receives true when session_track_schema=1 was consumed.
 * @param has_following Receives true when a separator and another token remain.
 * @return True when one connector assignment was consumed.
 */
static bool consume_session_track_expression(
	re2::StringPiece* input, std::string* value, bool* has_schema,
	bool* has_following)
{
	if (input->empty()) return false;
	std::string schema;
	re2::StringPiece remainder(*input);
	if (!re2::RE2::Consume(&remainder, session_track_expression_re(), value, &schema)) {
		return false;
	}

	*has_following = false;
	size_t pos = 0;
	while (pos < remainder.size() &&
		isspace(static_cast<unsigned char>(remainder[pos]))) {
		++pos;
	}
	if (pos < remainder.size()) {
		if (remainder[pos] != ',') return false; // junk after the expression
		++pos;
		while (pos < remainder.size() &&
			isspace(static_cast<unsigned char>(remainder[pos]))) {
			++pos;
		}
		if (pos == remainder.size()) return false; // dangling comma
		*has_following = true;
	}
	remainder.remove_prefix(pos);

	*input = remainder;
	*has_schema = !schema.empty();
	return true;
}

} // namespace

#ifdef PARSERDEBUG
MySQL_Set_Stmt_Parser::MySQL_Set_Stmt_Parser(std::string nq, int verb) {
	verbosity = verb;
#else

MySQL_Set_Stmt_Parser::MySQL_Set_Stmt_Parser(std::string nq) {
#endif
	parse1v2_init = false;
	set_query(nq);
}


MySQL_Set_Stmt_Parser::~MySQL_Set_Stmt_Parser() {
	if (parse1v2_init == true) {
		delete parse1v2_opt2;
		delete parse1v2_re;
	}
}


void MySQL_Set_Stmt_Parser::set_query(const std::string& nq) {
	int query_no_space_length = nq.length();
	char *query_no_space=(char *)malloc(query_no_space_length+1);
	memcpy(query_no_space,nq.c_str(),query_no_space_length);
	query_no_space[query_no_space_length]='\0';
	query_no_space_length=remove_spaces(query_no_space);
	query = std::string(query_no_space);
	free(query_no_space);
}


#define QUOTES "(?:'|\"|`)?"
#define SPACES " *"
#define NAMES "(NAMES)"
#define NAME_VALUE "((?:\\w|\\d)+)"

#define SESSION_P1 "(?:|SESSION +|LOCAL +|@@|@@session.|@@local.)"
#define VAR_P1 "`?(@\\w+|\\w+)`?"

// added (?:[\\w]+=(?:on|off|default)|default|,)+ for optimizer_switch
#define VAR_VALUE_P1_1 "(?:\\()*(?:SELECT)*(?: )*(?:CONCAT\\()*(?:(?:(?: )*REPLACE|IFNULL|CONCAT)\\()+(?: )*(?:NULL|@OLD_SQL_MODE|@@SQL_MODE),(?:(?:'|\\w|,| |\"|\\))+(?:\\))*)(?:\\))"
#define VAR_VALUE_P1_2 "|(?:NULL)"
#define VAR_VALUE_P1_3 "|(?:[\\w]+=(?:on|off|default)|default|,)+"
#define VAR_VALUE_P1_4 "|(?:[@\\w/\\d:\\+\\-]|,)+"
#define VAR_VALUE_P1_5 "|(?:(?:'{1}|\"{1})(?:)(?:'{1}|\"{1}))"
#define VAR_VALUE_P1_6 "|(?: )+"
#define VAR_VALUE_P1 "(" VAR_VALUE_P1_1 VAR_VALUE_P1_2 VAR_VALUE_P1_3 VAR_VALUE_P1_4 VAR_VALUE_P1_5 VAR_VALUE_P1_6 ")"


std::map<std::string,std::vector<std::string>> MySQL_Set_Stmt_Parser::parse1() {
#ifdef DEBUG
	proxy_debug(PROXY_DEBUG_MYSQL_QUERY_PROCESSOR, 4, "Parsing query %s\n", query.c_str());
#endif // DEBUG
	re2::RE2::Options *opt2=new re2::RE2::Options(RE2::Quiet);
	opt2->set_case_sensitive(false);
	opt2->set_longest_match(false);

	re2::RE2 re0("^\\s*SET\\s+", *opt2);
	re2::RE2::Replace(&query, re0, "");
	re2::RE2 re1("(\\s|;)+$", *opt2); // remove trailing spaces and semicolon
	re2::RE2::Replace(&query, re1, "");

	std::map<std::string,std::vector<std::string>> result;

	const std::string pattern="(?:" NAMES SPACES QUOTES NAME_VALUE QUOTES "(?: +COLLATE +" QUOTES NAME_VALUE QUOTES "|)" "|" SESSION_P1 VAR_P1 SPACES "(?:|:)=" SPACES QUOTES VAR_VALUE_P1 QUOTES ") *,? *";
#ifdef DEBUG
VALGRIND_DISABLE_ERROR_REPORTING;
#endif // DEBUG
	re2::RE2 re(pattern, *opt2);
#ifdef DEBUG
VALGRIND_ENABLE_ERROR_REPORTING;
#endif // DEBUG
	std::string var;
	std::string value1, value2, value3, value4, value5;
	re2::StringPiece input(query);
	bool connector_boundary_allowed = true;
	bool connector_seen = false;
	while (true) {
		std::string session_track_value;
		bool session_track_schema = false;
		bool has_following = false;
		if (connector_boundary_allowed && consume_session_track_expression(
			&input, &session_track_value, &session_track_schema, &has_following)) {
			result["session_track_system_variables"] = { session_track_value };
			if (session_track_schema) {
				result["session_track_schema"] = { "1" };
			}
			connector_seen = true;
			connector_boundary_allowed = connector_boundary_allowed && has_following;
			continue;
		}
		re2::StringPiece before = input;
		re2::StringPiece assignment = connector_seen ? first_assignment(input) : input;
		const size_t assignment_size = assignment.size();
		if (!re2::RE2::Consume(&assignment, re, &value1, &value2, &value3, &value4, &value5)) {
			break;
		}
		input.remove_prefix(assignment_size - assignment.size());
		const bool delimiter_consumed =
			consumed_assignment_delimiter(before, input);
		connector_boundary_allowed = connector_boundary_allowed &&
			delimiter_consumed;
		if (connector_seen && !delimiter_consumed && !input.empty()) {
			break;
		}
		std::vector<std::string> op;
#ifdef DEBUG
		proxy_debug(PROXY_DEBUG_MYSQL_QUERY_PROCESSOR, 4, "SET parsing: v1='%s' , v2='%s' , v3='%s' , v4='%s' , v5='%s'\n", value1.c_str(), value2.c_str(), value3.c_str(), value4.c_str(), value5.c_str());
#endif // DEBUG
		std::string key;
		if (value1 != "") {
			// NAMES
			key = value1;
			op.push_back(value2);
			if (value3 != "") {
				op.push_back(value3);
			}
		} else if (value4 != "") {
			// VARIABLE
			if (strcasecmp("transaction_isolation", value4.c_str()) == 0) {
				value4 = "tx_isolation";
			} else if (strcasecmp("transaction_read_only", value4.c_str()) == 0) {
				value4 = "tx_read_only";
			}
			size_t pos = value5.find_last_not_of(" \n\r\t,");
			if (pos != value5.npos) {
				value5.erase(pos+1);
			}
			key = value4;
			if (value5 == "''" || value5 == "\"\"") {
				op.push_back("");
			} else {
				op.push_back(value5);
			}
		}

		std::transform(key.begin(), key.end(), key.begin(), ::tolower);
		result[key] = op;
	}
	if (input.size() != 0) {
		result = {};
	}
	delete opt2;
	return result;
}


void MySQL_Set_Stmt_Parser::generateRE_parse1v2() {
	vector<string> quote_symbol = {"\"", "'", "`"};
	vector<string> var_patterns = {};
	{
		// this block needs to be added at the very beginning, otherwise REPLACE|IFNULL|CONCAT may be considered simple words
		// sw0 matches:
		// - single word, quoted or not quoted
		// - variable name , with double @ (session variable) or single @ (user defiend variable)
		// - strings that includes words, spaces and commas
		// - single quote string
		string  sw0  = "(?:\\w+|\"[\\w, ]+\"|\'[\\w, ]+\'|@(?:|@|@session\\.|@global\\.)\\w+|\'\')";
		string  mw0  = "(?:" + sw0 + "(?: *, *" + sw0 + ")*)"; // multiple words, separated by comma and random spaces
		string  fww  = "(?:(?:REPLACE|IFNULL|CONCAT)\\( *" + mw0 + "\\))"; // functions REPLACE|IFNULL|CONCAT having argument multiple words
		string rfww2 = "(?:(?:REPLACE|IFNULL|CONCAT)\\( *" + fww   + " *, *" + mw0 + "\\))"; //functions REPLACE|IFNULL|CONCAT calling the same functions
		string rfww3 = "(?:(?:REPLACE|IFNULL|CONCAT)\\( *" + rfww2 + " *, *" + mw0 + "\\))"; //functions REPLACE|IFNULL|CONCAT calling the same functions
		string rfww4 = "(?:(?:REPLACE|IFNULL|CONCAT)\\( *" + rfww3 + " *, *" + mw0 + "\\))"; //functions REPLACE|IFNULL|CONCAT calling the same functions
		// all the above function allows space after the open parenthesis
		string Selfww = "(?:\\(SELECT  *" + fww + "\\))"; // for calls like SET sql_mode=(SELECT CONCAT(@@sql_mode, ',PIPES_AS_CONCAT,NO_ENGINE_SUBSTITUTION'));
		// FIXME: add error handling in case rfww4 is removed
#ifdef PARSERDEBUG
		if (verbosity > 0) {
			cout << fww << endl;
			cout << rfww2 << endl;
			cout << rfww3 << endl;
			cout << rfww4 << endl;
			cout << Selfww << endl;
		}
#endif
		var_patterns.push_back(rfww4); // add first function calling function , otherwise functions will be considered simple names
		var_patterns.push_back(rfww3); // add first function calling function , otherwise functions will be considered simple names
		var_patterns.push_back(rfww2); // add first function calling function
		var_patterns.push_back(fww);
		var_patterns.push_back(Selfww);
	}

	string vp = "NULL"; // NULL
	var_patterns.push_back(vp);

	{
		string vp0 = "(?:\\w|\\d)+"; // single word with letters and digits , for example utf8mb4 and latin1
		string vp2 = "(?:" + vp0 + "(?:-" + vp0 + ")*)"; // multiple words (letters and digits) separated by dash, WITHOUT any spaces between words . Used also for transaction isolation
		var_patterns.push_back(vp2);
		for (auto it = quote_symbol.begin(); it != quote_symbol.end(); it++) {
			string s = *it + vp2 + *it;
			var_patterns.push_back(s); // add with quote
		}
	}

	vp = "\\w+(?:,\\w+)+"; // multiple words separated by commas, WITHOUT any spaces between words
	// NOTE: we do not use multiple words without quotes
	for (auto it = quote_symbol.begin(); it != quote_symbol.end(); it++) {
		string s = *it + vp + *it;
		var_patterns.push_back(s); // add with quote
	}

	// regex for optimizer_switch
	{
		string v1 = "(?:on|off|default)"; // on|off|default
		string v2 = "(?:\\w+=" + v1 + "|default)"; // "(?:\\w+=(?:on|off|default)|default)" , example: index_merge_sort_union=on
				// 'default' resets all the flags to their default first (#6815)
		string v3 = v2 + "(?:," + v2 + ")*"; // "(?:\\w+=(?:on|off|default)|default)(?:,(?:\\w+=(?:on|off|default)|default))*"
				// example index_merge=on,index_merge_union=on,index_merge_sort_union=off
				// example default,index_merge=off
				// note: spaces are not allowed
		// NOTE: the whole set of flags must be quoted
		for (auto it = quote_symbol.begin(); it != quote_symbol.end(); it++) {
			string s = *it + v3 + *it;
			var_patterns.push_back(s); // add with quote
		}
	}


//	DO NOT REMOVE THIS COMMENTED CODE
//	It helps understanding how a regex was built

//	vp = "\\d+"; // a number integer  N1
//	var_patterns.push_back(vp);
//	vp = "\\d+\\.\\d+"; // a decimal  N2
//	var_patterns.push_back(vp);
//	vp = "\\d+(?:|\\.\\d+)"; // an integer or decimal N3 , merge of N1 and N2
//	var_patterns.push_back(vp);

//	vp = " *(?:\\+|\\-) *\\d+"; // a signed number integer with spaces before and after the sign . N4 = sign + N1
//	var_patterns.push_back(vp);
//	vp = " *(?:\\+|\\-) *\\d+\\.\\d+"; // a signed decimal with spaces before and after the sign . N5 = sign + N2
//	var_patterns.push_back(vp);
	
//	vp = " *(?:\\+|\\-) *\\d+(?:|\\.\\d+)"; // a signed integer or decimal , N6 = N4 + N5
//	var_patterns.push_back(vp);

	vp = "(?:| *(?:\\+|\\-) *)\\d+(?:|\\.\\d+)"; // a signed or unsigned integer or decimal , N7 = merge of N3 and N6
	var_patterns.push_back(vp);

	/**
	 * @page time_zone_parsing MySQL time_zone Variable Parsing
	 *
	 * The MySQL @c time_zone system variable accepts two formats:
	 *
	 * @section tz_numeric_format Numeric Offset Format
	 * Specifies timezone as an offset from UTC in the format [+|-]HH:MM.
	 * Examples: @c '+08:00' , @c '-05:30' , @c '+00:00' (UTC)
	 *
	 * @section tz_iana_format IANA Timezone Name Format
	 * Specifies timezone using IANA timezone database names.
	 * The naming convention follows the pattern @c Area/Location or
	 * @c Area/Country/Location.
	 *
	 * @subsection tz_iana_components IANA Timezone Name Components
	 * - **Area**: Continent, ocean, or special region (e.g., America, Europe, Asia, Etc)
	 * - **Location**: City, island, or country name
	 *
	 * IANA timezone names may contain:
	 * - Word characters (letters, digits, underscores): @c [a-zA-Z0-9_]
	 * - Hyphens in place of spaces: @c Port-au-Prince , @c Rio_Gallegos
	 *
	 * @subsection tz_iana_examples IANA Timezone Examples
	 * - 2 components: @c Europe/London , @c America/New_York , @c Asia/Tokyo
	 * - 3 components: @c America/Argentina/Buenos_Aires , @c America/Indiana/Indianapolis
	 * - With hyphens: @c America/Port-au-Prince , @c America/Blanc-Sablon
	 *
	 * @subsection tz_special_values Special Values
	 * The following special values are also supported (matched by other patterns):
	 * - @c SYSTEM : Use the system's timezone
	 * - @c UTC : Coordinated Universal Time
	 *
	 * @subsection tz_limitations Limitations
	 * The regex pattern limits matching to 2-3 components (e.g., @c Area/Location or
	 * @c Area/Country/Location). While IANA timezone names with 4+ components are
	 * theoretically possible, they are extremely rare and not currently supported.
	 *
	 * @see https://dev.mysql.com/doc/refman/8.0/en/time-zone-support.html
	 * @see https://www.iana.org/time-zones
	 */
	{
		// time_zone in numeric format: [+|-]HH:MM
		// Examples: '+08:00', '-05:30', '+00:00'
		string tzd =  "(?:(?:\\+|\\-)(?:|\\d)\\d:\\d\\d)";
		// time_zone in string format: IANA timezone names
		// Supports 2-3 components with optional hyphens:
		//   - 2 components: Area/Location (e.g., Europe/London, America/New_York)
		//   - 3 components: Area/Country/Location (e.g., America/Argentina/Buenos_Aires)
		//   - With hyphens: America/Port-au-Prince, America/Blanc-Sablon
		// Note: Does not match bare words like 'SYSTEM' or 'UTC' - these are matched
		//       by other patterns in var_patterns (e.g., vp2 at line ~197)
		string tzw =  "(?:[\\w-]+(?:/[\\w-]+){1,2})";
		vp = "(?:" + tzd + "|" + tzw + ")"; // time_zone in numeric and string format
	}
	for (auto it = quote_symbol.begin(); it != quote_symbol.end(); it++) {
		string s = *it + vp + *it;
		var_patterns.push_back(s); // add with quote
	}

	// add just variable name, for example SET time_zone = @old_time_zone
	vp = "(?:@(?:|@)\\w+)";
	var_patterns.push_back(vp);


	// add empty strings , with optional spaces
	for (auto it = quote_symbol.begin(); it != quote_symbol.end(); it++) {
		string s = *it + " *" + *it;
		var_patterns.push_back(s); // add with quote
	}

	string var_value = "(";
	for (auto it = var_patterns.begin(); it != var_patterns.end(); it++) {
		string s = "(?:" + *it + ")";
		auto it2 = it;
		it2++;
		if (it2 != var_patterns.end())
			s += "|";
		var_value += s;
	}
	var_value += ")";

#ifdef DEBUG
	proxy_debug(PROXY_DEBUG_MYSQL_QUERY_PROCESSOR, 4, "Parsing query %s\n", query.c_str());
#endif // DEBUG
	parse1v2_opt2 = new re2::RE2::Options(RE2::Quiet);
	parse1v2_opt2->set_case_sensitive(false);
	parse1v2_opt2->set_longest_match(false);

	string var_1_0 = "(?:@\\w+|\\w+)"; // @name|name
	string var_1 = "(" + var_1_0 + "|`" + var_1_0 + "`)"; // var_1_0|`var_1_0`
	var_1 = SESSION_P1 + var_1;

	string charset_name = "(?:(?:\\w|\\d)+)";
	string name_value = "(";
	for (auto it = quote_symbol.begin(); it != quote_symbol.end(); it++) {
		string s = "(?:" + *it + charset_name + *it + ")";
		s += "|";
		name_value += s;
	}
	name_value += charset_name; // without quotes
	name_value += ")";
	
#ifdef PARSERDEBUG
	if (verbosity > 0) {
		cout << var_value << endl;
		cout << name_value << endl;
	}
#endif

	std::string pattern = "(?:" NAMES SPACES + name_value + "(?: +COLLATE +" + name_value + "|)" "|" + var_1 + SPACES "(?:|:)=" SPACES + var_value + ") *,? *";

#ifdef DEBUG
VALGRIND_DISABLE_ERROR_REPORTING;
#endif // DEBUG
#ifdef PARSERDEBUG
	if (verbosity > 0) {
		cout << pattern << endl;
	}
#endif
	parse1v2_pattern = pattern;
	parse1v2_re = new re2::RE2(parse1v2_pattern, *parse1v2_opt2);
	parse1v2_init = true;
}


std::map<std::string,std::vector<std::string>> MySQL_Set_Stmt_Parser::parse1v2() {

	std::map<std::string,std::vector<std::string>> result = {};

	if (parse1v2_init == false) {
		generateRE_parse1v2();
	}

	re2::RE2 re0("^\\s*SET\\s+", *parse1v2_opt2);
	re2::RE2::Replace(&query, re0, "");
	re2::RE2 re1("(\\s|;)+$", *parse1v2_opt2); // remove trailing spaces and semicolon
	re2::RE2::Replace(&query, re1, "");

#ifdef DEBUG
VALGRIND_ENABLE_ERROR_REPORTING;
#endif // DEBUG
	std::string var;
	std::string value1, value2, value3, value4, value5;
	re2::StringPiece input(query);
	bool connector_boundary_allowed = true;
	bool connector_seen = false;
	while (true) {
		std::string session_track_value;
		bool session_track_schema = false;
		bool has_following = false;
		if (connector_boundary_allowed && consume_session_track_expression(
			&input, &session_track_value, &session_track_schema, &has_following)) {
			result["session_track_system_variables"] = { session_track_value };
			if (session_track_schema) {
				result["session_track_schema"] = { "1" };
			}
			connector_seen = true;
			connector_boundary_allowed = connector_boundary_allowed && has_following;
			continue;
		}
		re2::StringPiece before = input;
		if (!re2::RE2::Consume(&input, *parse1v2_re, &value1, &value2, &value3, &value4, &value5)) {
			break;
		}
		const bool delimiter_consumed =
			consumed_assignment_delimiter(before, input);
		connector_boundary_allowed = connector_boundary_allowed &&
			delimiter_consumed;
		if (connector_seen && !delimiter_consumed && !input.empty()) {
			break;
		}
		// FIXME: verify if we reached end of query. Did we parse everything?
		std::vector<std::string> op;
#ifdef DEBUG
		proxy_debug(PROXY_DEBUG_MYSQL_QUERY_PROCESSOR, 4, "SET parsing: v1='%s' , v2='%s' , v3='%s' , v4='%s' , v5='%s'\n", value1.c_str(), value2.c_str(), value3.c_str(), value4.c_str(), value5.c_str());
#endif // DEBUG
		std::string key;
		if (value1 != "") {
			// NAMES
			key = value1;
			remove_quotes(value2);
			op.push_back(value2);
			if (value3 != "") {
				remove_quotes(value3);
				op.push_back(value3);
			}
		} else if (value4 != "") {
			// VARIABLE
			remove_quotes(value4);
			if (strcasecmp("transaction_isolation", value4.c_str()) == 0) {
				value4 = "tx_isolation";
			} else if (strcasecmp("transaction_read_only", value4.c_str()) == 0) {
				value4 = "tx_read_only";
			}
			size_t pos = value5.find_last_not_of(" \n\r\t,");
			if (pos != value5.npos) {
				value5.erase(pos+1);
			}
			key = value4;
			if (value5 == "''" || value5 == "\"\"") {
				op.push_back("");
			} else {
				remove_quotes(value5);
				op.push_back(value5);
			}
		}

		std::transform(key.begin(), key.end(), key.begin(), ::tolower);
		result[key] = op;
	}
	if (input.size() != 0) {
#ifdef PARSERDEBUG
		if (verbosity > 0) {
			cout << "Failed to parse: " << input << endl;
		}
#endif
		result = {};
	}
	//delete opt2;
	return result;
}


std::map<std::string,std::vector<std::string>> MySQL_Set_Stmt_Parser::parse2() {

#ifdef DEBUG
	proxy_debug(PROXY_DEBUG_MYSQL_QUERY_PROCESSOR, 4, "Parsing query %s\n", query.c_str());
#endif // DEBUG
	// Keep RE2's matching caches local to each worker.
	static thread_local const re2::RE2 set_prefix("^\\s*SET\\s+", case_insensitive_options);
	re2::RE2::Replace(&query, set_prefix, "");

	std::map<std::string,std::vector<std::string>> result;

	// Same grammar as MYSQL_SET_TRANSACTION_DIGEST_REGEX (the digest matched
	// before calling parse2()), applied to the query without its leading SET.
	// LOCAL is a MySQL synonym of SESSION and is reported as "session".
	// The digest collapses whitespace, the query does not: accept any whitespace.
	// The scope and TRANSACTION are matched once, followed by the first
	// characteristic; further characteristics follow after a comma and share
	// the scope (MySQL: SET [scope] TRANSACTION characteristic [, characteristic]).
#define SET_TRX_CHARACTERISTIC "(?:(?:(ISOLATION\\s+LEVEL)\\s+(REPEATABLE\\s+READ|READ\\s+COMMITTED|READ\\s+UNCOMMITTED|SERIALIZABLE))|(?:(READ)\\s+(WRITE|ONLY)))"
	static thread_local const re2::RE2 transaction(
		"(|SESSION|LOCAL)\\s*TRANSACTION\\s+" SET_TRX_CHARACTERISTIC, case_insensitive_options);
	static thread_local const re2::RE2 next_characteristic(
		"\\s*,\\s*" SET_TRX_CHARACTERISTIC, case_insensitive_options);
#undef SET_TRX_CHARACTERISTIC
	// "READ\n COMMITTED" -> "READ COMMITTED"
	auto collapse_spaces = [](std::string& value) {
		std::string out;
		for (char c : value) {
			if (isspace(static_cast<unsigned char>(c))) {
				if (!out.empty() && out.back() != ' ') out.push_back(' ');
			} else {
				out.push_back(c);
			}
		}
		value.swap(out);
	};
	std::string scope;
	std::string value2, value3, value4, value5;
	re2::StringPiece input(query);
	// Adds one characteristic to result. Returns false if it is already there:
	// MySQL rejects a repeated characteristic (including READ ONLY, READ WRITE).
	auto add_characteristic = [&]() -> bool {
		std::vector<std::string> op;
		collapse_spaces(value2);
		collapse_spaces(value3);
#ifdef DEBUG
		proxy_debug(PROXY_DEBUG_MYSQL_QUERY_PROCESSOR, 4, "SET parsing: v1='%s' , v2='%s' , v3='%s' , v4='%s' , v5='%s'\n", scope.c_str(), value2.c_str(), value3.c_str(), value4.c_str(), value5.c_str());
#endif // DEBUG
		std::string key;
		if (value2 != "") { // isolation level
			key = scope + ":" + value2;
			std::transform(value3.begin(), value3.end(), value3.begin(), ::toupper);
			op.push_back(value3);
		} else {
			key = scope + ":" + value4;
			std::transform(value5.begin(), value5.end(), value5.begin(), ::toupper);
			op.push_back(value5);
		}
		std::transform(key.begin(), key.end(), key.begin(), ::tolower);
		if (key.compare(0, 6, "local:") == 0) key.replace(0, 5, "session");
		return result.emplace(key, op).second;
	};
	bool parsed = re2::RE2::Consume(&input, transaction, &scope, &value2, &value3, &value4, &value5)
		&& add_characteristic();
	while (parsed && re2::RE2::Consume(&input, next_characteristic, &value2, &value3, &value4, &value5)) {
		parsed = add_characteristic();
	}
	// Anything left (e.g. trailing tokens or a malformed characteristic) was not
	// parsed: report nothing rather than a subset of the statement.
	while (!input.empty() && isspace(static_cast<unsigned char>(input[0]))) input.remove_prefix(1);
	if (!parsed || !input.empty()) result.clear();

	return result;
}

std::string MySQL_Set_Stmt_Parser::parse_character_set() {
#ifdef DEBUG
	proxy_debug(PROXY_DEBUG_MYSQL_QUERY_PROCESSOR, 4, "Parsing query %s\n", query.c_str());
#endif // DEBUG
	re2::RE2::Options *opt2=new re2::RE2::Options(RE2::Quiet);
	opt2->set_case_sensitive(false);
	opt2->set_longest_match(false);

	re2::RE2 re0("^\\s*SET\\s+", *opt2);
	re2::RE2::Replace(&query, re0, "");

	std::map<std::string,std::vector<std::string>> result;

	const std::string pattern="((charset)|(character +set))(?: )(?:'?)([^'|\\s]*)(?:'?)";
	re2::RE2 re(pattern, *opt2);
	std::string var;
	std::string value1, value2, value3, value4;
	re2::StringPiece input(query);
	re2::RE2::Consume(&input, re, &value1, &value2, &value3, &value4);

	delete opt2;
	return value4;
}

std::string MySQL_Set_Stmt_Parser::parse_USE_query(std::string& errmsg) {
#ifdef DEBUG
	proxy_debug(PROXY_DEBUG_MYSQL_QUERY_PROCESSOR, 4, "Parsing query %s\n", query.c_str());
#endif // DEBUG

	static thread_local const re2::RE2 leading_space("^\\s*", case_insensitive_options);
	static thread_local const re2::RE2 use_prefix("^USE\\s*", case_insensitive_options);
	static thread_local const re2::RE2 trailing_space("\\s*$", case_insensitive_options);

	std::string dbname = remove_comments(query);
	size_t pos = dbname.find_last_not_of(" ;");
	if (pos != dbname.npos) {
		dbname.erase(pos + 1); // remove trailing spaces and semicolumns
	}
	re2::RE2::Replace(&dbname, leading_space, "");
	if (dbname.size() >= 4) {
		if (
			strncasecmp(dbname.c_str(), "USE ",4) == 0
			||
			strncasecmp(dbname.c_str(), "USE`",4) == 0
		) {
			re2::RE2::Replace(&dbname, use_prefix, "");
			re2::RE2::Replace(&dbname, trailing_space, "");
			if (dbname[0] == '`') {
				if (dbname.length() > 2) {
					if (dbname[dbname.length()-1] == '`') {
						// Remove the first character
						dbname.erase(0, 1);
						// Remove the last character
						dbname.erase(dbname.length() - 1);
					}
				}
			}
		} else {
			dbname = "";
		}
	} else {
		dbname = "";
	}

	if (dbname.find_first_of(';') != std::string::npos) {
		errmsg = MULTI_STATEMENTS_USE;
		dbname = "";
	}

	return dbname;
}


std::string MySQL_Set_Stmt_Parser::remove_comments(const std::string& q) {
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


#ifdef DEBUG
void MySQL_Set_Stmt_Parser::test_parse_USE_query() {

	// Define vector of pairs (query, expected dbname)
	std::vector<std::pair<std::string, std::string>> testCases = {
		{"USE my_database",    "my_database"},                   // Basic Case
		{"USE   my_database",  "my_database"},                   // Basic Case
		{"USE   my_database ", "my_database"},                   // Basic Case
		{"/* comment */USE dbname /* comment */",   "dbname"}, // With Comments
		{"/* comment */   USE   dbname",            "dbname"}, // With Comments
		{"USE    dbname           /* comment */",   "dbname"}, // With Comments
		{"/* comment */USE `dbname` /* comment */", "dbname"}, // With backtick
		{"/* comment */USE `dbname`/* comment */",  "dbname"}, // With backtick
		{"/* comment */USE`dbname` /* comment */",  "dbname"}, // With backtick
		{"/* comment */USE `dbname`/* comment */",  "dbname"}, // With backtick
		{"/* comment\nmultiline comment */USE dbname /* comment */", "dbname"}, // Multiline Comment
		{"/* comment */USE dbname # comment",       "dbname"}, // Hash Comment
		{"/* comment */USE dbname -- comment",      "dbname"}, // Double Dash Comment
		{"/* comment */USE dbname   # comment",     "dbname"}, // Hash Comment
		{"/* comment */USE dbname    -- comment",   "dbname"}, // Double Dash Comment
		{"USE dbname   # comment",                  "dbname"}, // Hash Comment
		{"USE dbname    -- comment",                "dbname"}, // Double Dash Comment
		{"SELECT * FROM my_table", ""}, // No match
		{"/*+ placeholder_comment */ USE test_use_comment", "test_use_comment"},

		{"USE /*+ placeholder_comment */ `test_use_comment-a1`",  "test_use_comment-a1"},
		{"USE /*+ placeholder_comment */   `test_use_comment_1`", "test_use_comment_1"},
		{"USE/*+ placeholder_comment */ `test_use_comment_2`",    "test_use_comment_2"},
		{"USE /*+ placeholder_comment */`test_use_comment_3`",    "test_use_comment_3"},
		{"USE /*+ placeholder_comment */   test_use_comment_4",   "test_use_comment_4"},
		{"USE/*+ placeholder_comment */ test_use_comment_5",      "test_use_comment_5"},
		{"USE /*+ placeholder_comment */test_use_comment_6",      "test_use_comment_6"},
		{"USE /*+ placeholder_comment */   `test_use_comment-1`", "test_use_comment-1"},
		{"use my_database", "my_database"},
		{"/* comment */  use dbname -- comment",        "dbname"},
		{"/* comment\nmultiline comment */USE dbname /* comment\nmultiline comment */", "dbname"}, // Multiline Comment

		{"USE/*+ placeholder_comment */ `test_use_comment-2`",      "test_use_comment-2"},
		{"USE /*+ placeholder_comment */`test_use_comment-3`",      "test_use_comment-3"},
		{"/*+ placeholder_comment */USE      `test_use_comment-4`", "test_use_comment-4"},
		{"USE/*+ placeholder_comment */`test_use_comment-5`",       "test_use_comment-5"},
		{"/* comment */USE`test_use_comment-6`",                    "test_use_comment-6"},
		{"USE`test_use_comment-7`",                                 "test_use_comment-7"},
		{"USE test_use_comment-7 ;",                                "test_use_comment-7"},
		{"USE`test_use_comment-2` ;  ",                             "test_use_comment-2"},
		{"USE`test_use_comment-2` ; -- comment",                    "test_use_comment-2"},
		{"USE test_use_comment-7 /* comment */ ; ",                 "test_use_comment-7"},
		{"USE     /* comment */     test_use_comment-7  ; ",        "test_use_comment-7"},
		{"USE dbame ; SELECT 1",                                    ""},
	};

	// Run tests for each pair
	for (const auto& p : testCases) {
		set_query(p.first);
		std::string errmsg = "";
		std::string dbname = parse_USE_query(errmsg);
		if (dbname != p.second) {
			// we call parse_USE_query() again just to make it easier to create a breakpoint
			std::string s = parse_USE_query(errmsg);
			assert(s == p.second);
		}
	}
}
#endif // DEBUG
