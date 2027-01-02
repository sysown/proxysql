/**
 * @file Query_Processor_ParserSQL.cpp
 * @brief Implementation of the ParserSQL adapter layer for ProxySQL's query processor.
 *
 * @details Architecture
 * ----------
 * Each dialect (MySQL, PostgreSQL) has a `thread_local` `Parser<D>` instance that
 * persists for the lifetime of the thread.  Parsers use arena allocators — after each
 * query, `reset()` recycles the arena in O(1) without freeing individual nodes, making
 * per-query overhead negligible.
 *
 * The file is organised into three sections:
 *
 *   **Section 1 — Digest adapter**
 *   v3.0 retains experimental ParserSQL-generated digests without first-comment
 *   extraction. Newer tiers retain legacy-tokenizer digests pending #6508.
 *
 *   **Section 2 — Command type mapping**
 *   Translates ParserSQL's `StmtType` enum to ProxySQL's `MYSQL_COM_QUERY_command` /
 *   `PGSQL_QUERY_command` enums via static lookup functions.  Any `StmtType` value not
 *   present in the switch maps to UNKNOWN.
 *
 *   **Section 3 — SET AST walker**
 *   Traverses the children of a `NODE_SET_STMT` AST node, normalises variable names
 *   (scope prefix stripping, lowercasing, legacy alias resolution for tx_isolation and
 *   tx_read_only), and produces a `map<string, vector<string>>` identical in format to
 *   the output of `MySQL_Set_Stmt_Parser`.
 */

#include "proxysql.h"
#include "Query_Processor_ParserSQL.h"
#include "sql_parser/parser.h"
#include "sql_parser/digest.h"
#include "sql_parser/set_parser.h"
#include "sql_parser/subquery_parse_callback.h"
#include "c_tokenizer.h"
#include "sql_parser/emitter.h"
#include "sql_parser/ast.h"
#include "sql_parser/common.h"
#include "sql_parser/user_variable.h"
#include "query_classification_cache.h"

#include <algorithm>
#include <cctype>
#include <cstring>

using namespace sql_parser;

// Per-thread parser instances. Arena memory is reused across parses via reset(),
// so there is no per-query allocation overhead.
//
// Every parse is bounded by ParserSQL (nesting depth, tree depth, work and arena
// memory per statement): a statement beyond a bound is refused with
// ParseResult::ERROR. Each caller below treats ERROR as "not parsed" and takes the
// path query_processor_parser=0 takes: the legacy digest and command type, the
// legacy "unable to parse SET" handling, or the conservative user-variable
// fallback. The tree depth bound also bounds the recursive AST walks in this
// file, which run on the worker thread's stack.
// Preserve the existing ProxySQL limits when ParserSQL increases its defaults.
static constexpr size_t worker_arena_limit = 1024 * 1024;
static constexpr size_t worker_ast_depth_limit = 1024;
static const ParserConfig worker_parser_config = [] {
    ParserConfig config;
    config.arena_max_size = worker_arena_limit;
    return config;
}();
static thread_local Parser<Dialect::MySQL> tl_mysql_parser(worker_parser_config);
static thread_local Parser<Dialect::PostgreSQL> tl_pgsql_parser(worker_parser_config);

// The session SET path uses SetParser directly and owns its budget and arena.
// Keep them separate from Parser's internally connected exhaustion counter.
static thread_local Arena tl_mysql_session_set_arena(65536, worker_arena_limit);

template <Dialect D>
static ParseResult parse_worker_statement(Parser<D>& parser, const char* query, size_t length) {
    auto result = parser.parse(query, length);
    if (result.ast && parser.arena().bytes_used() > worker_ast_depth_limit * sizeof(AstNode) &&
        ast_deeper_than(result.ast, worker_ast_depth_limit)) {
        result.status = ParseResult::ERROR;
        result.full_input = false;
        result.ast = nullptr;
    }
    return result;
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

static std::string lowercase(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(), ::tolower);
    return s;
}

/** Strips a single layer of matching quotes ('' or "" or ``) from a string. */
static std::string strip_quotes(const std::string& s) {
    if (s.size() >= 2) {
        char first = s.front();
        if ((first == '\'' || first == '"' || first == '`') && s.back() == first) {
            return s.substr(1, s.size() - 2);
        }
    }
    return s;
}

/**
 * Removes scope prefixes from @-style variable names.
 * For example, "@@session.wait_timeout" becomes "wait_timeout".
 * Non-@ variables (system names like "SESSION wait_timeout") are left untouched
 * here; they are handled by normalize_set_var_name below.
 */
static std::string strip_scope_prefix(std::string var_name) {
    if (var_name.size() > 2 && var_name[0] == '@' && var_name[1] == '@') {
        var_name = var_name.substr(2);
        for (const char* prefix : {"session.", "local.", "global.", "persist.", "persist_only."}) {
            size_t plen = strlen(prefix); // NOSONAR: prefix is a string literal, strlen is evaluated at compile-time
            if (var_name.size() > plen &&
                strncasecmp(var_name.c_str(), prefix, plen) == 0) {
                var_name = var_name.substr(plen);
                break;
            }
        }
    }
    return var_name;
}

/**
 * Normalises a SET variable name for consistent lookup.
 *
 * Steps:
 *   1. Strip keyword scope prefix (SESSION/GLOBAL/LOCAL/PERSIST/PERSIST_ONLY).
 *   2. Strip @@-style scope prefix (@@session. → "").
 *   3. Lowercase the result.
 *   4. Resolve legacy aliases: "transaction_isolation" → "tx_isolation",
 *      "transaction_read_only" → "tx_read_only".
 *
 * This ensures the same variable name is produced regardless of how the user
 * wrote the SET statement, matching the behaviour of the regex-based parser.
 */
static std::string normalize_set_var_name(std::string var_name) {
    for (const char* prefix : {"SESSION ", "GLOBAL ", "LOCAL ", "PERSIST ", "PERSIST_ONLY "}) {
        size_t plen = strlen(prefix); // NOSONAR: prefix is a string literal, strlen is evaluated at compile-time
        if (var_name.size() > plen &&
            strncasecmp(var_name.c_str(), prefix, plen) == 0) {
            var_name = var_name.substr(plen);
            break;
        }
    }
    var_name = strip_scope_prefix(var_name);
    var_name = lowercase(var_name);
    // Legacy aliases — older MySQL versions used tx_isolation/tx_read_only,
    // newer ones use transaction_isolation/transaction_read_only.
    if (var_name == "transaction_isolation") var_name = "tx_isolation";
    if (var_name == "transaction_read_only") var_name = "tx_read_only";
    return var_name;
}

/**
 * Reconstructs the textual representation of an AST subtree.
 *
 * This is used in the SET walker to extract variable names and values from
 * individual AST nodes (e.g. NODE_VAR_TARGET, literal values). The emitter
 * runs in NORMAL mode so that the original token spellings are preserved.
 *
 * @tparam D  SQL dialect (MySQL or PostgreSQL).
 * @param node  Root of the subtree to emit.
 * @param arena Arena used for temporary allocation during emission.
 * @return      The emitted text, or "" if node is null.
 */
template <Dialect D>
static std::string emit_node_text(const AstNode* node, Arena& arena) {
    if (!node) return "";
    Emitter<D> emitter(arena, EmitMode::NORMAL);
    emitter.emit(node);
    StringRef ref = emitter.result();
    return std::string(ref.ptr, ref.len);
}

static void skip_quoted_char(const char*& p, const char* end) {
    char q = *p;
    p++;
    while (p < end && *p != q) {
        if (*p == '\\' && p + 1 < end) p++;
        p++;
    }
}

static bool is_sql_space(char c) {
    return c == ' ' || c == '\t' || c == '\n' || c == '\r';
}

static std::string trim_copy(const char* start, const char* end) {
    while (start < end && is_sql_space(*start)) start++;
    while (end > start && is_sql_space(*(end - 1))) end--;
    return std::string(start, end);
}

static bool is_single_sql_token_value(const std::string& s) {
    if (s.size() < 2) return false;
    char q = s.front();
    if (q != '\'' && q != '"' && q != '`') return false;
    const char* p = s.data() + 1;
    const char* end = s.data() + s.size();
    while (p < end) {
        if (*p == '\\' && p + 1 < end) {
            p += 2;
            continue;
        }
        if (*p == q) {
            p++;
            while (p < end && is_sql_space(*p)) p++;
            return p == end;
        }
        p++;
    }
    return false;
}

static std::string strip_single_sql_token_quotes(const std::string& s) {
    if (!is_single_sql_token_value(s)) return s;
    size_t start = 1;
    size_t end = s.size() - 1;
    while (end > start && is_sql_space(s[end - 1])) end--;
    return s.substr(start, end - start);
}

static bool is_assignment_operator_at(const char* p, const char* end) {
    if (p >= end) return false;
    if (*p == '=') return true;
    return *p == ':' && p + 1 < end && *(p + 1) == '=';
}

static const char* skip_assignment_operator(const char* p, const char* end) {
    if (p < end && *p == ':' && p + 1 < end && *(p + 1) == '=') return p + 2;
    if (p < end && *p == '=') return p + 1;
    return p;
}

static std::string extract_mysql_assignment_value(
    const char*& scan, const char* query, int query_len)
{
    const char* qstart = query;
    const char* qend = query + query_len;
    if (!scan || scan < qstart || scan > qend) scan = qstart;

    const char* p = scan;
    int depth = 0;
    while (p < qend) {
        if (*p == '\'' || *p == '"' || *p == '`') {
            skip_quoted_char(p, qend);
        } else if (*p == '(' || *p == '[') {
            depth++;
        } else if ((*p == ')' || *p == ']') && depth > 0) {
            depth--;
        } else if (depth == 0 && is_assignment_operator_at(p, qend)) {
            break;
        }
        p++;
    }
    if (p >= qend) return "";

    const char* value_start = skip_assignment_operator(p, qend);
    while (value_start < qend && is_sql_space(*value_start)) value_start++;

    p = value_start;
    depth = 0;
    while (p < qend) {
        if (*p == '\'' || *p == '"' || *p == '`') {
            skip_quoted_char(p, qend);
        } else if (*p == '(' || *p == '[') {
            depth++;
        } else if ((*p == ')' || *p == ']') && depth > 0) {
            depth--;
        } else if (depth == 0 && (*p == ',' || *p == ';')) {
            break;
        }
        p++;
    }

    scan = (p < qend && *p == ',') ? p + 1 : p;
    return trim_copy(value_start, p);
}

static std::string extract_paren_expr(const char* query, int query_len,
                                       const char* after_var) {
    if (!after_var || after_var >= query + query_len) return "";
    const char* p = after_var;
    const char* end = query + query_len;
    while (p < end && (*p == ' ' || *p == '\t')) p++;
    if (p >= end || (*p != '=' && *p != ':')) return "";
    while (p < end && *p != '(') p++;
    if (p >= end) return "";
    const char* start = p;
    int depth = 0;
    while (p < end) {
        if (*p == '(') depth++;
        else if (*p == ')') { depth--; if (depth == 0) { p++; break; } }
        else if (*p == '\'' || *p == '"') { skip_quoted_char(p, end); }
        p++;
    }
    return std::string(start, p);
}

// Extract the verbatim source text of a function-call AST node by paren-matching
// from the function name in the original input. Used to avoid emit_function_call's
// "name(arg, arg)" normalisation (which adds a space after every comma) so that the
// SET walker preserves the exact source the user wrote, matching the regex-based
// SET parsers (algorithms 0-2) byte-for-byte. Returns empty string if value_ptr is
// not inside [query, query+query_len) or no balanced paren is found.
static std::string extract_function_call_source(
    const AstNode* node, const char* query, int query_len)
{
    if (!node || !node->value_ptr || node->value_len == 0) return "";
    const char* qstart = query;
    const char* qend = query + query_len;
    if (node->value_ptr < qstart || node->value_ptr >= qend) return "";
    const char* start = node->value_ptr;
    const char* p = start + node->value_len;
    while (p < qend && (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r')) p++;
    if (p >= qend || *p != '(') return "";
    int depth = 0;
    while (p < qend) {
        if (*p == '\'' || *p == '"' || *p == '`') { skip_quoted_char(p, qend); }
        else if (*p == '(') depth++;
        else if (*p == ')') { depth--; if (depth == 0) { p++; break; } }
        p++;
    }
    if (depth != 0) return "";
    return std::string(start, p);
}

// Find the rightmost byte covered by any descendant of `node` whose value_ptr
// lies inside [qstart, qend). Used to detect "trailing junk after a valid
// statement" cases where ParserSQL accepts a partial AST (status OK) but
// stopped before consuming all the input. E.g. `SET search_path = public,,schema1`
// produces an OK status with an AST covering only `SET search_path = public`;
// the `,,schema1` tail is silently ignored, which would otherwise let proxysql
// track a malformed SET as successful. Returns nullptr if no descendant lies
// inside the buffer.
static const char* find_rightmost_ast_byte(
    const AstNode* node, const char* qstart, const char* qend)
{
    if (!node) return nullptr;
    const char* best = nullptr;
    if (node->value_ptr && node->value_ptr >= qstart &&
        (node->value_ptr + node->value_len) <= qend) {
        const char* end = node->value_ptr + node->value_len;
        // Delimited identifier / string-literal nodes store value_ptr inside
        // the quotes and value_len covering only the content, so the closing
        // quote/backtick byte lives at end. Advance past it so the full-input
        // check at the call site doesn't mistake the closing delimiter for
        // unconsumed trailing junk.
        if (end < qend && (*end == '"' || *end == '`' || *end == '\'')) {
            // Only treat as a delimiter close if there's a matching opener
            // immediately before value_ptr (cheap sanity check; avoids
            // accidentally consuming an unrelated quote that follows).
            if (node->value_ptr > qstart && *(node->value_ptr - 1) == *end) {
                end++;
            }
        }
        best = end;
    }
    for (const AstNode* c = node->first_child; c; c = c->next_sibling) {
        const char* cb = find_rightmost_ast_byte(c, qstart, qend);
        if (cb && (!best || cb > best)) best = cb;
    }
    return best;
}

// True iff the AST consumed every meaningful byte of `query` (ignoring trailing
// whitespace and a single trailing semicolon). Used as a stricter gate than
// just checking parse status: ParserSQL can return status OK while the parser
// only matched a prefix of the input, leaving the rest as unconsumed trailing
// junk. For SET-statement walking we treat such cases as parse failures so
// the session can fall through to the backend (which will reject the
// malformed SQL) instead of tracking a misleadingly-partial assignment.
static bool ast_covers_full_input(
    const AstNode* root, const char* query, int query_len)
{
    if (!root) return false;
    const char* qstart = query;
    const char* qend = query + query_len;
    const char* rightmost = find_rightmost_ast_byte(root, qstart, qend);
    if (!rightmost) return false;
    // Anything past the AST's coverage must be cosmetic: trailing whitespace,
    // a single trailing comma (which the regex SET parser strips and many
    // existing tests rely on, e.g. `SET search_path TO "$user" ,`),
    // a single trailing semicolon, and embedded null bytes (QueryPointer
    // buffers occasionally include a trailing \0 byte we shouldn't bounce on).
    auto is_skippable = [](char c) {
        return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\0';
    };
    const char* p = rightmost;
    while (p < qend && is_skippable(*p)) p++;
    if (p < qend && *p == ',') {
        p++;
        while (p < qend && is_skippable(*p)) p++;
    }
    if (p < qend && *p == ';') {
        p++;
        while (p < qend && is_skippable(*p)) p++;
    }
    return p == qend;
}

// Re-emit a delimited identifier ("name" in PG, `name` in MySQL) with its outer
// quote chars restored. The AST stores value_ptr pointing inside the quotes and
// value_len covering only the identifier content, so the surrounding quote chars
// live at value_ptr-1 and value_ptr+value_len in the original query buffer.
// Returns empty string if the node is not in-buffer or the surrounding chars
// don't look like recognised quote chars.
static std::string emit_delimited_ident_raw(
    const AstNode* node, const char* query, int query_len)
{
    if (!node || !node->value_ptr || node->value_len == 0) return "";
    const char* qstart = query;
    const char* qend = query + query_len;
    if (node->value_ptr <= qstart) return "";
    if (node->value_ptr + node->value_len >= qend) return "";
    char open_q = *(node->value_ptr - 1);
    char close_q = *(node->value_ptr + node->value_len);
    if (open_q != '"' && open_q != '`') return "";
    if (open_q != close_q) return "";
    return std::string(node->value_ptr - 1, node->value_ptr + node->value_len + 1);
}

// ---------------------------------------------------------------------------
// Section 1: Digest adapter
// ---------------------------------------------------------------------------
//
// v3.0 restores its established ParserSQL digest flow (#6507), keeping 1.1.1.
// The existing newer-tier integration remains gated separately.

/** Load the legacy tokenizer options for dialect @p D. */
template <Dialect D>
static void parsersql_tokenizer_options(options& opts, int& max_digest_length) {
    if constexpr (D == Dialect::MySQL) {
        opts.lowercase = mysql_thread___query_digests_lowercase;
        opts.replace_null = mysql_thread___query_digests_replace_null;
        opts.replace_number = mysql_thread___query_digests_no_digits;
        opts.keep_comment = mysql_thread___query_digests_keep_comment;
        opts.grouping_limit = mysql_thread___query_digests_grouping_limit;
        opts.groups_grouping_limit = mysql_thread___query_digests_groups_grouping_limit;
        opts.max_query_length = mysql_thread___query_digests_max_query_length;
        max_digest_length = mysql_thread___query_digests_max_digest_length;
    } else {
        opts.lowercase = pgsql_thread___query_digests_lowercase;
        opts.replace_null = pgsql_thread___query_digests_replace_null;
        opts.replace_number = pgsql_thread___query_digests_no_digits;
        opts.keep_comment = pgsql_thread___query_digests_keep_comment;
        opts.grouping_limit = pgsql_thread___query_digests_grouping_limit;
        opts.groups_grouping_limit = pgsql_thread___query_digests_groups_grouping_limit;
        opts.max_query_length = pgsql_thread___query_digests_max_query_length;
        max_digest_length = pgsql_thread___query_digests_max_digest_length;
    }
    // Standalone adapter callers may not have initialized worker variables.
    // Runtime configuration requires positive limits; use the normal defaults.
    if (opts.max_query_length <= 0) opts.max_query_length = 65000;
    if (max_digest_length <= 0) max_digest_length = 2048;
}

/**
 * @brief Produce the digest text, hash and first comment with the legacy tokenizer.
 *
 * This is the only digest path, taken in parser mode as well as in legacy mode,
 * so that *-query_processor_parser never changes a digest. The command type is
 * not computed here; query_parser_command_type() asks ParserSQL lazily when the
 * command type is actually needed.
 */
template <Dialect D>
static void parsersql_tokenizer_digest(SQP_par_t* qp, const char* query, int query_length) {
    options opts {};
    int max_digest_length;
    parsersql_tokenizer_options<D>(opts, max_digest_length);
    char* buffer = nullptr;
    if constexpr (D == Dialect::MySQL) {
        if (query_length < QUERY_DIGEST_BUF) buffer = qp->buf;
        qp->digest_text = mysql_query_digest_and_first_comment(
            query, query_length, &qp->first_comment, buffer, &opts);
    } else {
        // With query_digests_keep_comment the digest can be longer than the query,
        // so the fixed buffer is only used when it is known to be large enough.
        if (pgsql_query_digest_buffer_size(query_length, &opts) <= static_cast<int>(QUERY_DIGEST_BUF)) {
            buffer = qp->buf;
        }
        qp->digest_text = pgsql_query_digest_and_first_comment(
            query, query_length, &qp->first_comment, buffer, &opts);
    }
    // A query without SQL tokens (only comments or whitespace) keeps its empty
    // digest text and the hash of "", exactly as in legacy mode, so it is
    // counted in the digest stats in both modes (#6454).
    if (qp->digest_text) {
        const size_t length = strnlen(qp->digest_text, max_digest_length);
        qp->digest = SpookyHash::Hash64(qp->digest_text, length, 0);
    }
}
#ifndef PROXYSQL31
static enum MYSQL_COM_QUERY_command stmt_type_to_mysql_command(StmtType st);
static enum PGSQL_QUERY_command stmt_type_to_pgsql_command(StmtType st);

static bool parsersql_is_literal_expr(const AstNode* node) {
    switch (node->type) {
        case NodeType::NODE_LITERAL_INT:
        case NodeType::NODE_LITERAL_FLOAT:
        case NodeType::NODE_LITERAL_STRING:
        case NodeType::NODE_LITERAL_NULL:
        case NodeType::NODE_LITERAL_HEX:
        case NodeType::NODE_LITERAL_BIT:
        case NodeType::NODE_PLACEHOLDER:
            return true;
        case NodeType::NODE_UNARY_OP:
            if (node->value_len != 1 || (node->value_ptr[0] != '-' && node->value_ptr[0] != '+')) {
                return false;
            }
            [[fallthrough]];
        case NodeType::NODE_EXPRESSION:
        case NodeType::NODE_TUPLE:
        case NodeType::NODE_VALUES_ROW:
            for (const AstNode* child = node->first_child; child; child = child->next_sibling) {
                if (!parsersql_is_literal_expr(child)) return false;
            }
            return true;
        default:
            return false;
    }
}

/**
 * @brief True if the DIGEST emitter would hide a non-literal expression in @p node.
 *
 * In DIGEST mode ParserSQL renders every IN / NOT IN list that is not a single
 * subquery as "IN (?)", and keeps only the first row of a VALUES clause,
 * whatever the omitted elements are. The legacy tokenizer only replaces
 * literals. ProxySQL string-matches the digest text for routing and
 * multiplexing decisions (LAST_INSERT_ID / @@IDENTITY routing, GET_LOCK(,
 * user variables, ...), so hiding e.g. "IN (LAST_INSERT_ID())" or
 * "VALUES (1),(GET_LOCK('x',1))" changed behaviour versus
 * query_processor_parser=0 (#6428). Such statements must use the legacy
 * tokenizer. Lists made only of literals and placeholders lose nothing.
 */
static bool parsersql_digest_hides_expression(const AstNode* node) {
    // The collapsed children, if any, are always a suffix of the child list.
    const AstNode* hidden = nullptr;
    if (node->type == NodeType::NODE_IN_LIST) {
        const AstNode* expr = node->first_child;
        const AstNode* first_val = expr ? expr->next_sibling : nullptr;
        // A single subquery is emitted in full, not collapsed.
        if (!first_val || first_val->type != NodeType::NODE_SUBQUERY || first_val->next_sibling) {
            hidden = first_val;
        }
    } else if (node->type == NodeType::NODE_VALUES_CLAUSE && node->value_len == 0) {
        // Only the first row is emitted.
        hidden = node->first_child ? node->first_child->next_sibling : nullptr;
    }
    for (const AstNode* child = hidden; child; child = child->next_sibling) {
        if (!parsersql_is_literal_expr(child)) return true;
    }
    // Literal-only children cannot contain another list: search only the emitted ones.
    for (const AstNode* child = node->first_child; child != hidden; child = child->next_sibling) {
        if (parsersql_digest_hides_expression(child)) return true;
    }
    return false;
}

// Temporary v3.0 compatibility path pending #6508. Incomplete ASTs use the
// legacy digest, so a parsed prefix does not discard trailing SQL.
// First-comment annotations remain unavailable in this mode (#6507).
template <Dialect D>
static void parsersql_native_digest(SQP_par_t* qp, const char* query,
                                   int query_length, Parser<D>& parser) {
    const auto parsed = parse_worker_statement(parser, query, query_length);
    if constexpr (D == Dialect::MySQL) {
        qp->parsersql_command_type = stmt_type_to_mysql_command(parsed.stmt_type);
    } else {
        qp->parsersql_command_type = stmt_type_to_pgsql_command(parsed.stmt_type);
    }
    const auto fallback = [&]() {
        // Retain the bounded legacy fallback for unsupported/incomplete input,
        // arena exhaustion and expressions hidden by DIGEST emission (#6428).
        // This is conditional; ordinary parsed queries never run this tokenizer.
        qp->parsersql_command_type = -1;
        parsersql_tokenizer_digest<D>(qp, query, query_length);
        free(qp->first_comment);
        qp->first_comment = nullptr;
        parser.reset();
    };
    if (parsed.status != ParseResult::OK || !parsed.full_input || !parsed.ast ||
        parsersql_digest_hides_expression(parsed.ast)) {
        fallback();
        return;
    }
    Emitter<D> emitter(parser.arena(), EmitMode::DIGEST);
    emitter.emit(parsed.ast);
    const StringRef normalized = emitter.result();
    // Digest consumers require C strings, so embedded NUL also needs fallback.
    if (parser.arena().exhausted() || !normalized.ptr || memchr(normalized.ptr, '\0', normalized.len)) {
        fallback();
        return;
    }
    // Copy before reset: both emitter and token-digest output live in the arena.
    if (normalized.len < QUERY_DIGEST_BUF) {
        if (normalized.len) memcpy(qp->buf, normalized.ptr, normalized.len);
        qp->buf[normalized.len] = '\0';
        qp->digest_text = qp->buf;
    } else {
        qp->digest_text = static_cast<char*>(malloc(static_cast<size_t>(normalized.len) + 1));
        if (!qp->digest_text) {
            fallback();
            return;
        }
        memcpy(qp->digest_text, normalized.ptr, normalized.len);
        qp->digest_text[normalized.len] = '\0';
    }
    if (qp->digest_text) {
        qp->digest = SpookyHash::Hash64(qp->digest_text, normalized.len, 0);
    }
    parser.reset();
}
#endif

/**
 * @brief Dispatch digest generation according to the build-tier contract.
 */
template <Dialect D>
static void parsersql_digest_init(SQP_par_t* qp, const char* query, int query_length) {
    qp->digest_text = NULL;
    qp->first_comment = NULL;
    qp->query_prefix = NULL;
    qp->digest = 0;
#ifndef PROXYSQL31
    qp->parsersql_command_type = -1;
#endif
    if (!query || query_length < 0) return;
    if constexpr (D == Dialect::PostgreSQL) {
        // PgSQL_Query_Info includes the protocol terminator in QueryLength.
        if (query_length > 0 && query[query_length - 1] == '\0') --query_length;
    }
    // An empty query is digested too, as in legacy mode: it gets digest text ""
    // and the hash of "" (#6454).
#ifdef PROXYSQL31
    parsersql_tokenizer_digest<D>(qp, query, query_length);
#else
    if constexpr (D == Dialect::MySQL) {
        parsersql_native_digest<D>(qp, query, query_length, tl_mysql_parser);
    } else {
        parsersql_native_digest<D>(qp, query, query_length, tl_pgsql_parser);
    }
#endif
}

void parsersql_digest_init_mysql(SQP_par_t* qp, const char* query, int query_length) {
    parsersql_digest_init<Dialect::MySQL>(qp, query, query_length);
}

void parsersql_digest_init_pgsql(SQP_par_t* qp, const char* query, int query_length) {
    parsersql_digest_init<Dialect::PostgreSQL>(qp, query, query_length);
}

// ---------------------------------------------------------------------------
// Section 2: Command type mapping
// ---------------------------------------------------------------------------
// Each function maps ParserSQL's StmtType enum to ProxySQL's protocol-specific
// command enum.  Types that have no meaningful equivalent in the target protocol
// (e.g. REPLACE is MySQL-only, USE has no PostgreSQL counterpart) return UNKNOWN.

/**
 * Maps StmtType → MYSQL_COM_QUERY_command.
 * RESET and DO have no dedicated enum in ProxySQL and are mapped to UNKNOWN.
 */
static enum MYSQL_COM_QUERY_command stmt_type_to_mysql_command(StmtType st) {
    switch (st) {
        case StmtType::SELECT:           return MYSQL_COM_QUERY_SELECT;
        case StmtType::INSERT:           return MYSQL_COM_QUERY_INSERT;
        case StmtType::UPDATE:           return MYSQL_COM_QUERY_UPDATE;
        case StmtType::DELETE_STMT:      return MYSQL_COM_QUERY_DELETE;
        case StmtType::REPLACE:          return MYSQL_COM_QUERY_REPLACE;
        case StmtType::SET:              return MYSQL_COM_QUERY_SET;
        case StmtType::USE:              return MYSQL_COM_QUERY_USE;
        case StmtType::SHOW:             return MYSQL_COM_QUERY_SHOW;
        case StmtType::BEGIN:            return MYSQL_COM_QUERY_BEGIN;
        case StmtType::START_TRANSACTION: return MYSQL_COM_QUERY_START_TRANSACTION;
        case StmtType::COMMIT:           return MYSQL_COM_QUERY_COMMIT;
        case StmtType::ROLLBACK:         return MYSQL_COM_QUERY_ROLLBACK;
        case StmtType::SAVEPOINT:        return MYSQL_COM_QUERY_SAVEPOINT;
        case StmtType::PREPARE:          return MYSQL_COM_QUERY_PREPARE;
        case StmtType::EXECUTE:          return MYSQL_COM_QUERY_EXECUTE;
        case StmtType::DEALLOCATE:       return MYSQL_COM_QUERY_DEALLOCATE;
        case StmtType::CREATE:           return MYSQL_COM_QUERY_CREATE_TABLE;
        case StmtType::ALTER:            return MYSQL_COM_QUERY_ALTER_TABLE;
        case StmtType::DROP:             return MYSQL_COM_QUERY_DROP_TABLE;
        case StmtType::TRUNCATE:         return MYSQL_COM_QUERY_TRUNCATE_TABLE;
        case StmtType::GRANT:            return MYSQL_COM_QUERY_GRANT;
        case StmtType::REVOKE:           return MYSQL_COM_QUERY_REVOKE;
        case StmtType::LOCK:             return MYSQL_COM_QUERY_LOCK_TABLE;
        case StmtType::UNLOCK:           return MYSQL_COM_QUERY_UNLOCK_TABLES;
        case StmtType::LOAD_DATA:        return MYSQL_COM_QUERY_LOAD;
        case StmtType::EXPLAIN:          return MYSQL_COM_QUERY_EXPLAIN;
        case StmtType::DESCRIBE:         return MYSQL_COM_QUERY_DESCRIBE;
        case StmtType::CALL:             return MYSQL_COM_QUERY_CALL;
        case StmtType::RESET:            return MYSQL_COM_QUERY_UNKNOWN;
        case StmtType::DO_STMT:          return MYSQL_COM_QUERY_UNKNOWN;
        default:                         return MYSQL_COM_QUERY_UNKNOWN;
    }
}

/**
 * Maps StmtType → PGSQL_QUERY_command.
 * MySQL-only types (REPLACE, USE, UNLOCK, LOAD_DATA, DESCRIBE, DO) have no
 * PostgreSQL equivalent and are mapped to UNKNOWN.  Both BEGIN and
 * START_TRANSACTION map to PGSQL_QUERY_BEGIN since PostgreSQL treats them
 * identically.
 */
static enum PGSQL_QUERY_command stmt_type_to_pgsql_command(StmtType st) {
    switch (st) {
        case StmtType::SELECT:           return PGSQL_QUERY_SELECT;
        case StmtType::INSERT:           return PGSQL_QUERY_INSERT;
        case StmtType::UPDATE:           return PGSQL_QUERY_UPDATE;
        case StmtType::DELETE_STMT:      return PGSQL_QUERY_DELETE;
        case StmtType::SET:              return PGSQL_QUERY_SET;
        case StmtType::SHOW:             return PGSQL_QUERY_SHOW;
        case StmtType::BEGIN:            return PGSQL_QUERY_BEGIN;
        case StmtType::START_TRANSACTION: return PGSQL_QUERY_BEGIN;
        case StmtType::COMMIT:           return PGSQL_QUERY_COMMIT;
        case StmtType::ROLLBACK:         return PGSQL_QUERY_ROLLBACK;
        case StmtType::SAVEPOINT:        return PGSQL_QUERY_SAVEPOINT;
        case StmtType::PREPARE:          return PGSQL_QUERY_PREPARE;
        case StmtType::EXECUTE:          return PGSQL_QUERY_EXECUTE;
        case StmtType::DEALLOCATE:       return PGSQL_QUERY_DEALLOCATE;
        case StmtType::CREATE:           return PGSQL_QUERY_CREATE_TABLE;
        case StmtType::ALTER:            return PGSQL_QUERY_ALTER_TABLE;
        case StmtType::DROP:             return PGSQL_QUERY_DROP_TABLE;
        case StmtType::TRUNCATE:         return PGSQL_QUERY_TRUNCATE;
        case StmtType::GRANT:            return PGSQL_QUERY_GRANT;
        case StmtType::REVOKE:           return PGSQL_QUERY_REVOKE;
        case StmtType::LOCK:             return PGSQL_QUERY_LOCK;
        case StmtType::EXPLAIN:          return PGSQL_QUERY_EXPLAIN;
        case StmtType::CALL:             return PGSQL_QUERY_CALL;
        case StmtType::RESET:            return PGSQL_QUERY_RESET;
        case StmtType::REPLACE:          return PGSQL_QUERY_UNKNOWN;
        case StmtType::USE:              return PGSQL_QUERY_UNKNOWN;
        case StmtType::UNLOCK:           return PGSQL_QUERY_UNKNOWN;
        case StmtType::LOAD_DATA:        return PGSQL_QUERY_UNKNOWN;
        case StmtType::DESCRIBE:         return PGSQL_QUERY_UNKNOWN;
        case StmtType::DO_STMT:          return PGSQL_QUERY_UNKNOWN;
        default:                         return PGSQL_QUERY_UNKNOWN;
    }
}

enum MYSQL_COM_QUERY_command parsersql_command_type_mysql(const char* query, int query_length) {
    auto result = parse_worker_statement(tl_mysql_parser, query, query_length);
    tl_mysql_parser.reset();
    if (result.status == ParseResult::OK || result.status == ParseResult::PARTIAL) {
        return stmt_type_to_mysql_command(result.stmt_type);
    }
    return MYSQL_COM_QUERY_UNKNOWN;
}

enum PGSQL_QUERY_command parsersql_command_type_pgsql(const char* query, int query_length) {
    auto result = parse_worker_statement(tl_pgsql_parser, query, query_length);
    tl_pgsql_parser.reset();
    if (result.status == ParseResult::OK || result.status == ParseResult::PARTIAL) {
        return stmt_type_to_pgsql_command(result.stmt_type);
    }
    return PGSQL_QUERY_UNKNOWN;
}

#ifdef PROXYSQL31
// Function classification is a property of the existing AST. Unknown calls
// and grammar forms with hidden expressions use the ordinary execution path.
template <Dialect D>
static bool pipeline_builtin(StringRef name) {
    if constexpr (D == Dialect::MySQL) {
        if (name.equals_ci("IF", 2) || name.equals_ci("IFNULL", 6)) return true;
    }
    for (const char* builtin : {
        "COUNT", "SUM", "AVG", "MIN", "MAX", "ABS", "ROUND", "CEIL", "CEILING", "FLOOR",
        "COALESCE", "NULLIF", "GREATEST", "LEAST", "CONCAT", "CONCAT_WS",
        "REPEAT", "LOWER", "UPPER", "LENGTH", "CHAR_LENGTH", "OCTET_LENGTH", "SUBSTRING",
        "SUBSTR", "LEFT", "RIGHT", "TRIM", "LTRIM", "RTRIM", "REPLACE", "LPAD", "RPAD",
        "MOD", "POWER", "SQRT", "SIGN", "STDDEV", "STDDEV_POP", "STDDEV_SAMP",
        "VARIANCE", "VAR_POP", "VAR_SAMP", "BIT_AND", "BIT_OR", "BIT_XOR"
    }) {
        if (name.equals_ci(builtin, strlen(builtin))) return true;
    }
    return false;
}

template <Dialect D>
static bool pipeline_safe_node(const AstNode& node) {
    switch (node.type) {
        case NodeType::NODE_FUNCTION_CALL: {
            if (node.flags & (FLAG_FUNCTION_TABLE | FLAG_FUNCTION_MYSQL_SPACE)) return false;
            auto name = node.value();
            if constexpr (D == Dialect::PostgreSQL) {
                // SQL grammar constructs do not use function lookup. Other
                // unqualified calls may resolve to user-defined overloads.
                if (!(node.flags & FLAG_FUNCTION_QUALIFIED))
                    return name.equals_ci("COALESCE", 8) || name.equals_ci("NULLIF", 6) ||
                        name.equals_ci("GREATEST", 8) || name.equals_ci("LEAST", 5);
                constexpr char schema[] = "pg_catalog.";
                if (name.len <= sizeof(schema) - 1 ||
                    strncasecmp(name.ptr, schema, sizeof(schema) - 1)) return false;
                name.ptr += sizeof(schema) - 1;
                name.len -= sizeof(schema) - 1;
            } else if (node.flags & FLAG_FUNCTION_QUALIFIED) return false;
            return pipeline_builtin<D>(name);
        }
        case NodeType::NODE_IDENTIFIER:
            // SQL_CALC_FOUND_ROWS is a SELECT option in the AST.
            return !node.value().equals_ci("SQL_CALC_FOUND_ROWS", 19);
        case NodeType::NODE_COLUMN_REF: {
            const auto name = node.value();
            if (node.flags & FLAG_IDENT_DELIMITED) return true;
            if (name.len && name.ptr[0] == '@') return false;
            for (const char* value : {"CURRENT_USER", "CURRENT_DATE", "CURRENT_TIME", "CURRENT_TIMESTAMP",
                "LOCALTIME", "LOCALTIMESTAMP"}) {
                if (name.equals_ci(value, strlen(value))) return false;
            }
            if constexpr (D == Dialect::PostgreSQL) {
                for (const char* value : {"CURRENT_ROLE", "CURRENT_SCHEMA", "CURRENT_CATALOG",
                    "SESSION_USER", "SYSTEM_USER", "USER"}) {
                    if (name.equals_ci(value, strlen(value))) return false;
                }
            } else {
                for (const char* value : {"UTC_DATE", "UTC_TIME", "UTC_TIMESTAMP"}) {
                    if (name.equals_ci(value, strlen(value))) return false;
                }
            }
            return true;
        }
        case NodeType::NODE_TYPE_NAME:
            // PostgreSQL casts may invoke arbitrary user-defined functions.
            if constexpr (D == Dialect::PostgreSQL) {
                const auto type = node.value();
                for (const char* name : {"integer", "int", "int4", "bigint", "int8", "smallint", "int2",
                    "text", "varchar", "boolean", "bool", "real", "float4", "float8", "numeric", "decimal"}) {
                    if (type.equals_ci(name, strlen(name))) return true;
                }
                return false;
            }
            return true;
        // Common SELECT structures and built-in expression syntax. The
        // children are checked too, including subqueries and CTE bodies.
        case NodeType::NODE_BINARY_OP:
        case NodeType::NODE_UNARY_OP:
            if (node.value().equals_ci(":=", 2)) return false;
            if constexpr (D == Dialect::PostgreSQL) {
                if (node.flags & FLAG_PG_OPERATOR) {
                    const auto op = node.value();
                    return op.equals_ci("IS DISTINCT FROM", 16) ||
                        op.equals_ci("IS NOT DISTINCT FROM", 20) || op.equals_ci("COLLATE", 7);
                }
            }
            return true;
        case NodeType::NODE_SELECT_STMT:
        case NodeType::NODE_SELECT_OPTIONS:
        case NodeType::NODE_SELECT_ITEM_LIST:
        case NodeType::NODE_SELECT_ITEM:
        case NodeType::NODE_FROM_CLAUSE:
        case NodeType::NODE_JOIN_CLAUSE:
        case NodeType::NODE_WHERE_CLAUSE:
        case NodeType::NODE_GROUP_BY_CLAUSE:
        case NodeType::NODE_HAVING_CLAUSE:
        case NodeType::NODE_ORDER_BY_CLAUSE:
        case NodeType::NODE_ORDER_BY_ITEM:
        case NodeType::NODE_LIMIT_CLAUSE:
        case NodeType::NODE_ALIAS:
        case NodeType::NODE_TABLE_REF:
        case NodeType::NODE_SCHEMA_REF:
        case NodeType::NODE_QUALIFIED_NAME:
        case NodeType::NODE_EXPRESSION:
        case NodeType::NODE_LITERAL_INT:
        case NodeType::NODE_LITERAL_FLOAT:
        case NodeType::NODE_LITERAL_STRING:
        case NodeType::NODE_LITERAL_NULL:
        case NodeType::NODE_LITERAL_HEX:
        case NodeType::NODE_LITERAL_BIT:
        case NodeType::NODE_LITERAL_UNICODE_STRING:
        case NodeType::NODE_PLACEHOLDER:
        case NodeType::NODE_SUBQUERY:
        case NodeType::NODE_ASTERISK:
        case NodeType::NODE_IS_NULL:
        case NodeType::NODE_IS_NOT_NULL:
        case NodeType::NODE_BETWEEN:
        case NodeType::NODE_IN_LIST:
        case NodeType::NODE_CASE_WHEN:
        case NodeType::NODE_TUPLE:
        case NodeType::NODE_ARRAY_CONSTRUCTOR:
        case NodeType::NODE_ARRAY_SUBSCRIPT:
        case NodeType::NODE_FIELD_ACCESS:
        case NodeType::NODE_TYPE_CAST:
        case NodeType::NODE_COMPOUND_QUERY:
        case NodeType::NODE_SET_OPERATION:
        case NodeType::NODE_CTE:
        case NodeType::NODE_CTE_DEFINITION:
        case NodeType::NODE_CTE_COLUMNS:
        case NodeType::NODE_DISTINCT_ON:
        case NodeType::NODE_AGGREGATE_FILTER:
        case NodeType::NODE_AGGREGATE_ORDER_BY:
        case NodeType::NODE_WINDOW_FUNCTION:
        case NodeType::NODE_WINDOW_SPEC:
        case NodeType::NODE_WINDOW_PARTITION:
        case NodeType::NODE_WINDOW_ORDER:
        case NodeType::NODE_WINDOW_CLAUSE:
        case NodeType::NODE_WINDOW_DEFINITION:
        case NodeType::NODE_WINDOW_REFERENCE:
        case NodeType::NODE_WINDOW_FRAME:
        case NodeType::NODE_WINDOW_BOUND:
        case NodeType::NODE_WINDOW_EXCLUSION:
        case NodeType::NODE_PG_JOIN_TREE:
        case NodeType::NODE_PG_TABLE_GROUP:
        case NodeType::NODE_PG_JOIN_USING:
        case NodeType::NODE_PG_PATTERN_PREDICATE:
        case NodeType::NODE_PG_BETWEEN:
        case NodeType::NODE_PG_IS_PREDICATE:
        case NodeType::NODE_LATERAL:
        case NodeType::NODE_OFFSET_CLAUSE:
        case NodeType::NODE_FETCH_CLAUSE:
        case NodeType::NODE_MYSQL_SUBSTRING:
        case NodeType::NODE_MYSQL_CONVERT:
        case NodeType::NODE_MYSQL_BINARY_CAST:
        case NodeType::NODE_MYSQL_TABLE_GROUP:
        case NodeType::NODE_MYSQL_INDEX_HINT:
        case NodeType::NODE_MYSQL_PARTITION_SELECTION:
        case NodeType::NODE_MYSQL_COLLATE:
        case NodeType::NODE_MYSQL_LIKE_ESCAPE:
        case NodeType::NODE_MYSQL_TEMPORAL_LITERAL:
        case NodeType::NODE_MYSQL_EXTRACT:
        case NodeType::NODE_MYSQL_GROUP_CONCAT:
        case NodeType::NODE_PG_EXTRACT:
        case NodeType::NODE_PG_SUBSTRING:
        case NodeType::NODE_PG_TRIM:
        case NodeType::NODE_PG_POSITION:
        case NodeType::NODE_PG_OVERLAY:
            return true;
        default:
            break;
    }
    return false;
}

template <Dialect D>
static bool pipeline_safe_tree(const AstNode* node) {
    // parse_worker_statement already bounds tree depth and arena usage.
    for (; node; node = node->next_sibling) {
        if (!pipeline_safe_node<D>(*node) || !pipeline_safe_tree<D>(node->first_child)) return false;
    }
    return true;
}

template <Dialect D>
static bool pipeline_select(Parser<D>& parser, const char* query, size_t length, uint32_t mode) {
    if (!query || !length) return false;
    if constexpr (D == Dialect::PostgreSQL) {
        if (query[length - 1] == '\0') --length;
    }
    if (!length || memchr(query, '\0', length)) return false;
    auto& cache = D == Dialect::MySQL ? mysql_query_classification_cache() : pgsql_query_classification_cache();
    return cache.get(QC_PIPELINE_SAFE, query, length, Query_Classification_Cache::digest_hash(query, length), mode, [&] {
        if constexpr (D == Dialect::MySQL) {
            parser.set_mysql_backslash_escapes(!(mode & 1));
            parser.set_mysql_ansi_quotes(mode & 2);
        } else {
            parser.set_pg_standard_conforming_strings(mode != 0);
        }
        const auto parsed = parse_worker_statement(parser, query, length);
        const bool safe = parsed.ok() && parsed.full_input && parsed.stmt_type == StmtType::SELECT &&
            parsed.ast && !parsed.has_user_variables && !parsed.has_executable_comments &&
            pipeline_safe_tree<D>(parsed.ast);
        parser.reset();
        if constexpr (D == Dialect::MySQL) {
            parser.set_mysql_backslash_escapes(true);
            parser.set_mysql_ansi_quotes(false);
        } else {
            parser.set_pg_standard_conforming_strings(true);
        }
        return safe;
    });
}

bool parsersql_pipeline_select_mysql(const char* query, size_t length, bool no_backslash_escapes, const char* sql_mode) {
    const bool ansi_quotes = sql_mode && (strcasestr(sql_mode, "ANSI") || strcasestr(sql_mode, "DB2") ||
        strcasestr(sql_mode, "MAXDB") || strcasestr(sql_mode, "MSSQL") || strcasestr(sql_mode, "ORACLE") ||
        strcasestr(sql_mode, "POSTGRESQL"));
    return pipeline_select(tl_mysql_parser, query, length, unsigned(no_backslash_escapes) | (unsigned(ansi_quotes) << 1));
}

bool parsersql_pipeline_select_pgsql(const char* query, size_t length, bool standard_conforming_strings) {
    return pipeline_select(tl_pgsql_parser, query, length, standard_conforming_strings);
}
#endif

// ---------------------------------------------------------------------------
// MySQL user-variable tracking contract
// ---------------------------------------------------------------------------

static std::string copy_ref(StringRef ref) {
    return ref.ptr ? std::string(ref.ptr, ref.len) : std::string();
}

static std::string lowercase_ascii(StringRef ref) {
    std::string value = copy_ref(ref);
    for (char& c : value) {
        unsigned char byte = static_cast<unsigned char>(c);
        if (byte >= 'A' && byte <= 'Z') c = static_cast<char>(byte + ('a' - 'A'));
    }
    return value;
}

static bool is_ascii(StringRef ref) {
    for (size_t i = 0; i < ref.len; ++i) {
        if (static_cast<unsigned char>(ref.ptr[i]) > 0x7f) return false;
    }
    return true;
}

static void append_length(std::string& tuple, size_t length) {
    uint64_t value = static_cast<uint64_t>(length);
    for (unsigned int shift = 0; shift < 64; shift += 8) {
        tuple.push_back(static_cast<char>((value >> shift) & 0xff));
    }
}

static uint64_t hash_user_variable_assignment(const UserVariableAssignment& assignment) {
    std::string tuple;
    tuple.reserve(1 + 16 + assignment.replay_target.size() + assignment.raw_literal.size());
    tuple.push_back(static_cast<char>(assignment.kind));
    append_length(tuple, assignment.replay_target.size());
    tuple.append(assignment.replay_target);
    append_length(tuple, assignment.raw_literal.size());
    tuple.append(assignment.raw_literal);
    return SpookyHash::Hash64(tuple.data(), tuple.size(), 0);
}

static bool literal_kind(const AstNode* rhs, UserVariableLiteralKind& kind) {
    switch (rhs->type) {
        case NodeType::NODE_LITERAL_STRING:
            kind = UserVariableLiteralKind::STRING;
            return true;
        case NodeType::NODE_LITERAL_INT:
            kind = UserVariableLiteralKind::INTEGER;
            return true;
        case NodeType::NODE_LITERAL_FLOAT:
            kind = UserVariableLiteralKind::DECIMAL;
            return true;
        case NodeType::NODE_LITERAL_HEX:
            kind = UserVariableLiteralKind::HEXADECIMAL;
            return true;
        case NodeType::NODE_LITERAL_BIT:
            kind = UserVariableLiteralKind::BIT;
            return true;
        case NodeType::NODE_LITERAL_NULL:
            kind = UserVariableLiteralKind::NULL_VALUE;
            return true;
        default:
            return false;
    }
}

static bool supported_user_variable_rhs(
    const AstNode* rhs, UserVariableLiteralKind& kind)
{
    if (!rhs || rhs->next_sibling || !rhs->source_ptr || rhs->source_len == 0) return false;
    if (literal_kind(rhs, kind)) return true;
    if (rhs->type != NodeType::NODE_UNARY_OP || !rhs->first_child ||
        rhs->first_child->next_sibling || rhs->value_len != 1 ||
        (rhs->value_ptr[0] != '+' && rhs->value_ptr[0] != '-')) {
        return false;
    }
    const AstNode* operand = rhs->first_child;
    if (operand->type == NodeType::NODE_LITERAL_INT) {
        kind = UserVariableLiteralKind::INTEGER;
        return true;
    }
    if (operand->type == NodeType::NODE_LITERAL_FLOAT) {
        kind = UserVariableLiteralKind::DECIMAL;
        return true;
    }
    if (operand->type == NodeType::NODE_LITERAL_HEX) {
        kind = UserVariableLiteralKind::HEXADECIMAL;
        return true;
    }
    if (operand->type == NodeType::NODE_LITERAL_BIT) {
        kind = UserVariableLiteralKind::BIT;
        return true;
    }
    return false;
}

static bool assignment_has_user_target(const AstNode* assignment) {
    if (!assignment || assignment->type != NodeType::NODE_VAR_ASSIGNMENT) return false;
    const AstNode* target = assignment->first_child;
    return target && target->type == NodeType::NODE_VAR_TARGET &&
        target->first_child && target->first_child->type == NodeType::NODE_USER_VARIABLE;
}

struct ReplayContextTarget {
    std::string name;
    bool affects_session { false };
};

static bool is_scope(const std::string& value, const char* scope) {
    const size_t scope_length = std::strlen(scope);
    return value.size() == scope_length &&
        strncasecmp(value.data(), scope, scope_length) == 0;
}

static ReplayContextTarget replay_context_target(const AstNode* target) {
    if (!target || target->type != NodeType::NODE_VAR_TARGET) return {};

    std::vector<std::string> identifiers;
    for (const AstNode* child = target->first_child; child;
         child = child->next_sibling) {
        if (child->type == NodeType::NODE_USER_VARIABLE) return {};
        if (child->type == NodeType::NODE_IDENTIFIER &&
            child->value_ptr && child->value_len != 0) {
            identifiers.emplace_back(child->value_ptr, child->value_len);
        }
    }
    if (identifiers.empty()) return {};

    bool affects_session = true;
    std::string name = identifiers.back();
    if (identifiers.size() > 1) {
        // MySQL does not combine a scope keyword with an @/@@ target.
        // In particular, LOCAL @@global.x must not mask the global scope.
        if (!name.empty() && name[0] == '@') return {};
        const std::string& scope = identifiers.front();
        affects_session = is_scope(scope, "SESSION") || is_scope(scope, "LOCAL");
    } else if (name.size() > 2 && name[0] == '@' && name[1] == '@') {
        const size_t dot = name.find('.', 2);
        if (dot != std::string::npos) {
            const std::string scope = name.substr(2, dot - 2);
            affects_session = is_scope(scope, "SESSION") || is_scope(scope, "LOCAL");
        }
    }

    if (!name.empty() && name[0] == '@' &&
        (name.size() == 1 || name[1] != '@')) {
        return {};
    }
    return {normalize_set_var_name(std::move(name)), affects_session};
}


UserVariableSetAnalysis parsersql_analyze_user_variable_set_mysql(
    const char* query, size_t query_length)
{
    UserVariableSetAnalysis analysis;
    if (!query) {
        analysis.status = UserVariableSetStatus::PARSE_ERROR;
        return analysis;
    }

    auto result = parse_worker_statement(tl_mysql_parser, query, query_length);
    analysis.is_set_statement = result.stmt_type == StmtType::SET;
    if (result.status != ParseResult::OK || !result.full_input) {
        if (result.has_user_variables) {
            analysis.status = UserVariableSetStatus::PARSE_ERROR;
        }
        tl_mysql_parser.reset();
        return analysis;
    }
    if (result.stmt_type != StmtType::SET || !result.ast ||
        result.ast->type != NodeType::NODE_SET_STMT) {
        tl_mysql_parser.reset();
        return analysis;
    }

    bool has_user_target = false;
    for (const AstNode* child = result.ast->first_child; child; child = child->next_sibling) {
        if (assignment_has_user_target(child)) has_user_target = true;
    }
    if (!has_user_target) {
        tl_mysql_parser.reset();
        return analysis;
    }

    std::vector<UserVariableAssignment> assignments;
    std::vector<SessionVariableAssignment> session_assignments;
    for (const AstNode* child = result.ast->first_child; child; child = child->next_sibling) {
        if (!assignment_has_user_target(child)) {
#ifndef PROXYSQL31
            analysis.status = UserVariableSetStatus::UNSUPPORTED;
            tl_mysql_parser.reset();
            return analysis;
#else
            const AstNode* target = child->type == NodeType::NODE_VAR_ASSIGNMENT
                ? child->first_child : nullptr;
            const ReplayContextTarget session_target = replay_context_target(target);
            const AstNode* rhs = target ? target->next_sibling : nullptr;
            UserVariableLiteralKind kind;
            if (!session_target.affects_session || session_target.name.empty() ||
                !rhs || rhs->next_sibling ||
                !(supported_user_variable_rhs(rhs, kind) || rhs->type == NodeType::NODE_IDENTIFIER ||
                    ((rhs->type == NodeType::NODE_COLUMN_REF || rhs->type == NodeType::NODE_LITERAL_INT) && !rhs->first_child))) {
                analysis.status = UserVariableSetStatus::UNSUPPORTED;
                tl_mysql_parser.reset();
                return analysis;
            }
            const std::string value = rhs->source_ptr ? copy_ref(rhs->source()) : copy_ref(rhs->value());
            if (rhs->type != NodeType::NODE_LITERAL_STRING && !strcasecmp(value.c_str(), "DEFAULT") &&
                session_target.name != "sql_select_limit" && session_target.name != "max_join_size") {
                analysis.status = UserVariableSetStatus::UNSUPPORTED;
                tl_mysql_parser.reset();
                return analysis;
            }
            session_assignments.push_back({session_target.name, value, rhs->type == NodeType::NODE_LITERAL_STRING});
            continue;
#endif
        }

        const AstNode* target = child->first_child;
        const AstNode* variable = target->first_child;
        const AstNode* rhs = target->next_sibling;
        if (target->next_sibling == nullptr || target->first_child->next_sibling ||
            variable->value_len == 0 || variable->value_len > 64 ||
            !variable->source_ptr || variable->source_len < 2) {
            analysis.status = UserVariableSetStatus::UNSUPPORTED;
            tl_mysql_parser.reset();
            return analysis;
        }

        StringRef target_source = variable->source();
        char name_start = target_source.ptr[1];
        bool quoted = name_start == '\'' || name_start == '"' || name_start == '`';
        if (quoted && std::memchr(target_source.ptr, '\\', target_source.len)) {
            analysis.status = UserVariableSetStatus::UNSUPPORTED;
            tl_mysql_parser.reset();
            return analysis;
        }

        UserVariableLiteralKind kind;
        if (!supported_user_variable_rhs(rhs, kind)) {
            analysis.status = UserVariableSetStatus::UNSUPPORTED;
            tl_mysql_parser.reset();
            return analysis;
        }

        if (!is_ascii(variable->value()) || std::memchr(variable->value_ptr, '\0', variable->value_len)) {
            analysis.status = UserVariableSetStatus::UNSUPPORTED;
            analysis.assignments.clear();
            tl_mysql_parser.reset();
            return analysis;
        }

        UserVariableAssignment assignment;
        assignment.canonical_name = lowercase_ascii(variable->value());
        assignment.replay_target = copy_ref(target_source);
        assignment.raw_literal = copy_ref(rhs->source());
        assignment.kind = kind;
        assignment.hash = hash_user_variable_assignment(assignment);
        assignments.push_back(std::move(assignment));
    }

    analysis.status = UserVariableSetStatus::SUPPORTED;
    analysis.assignments = std::move(assignments);
    analysis.session_assignments = std::move(session_assignments);
    tl_mysql_parser.reset();
    return analysis;
}

::UserVariableUsage parsersql_classify_user_variable_usage_mysql(
    const char* query, size_t query_length)
{
    if (!query) return ::UserVariableUsage::UNSAFE_OR_UNKNOWN;
    auto result = parse_worker_statement(tl_mysql_parser, query, query_length);
    sql_parser::UserVariableUsage upstream =
        sql_parser::classify_mysql_user_variable_usage(result);
    tl_mysql_parser.reset();
    switch (upstream) {
        case sql_parser::UserVariableUsage::NO_USER_VARIABLE:
            return ::UserVariableUsage::NO_USER_VARIABLE;
        case sql_parser::UserVariableUsage::READ_ONLY:
            return ::UserVariableUsage::READ_ONLY;
        case sql_parser::UserVariableUsage::UNSAFE_OR_UNKNOWN:
            return ::UserVariableUsage::UNSAFE_OR_UNKNOWN;
    }
    return ::UserVariableUsage::UNSAFE_OR_UNKNOWN;
}

UserVariableQueryDecision mysql_user_variable_query_disposition(
    const char* query, size_t query_length,
    bool must_classify_and_sync, bool plain_text_com_query,
    bool supported_user_variable_set)
{
    if (!plain_text_com_query || !must_classify_and_sync) {
        return {UserVariableQueryDisposition::LEGACY, false, false};
    }
    if (supported_user_variable_set) {
        return {UserVariableQueryDisposition::SUPPORTED_SET, false, true};
    }
    if (!query || std::memchr(query, '@', query_length) == nullptr) {
        return {UserVariableQueryDisposition::SAFE, false, true};
    }

    const ::UserVariableUsage usage =
        parsersql_classify_user_variable_usage_mysql(query, query_length);
    if (usage == ::UserVariableUsage::NO_USER_VARIABLE ||
        usage == ::UserVariableUsage::READ_ONLY) {
        return {UserVariableQueryDisposition::SAFE, true, true};
    }
    return {UserVariableQueryDisposition::UNSAFE_FALLBACK, true, false};
}

UserVariableQueryDecision mysql_user_variable_raw_query_disposition(
    const char* query, size_t query_length,
    bool must_classify_and_sync, bool plain_text_com_query,
    bool supported_user_variable_set, bool digest_available)
{
    // Digest availability controls legacy statistics, not raw-query UDV policy.
    (void)digest_available;
    return mysql_user_variable_query_disposition(
        query, query_length, must_classify_and_sync,
        plain_text_com_query, supported_user_variable_set);
}

bool mysql_user_variable_is_replay_context_name(
    const char* variable, size_t variable_length)
{
    if (!variable) return false;
    const char* names[] = {
        "sql_mode",
        "character_set_client",
        "character_set_connection",
        "collation_connection"
    };
    for (const char* name : names) {
        const size_t name_length = std::strlen(name);
        if (name_length == variable_length &&
            strncasecmp(variable, name, name_length) == 0) {
            return true;
        }
    }
    return false;
}

bool mysql_user_variable_unsafe_query_locks_hostgroup(
    int query_rule_multiplex, bool already_locked)
{
    return query_rule_multiplex == -1 && !already_locked;
}

bool mysql_user_variable_backend_result_requires_binding(
    bool backend_success, bool unsafe_fallback,
    bool replay_context_change, int query_rule_multiplex)
{
    // A successful unsafe/context-changing query makes the selected backend
    // authoritative even when a query rule explicitly controls multiplexing.
    (void)query_rule_multiplex;
    return backend_success && (unsafe_fallback || replay_context_change);
}

bool mysql_user_variable_fallback_uses_qpo_epilogue(
    bool unsafe_fallback, bool replay_context_change)
{
    return unsafe_fallback || replay_context_change;
}


bool parsersql_set_changes_user_variable_replay_context_mysql(
    const char* query, size_t query_length)
{
    if (!query) return false;
    auto result = parse_worker_statement(tl_mysql_parser, query, query_length);
    if (result.status != ParseResult::OK || !result.full_input ||
        result.stmt_type != StmtType::SET || !result.ast ||
        result.ast->type != NodeType::NODE_SET_STMT) {
        tl_mysql_parser.reset();
        return false;
    }

    bool changes_context = false;
    for (const AstNode* child = result.ast->first_child; child;
         child = child->next_sibling) {
        if (child->type == NodeType::NODE_SET_NAMES ||
            child->type == NodeType::NODE_SET_CHARSET) {
            changes_context = true;
            break;
        }
        if (child->type != NodeType::NODE_VAR_ASSIGNMENT) continue;
        const ReplayContextTarget target = replay_context_target(child->first_child);
        if (target.affects_session && mysql_user_variable_is_replay_context_name(
            target.name.data(), target.name.size())) {
            changes_context = true;
            break;
        }
    }
    tl_mysql_parser.reset();
    return changes_context;
}

// ---------------------------------------------------------------------------
// Section 3: SET AST walker
// ---------------------------------------------------------------------------
// Walks the immediate children of a NODE_SET_STMT, handling three node types:
//   - NODE_SET_NAMES   → key "names" with [charset] or [charset, collation]
//   - NODE_SET_CHARSET  → key "character_set" with [charset_name]
//   - NODE_VAR_ASSIGNMENT → normalised variable name → [value]
//
// The output format (map<string, vector<string>>) is identical to that produced
// by the regex-based MySQL_Set_Stmt_Parser, ensuring drop-in compatibility.

template <Dialect D>
static std::string resolve_var_value(
    const AstNode* target, const AstNode* rhs,
    const char* query, int query_len, Arena& arena)
{
    if (!rhs) return "";
    if (rhs->type == NodeType::NODE_SUBQUERY
        && !rhs->first_child && rhs->value_len == 0) {
        const AstNode* var_id = target->first_child;
        if (var_id && var_id->value_ptr && var_id->value_len) {
            const char* after = var_id->value_ptr + var_id->value_len;
            return extract_paren_expr(query, query_len, after);
        }
        return "";
    }
    // Function calls round-trip lossily through emit_function_call (it injects
    // ", " between arguments regardless of the input). Reach back into the
    // original query and copy the source verbatim instead. Matches the
    // behaviour of the regex-based SET parsers used in algorithms 0-2.
    if (rhs->type == NodeType::NODE_FUNCTION_CALL) {
        std::string raw = extract_function_call_source(rhs, query, query_len);
        if (!raw.empty()) return raw;
    }
    // Delimited identifiers (`"$user"`, `"MixedCase"`, `"sch-1"`) carry
    // FLAG_IDENT_DELIMITED but value_ptr/value_len cover only the content
    // between the quotes -- the emitter would re-emit the bare identifier,
    // losing the delimiters that downstream validators need (e.g. the PG
    // search_path validator distinguishes literal "$user" from the $user
    // current-user substitution token, "MixedCase" from case-folded
    // mixedcase, etc.). Splice the quotes back in from the original buffer.
    if ((rhs->type == NodeType::NODE_IDENTIFIER ||
         rhs->type == NodeType::NODE_COLUMN_REF) &&
        (rhs->flags & FLAG_IDENT_DELIMITED)) {
        std::string raw = emit_delimited_ident_raw(rhs, query, query_len);
        if (!raw.empty()) return raw;
    }
    return emit_node_text<D>(rhs, arena);
}

static std::string finalize_var_value(std::string val) {
    if (val == "''" || val == "\"\"") return "";
    return strip_single_sql_token_quotes(val);
}

template <Dialect D>
static std::vector<std::string> extract_names_values(const AstNode* node, Arena& arena) {
    std::vector<std::string> values;
    const AstNode* charset = node->first_child;
    if (charset) {
        values.push_back(strip_quotes(emit_node_text<D>(charset, arena)));
        const AstNode* collation = charset->next_sibling;
        if (collation) {
            values.push_back(strip_quotes(emit_node_text<D>(collation, arena)));
        }
    }
    return values;
}

template <Dialect D>
static std::vector<std::string> extract_charset_values(const AstNode* node, Arena& arena) {
    std::vector<std::string> values;
    if (node->first_child) {
        values.push_back(strip_quotes(emit_node_text<D>(node->first_child, arena)));
    }
    return values;
}

/**
 * Walks the children of a NODE_SET_STMT AST and extracts variable assignments.
 *
 * @tparam D       SQL dialect (MySQL or PostgreSQL).
 * @param set_stmt The NODE_SET_STMT root node.
 * @param arena    Arena for temporary allocations during node text emission.
 * @return         Map from normalised variable name to its value(s).
 */
template <Dialect D>
static std::map<std::string, std::vector<std::string>> walk_set_stmt(
    const AstNode* set_stmt, Arena& arena, const char* query, int query_len)
{
    std::map<std::string, std::vector<std::string>> result;
    if (!set_stmt) return result;

    const char* mysql_assignment_scan = query;

    for (const AstNode* child = set_stmt->first_child;
         child; child = child->next_sibling)
    {
        switch (child->type) {
            case NodeType::NODE_SET_NAMES: {
                result["names"] = extract_names_values<D>(child, arena);
                break;
            }
            case NodeType::NODE_SET_CHARSET: {
                result["character_set_results"] = extract_charset_values<D>(child, arena);
                break;
            }
            case NodeType::NODE_VAR_ASSIGNMENT: {
                const AstNode* target = child->first_child;
                if (!target || target->type != NodeType::NODE_VAR_TARGET) break;

                std::string target_text;
                if constexpr (D == Dialect::MySQL) {
                    const AstNode* variable = target->first_child;
                    if (variable && variable->type == NodeType::NODE_USER_VARIABLE) {
                        target_text.assign("@");
                        target_text.append(variable->value_ptr, variable->value_len);
                    }
                }
                if (target_text.empty()) target_text = emit_node_text<D>(target, arena);
                std::string var_name = normalize_set_var_name(target_text);

                // Collect every RHS sibling of the target. For MySQL there is
                // always exactly one. For PostgreSQL, multi-value lists such
                // as `SET search_path TO 'a', 'b', 'c'` produce one VAR_TARGET
                // followed by N value-expression siblings (see set_parser.h).
                //
                // For PostgreSQL we preserve outer quotes on each value: the
                // session handler honors NO_STRIP_VALUE flags per-variable
                // (e.g. search_path, where `"$user"` vs `$user` is
                // semantically distinct), and falls back to its own
                // unquote_if_quoted() for variables that want stripping.
                // Pre-stripping in the walker breaks the NO_STRIP_VALUE
                // contract.  MySQL keeps the historical strip-quotes
                // behavior (single-value, simpler semantics).
                std::vector<std::string> vals;
                for (const AstNode* rhs = target->next_sibling;
                     rhs; rhs = rhs->next_sibling) {
                    if constexpr (D == Dialect::PostgreSQL) {
                        std::string raw = resolve_var_value<D>(
                            target, rhs, query, query_len, arena);
                        vals.push_back(std::move(raw));
                    } else {
                        std::string raw = extract_mysql_assignment_value(
                            mysql_assignment_scan, query, query_len);
                        if (raw.empty()) {
                            raw = resolve_var_value<D>(
                                target, rhs, query, query_len, arena);
                        }
                        vals.push_back(finalize_var_value(std::move(raw)));
                    }
                }
                if (vals.empty()) vals.push_back("");

                result[var_name] = std::move(vals);
                break;
            }
            // SET TRANSACTION is handled separately by MySQL_Session::parse2()
            // and never reaches this walker in the current code flow. Included
            // here as a defensive no-op so that a future code path change does
            // not silently drop transaction SET statements.
            case NodeType::NODE_SET_TRANSACTION:
                break;
            default:
                break;
        }
    }
    return result;
}

// Keep the tokenizer's error state available to the session tracker. The
// general ParserSQL 1.0.11 entry point can report OK after dropping a malformed
// SET assignment, including a GLOBAL assignment with a missing RHS.
//
// This drives SetParser directly, so it applies the bounds Parser::parse()
// applies to every other statement: a work budget, the arena's memory limit and
// the tree depth limit (the walker and emitter below recurse once per level).
static ParseResult parse_mysql_set_for_session(const std::string& query) {
    ParseResult result;
    Arena& arena = tl_mysql_session_set_arena;
    arena.reset();
    static thread_local ParseBudget budget;
    budget.arena = &arena;
    budget.start(query.size());
    arena.zero_on_exhaustion(&budget.bytes_left);
    Tokenizer<Dialect::MySQL> tokenizer;
    tokenizer.set_budget(&budget);
    tokenizer.reset(query.data(), query.size());
    if (tokenizer.next_token().type != TokenType::TK_SET) return result;

    SetParser<Dialect::MySQL> parser(tokenizer, arena);
    parser.set_subquery_callback(&parse_subquery_select<Dialect::MySQL>);
    result.ast = parser.parse();
    if (tokenizer.peek().type == TokenType::TK_SEMICOLON) tokenizer.skip();
    result.full_input = tokenizer.peek().type == TokenType::TK_EOF;
    result.status = tokenizer.has_error() ? ParseResult::ERROR : ParseResult::OK;
    if (budget.exhausted || arena.exhausted() ||
        ast_deeper_than(result.ast, worker_ast_depth_limit)) {
        result.status = ParseResult::ERROR;
        result.full_input = false;
        result.ast = nullptr;
    }
    return result;
}

std::map<std::string, std::vector<std::string>> parsersql_parse_set_mysql(
    const std::string& query, bool session_scope_only)
{
    Arena& arena = session_scope_only ? tl_mysql_session_set_arena : tl_mysql_parser.arena();
    auto result = session_scope_only ? parse_mysql_set_for_session(query)
        : parse_worker_statement(tl_mysql_parser, query.c_str(), query.size());
    // Only a complete parse may be tracked, as in parsersql_digest_init(): an
    // OK result with full_input == false covers only a prefix of the input
    // (`SET a=1 junk`, `SET a=1; SELECT 1`), and a partial AST also cannot
    // prove that all targets are session-scoped. An empty map makes the
    // session forward the statement instead.
    if (result.status != ParseResult::OK || !result.full_input || !result.ast) {
        arena.reset();
        return {};
    }
    if (session_scope_only) {
        // Check before the walker strips scopes or coalesces duplicate names.
        for (const AstNode* child = result.ast ? result.ast->first_child : nullptr;
             child; child = child->next_sibling) {
            if (child->type == NodeType::NODE_VAR_ASSIGNMENT &&
                !replay_context_target(child->first_child).affects_session) {
                arena.reset();
                return {};
            }
        }
    }
    if (result.ast->type == NodeType::NODE_SET_STMT) {
        auto parsed = walk_set_stmt<Dialect::MySQL>(
            result.ast, arena, query.c_str(), query.size());
        if (arena.exhausted()) parsed.clear();
        arena.reset();
        return parsed;
    }
    arena.reset();
    return {};
}

std::map<std::string, std::vector<std::string>> parsersql_parse_set_pgsql(
    const std::string& query)
{
    // Simple-query protocol payloads can include their terminating NUL in
    // QueryLength. It is framing, not SQL: after a trailing comma ParserSQL
    // otherwise tries to parse it as another value. Exclude only that final
    // byte; never truncate at an embedded NUL and silently discard SQL.
    size_t query_length = query.size();
    if (query_length && query[query_length - 1] == '\0') --query_length;
    if (std::memchr(query.data(), '\0', query_length)) return {};

    auto result = parse_worker_statement(tl_pgsql_parser, query.c_str(), query_length);
    // PG walker: only act on a clean OK parse. PARTIAL means the parser hit
    // unexpected syntax mid-statement (e.g. `public,,schema1` -> the empty
    // element after the first comma) and produced an AST that captures only
    // part of the input. If we walked that, we'd hand a misleadingly-partial
    // map to the session (e.g. `[public]` for the example above), the
    // validator would accept the partial value, proxysql would track it as
    // a successful SET, and the backend would receive a different command
    // than the client sent. Returning an empty map drops us into the
    // "Unable to parse SET query" path which forwards the original SET to
    // PG without locking the hostgroup, letting PG be the source of truth
    // for malformed-input rejection (which is what algorithms 0/1/2 do for
    // these cases too).
    //
    // An OK result with full_input == false also covers only a prefix of
    // the input (`SET a = 1 junk`, `SET a = 1; SELECT 1`). ast_covers_full_input()
    // additionally rejects trailing bytes the AST does not reach.
    if (result.status == ParseResult::OK && result.full_input) {
        if (result.ast && result.ast->type == NodeType::NODE_SET_STMT &&
            ast_covers_full_input(result.ast, query.c_str(), (int)query_length)) {
            auto parsed = walk_set_stmt<Dialect::PostgreSQL>(
                result.ast, tl_pgsql_parser.arena(), query.c_str(), query_length);
            if (tl_pgsql_parser.arena().exhausted()) parsed.clear();
            tl_pgsql_parser.reset();
            return parsed;
        }
    }
    tl_pgsql_parser.reset();
    return {};
}

// ---------------------------------------------------------------------------
// set_config() classifier. Pure (query text in, verdict out) so that it and its tests can move
// to the ParserSQL repository. Every rule below mirrors what PostgreSQL 16 was measured to do.
// ---------------------------------------------------------------------------

namespace {

bool sc_eq_ci(const char* a, size_t alen, const char* b) {
    const size_t blen = strlen(b);
    return alen == blen && strncasecmp(a, b, alen) == 0;
}

// One part of a name as written: quoted it must match exactly ("SET_CONFIG" is another
// function), unquoted in any case.
bool sc_name_part_is(const char* p, size_t len, const char* want) {
    if (len >= 2 && p[0] == '"' && p[len - 1] == '"') {
        return len - 2 == strlen(want) && memcmp(p + 1, want, len - 2) == 0;
    }
    return sc_eq_ci(p, len, want);
}

enum class ScName { OTHER, SET_CONFIG, PG_CATALOG_SET_CONFIG, ELSEWHERE_SET_CONFIG };

// A FUNCTION_CALL's name: `set_config`, `"set_config"`, `pg_catalog.set_config` (any quoting).
// set_config in another schema is someone else's function, which may call ours: LOCK.
ScName sc_function_name(StringRef v) {
    if (v.len == 0) return ScName::OTHER;
    const char* last_dot = nullptr;
    int dots = 0;
    bool quoted = false;
    for (uint32_t i = 0; i < v.len; i++) {
        // ParserSQL 1.2 keeps Unicode-escaped function names in their SQL spelling.
        // Delegate a call whose name contains such an identifier to the backend.
        if (!quoted && i + 2 < v.len && (v.ptr[i] == 'U' || v.ptr[i] == 'u') &&
            v.ptr[i + 1] == '&' && v.ptr[i + 2] == '"') {
            return ScName::ELSEWHERE_SET_CONFIG;
        }
        if (v.ptr[i] == '"') quoted = !quoted;
        else if (v.ptr[i] == '.' && !quoted) { last_dot = v.ptr + i; dots++; }
    }
    const char* fn = last_dot ? last_dot + 1 : v.ptr;
    if (!sc_name_part_is(fn, v.ptr + v.len - fn, "set_config")) return ScName::OTHER;
    if (dots == 0) return ScName::SET_CONFIG;
    if (dots == 1 && sc_name_part_is(v.ptr, last_dot - v.ptr, "pg_catalog")) return ScName::PG_CATALOG_SET_CONFIG;
    return ScName::ELSEWHERE_SET_CONFIG;
}

// An identifier node naming `want`, quotes or not (an over-match only costs a lock).
bool sc_ident_is(const AstNode* n, const char* want) {
    StringRef v = n->value();
    if (v.len >= 2 && v.ptr[0] == '"' && v.ptr[v.len - 1] == '"') { v.ptr++; v.len -= 2; }
    return sc_eq_ci(v.ptr, v.len, want);
}

bool sc_subtree_has_ident(const AstNode* n, const char* want) {
    for (; n; n = n->next_sibling) {
        if (n->type == NodeType::NODE_IDENTIFIER && sc_ident_is(n, want)) return true;
        if (sc_subtree_has_ident(n->first_child, want)) return true;
    }
    return false;
}

// `word` as a whole word anywhere in [p, p + len), any case: a DO body is only text to ParserSQL.
bool sc_text_has_word(const char* p, size_t len, const char* word) {
    const size_t wl = strlen(word);
    auto ident = [](char c) { return isalnum((unsigned char)c) || c == '_' || c == '$'; };
    for (size_t i = 0; i + wl <= len; i++) {
        if ((i == 0 || !ident(p[i - 1])) && strncasecmp(p + i, word, wl) == 0 && (i + wl == len || !ident(p[i + wl]))) {
            return true;
        }
    }
    return false;
}

struct ScWalk {
    int calls = 0;                  // set_config calls and names seen anywhere
    const AstNode* call = nullptr;  // the last FUNCTION_CALL naming set_config itself
    bool qualified = false;         // ... written as pg_catalog.set_config
    bool lock = false;              // a form that changes a setting and cannot be followed
};

void sc_walk(const AstNode* n, ScWalk& w) {
    for (; n; n = n->next_sibling) {
        switch (n->type) {
            case NodeType::NODE_FUNCTION_CALL: {
                const ScName k = sc_function_name(n->value());
                if (k == ScName::SET_CONFIG || k == ScName::PG_CATALOG_SET_CONFIG) {
                    w.calls++;
                    w.call = n;
                    w.qualified = (k == ScName::PG_CATALOG_SET_CONFIG);
                } else if (k == ScName::ELSEWHERE_SET_CONFIG) {
                    w.calls++;
                    w.lock = true;
                }
                break;
            }
            case NodeType::NODE_IDENTIFIER:
                // The table-function form (FROM set_config(...)), CALL set_config(...).
                if (sc_ident_is(n, "set_config")) { w.calls++; w.lock = true; }
                break;
            case NodeType::NODE_BINARY_OP:
                // U&"set\005fconfig"(...) reaches ParserSQL as U & "set\005fconfig"(...): its name
                // cannot be read, so it counts as a call.
                if (n->value_len == 1 && n->value_ptr[0] == '&' && n->first_child &&
                    n->first_child->type == NodeType::NODE_COLUMN_REF && sc_ident_is(n->first_child, "u")) {
                    w.calls++;
                    w.lock = true;
                }
                break;
            case NodeType::NODE_UPDATE_STMT:
                // pg_settings is a view whose UPDATE rule calls set_config().
                if (n->first_child && n->first_child->type == NodeType::NODE_TABLE_REF &&
                    sc_subtree_has_ident(n->first_child->first_child, "pg_settings")) {
                    w.lock = true;
                }
                break;
            case NodeType::NODE_DO_STMT: {
                const AstNode* body = n->first_child;
                if (!body || body->type != NodeType::NODE_LITERAL_STRING ||
                    sc_text_has_word(body->value_ptr, body->value_len, "set_config") ||
                    sc_text_has_word(body->value_ptr, body->value_len, "pg_settings")) {
                    w.lock = true;
                }
                break;
            }
            default:
                break;
        }
        sc_walk(n->first_child, w);
    }
}

// The last byte any node of the tree covers, by its value or its source text.
const char* sc_rightmost(const AstNode* n, const char* qs, const char* qe) {
    const char* best = nullptr;
    for (; n; n = n->next_sibling) {
        if (n->source_ptr && n->source_ptr >= qs && n->source_ptr + n->source_len <= qe) {
            const char* e = n->source_ptr + n->source_len;
            if (!best || e > best) best = e;
        }
        if (n->value_ptr && n->value_ptr >= qs && n->value_ptr + n->value_len <= qe) {
            const char* e = n->value_ptr + n->value_len;
            if (!best || e > best) best = e;
        }
        const char* c = sc_rightmost(n->first_child, qs, qe);
        if (c && (!best || c > best)) best = c;
    }
    return best;
}

// Only spaces, comments and one ';' in [p, e). ParserSQL accepts `SELECT f(),` with the ','
// outside the tree, so a reply built from the tree needs this.
bool sc_rest_is_cosmetic(const char* p, const char* e) {
    bool semicolon = false;
    while (p < e) {
        if (isspace((unsigned char)*p) || *p == '\0') { p++; continue; }
        if (p + 1 < e && p[0] == '-' && p[1] == '-') {
            while (p < e && *p != '\n') p++;
            continue;
        }
        if (p + 1 < e && p[0] == '/' && p[1] == '*') {
            int depth = 1;
            p += 2;
            while (p < e && depth > 0) {
                if (p + 1 < e && p[0] == '/' && p[1] == '*') { depth++; p += 2; }
                else if (p + 1 < e && p[0] == '*' && p[1] == '/') { depth--; p += 2; }
                else p++;
            }
            if (depth > 0) return false;
            continue;
        }
        if (*p == ';' && !semicolon) { semicolon = true; p++; continue; }
        return false;
    }
    return true;
}

void sc_put_utf8(uint32_t cp, std::string& out) {
    if (cp < 0x80) out += (char)cp;
    else if (cp < 0x800) { out += (char)(0xC0 | (cp >> 6)); out += (char)(0x80 | (cp & 0x3F)); }
    else if (cp < 0x10000) {
        out += (char)(0xE0 | (cp >> 12)); out += (char)(0x80 | ((cp >> 6) & 0x3F)); out += (char)(0x80 | (cp & 0x3F));
    } else {
        out += (char)(0xF0 | (cp >> 18)); out += (char)(0x80 | ((cp >> 12) & 0x3F));
        out += (char)(0x80 | ((cp >> 6) & 0x3F)); out += (char)(0x80 | (cp & 0x3F));
    }
}

// The bytes of a string literal as PostgreSQL reads them with standard_conforming_strings on:
// '...', E'...' or $tag$...$tag$. False when ProxySQL cannot be sure of them: an escape giving
// NUL or a lone byte >= 0x80, a bad or surrogate \u, or any other spelling.
bool sc_decode_string(StringRef src, std::string& out) {
    const char* p = src.ptr;
    const size_t n = src.len;
    out.clear();
    if (n >= 2 && p[0] == '\'' && p[n - 1] == '\'') {
        for (size_t i = 1; i + 1 < n; i++) {
            out += p[i];
            if (p[i] == '\'') i++; // '' inside is one quote
        }
        return true;
    }
    if (n >= 3 && (p[0] == 'E' || p[0] == 'e') && p[1] == '\'' && p[n - 1] == '\'') {
        auto hexval = [](char c) -> int {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'a' && c <= 'f') return c - 'a' + 10;
            if (c >= 'A' && c <= 'F') return c - 'A' + 10;
            return -1;
        };
        const size_t end = n - 1;
        for (size_t i = 2; i < end; i++) {
            char c = p[i];
            if (c == '\'') { out += '\''; i++; continue; }
            if (c != '\\') { out += c; continue; }
            if (++i >= end) return false;
            c = p[i];
            uint32_t v = 0;
            if (c >= '0' && c <= '7') {
                int digits = 0;
                while (digits < 3 && i < end && p[i] >= '0' && p[i] <= '7') { v = v * 8 + (p[i] - '0'); i++; digits++; }
                i--;
                if (v == 0 || v >= 0x80) return false;
                out += (char)v;
            } else if (c == 'x' && i + 1 < end && hexval(p[i + 1]) >= 0) {
                int digits = 0;
                while (digits < 2 && i + 1 < end && hexval(p[i + 1]) >= 0) { v = v * 16 + hexval(p[i + 1]); i++; digits++; }
                if (v == 0 || v >= 0x80) return false;
                out += (char)v;
            } else if (c == 'u' || c == 'U') {
                const int want = (c == 'u') ? 4 : 8;
                for (int d = 0; d < want; d++) {
                    if (i + 1 >= end || hexval(p[i + 1]) < 0) return false;
                    v = v * 16 + hexval(p[++i]);
                }
                if (v == 0 || (v >= 0xD800 && v <= 0xDFFF) || v > 0x10FFFF) return false;
                sc_put_utf8(v, out);
            } else {
                switch (c) {
                    case 'b': out += '\b'; break;
                    case 'f': out += '\f'; break;
                    case 'n': out += '\n'; break;
                    case 'r': out += '\r'; break;
                    case 't': out += '\t'; break;
                    default:
                        if ((unsigned char)c >= 0x80) return false;
                        out += c;
                }
            }
        }
        return true;
    }
    if (n >= 2 && p[0] == '$') {
        const char* close = (const char*)memchr(p + 1, '$', n - 1);
        if (!close) return false;
        const size_t tag = close - p + 1;
        if (n < 2 * tag || memcmp(p, p + n - tag, tag) != 0) return false;
        out.assign(p + tag, n - 2 * tag);
        return true;
    }
    return false;
}

// What an argument is, by how it is written, as PostgreSQL types it for function lookup.
enum class ScType { UNKNOWN, BOOLEAN, INTEGER, BIGINT, NUMERIC };
struct ScArg {
    ScType type = ScType::UNKNOWN;
    bool is_null = false;
    bool truth = false;  // BOOLEAN
    std::string text;    // UNKNOWN string, decoded
};

const char* sc_type_name(ScType t) {
    switch (t) {
        case ScType::UNKNOWN: return "unknown";
        case ScType::BOOLEAN: return "boolean";
        case ScType::INTEGER: return "integer";
        case ScType::BIGINT: return "bigint";
        case ScType::NUMERIC: return "numeric";
    }
    return "unknown";
}

// A whole number literal, sign included: integer, bigint or numeric by range.
ScType sc_int_type(StringRef digits, bool negative) {
    while (digits.len > 1 && digits.ptr[0] == '0') { digits.ptr++; digits.len--; }
    if (digits.len > 19) return ScType::NUMERIC;
    const unsigned long long v = strtoull(std::string(digits.ptr, digits.len).c_str(), nullptr, 10);
    const unsigned long long int4 = negative ? 2147483648ULL : 2147483647ULL;
    const unsigned long long int8 = negative ? 9223372036854775808ULL : 9223372036854775807ULL;
    return v <= int4 ? ScType::INTEGER : v <= int8 ? ScType::BIGINT : ScType::NUMERIC;
}

bool sc_is_digits(StringRef v) {
    if (v.len == 0) return false;
    for (uint32_t i = 0; i < v.len; i++) if (!isdigit((unsigned char)v.ptr[i])) return false;
    return true;
}

// False when the argument is not a plain literal (a parameter, a cast, an expression...).
bool sc_read_arg(const AstNode* a, ScArg* out) {
    switch (a->type) {
        case NodeType::NODE_LITERAL_NULL:
            out->is_null = true;
            return true;
        case NodeType::NODE_LITERAL_STRING:
            return sc_decode_string(a->source(), out->text);
        case NodeType::NODE_LITERAL_INT:
            // ParserSQL gives the keywords true/false this node type, without a source text.
            if (sc_eq_ci(a->value_ptr, a->value_len, "true") || sc_eq_ci(a->value_ptr, a->value_len, "false")) {
                out->type = ScType::BOOLEAN;
                out->truth = (a->value_ptr[0] | 0x20) == 't';
                return true;
            }
            if (!sc_is_digits(a->value())) return false;
            out->type = sc_int_type(a->value(), false);
            return true;
        case NodeType::NODE_LITERAL_FLOAT:
            out->type = ScType::NUMERIC;
            return true;
        case NodeType::NODE_UNARY_OP: {
            const AstNode* c = a->first_child;
            if (a->value_len != 1 || (a->value_ptr[0] != '-' && a->value_ptr[0] != '+') || !c || c->next_sibling) return false;
            if (c->type == NodeType::NODE_LITERAL_FLOAT) { out->type = ScType::NUMERIC; return true; }
            if (c->type != NodeType::NODE_LITERAL_INT || !sc_is_digits(c->value())) return false;
            out->type = sc_int_type(c->value(), a->value_ptr[0] == '-');
            return true;
        }
        default:
            return false;
    }
}

// PostgreSQL's boolean input (parse_bool_with_len) after trimming spaces: 1 true, 0 false,
// -1 not a boolean.
int sc_parse_bool(const std::string& raw) {
    size_t b = 0, e = raw.size();
    while (b < e && isspace((unsigned char)raw[b])) b++;
    while (e > b && isspace((unsigned char)raw[e - 1])) e--;
    const char* s = raw.data() + b;
    const size_t len = e - b;
    if (len == 0) return -1;
    auto prefix_of = [&](const char* w) { return len <= strlen(w) && strncasecmp(s, w, len) == 0; };
    // Lowercase letters only: '|0x20' alone would read the control bytes \x10 and \x11 as '0' and '1'.
    switch ((s[0] >= 'A' && s[0] <= 'Z') ? (s[0] | 0x20) : s[0]) {
        case 't': return prefix_of("true") ? 1 : -1;
        case 'f': return prefix_of("false") ? 0 : -1;
        case 'y': return prefix_of("yes") ? 1 : -1;
        case 'n': return prefix_of("no") ? 0 : -1;
        case 'o':
            if (sc_eq_ci(s, len, "on")) return 1;
            if (len >= 2 && prefix_of("off")) return 0;
            return -1;
        case '1': return len == 1 ? 1 : -1;
        case '0': return len == 1 ? 0 : -1;
        default: return -1;
    }
}

PgSetConfigCall sc_verdict(PgSetConfigVerdict v) {
    PgSetConfigCall c;
    c.verdict = v;
    return c;
}

PgSetConfigCall sc_error(PgSetConfigError e, std::string message, bool qualified = false) {
    PgSetConfigCall c;
    c.verdict = PgSetConfigVerdict::LOCAL_ERROR;
    c.error = e;
    c.qualified = qualified;
    c.message = std::move(message);
    return c;
}

// The walk of a parsed tree; tl_pgsql_parser is reset by the caller.
PgSetConfigCall sc_classify_tree(const AstNode* root, const char* q, size_t len) {
    ScWalk w;
    sc_walk(root, w);
    if (w.lock) return sc_verdict(PgSetConfigVerdict::LOCK);
    if (w.calls == 0) return sc_verdict(PgSetConfigVerdict::NOT_SET_CONFIG);

    // The bare form: SELECT set_config(a, b, c) [[AS] alias], nothing else.
    const AstNode* list = root->first_child;
    const AstNode* item = list ? list->first_child : nullptr;
    const AstNode* call = item ? item->first_child : nullptr;
    const AstNode* alias = call ? call->next_sibling : nullptr;
    const bool bare = root->type == NodeType::NODE_SELECT_STMT && w.calls == 1 &&
        list && list->type == NodeType::NODE_SELECT_ITEM_LIST && !list->next_sibling &&
        item && item->type == NodeType::NODE_SELECT_ITEM && !item->next_sibling &&
        call == w.call && (call->flags & ~8u) == 0 && // 8: qualified name; others: DISTINCT, ...
        (!alias || (alias->type == NodeType::NODE_ALIAS && !alias->next_sibling));
    if (!bare) return sc_verdict(PgSetConfigVerdict::LOCK);
    const char* covered = sc_rightmost(root, q, q + len);
    if (!covered || !sc_rest_is_cosmetic(covered, q + len)) return sc_verdict(PgSetConfigVerdict::LOCK);

    ScArg args[3];
    int nargs = 0;
    for (const AstNode* a = call->first_child; a; a = a->next_sibling) {
        if (nargs == 3 || !sc_read_arg(a, &args[nargs])) return sc_verdict(PgSetConfigVerdict::LOCK);
        nargs++;
    }
    if (nargs != 3) return sc_verdict(PgSetConfigVerdict::LOCK);
    const ScArg& name = args[0];
    const ScArg& value = args[1];
    const ScArg& is_local = args[2];

    // Other argument types can select a user overload even with pg_catalog implicitly first.
    if (!w.qualified && (name.type != ScType::UNKNOWN || value.type != ScType::UNKNOWN ||
        is_local.type != ScType::BOOLEAN)) return sc_verdict(PgSetConfigVerdict::LOCK);

    // PostgreSQL's order: function lookup, is_local input, then the name.
    if (name.type != ScType::UNKNOWN || value.type != ScType::UNKNOWN ||
        (is_local.type != ScType::UNKNOWN && is_local.type != ScType::BOOLEAN)) {
        return sc_error(PgSetConfigError::UNDEFINED_FUNCTION, std::string("function ") +
            (w.qualified ? "pg_catalog." : "") + "set_config(" + sc_type_name(name.type) + ", " +
            sc_type_name(value.type) + ", " + sc_type_name(is_local.type) + ") does not exist", w.qualified);
    }
    bool local = false;
    if (is_local.type == ScType::BOOLEAN) {
        local = is_local.truth;
    } else if (!is_local.is_null) {
        const int b = sc_parse_bool(is_local.text);
        if (b < 0) {
            return sc_error(PgSetConfigError::INVALID_BOOLEAN,
                "invalid input syntax for type boolean: \"" + is_local.text + "\"", w.qualified);
        }
        local = (b == 1);
    }
    if (name.is_null) return sc_error(PgSetConfigError::NULL_NAME, "SET requires parameter name", w.qualified);
    if (name.text.empty()) return sc_error(PgSetConfigError::EMPTY_NAME, "unrecognized configuration parameter \"\"", w.qualified);
    if (local) return sc_verdict(PgSetConfigVerdict::LOCK); // transaction-scoped, as SET LOCAL

    PgSetConfigCall c = sc_verdict(PgSetConfigVerdict::TRACK);
    c.qualified = w.qualified;
    c.name = name.text;
    c.value_null = value.is_null;
    c.value = value.text;
    c.column = "set_config";
    if (alias) {
        StringRef a = alias->source();
        if (a.len >= 2 && a.ptr[0] == '"' && a.ptr[a.len - 1] == '"') {
            c.column.clear();
            for (uint32_t i = 1; i + 1 < a.len; i++) {
                c.column += a.ptr[i];
                if (a.ptr[i] == '"') i++; // "" inside is one quote
            }
        } else {
            c.column.assign(alias->value_ptr, alias->value_len);
            for (char& ch : c.column) ch = (char)tolower((unsigned char)ch);
        }
        // PostgreSQL cuts a longer name to 63 bytes with a NOTICE; leave that to it.
        if (c.column.empty() || c.column.size() > 63) return sc_verdict(PgSetConfigVerdict::LOCK);
    }
    return c;
}

} // namespace

PgSetConfigCall parsersql_classify_set_config_pgsql(const char* query, size_t len,
    bool standard_conforming_strings)
{
    // With standard_conforming_strings off PostgreSQL reads '\' in a plain string as an escape
    // and ParserSQL does not: the two can disagree on where a string ends.
    if (!standard_conforming_strings || query == nullptr) return sc_verdict(PgSetConfigVerdict::LOCK);
    // A Simple Query's length can include its terminating NUL: framing, not SQL.
    if (len && query[len - 1] == '\0') --len;
    if (memchr(query, '\0', len)) return sc_verdict(PgSetConfigVerdict::LOCK);

    auto result = parse_worker_statement(tl_pgsql_parser, query, len);
    PgSetConfigCall c = sc_verdict(PgSetConfigVerdict::LOCK);
    // Not parsed in full (a multi-statement query lands here too): it cannot be followed.
    if (result.status == ParseResult::OK && result.full_input && result.ast) {
        c = sc_classify_tree(result.ast, query, len);
    }
    tl_pgsql_parser.reset();
    return c;
}
