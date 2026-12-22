#ifndef PROXYSQL_QUERY_PROCESSOR_H
#define PROXYSQL_QUERY_PROCESSOR_H
#include <atomic>
#include <type_traits>
#include <set>
#include "proxysql.h"
#include "cpp.h"

// Optimization introduced in 2.0.6
// to avoid a lot of unnecessary copy
#define DIGEST_STATS_FAST_MINSIZE   100000
#define DIGEST_STATS_FAST_THREADS   4

//#include "../deps/json/json.hpp"

#ifndef PROXYJSON
#define PROXYJSON
#include "../deps/json/json_fwd.hpp"
#endif // PROXYJSON

#include "query_digest_topk.h"
#include "khash.h"
KHASH_MAP_INIT_STR(khStrInt, int)

#include "proxysql_typedefs.h"
#include "gen_utils.h"

#define WUS_NOT_FOUND   0	// couldn't find any filter
#define WUS_OFF         1	// allow the query
#define WUS_DETECTING   2	// allow the query but log it
#define WUS_PROTECTING  3	// block the query

// Utilizing SFINAE (Substitution Failure Is Not An Error) to check if a class contains a specific method
#define DEFINE_HAS_METHOD_STRUCT(METHODNAME) 	\
					template <typename T> \
					class has_##METHODNAME \
					{ \
					private: \
						typedef char YesType[1]; \
						typedef char NoType[2]; \
						template <typename C> static YesType& test(decltype(&C::METHODNAME)); \
						template <typename C> static NoType& test(...); \
					public: \
						enum { value = sizeof(test<T>(0)) == sizeof(YesType) }; \
					};

typedef struct _query_digest_stats_pointers_t {
	char *pta[14];
	char digest[24];
	char count_star[24];
	char first_seen[24];
	char last_seen[24];
	char sum_time[24];
	char min_time[24];
	char max_time[24];
	char hid[24];
	char rows_affected[24];
	char rows_sent[24];
} query_digest_stats_pointers_t;

/**
 * @brief Per-digest statistics accumulated by the query digest map.
 *
 * @par Concurrency contract
 * Entries live in `Query_Processor::digest_umap`, which is protected by
 * `digest_rwlock`. The lock protects the *map* -- insertion, erasure and the
 * swaps performed by the stats dumps and the purge -- and therefore guarantees
 * that a `QP_query_digest_stats*` obtained under the lock stays alive for as
 * long as the lock is held. It does **not** serialise updates to an individual
 * entry.
 *
 * `update_query_digest()` only takes the lock for *reading* when the digest is
 * already present, so several threads can call `add_time()` on the same entry
 * at the same time, and concurrently with any reader holding the read lock
 * (`get_query_digests()`, `get_query_digests_topk()`). The mutable counters are
 * therefore `std::atomic<>`: without that, those updates would be data races.
 *
 * The atomics buy freedom from lost updates and torn reads on each field
 * individually. They do **not** make a group of fields consistent with one
 * another: a reader can observe `count_star` from after an update and
 * `sum_time` from before it. A reader that needs a coherent row must take its
 * own snapshot of every field it uses -- see `query_digest_snapshot_candidate()`
 * -- and must never re-read a counter it has already used for ordering, since
 * a value that changes mid-sort breaks the strict weak ordering `std::sort` and
 * `std::priority_queue` require.
 *
 * All updates use `std::memory_order_relaxed`. These counters carry no
 * happens-before relationship with any other state -- nothing is published
 * through them -- so the only guarantee needed is atomicity of each individual
 * read-modify-write.
 *
 * The remaining members are written once, by the constructor, and are immutable
 * for the lifetime of the entry: `digest`, `digest_text`, `username`,
 * `schemaname`, `client_address` and `hid`. They can be read under the read
 * lock without synchronisation.
 *
 * @note Holding `std::atomic<>` members makes this class non-copyable and
 *   non-movable. Entries are always handled through pointers.
 */
class QP_query_digest_stats {
	public:
	uint64_t digest;
	char *digest_text;
	char *username;
	char *schemaname;
	char *client_address;
	char username_buf[24];
	char schemaname_buf[24];
	char client_address_buf[24];
	std::atomic<time_t> first_seen;
	std::atomic<time_t> last_seen;
	std::atomic<unsigned int> count_star;
	std::atomic<unsigned long long> sum_time;
	std::atomic<unsigned long long> min_time;
	std::atomic<unsigned long long> max_time;
	std::atomic<unsigned long long> rows_affected;
	std::atomic<unsigned long long> rows_sent;
	int hid;
	QP_query_digest_stats(const char* _user, const char* _schema, uint64_t _digest, const char* _digest_text,
		int _hid, const char* _client_addr, int query_digests_max_digest_length);
	/**
	 * @brief Record one observation of this digest.
	 *
	 * Safe to call concurrently from any number of threads holding the read
	 * lock. Use merge() instead to combine two entries that have each already
	 * accumulated observations -- passing an aggregate here would be counted as
	 * a single sample.
	 *
	 * @param t Duration of the observation, in microseconds. A zero duration
	 *   never becomes `min_time`.
	 * @param n Observation timestamp (monotonic, the caller's cached `curtime`).
	 * @param ra Rows affected to add.
	 * @param rs Rows sent to add.
	 * @param cnt Number of observations represented, normally 1.
	 */
	void add_time(
		unsigned long long t, unsigned long long n, unsigned long long ra, unsigned long long rs,
		unsigned long long cnt = 1
	);
	/**
	 * @brief Fold the counters of @p other into this entry as aggregates.
	 *
	 * Sums the additive counters, takes the smallest non-zero `min_time` and
	 * `first_seen`, and the largest `max_time` and `last_seen`. This is the
	 * correct primitive whenever two entries for the same digest must be
	 * reconciled: the stats-dump window in `get_query_digests_v2()` and the
	 * purge window in `purge_query_digests_async()`.
	 *
	 * @param other Entry to fold in. Left unmodified; the caller owns it.
	 */
	void merge(const QP_query_digest_stats *other);
	~QP_query_digest_stats();
	char *get_digest_text(const umap_query_digest_text *digest_text_umap) const;
	char **get_row(umap_query_digest_text *digest_text_umap, query_digest_stats_pointers_t *qdsp);
};

/**
 * @brief How an address value on a query rule is to be compared.
 *
 * This replaces the former `client_addr_wildcard_position`, which overloaded a
 * single int with two meanings ("no wildcard" vs "wildcard present") and
 * silently reduced a value to a literal strcmp whenever it contained no '%'.
 * That made both a bare '_' and a CIDR prefix load cleanly and then never
 * match anything.
 */
enum qp_addr_match_t {
	/// No address criterion on the rule.
	QP_ADDR_MATCH_NONE = 0,
	/// Byte-exact comparison against the rendered address text.
	QP_ADDR_MATCH_EXACT,
	/// mywildcmp() against the rendered address text ('%' and '_').
	QP_ADDR_MATCH_WILDCARD,
	/// Numeric containment against the parsed CIDR prefixes.
	QP_ADDR_MATCH_CIDR
};

/**
 * @brief A parsed address criterion, resolved once when the rule is loaded.
 *
 * The parsed prefixes are held inline so QP_rule_t stays trivially copyable and
 * rule evaluation never parses or allocates.
 */
typedef struct _qp_addr_predicate_t {
	int match;
	int cidr_count;
	IP_CIDR_t cidrs[MAX_CIDR_PREFIXES_PER_RULE];
} qp_addr_predicate_t;

/**
 * @brief Which query rule field an address value belongs to.
 *
 * The two fields accept deliberately disjoint sets of forms, so one selector
 * settles both questions at once:
 *
 *  - client_addr is the client identity as ProxySQL renders it, which is the
 *    real TCP peer unless a PROXY protocol header supplied one. It is always a
 *    rendered address: it accepts '%' and '_' wildcards, and it can never be a
 *    filesystem path -- a leading '/' is always a mistake there.
 *  - proxy_addr is the listener's own identity. For a Unix listener that is a
 *    socket path such as "/tmp/proxysql.sock", which is compared literally and
 *    must not be read as a prefix; it has never accepted wildcards.
 */
enum qp_addr_field_t {
	QP_ADDR_FIELD_CLIENT = 0,
	QP_ADDR_FIELD_PROXY
};

/**
 * @brief Is @p value a CIDR prefix list for @p field, or a plain value?
 *
 * Field-aware by design so the admin validator (validate_qp_addr_value) and the
 * runtime predicate (qp_addr_predicate_init) cannot disagree:
 *
 *  - client_addr is always a rendered address: any value holding a '/' that
 *    does not start with one is a CIDR list.
 *  - proxy_addr is the listener's configured string, which for a Unix listener
 *    is a socket path that may be relative ('./proxysql.sock',
 *    'run/proxysql.sock'). The CIDR form is taken only when the text before
 *    the first '/' -- cut at the first ',' and trimmed -- is an inet_pton
 *    valid IPv4 or IPv6 literal; everything else is a path or a plain
 *    address and is compared exactly.
 */
bool qp_addr_value_is_cidr(const char *value, qp_addr_field_t field);

/**
 * @brief Resolve @p value into @p pred, deciding the comparison mode.
 *
 * A CIDR list is detected by qp_addr_value_is_cidr(), so a relative Unix
 * socket path in proxy_addr is compared exactly rather than being mistaken
 * for a malformed prefix list. A NULL or empty value leaves the predicate in
 * QP_ADDR_MATCH_NONE. A value containing '%' or '_' is a textual wildcard,
 * for client_addr only. Anything else is compared exactly.
 *
 * @param pred  Predicate to fill. Left in QP_ADDR_MATCH_NONE on failure.
 * @param value The configured client_addr / proxy_addr value.
 * @param field Which field @p value came from, see qp_addr_field_t.
 * @return true when @p value is well formed. On false the caller is expected to
 *         report the rule as rejected rather than load it, and
 *         qp_addr_predicate_matches() returns false for a MATCH_NONE
 *         predicate -- it never falls back to comparing the raw strings.
 */
bool qp_addr_predicate_init(qp_addr_predicate_t *pred, const char *value, qp_addr_field_t field);

/**
 * @brief Validate a configured client_addr / proxy_addr value before the rule
 *   is installed to runtime.
 *
 * Lives next to qp_addr_predicate_init() so both sides consult one classifier
 * (qp_addr_value_is_cidr); it used to be file-static in ProxySQL_Admin.cpp,
 * which made the two decisions impossible to unit test together. Rejects a
 * malformed prefix list on both fields, and -- for client_addr only -- a
 * leading '/' or a '%' that is not the last character. A proxy_addr Unix
 * listener path is unconstrained: it may exceed INET6_ADDRSTRLEN and contain
 * '%'.
 *
 * @param rule_id Rule id, for the error message.
 * @param field   Which field @p value came from.
 * @param value   Configured value; NULL and "" both mean "no criterion".
 * @return true when the value is usable.
 */
bool validate_qp_addr_value(const char *rule_id, const qp_addr_field_t field, const char *value);

typedef struct _Query_Processor_rule_t {
	int rule_id;
	bool active;
	char *username;
	char *schemaname;
	int flagIN;
	char *client_addr;
	qp_addr_predicate_t client_addr_pred;
	char *proxy_addr;
	qp_addr_predicate_t proxy_addr_pred;
	int proxy_port;
	uint64_t digest;
	char *match_digest;
	char *match_pattern;
	bool negate_match_pattern;
	int re_modifiers; // note: this is passed as char*, but converted to bitsfield
	int flagOUT;
	char *replace_pattern;
	int destination_hostgroup;
	int cache_ttl;
	/** @brief Controls caching of empty resultsets for query rules
	 *
	 * Values:
	 * - -1: Use global setting (query_cache_stores_empty_result)
	 * - 0: Do NOT cache empty resultsets, but cache non-empty resultsets
	 * - 1: Always cache resultsets (both empty and non-empty)
	 *
	 * Previously, setting cache_empty_result to 0 would prevent ALL caching,
	 * even for non-empty resultsets. This was fixed in issue #5248.
	 */
	int cache_empty_result;
	int cache_timeout;
	int reconnect;
	int timeout;
	int retries;
	int delay;
	int next_query_flagIN;
	int mirror_hostgroup;
	int mirror_flagOUT;
	char *error_msg;
	char *OK_msg;
	int sticky_conn;
	int multiplex;
	int log;
	bool apply;
	char* attributes;
	char *comment; // #643
	void *regex_engine1;
	void *regex_engine2;
	uint64_t hits;
	struct _Query_Processor_rule_t *parent; // pointer to parent, to speed up parent update
	std::vector<int>* flagOUT_ids;
	std::vector<int>* flagOUT_weights;
	int flagOUT_weights_total;
} QP_rule_t;

class Query_Processor_Output {
	public:
	void *ptr;
	unsigned int size;
	int destination_hostgroup;
	int mirror_hostgroup;
	int mirror_flagOUT;
	int next_query_flagIN;
	int cache_ttl;
	/** @brief Controls caching of empty resultsets for query rule output
	 *
	 * Values:
	 * - -1: Use global setting (query_cache_stores_empty_result)
	 * - 0: Do NOT cache empty resultsets, but cache non-empty resultsets
	 * - 1: Always cache resultsets (both empty and non-empty)
	 *
	 * Previously, setting cache_empty_result to 0 would prevent ALL caching,
	 * even for non-empty resultsets. This was fixed in issue #5248.
	 */
	int cache_empty_result;
	int cache_timeout;
	int reconnect;
	int timeout;
	int retries;
	int delay;
	char *error_msg;
	char *OK_msg;
	int sticky_conn;
	int multiplex;
	long long max_lag_ms;
	int log;
	int firewall_whitelist_mode;
	char *attributes;
	char *comment; // #643
	
	bool create_new_conn;
	std::string *new_query;
	/** A rule regex failed at runtime: the request is answered with error_msg (#6510). */
	bool rule_eval_failed;
	void * operator new(size_t size) {
		return l_alloc(size);
	}
	void operator delete(void *ptr) {
		l_free(sizeof(Query_Processor_Output),ptr);
	}
	Query_Processor_Output() {
		init();
	}
	~Query_Processor_Output() {
		//destroy();
	}
	void init() {
		ptr=NULL;
		size=0;
		destination_hostgroup=-1;
		mirror_hostgroup=-1;
		mirror_flagOUT=-1;
		next_query_flagIN=-1;
		cache_ttl=-1;
		cache_empty_result=-1;
		cache_timeout=-1;
		reconnect=-1;
		timeout=-1;
		retries=-1;
		delay=-1;
		sticky_conn=-1;
		multiplex=-1;
		max_lag_ms=-1;
		log=-1;
		new_query=NULL;
		rule_eval_failed=false;
		error_msg=NULL;
		OK_msg=NULL;
		attributes=NULL;
		comment=NULL; // #643
		firewall_whitelist_mode = WUS_NOT_FOUND;
		create_new_conn=0;
	}
	void destroy() {
		if (error_msg) {
			free(error_msg);
			error_msg=NULL;
		}
		if (OK_msg) {
			free(OK_msg);
			OK_msg=NULL;
		}
		if (attributes) {
			free(attributes);
		}
		if (comment) { // #643
			free(comment);
		}
	}
	void get_info_json(nlohmann::json& j);
};

/**
 * @brief Describes a regex runtime failure found while evaluating a query rule (#6510).
 */
struct QP_regex_failure {
	/** 0 when no failure, 1 for match_digest, 2 for match_pattern. */
	int regex_index = 0;
	/** true for a match or recursion limit (PCRE2 also heap and depth), false for another match error. */
	bool resource_limit = false;
};

/**
 * @brief Frees the supplied query rules and cleans the vector.
 */
void __reset_rules(std::vector<QP_rule_t*>* qrs);

/**
 * @brief Evaluates whether a query rule matches the supplied query and session attributes.
 * @details The predicate only depends on the provided inputs. If the rule references regex
 * patterns and does not already hold compiled regex engines, temporary regex objects are
 * compiled on demand using the requested regex engine.
 *
 * @param rule Rule to evaluate.
 * @param current_flagIN Current query flag.
 * @param username Session username.
 * @param schemaname Session schema name.
 * @param client_addr Client identity, as rendered text. This is the real TCP
 *        peer unless a PROXY protocol header supplied one.
 * @param client_sa Client address, as a parsed sockaddr. Required for rules
 *        whose client_addr is a CIDR prefix; may be NULL otherwise. Derived
 *        from @p client_addr, never from the transport peer, so that a prefix
 *        rule and its textual equivalent cannot disagree.
 * @param proxy_addr Proxy listener address, as rendered text.
 * @param proxy_sa Proxy listener address, as a parsed sockaddr. Required for
 *        rules whose proxy_addr is a CIDR prefix; may be NULL otherwise.
 * @param proxy_port Proxy listener port.
 * @param digest Parsed query digest, or 0 when the query has none
 *   (*-query_digests=0). The rule's 'digest' criterion is skipped when 0.
 * @param digest_text Parsed digest text, or NULL when the query has none. The
 *   rule's 'match_digest' criterion is skipped when NULL; "" is evaluated.
 * @param query_text Original query text.
 * @param rewritten_query Rewritten query text produced by a previous rule, if any.
 * @param query_processor_regex Regex engine selector: PCRE (1), RE2 (2) or
 *   PCRE2 (3, available only when PROXYSQL31 is defined -- issue #6411).
 * @param query_length Byte length of @p query_text, or std::string::npos to
 *   use strlen(). A SQL text can contain NUL bytes inside string literals, so
 *   callers holding the packet length pass it: match_pattern then sees the
 *   whole statement.
 * @param rewritten_length Byte length of @p rewritten_query, or std::string::npos.
 * @param regex_failure Optional output. Filled when a regex runtime failure
 *   (match or recursion limit, on PCRE2 also heap or depth, or another match
 *   error) stopped the evaluation, and left untouched otherwise. It tells which criterion failed
 *   and whether a resource limit was hit. A failure returns false, which is not
 *   the same as a completed no-match: the caller must reject the request
 *   instead of continuing with other rules or the default route (#6510).
 * @return true when all rule criteria match, otherwise false.
 */
bool rule_matches_query(
	const QP_rule_t* rule,
	int current_flagIN,
	const char* username,
	const char* schemaname,
	const char* client_addr,
	const struct sockaddr* client_sa,
	const char* proxy_addr,
	const struct sockaddr* proxy_sa,
	int proxy_port,
	uint64_t digest,
	const char* digest_text,
	const char* query_text,
	const char* rewritten_query,
	int query_processor_regex,
	size_t query_length = std::string::npos,
	size_t rewritten_length = std::string::npos,
	QP_regex_failure* regex_failure = nullptr
);

/**
 * @brief Helper type for performing the 'mysql_rules_fast_routing' hashmaps creation.
 * @details Holds all the info 'Query_Processor' requires about the hashmap.
 */
struct fast_routing_hashmap_t {
	SQLite3_result* rules_resultset;
	unsigned long long rules_resultset_size;
	khash_t(khStrInt)* rules_fast_routing;
	char* rules_fast_routing___keys_values;
	unsigned long long rules_fast_routing___keys_values___size;
};

/**
 * @brief Helper type for backing up 'query_rules' memory structures.
 * @details Used when reinitializing the query rules.
 */
struct rules_mem_sts_t {
	std::vector<QP_rule_t*> query_rules;
	char* rules_fast_routing___keys_values;
	khash_t(khStrInt)* rules_fast_routing;
};

class MySQL_Query_Processor;
class PgSQL_Query_Processor;
class MySQL_Connection_userinfo;
class PgSQL_Connection_userinfo;
class MySQL_Session;
class PgSQL_Session; 
class MySQL_Query_Processor_Output;
class PgSQL_Query_Processor_Output;
struct _MySQL_Query_processor_Rule_t;
struct PgSQL_Query_Processor_Rule_t;
typedef struct _MySQL_Query_processor_Rule_t MySQL_Query_Processor_Rule_t;

/**
 * @brief Query Processor class.
 * @details This class is responsible for managing the query rules and processing the incoming queries.
 */
template <typename QP_DERIVED>
class Query_Processor {
	static_assert(std::is_same_v<QP_DERIVED,MySQL_Query_Processor> || std::is_same_v<QP_DERIVED,PgSQL_Query_Processor>,
		"Invalid QP_DERIVED Query Processor type");
	using TypeSession   = typename std::conditional<std::is_same_v<QP_DERIVED,MySQL_Query_Processor>,MySQL_Session,PgSQL_Session>::type;
	using TypeConnInfo  = typename std::conditional<std::is_same_v<QP_DERIVED,MySQL_Query_Processor>,MySQL_Connection_userinfo,PgSQL_Connection_userinfo>::type;
	using TypeQPOutput  = typename std::conditional<std::is_same_v<QP_DERIVED,MySQL_Query_Processor>,MySQL_Query_Processor_Output,PgSQL_Query_Processor_Output>::type;
	using TypeQueryRule = typename std::conditional<std::is_same_v<QP_DERIVED,MySQL_Query_Processor>,MySQL_Query_Processor_Rule_t,PgSQL_Query_Processor_Rule_t>::type;
public:
	Query_Processor(int _query_rules_fast_routing_algorithm);
	~Query_Processor();

	void print_version();
	rules_mem_sts_t reset_all(bool lock = true);
	void delete_QP_out(Query_Processor_Output* o);
	void query_parser_init(SQP_par_t* qp, const char* query, int query_length, int flags);
	void query_parser_free(SQP_par_t* qp);
	char* get_digest_text(SQP_par_t* qp);
	uint64_t get_digest(SQP_par_t* qp);
	void update_query_digest(uint64_t digest_total, uint64_t digest, char* digest_text, int hid, 
		TypeConnInfo* ui, unsigned long long t, unsigned long long n, const char* client_addr, 
		unsigned long long rows_affected, unsigned long long rows_sent);
	std::pair<SQLite3_result*,int> get_query_digests_v2(const bool use_resultset = true);
	std::pair<SQLite3_result*,int> get_query_digests_reset_v2(const bool copy, const bool use_resultset = true);
	query_digest_topk_result_t get_query_digests_topk(
		const query_digest_filter_opts_t& filters,
		query_digest_sort_by_t sort_by,
		uint32_t limit,
		uint32_t offset,
		uint32_t max_window
	);
	void get_query_digests_reset(umap_query_digest* uqd, umap_query_digest_text* uqdt);
	unsigned long long purge_query_digests(bool async_purge, bool parallel, time_t last_seen = 0);

	void save_query_rules(SQLite3_result* resultset);

	void wrlock(); // explicit write lock, to be used in multi-insert
	void rdlock(); // explicit read lock
	void wrunlock(); // explicit unlock
	void commit(); // this applies all the changes in memory

#ifdef PROXYSQL31
	/**
	 * @brief Returns an estimate of the memory used by the query digest maps (#6673).
	 * @details The expensive part of the estimate, the bytes of the strings owned by the digest entries,
	 *   is only computed with a full scan of the maps when the cached sample is missing or stale:
	 *   - no sample was taken yet;
	 *   - entries were removed or the maps replaced (purge, reset) since the sample;
	 *   - the entry count of either map shrank, or grew by more than 'refresh_pct' percent since the sample.
	 *   Otherwise the cached string bytes are scaled linearly with the current entry counts. 'refresh_pct'
	 *   is a refresh policy, not an accuracy bound on the returned value. With 'refresh_pct == 0' every
	 *   call above the threshold scans, as before.
	 *
	 *   Below 'DIGEST_STATS_FAST_MINSIZE' entries nothing is scanned and the string bytes are not counted
	 *   (unchanged behaviour); the sample is dropped, so crossing the threshold again starts with a scan.
	 *
	 *   While get_query_digests_v2() has moved the live maps out (a stats_*_query_digest read), the maps
	 *   hold only the digests seen during that window. The last value computed on the complete maps is
	 *   returned instead, and nothing is sampled or cached. If no such value exists, or entries were removed
	 *   since it was computed (the epoch changed), the estimate is computed from the partial maps, still
	 *   without caching it.
	 *
	 *   Concurrent collectors (SQL stats, Prometheus) are serialized on 'digest_size_cache_mutex', so only
	 *   one of them scans and the others reuse its sample. That mutex is never taken by query workers.
	 * @param refresh_pct Entry count growth, in percent, that triggers a new scan.
	 */
	unsigned long long get_query_digests_total_size(unsigned int refresh_pct = 5);
	/** @brief Number of full scans performed by get_query_digests_total_size(). For tests and diagnostics. */
	unsigned long long get_query_digests_total_size_scans();
#else
	unsigned long long get_query_digests_total_size();
#endif
	unsigned long long get_rules_mem_used();
	unsigned long long get_new_req_conns_count();

	SQLite3_result* get_current_query_rules_inner();
	SQLite3_result* get_stats_query_rules();
	SQLite3_result* get_query_digests();
	SQLite3_result* get_query_digests_reset();
	
	
	/**
	 * @brief Creates a hashmap for 'rules_fast_routing' from the provided resultset.
	 * @param resultset A resulset from which to create a hashmap.
	 * @return A hashmap encapsulated into the 'fast_routing_hashmap_t' type.
	 */
	fast_routing_hashmap_t create_fast_routing_hashmap(SQLite3_result* resultset);

	/**
	 * @brief Swaps the current 'rules_fast_routing' hashmap, updating all the required related info.
	 * @details This function assumes caller has taken write access over ''
	 * @param fast_routing_hashmap New hashmap and info replacing current.
	 * @return Old 'fast_routing_resultset' that has been replaced. Required to be freed by caller.
	 */
	SQLite3_result* load_fast_routing(const fast_routing_hashmap_t& fast_routing_hashmap);

	SQLite3_result* get_current_query_rules_fast_routing();
	SQLite3_result* get_current_query_rules_fast_routing_inner();
	int get_current_query_rules_fast_routing_count();

	bool insert(QP_rule_t* qr, bool lock = true); // insert a new rule. Uses a generic void pointer to a structure that may vary depending from the Query Processor
	void delete_query_rule(QP_rule_t* qr);	// destructor
	void sort(bool lock = true);
	
	int testing___find_HG_in_mysql_query_rules_fast_routing(char* username, char* schemaname, int flagIN);
	int testing___find_HG_in_mysql_query_rules_fast_routing_dual(khash_t(khStrInt)* _rules_fast_routing, char* username, char* schemaname, int flagIN, bool lock);

	// firewall
	void load_firewall(SQLite3_result* u, SQLite3_result* r, SQLite3_result* sf);
	void load_firewall_users(SQLite3_result*);
	void load_firewall_rules(SQLite3_result*);
	void load_firewall_sqli_fingerprints(SQLite3_result*);

	unsigned long long get_firewall_memory_users_table();
	unsigned long long get_firewall_memory_users_config();
	unsigned long long get_firewall_memory_rules_table();
	unsigned long long get_firewall_memory_rules_config();
	void get_current_firewall_whitelist(SQLite3_result** u, SQLite3_result** r, SQLite3_result** sf);
	int find_firewall_whitelist_user(char* username, char* client);
	bool find_firewall_whitelist_rule(char* username, char* client_address, char* schemaname, int flagIN, uint64_t digest);

	SQLite3_result* get_firewall_whitelist_users();
	SQLite3_result* get_firewall_whitelist_rules();
	bool whitelisted_sqli_fingerprint(char*);

	uint32_t query_rules_fast_routing_algorithm = 1;

protected:
	volatile unsigned int version;
	// Highest rules version whose regex compile errors were already logged.
	// Each worker compiles its private copy of the rules lazily, on its next
	// query; only the first worker that installs a given version logs them,
	// so a broken rule is reported once per load, not once per worker (#6411).
	// "First to install" rather than "worker 0": an idle worker may never
	// recompile, and its errors would never be reported.
	std::atomic<unsigned int> rules_errors_reported_version {0};
	std::vector<QP_rule_t*> rules;

	Query_Processor_Output* process_query(TypeSession* sess, bool stmt_exec, const char* query, unsigned int len,
		Query_Processor_Output*, SQP_par_t* qp);
	void init_thread();
	void end_thread();
	void update_query_processor_stats();
	void query_parser_update_counters(TypeSession* sess, uint64_t digest_total, uint64_t digest, char* digest_text, unsigned long long t);
	bool query_parser_first_comment(Query_Processor_Output* qpo, char* fc);

private:
	char rand_del[16];
	umap_query_digest digest_umap;
	umap_query_digest_text digest_text_umap;
	pthread_rwlock_t digest_rwlock;
#ifdef PROXYSQL31
	/**
	 * @brief Incremented, with 'digest_rwlock' held for writing, whenever digest entries can have been
	 *   removed or the maps replaced. Invalidates the cached estimate of get_query_digests_total_size().
	 *   Inserting a new digest does not increment it: growth is tracked by the entry counts.
	 */
	uint64_t digest_maps_epoch = 0;
	/**
	 * @brief Number of get_query_digests_v2() calls that currently hold the live digest entries in their
	 *   own maps. Changed with 'digest_rwlock' held for writing. While it is non-zero the live maps are
	 *   partial and get_query_digests_total_size() returns its last complete value.
	 */
	unsigned int digest_maps_detached = 0;
	/** @brief Serializes get_query_digests_total_size() callers and protects 'digest_size_cache'. */
	pthread_mutex_t digest_size_cache_mutex;
	struct {
		bool valid = false;
		uint64_t epoch = 0;
		size_t umap_size = 0;            ///< digest_umap entries at sample time
		size_t text_umap_size = 0;       ///< digest_text_umap entries at sample time
		unsigned long long umap_bytes = 0;      ///< string bytes owned by digest_umap entries
		unsigned long long text_umap_bytes = 0; ///< string bytes owned by digest_text_umap entries
		unsigned long long scans = 0;    ///< full scans performed
		bool has_total = false;          ///< 'total' holds a value computed on the complete maps
		uint64_t total_epoch = 0;        ///< 'digest_maps_epoch' when 'total' was computed
		unsigned long long total = 0;    ///< last value returned with the complete maps
	} digest_size_cache;
#endif
	/** @brief Invalidates the cached digest size estimate. Caller holds 'digest_rwlock' for writing. */
	inline void digest_maps_changed() {
#ifdef PROXYSQL31
		digest_maps_epoch++;
#endif
	}
	/** @brief The live digest entries were moved out of the maps. Caller holds 'digest_rwlock' for writing. */
	inline void digest_maps_detach() {
#ifdef PROXYSQL31
		digest_maps_detached++;
#endif
	}
	/** @brief The live digest entries were moved back. Caller holds 'digest_rwlock' for writing. */
	inline void digest_maps_reattach() {
#ifdef PROXYSQL31
		digest_maps_detached--;
#endif
	}
	pthread_rwlock_t rwlock;
	khash_t(khStrInt)* rules_fast_routing;
	char* rules_fast_routing___keys_values;
	unsigned long long rules_fast_routing___keys_values___size;
	unsigned long long rules_fast_routing___number;
	
	// firewall
	pthread_mutex_t global_firewall_whitelist_mutex;
	std::unordered_map<std::string, int> global_firewall_whitelist_users;
	std::unordered_map<std::string, void*> global_firewall_whitelist_rules;
	std::vector<std::string> global_firewall_whitelist_sqli_fingerprints;
	SQLite3_result* global_firewall_whitelist_users_runtime;
	SQLite3_result* global_firewall_whitelist_rules_runtime;
	SQLite3_result* global_firewall_whitelist_sqli_fingerprints_runtime;

	unsigned long long global_firewall_whitelist_users_map___size;
	unsigned long long global_firewall_whitelist_users_result___size;
	unsigned long long global_firewall_whitelist_rules_map___size;
	unsigned long long global_firewall_whitelist_rules_result___size;

	unsigned long long rules_mem_used;
	unsigned long long new_req_conns_count;
	
	SQLite3_result* query_rules_resultset; // here we save a copy of resultset for query rules
	// fast routing
	SQLite3_result* fast_routing_resultset; // here we save a copy of resultset for query rules fast routing

	DEFINE_HAS_METHOD_STRUCT(query_parser_first_comment_extended);
	DEFINE_HAS_METHOD_STRUCT(process_query_extended);

	unsigned long long purge_query_digests_async(time_t last_seen = 0);
	unsigned long long purge_query_digests_sync(bool parallel, time_t last_seen = 0);

	/**
	 * @brief Searches for a matching rule in the supplied map, returning the destination hostgroup.
	 * @details This functions takes a pointer to the hashmap pointer. This is because it performs a
	 *  conditional internal locking of member 'rwlock'. Since the original pointer value could be modified
	 *  after the function call, we must perform the resource acquisition (dereference) after we have
	 *  acquired the internal locking.
	 * @param khStrInt The map to be used for performing the search. See @details.
	 * @param u Username, used for the search as part of the map key.
	 * @param s Schemaname, used for the search as part of the map key.
	 * @param flagIN FlagIn, used for the search as part of the map key.
	 * @param lock Whether or not the member lock 'rwlock' should be taken for the search.
	 * @return If a matching rule is found, the target destination hostgroup, -1 otherwise.
	 */
	int search_rules_fast_routing_dest_hg(
		khash_t(khStrInt)** __rules_fast_routing, const char* u, const char* s, int flagIN, bool lock
	);
	
	friend Web_Interface_plugin;
};

#endif /* PROXYSQL_QUERY_PROCESSOR_H */
