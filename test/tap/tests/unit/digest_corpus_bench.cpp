/**
 * Single-threaded digest and classification microbenchmark. Uses the existing
 * tokenizer regression corpus and the same query processor and backend status
 * routines as the daemon. --verify writes exact results for comparison between
 * builds; --bench measures warmed batches without I/O inside the timed loop.
 * Build from an already compiled v3.1 checkout using:
 *   make -C test/tap/tests/unit -j4 -f Makefile -f /path/to/digest_corpus_bench.mk digest_corpus_bench-t
 * Use the same .mk, source and fixture directory across revisions.
 */
#include "proxysql.h"
#include "cpp.h"
#include "c_tokenizer.h"
#include "MySQL_Query_Processor.h"
#include "PgSQL_Query_Processor.h"
#include "test_init.h"
#include "json.hpp"

#include <algorithm>
#include <chrono>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

extern MySQL_Query_Processor* GloMyQPro;
extern PgSQL_Query_Processor* GloPgQPro;
using nlohmann::json;

struct Corpus {
	std::vector<std::string> queries;
	json definitions;
};

static Corpus load_corpus(const std::string& path) {
	std::ifstream input(path);
	if (!input) throw std::runtime_error("Cannot open " + path);
	Corpus corpus;
	corpus.definitions = json::parse(input, nullptr, true, true);
	for (const auto& entry : corpus.definitions) {
		const auto& queries = entry.at("q");
		if (queries.is_string()) corpus.queries.push_back(queries.get<std::string>());
		else for (const auto& query : queries) corpus.queries.push_back(query.get<std::string>());
	}
	if (corpus.queries.empty()) throw std::runtime_error("Empty corpus: " + path);
	return corpus;
}

static constexpr options default_options {false, false, false, false, 3, 10, 65000};
static constexpr int max_digest_length = 2048;

static void configure(const options& opts) {
	mysql_thread___query_digests = pgsql_thread___query_digests = true;
	mysql_thread___commands_stats = pgsql_thread___commands_stats = true;
	mysql_thread___query_processor_parser = pgsql_thread___query_processor_parser = 0;
	mysql_thread___query_digests_lowercase = pgsql_thread___query_digests_lowercase = opts.lowercase;
	mysql_thread___query_digests_replace_null = pgsql_thread___query_digests_replace_null = opts.replace_null;
	mysql_thread___query_digests_no_digits = pgsql_thread___query_digests_no_digits = opts.replace_number;
	mysql_thread___query_digests_keep_comment = pgsql_thread___query_digests_keep_comment = opts.keep_comment;
	mysql_thread___query_digests_grouping_limit = pgsql_thread___query_digests_grouping_limit = opts.grouping_limit;
	mysql_thread___query_digests_groups_grouping_limit = pgsql_thread___query_digests_groups_grouping_limit = opts.groups_grouping_limit;
	mysql_thread___query_digests_max_query_length = pgsql_thread___query_digests_max_query_length = opts.max_query_length;
	mysql_thread___query_digests_max_digest_length = pgsql_thread___query_digests_max_digest_length = max_digest_length;
	// No frontend session is attached to these isolated connection objects.
	mysql_thread___set_query_lock_on_hostgroup = pgsql_thread___set_query_lock_on_hostgroup = 0;
}

struct Classification {
	int command;
	uint32_t flags;
	uint32_t scan;
};

struct MySQL_Bench {
	static constexpr const char* name = "mysql";
	MySQL_Connection connection;
	void init(SQP_par_t& args, const std::string& query) {
		GloMyQPro->query_parser_init(&args, query.data(), query.size(), 0);
	}
	void release(SQP_par_t& args) { GloMyQPro->query_parser_free(&args); }
	Classification classify(SQP_par_t& args, const std::string&) {
		const int command = MySQL_Query_Processor::query_parser_command_type(&args);
		connection.status_flags = 0;
		connection.ProcessQueryAndSetStatusFlags(args.digest_text, false);
		return {command, connection.status_flags, 0};
	}
	char* tokenize(const std::string& query, char** comment, const options& opts) {
		return mysql_query_digest_and_first_comment(query.data(), query.size(), comment, nullptr, &opts);
	}
};

struct PgSQL_Bench {
	static constexpr const char* name = "pgsql";
	PgSQL_Connection connection {false};
	PgSQL_Bench() {
		connection.native_mode = true;
		connection.set_ready_for_query_status('I');
	}
	void init(SQP_par_t& args, const std::string& query) {
		GloPgQPro->query_parser_init(&args, query.c_str(), query.size() + 1, 0);
	}
	void release(SQP_par_t& args) { GloPgQPro->query_parser_free(&args); }
	Classification classify(SQP_par_t& args, const std::string& query) {
		const int command = PgSQL_Query_Processor::query_parser_command_type(&args);
		const uint32_t scan = pgsql_query_scan(args.digest_text, query.c_str(), PGSQL_SCAN_ALL | PGSQL_SCAN_SET_RESET);
		connection.status_flags = 0;
		connection.listen_scan = false;
		connection.ProcessQueryAndSetStatusFlags(args.digest_text, -1);
		return {command, connection.status_flags, scan};
	}
	char* tokenize(const std::string& query, char** comment, const options& opts) {
		return pgsql_query_digest_and_first_comment(query.data(), query.size(), comment, nullptr, &opts);
	}
};

// Verification also exercises exact-cache hits and checks the query processor
// against the direct tokenizer. Each output row is a stable cross-build record.
template <typename Bench>
static json verify_query(Bench& bench, const std::string& query, const options& opts) {
	char* comment = nullptr;
	char* digest = bench.tokenize(query, &comment, opts);
	const uint64_t hash = SpookyHash::Hash64(digest, strnlen(digest, max_digest_length), 0);
	const json expected_comment = comment ? json(comment) : json(nullptr);
	json result;
	for (int repeat = 0; repeat < 3; ++repeat) {
		SQP_par_t args {};
		bench.init(args, query);
		const Classification facts = bench.classify(args, query);
		const json actual_comment = args.first_comment ? json(args.first_comment) : json(nullptr);
		const bool match = args.digest_text && strcmp(args.digest_text, digest) == 0 && args.digest == hash &&
			actual_comment == expected_comment;
		const json row = { {"digest", args.digest_text ? json(args.digest_text) : json(nullptr)},
			{"hash", args.digest}, {"comment", actual_comment}, {"command", facts.command},
			{"flags", facts.flags}, {"scan", facts.scan} };
		bench.release(args);
		if (!match || (repeat && row != result)) {
			free(comment);
			free(digest);
			throw std::runtime_error(std::string(Bench::name) + " verification mismatch: " + query);
		}
		result = row;
	}
	free(comment);
	free(digest);
	return result;
}

static options fixture_options(const json& settings) {
	// Same defaults and option names as the existing staged-tokenizer tests.
	return options {settings.value("lowercase", 0) != 0, settings.value("replace_null", true),
		settings.value("replace_digits", 0) != 0, settings.value("keep_comment", false),
		settings.value("grouping_limit", 3), settings.value("groups_grouping_limit", 0),
		settings.value("digest_max_size", 2048)};
}

template <typename Bench>
static void verify_corpus(Bench& bench, const Corpus& corpus) {
	configure(default_options);
	for (size_t i = 0; i < corpus.queries.size(); ++i) {
		const json row = verify_query(bench, corpus.queries[i], default_options);
		std::cout << Bench::name << '\t' << "default" << '\t' << i << '\t' << row.dump() << '\n';
	}
	// The fixture also includes per-query configurations for grouping, digest
	// truncation and comment handling; preserve those cases in verification.
	for (size_t i = 0; i < corpus.definitions.size(); ++i) {
		const auto& definition = corpus.definitions[i];
		if (!definition.contains("mz")) continue;
		const auto settings = definition.at("mz").is_array() ? definition.at("mz") : json::array({definition.at("mz")});
		const auto queries = definition.at("q").is_array() ? definition.at("q") : json::array({definition.at("q")});
		for (size_t j = 0; j < settings.size(); ++j) {
			const options opts = fixture_options(settings[j]);
			configure(opts);
			for (size_t k = 0; k < queries.size(); ++k) {
				const json row = verify_query(bench, queries[k].get<std::string>(), opts);
				std::cout << Bench::name << '\t' << "fixture-" << i << '-' << j << '-' << k << '\t' << row.dump() << '\n';
			}
		}
	}
}

// Every invocation contributes to the checksum so the result remains live even
// when compiler/linker optimizations are enabled. No query generation, logging
// or database activity takes place inside the timed loop.
template <typename Bench>
static uint64_t run_batch(Bench& bench, const std::vector<std::string>& queries,
	unsigned passes, bool classify) {
	uint64_t checksum = 0;
	for (unsigned pass = 0; pass < passes; ++pass) {
		for (const auto& query : queries) {
			SQP_par_t args {};
			bench.init(args, query);
			checksum += args.digest;
			if (classify) {
				const auto facts = bench.classify(args, query);
				checksum += facts.command + facts.flags + facts.scan;
			}
			bench.release(args);
		}
	}
	return checksum;
}

template <typename Bench>
static void measure(Bench& bench, const char* workload, const std::vector<std::string>& queries,
	unsigned passes, bool classify) {
	if (queries.empty()) return;
	configure(default_options);
	run_batch(bench, queries, 10, classify);
	const auto start = std::chrono::steady_clock::now();
	const uint64_t checksum = run_batch(bench, queries, passes, classify);
	const double ns = std::chrono::duration<double, std::nano>(std::chrono::steady_clock::now() - start).count();
	const uint64_t count = uint64_t(passes) * queries.size();
	std::cout << Bench::name << ',' << workload << ',' << (classify ? "digest+classification" : "digest") << ','
		<< queries.size() << ',' << count << ',' << ns / count << ',' << 1e9 * count / ns << ',' << checksum << '\n';
}

template <typename Bench>
static void benchmark_corpus(Bench& bench, const Corpus& corpus, unsigned passes) {
	std::vector<std::string> short_queries, long_queries;
	for (const auto& query : corpus.queries) {
		(query.size() < 32 ? short_queries : long_queries).push_back(query);
	}
	const std::vector<std::string> select_one {"SELECT 1"};
	// The fixture is intentionally repeated. Also keep a set of distinct
	// literal values to exercise classification hits without exact SQL hits.
	std::vector<std::string> point_selects;
	for (unsigned id = 1; id <= 4096; ++id) {
		point_selects.push_back("SELECT c FROM sbtest1 WHERE id=" + std::to_string(id));
	}
	const unsigned point_passes = std::max(1u, static_cast<unsigned>(uint64_t(passes) * corpus.queries.size() / point_selects.size()));
	for (bool classify : {false, true}) {
		measure(bench, "corpus", corpus.queries, passes, classify);
		measure(bench, "corpus-under-32B", short_queries, passes, classify);
		measure(bench, "corpus-at-least-32B", long_queries, passes, classify);
		measure(bench, "select-one", select_one, passes * corpus.queries.size(), classify);
		measure(bench, "point-select-varied", point_selects, point_passes, classify);
	}
}

int main(int argc, char** argv) {
	if (argc < 3 || argc > 4 || (strcmp(argv[1], "--verify") && strcmp(argv[1], "--bench"))) {
		std::cerr << "Usage: " << argv[0] << " --verify|--bench <tokenizer_payloads directory> [passes]\n";
		return EXIT_FAILURE;
	}
	try {
		const bool verify = strcmp(argv[1], "--verify") == 0;
		size_t consumed = 0;
		const unsigned long parsed = argc == 4 ? std::stoul(argv[3], &consumed) : 10000;
		if ((argc == 4 && argv[3][consumed] != '\0') || parsed == 0 || parsed > 1000000) {
			throw std::runtime_error("passes must be between 1 and 1000000");
		}
		const unsigned passes = static_cast<unsigned>(parsed);
		const std::string directory = argv[2];
		const auto mysql_corpus = load_corpus(directory + "/regular_tokenizer_digests.hjson");
		const auto pgsql_corpus = load_corpus(directory + "/pgsql_regular_tokenizer_digests.hjson");
		if (test_init_minimal() != 0 || test_init_query_processor() != 0) throw std::runtime_error("Initialization failed");
		mysql_thread___keep_multiplexing_variables = strdup("tx_isolation,transaction_isolation,version");
		{
			MySQL_Bench mysql;
			PgSQL_Bench pgsql;
			if (verify) {
				verify_corpus(mysql, mysql_corpus);
				verify_corpus(pgsql, pgsql_corpus);
			} else {
				std::cout << "protocol,workload,operation,corpus_size,queries,ns_per_query,qps,checksum\n";
				benchmark_corpus(mysql, mysql_corpus, passes);
				benchmark_corpus(pgsql, pgsql_corpus, passes);
			}
		}
		free(mysql_thread___keep_multiplexing_variables);
		mysql_thread___keep_multiplexing_variables = nullptr;
		test_cleanup_query_processor();
		test_cleanup_minimal();
	} catch (const std::exception& e) {
		std::cerr << e.what() << '\n';
		return EXIT_FAILURE;
	}
	return EXIT_SUCCESS;
}
