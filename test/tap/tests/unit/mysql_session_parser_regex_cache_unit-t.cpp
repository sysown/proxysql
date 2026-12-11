#include "MySQL_Set_Stmt_Parser.h"
#include "tap.h"

#include <algorithm>
#include <array>
#include <numeric>
#include <string>
#include <thread>

#ifdef __linux__
// Count constructions while still calling the real RE2 constructor. This
// catches recompilation without depending on benchmark timing.
static thread_local unsigned int regex_constructions = 0;
static constexpr unsigned int patterns_per_worker = 6; // Three for SET TRANSACTION and three for USE.

extern "C" void real_re2(re2::RE2*, absl::string_view, const re2::RE2::Options&)
	asm("__real__ZN3re23RE2C1ESt17basic_string_viewIcSt11char_traitsIcEERKNS0_7OptionsE");
extern "C" void wrap_re2(re2::RE2*, absl::string_view, const re2::RE2::Options&)
	asm("__wrap__ZN3re23RE2C1ESt17basic_string_viewIcSt11char_traitsIcEERKNS0_7OptionsE");

extern "C" void wrap_re2(re2::RE2* regex, absl::string_view pattern, const re2::RE2::Options& options) {
	++regex_constructions;
	real_re2(regex, pattern, options);
}
#endif

static bool parse_session_commands(bool alternate) {
	using SetResult = std::map<std::string, std::vector<std::string>>;
	const std::string transaction = alternate
		? "set local transaction read write, isolation level read committed"
		: "SET SESSION TRANSACTION READ ONLY";
	const SetResult expected = alternate
		? SetResult {{"session:read", {"WRITE"}}, {"session:isolation level", {"READ COMMITTED"}}}
		: SetResult {{"session:read", {"ONLY"}}};
	MySQL_Set_Stmt_Parser set_parser(transaction);
	MySQL_Set_Stmt_Parser use_parser(alternate ? " /* comment */ use`schema b` ;" : "USE schema_a");
	std::string error;
	return set_parser.parse2() == expected
		&& use_parser.parse_USE_query(error) == (alternate ? "schema b" : "schema_a")
		&& error.empty();
}

int main() {
	plan(5);

#ifdef __linux__
	const unsigned int before = regex_constructions;
	const re2::RE2 probe("literal", re2::RE2::Options(re2::RE2::Quiet));
	ok(probe.ok() && regex_constructions == before + 1, "The RE2 constructor counter is active");
#else
	skip(1, "RE2 constructor counting uses the Linux linker wrapper");
#endif
	ok(parse_session_commands(false) && parse_session_commands(true),
		"SET TRANSACTION and USE return the expected results on the calling thread");

	std::array<bool, 4> matches {};
#ifdef __linux__
	std::array<bool, 4> warms_own_cache {};
	std::array<unsigned int, 4> new_regexes {};
#endif
	std::array<std::thread, 4> workers;
	for (size_t worker = 0; worker < workers.size(); ++worker) {
		workers[worker] = std::thread([worker, &matches
#ifdef __linux__
			, &warms_own_cache, &new_regexes
#endif
		] {
			// Warm both paths on the worker before measuring repeated calls.
#ifdef __linux__
			const unsigned int cold = regex_constructions;
#endif
			bool matched = parse_session_commands(false) && parse_session_commands(true);
#ifdef __linux__
			const unsigned int warmed = regex_constructions;
			warms_own_cache[worker] = warmed - cold == patterns_per_worker;
#endif
			for (int i = 0; i < 100; ++i) {
				matched = parse_session_commands((worker + i) % 2 != 0) && matched;
			}
			matches[worker] = matched;
#ifdef __linux__
			new_regexes[worker] = regex_constructions - warmed;
#endif
		});
	}
	for (auto& worker : workers) {
		worker.join();
	}

	ok(std::all_of(matches.begin(), matches.end(), [](bool match) { return match; }),
		"SET TRANSACTION and USE return the expected results across workers");
#ifdef __linux__
	ok(std::all_of(warms_own_cache.begin(), warms_own_cache.end(), [](bool warmed) { return warmed; }),
		"Each worker initializes all %u RE2 patterns", patterns_per_worker);
	const auto count = std::accumulate(new_regexes.begin(), new_regexes.end(), 0U);
	ok(count == 0, "Workers compile no RE2 patterns after warm-up (observed %u)", count);
#else
	skip(2, "RE2 constructor counting uses the Linux linker wrapper");
#endif
	return exit_status();
}
