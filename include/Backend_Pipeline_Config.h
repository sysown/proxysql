#ifndef __CLASS_BACKEND_PIPELINE_CONFIG_H
#define __CLASS_BACKEND_PIPELINE_CONFIG_H
#ifdef PROXYSQL31
#include "Backend_Pipeline.h"
#include "../deps/json/json.hpp"

namespace backend_pipeline {
// Parse attributes once at rule publication. Worker copies keep the generation.
inline bool configure_rule(Rule& rule, const nlohmann::json& attrs, bool apply, int destination) {
	const auto pipe = attrs.find("backend_pipeline");
	if (pipe == attrs.end()) return true;
	rule.admission = Admission::Deny;
	const auto mode = pipe->find("admission");
	if (mode == pipe->end()) return false;
	if (*mode == "deny") return true;
	if (!apply || destination < 0 || (*mode != "allow" && *mode != "learn")) return false;
	static std::atomic<uint64_t> next_generation {1};
	rule.generation = next_generation.fetch_add(1);
	rule.admission = *mode == "allow" ? Admission::Allow : Admission::Learn;
	return true;
}

inline bool configure_limits(const nlohmann::json& pipe, Settings& settings) {
	if (!pipe.is_object() || pipe.contains("enabled")) return false;
	bool valid = true;
	const auto limit = [&](const char* key, int minimum, int maximum) {
		const auto it = pipe.find(key);
		if (it == pipe.end()) return -1;
		if (!it->is_number_unsigned() || it->get<uint64_t>() < static_cast<unsigned>(minimum) ||
		    it->get<uint64_t>() > static_cast<unsigned>(maximum)) {
			valid = false;
			return -1;
		}
		return it->get<int>();
	};
	settings.mode = limit("mode", 0, 2);
	settings.fast_us = limit("fast_us", 1, 60000000);
	settings.samples = limit("samples", 1, 255);
	settings.cooldown_ms = limit("cooldown_ms", 0, 65535);
	settings.max_connections_pct = limit("max_connections_pct", 0, 100);
	settings.depth = limit("depth", 0, 64);
	settings.stall_ms = limit("stall_ms", 0, INT32_MAX);
	return valid;
}

} // namespace backend_pipeline
#endif

#endif // __CLASS_BACKEND_PIPELINE_CONFIG_H
