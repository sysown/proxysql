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

inline bool configure_limits(const nlohmann::json& pipe, Policy& policy, Capacity& capacity) {
	if (!pipe.is_object()) return false;
	const auto enabled = pipe.find("enabled");
	if (enabled != pipe.end() && (!enabled->is_boolean() || !enabled->get<bool>())) return false;
	// A malformed watchdog value must not silently disable the watchdog.
	bool valid = true;
	const auto limit = [&](const char* key, unsigned fallback, unsigned maximum) {
		const auto it = pipe.find(key);
		if (it == pipe.end()) return fallback;
		if (!it->is_number_unsigned() || it->get<uint64_t>() > maximum) {
			valid = false;
			return 0u;
		}
		return it->get<unsigned>();
	};
	policy.fast_us = limit("fast_us", policy.fast_us, 60000000);
	policy.samples = limit("samples", policy.samples, 255);
	policy.cooldown_ms = limit("cooldown_ms", policy.cooldown_ms, 65535);
	capacity.max_connections_pct = limit("max_connections_pct", capacity.max_connections_pct, 100);
	capacity.depth = limit("depth", capacity.depth, 64);
	capacity.stall_ms = limit("stall_ms", 0, UINT32_MAX);
	return valid && capacity.max_connections_pct && capacity.depth && policy.samples && policy.fast_us && policy.cooldown_ms;
}
} // namespace backend_pipeline
#endif

#endif // __CLASS_BACKEND_PIPELINE_CONFIG_H
