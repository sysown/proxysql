#pragma once

// Executable specification for the three decisions in operating-policy.md.
// One SampleWindow per query digest, server, state and policy generation.
// All timestamps are monotonic microseconds. The worker supplies validated limits.
#ifdef PROXYSQL40
#include "BackendSyncDecision.h"
#include <cstdint>
#include <map>
#include <optional>
#include <string>

namespace pipeline_model {
using Time = uint64_t;

enum class Admission { Deny, Allow, Learn };
enum class Warnings { Capture, Ignore };
enum class Action { Ordinary, Shadow, Pipeline };

// Ordinary session routing owns this decision. The callback includes all
// pipeline work, even candidate lookup and shadow observations.
template<class ConsiderPipeline>
Action dispatch(bool multiplexable, ConsiderPipeline consider) {
	if (!multiplexable) return Action::Ordinary; // keep the existing binding
	return consider();
}

struct Policy {
	bool enabled = false;
	bool shadow = false;
	std::optional<Warnings> warnings; // absent configuration disables admission
	unsigned samples = 32;
	Time fast_us = 1000; // example effective threshold for the watchdog fixture
	Time cooldown_us = 1000000;
	Time stall_us = 5000;
	Time head_limit_us = 20000;
	bool replay_reads = false;
};

// Owned fixture data for two independently derived snapshots. Production
// should reuse ProxySQL's state and compare it without building per-query maps.
struct ConnectionState {
	bool known = false;
	std::string username;
	std::optional<std::string> schema; // nullopt means known absence when known
	uint32_t tracked_flags = 0;
	std::map<std::string, std::optional<std::string>> variables;
};

// Inputs supplied by the session, routing and worker checks, before dispatch.
// Unknown state cannot qualify. backend_status is the last verified terminal.
struct Candidate {
	bool approved_read = false; // supplied by the session and query processor
	bool frontend_autocommit = false;
	bool frontend_transaction_free = false;
	bool backend_autocommit = false;
	bool backend_transaction_free = false;
	uint16_t backend_status = 0;
	ConnectionState requested, lease;
	bool backend_multiplexable = false; // ordinary backend reuse decision
	bool ordinary_checks_pass = false; // remaining checkout and authorization gates
	bool no_setup_required = false; // full pre-RunQuery verification including init_connect
	bool schema_approved = false;
	bool route_eligible = false;
	bool handle_warnings = false;
	bool log_warnings = false;

	bool can_use_as_is() const {
		if (!ordinary_checks_pass || !no_setup_required || !requested.known || !lease.known) return false;
		// v3.1 helper covers username, schema and autocommit only.
		if (determine_backend_sync_actions(
			requested.username.c_str(), lease.username.c_str(),
			requested.schema ? requested.schema->c_str() : nullptr,
			lease.schema ? lease.schema->c_str() : nullptr,
			frontend_autocommit, backend_autocommit) != SYNC_NONE) return false;
		return requested.tracked_flags == lease.tracked_flags && requested.variables == lease.variables;
	}

	bool eligible(const Policy& p, Admission rule) const {
		if (!backend_multiplexable || !p.enabled || rule == Admission::Deny || !p.warnings) return false;
		if (*p.warnings == Warnings::Ignore && (handle_warnings || log_warnings)) return false;
		if (*p.warnings == Warnings::Capture && !handle_warnings) return false;
		// AUTOCOMMIT required, IN_TRANS and IN_TRANS_READONLY forbidden.
		return frontend_autocommit && frontend_transaction_free &&
			backend_autocommit && backend_transaction_free && (backend_status & 0x2003) == 2 &&
			schema_approved && route_eligible && can_use_as_is() &&
			approved_read;
	}
};

struct SampleWindow {
	unsigned good = 0;
	Time resume_at = 0;
	Time last_sample = 0;

	void quarantine(Time now, const Policy& p) {
		good = 0;
		resume_at = now + p.cooldown_us;
	}

	// Only observations from independent, ordinary executions can promote.
	void observe_ordinary(Time now, Time elapsed, bool small_success, const Policy& p,
	                      Admission rule, const Candidate& candidate) {
		if (!candidate.eligible(p, rule) || now < resume_at) return;
		if (now - last_sample >= 60000000) good = 0;
		last_sample = now;
		if (!small_success || elapsed > p.fast_us) quarantine(now, p);
		else if (good < p.samples) ++good;
	}

	Action decide(Time now, const Policy& p, Admission rule, const Candidate& candidate) const {
		if (!candidate.eligible(p, rule) || now < resume_at) return Action::Ordinary;
		if (rule == Admission::Learn && (good < p.samples || now - last_sample >= 60000000)) return Action::Ordinary;
		return p.shadow ? Action::Shadow : Action::Pipeline;
	}
};

enum class Watch { Run, StopRefill, Retire };

struct Head {
	Time started;
	Time last_progress;

	Watch check(Time now, const Policy& p) const {
		if (now - started >= p.head_limit_us || now - last_progress >= p.stall_us)
			return Watch::Retire;
		if (now - started >= p.fast_us) return Watch::StopRefill;
		return Watch::Run;
	}
};

enum class Progress { Unsent, PossiblySent, ResponseStarted, Complete };
enum class Outcome { NormalCheckout, ReplayOnce, Fail, CloseFrontend, Keep, Drop };

struct Request {
	Progress progress;
	Time deadline;
	bool live = true;
	bool cancelled = false;
	bool visible = false;
	bool replay_safe = false;
	unsigned retries = 0;
	bool replayed = false;

	// Classify a slot on teardown. The ordinary checkout path revalidates
	// identity, route, policy and the remaining deadline before execution.
	Outcome resolve(Time now, const Policy& p, bool watchdog_abort,
	                bool termination_confirmed, bool replay_permitted) const {
		if (!live) return Outcome::Drop;
		if (progress == Progress::Complete) return Outcome::Keep;
		if (visible) return Outcome::CloseFrontend;
		if (cancelled || now >= deadline) return Outcome::Fail;
		if (progress == Progress::Unsent) return Outcome::NormalCheckout;
		if (progress == Progress::PossiblySent && watchdog_abort && termination_confirmed && replay_permitted &&
		    p.enabled && !p.shadow && p.replay_reads && replay_safe && retries && !replayed)
			return Outcome::ReplayOnce;
		return Outcome::Fail;
	}
};
} // namespace pipeline_model
#endif
