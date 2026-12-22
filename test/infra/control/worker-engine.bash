#!/bin/bash
#
# CI_WORKER_ENGINE=epoll: run a TAP group with every worker thread in epoll mode.
#
# Sourced by start-proxysql-isolated.bash and run-tests-isolated.bash. Only the
# v4.0 tier has the epoll worker engine. On it, the configuration ProxySQL starts
# with gets mysql- and pgsql-worker_epoll_client_threshold=0, so each worker
# thread runs in epoll mode from its first iteration. The value is on disk, so
# the per-test reload (LOAD ... VARIABLES FROM DISK) keeps it.
#
# Without CI_WORKER_ENGINE the functions change nothing and print nothing.

WORKER_ENGINE_EPOLL=0

# The product tier (v30, v31 or v40) of the binary under test: the tier CI
# recorded in src/ci-tier.json, otherwise the binary's version.
worker_engine_binary_tier() {
    local tier_file="${WORKSPACE}/src/ci-tier.json"
    local version
    if [ -f "${tier_file}" ]; then
        python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["tier"])' "${tier_file}"
        return
    fi
    version=$("${WORKSPACE}/src/proxysql" --version 2>/dev/null | grep -oP 'ProxySQL version \K[0-9]+\.[0-9]+' | head -n 1) || true
    case "${version}" in
        3.0) echo v30 ;;
        3.1) echo v31 ;;
        4.0) echo v40 ;;
        *) return 1 ;;
    esac
}

# Sets WORKER_ENGINE_EPOLL=1 when CI_WORKER_ENGINE=epoll applies to this binary.
# Returns non-zero, with a message, when the request cannot be honoured.
worker_engine_resolve() {
    local tier
    WORKER_ENGINE_EPOLL=0
    [ -n "${CI_WORKER_ENGINE:-}" ] || return 0
    if [ "${CI_WORKER_ENGINE}" != "epoll" ]; then
        echo "ERROR: CI_WORKER_ENGINE='${CI_WORKER_ENGINE}' is not supported (only 'epoll')." >&2
        return 1
    fi
    if ! tier=$(worker_engine_binary_tier) || [ -z "${tier}" ]; then
        echo "ERROR: CI_WORKER_ENGINE=epoll, but the product tier of ${WORKSPACE}/src/proxysql cannot be determined." >&2
        return 1
    fi
    if [ "${tier}" != "v40" ]; then
        echo ">>> CI_WORKER_ENGINE=epoll ignored: the ${tier} binary has no epoll worker engine; the configuration is unchanged."
        return 0
    fi
    WORKER_ENGINE_EPOLL=1
    echo ">>> CI_WORKER_ENGINE=epoll: v4.0 binary; worker threads must run in epoll mode (worker_epoll_client_threshold=0)"
}

# Copies the ProxySQL config SRC to DST with both client thresholds set to 0.
worker_engine_epoll_config() {
    python3 - "$1" "$2" <<'PYEOF'
import re, sys
src, dst = sys.argv[1], sys.argv[2]
text = open(src).read()
# A setting may appear only once in a libconfig group: drop any existing one, whole:
# with or without the module prefix ("mysql-..."), whatever the form of its value.
text = re.sub(r'(?:\b(?:mysql|pgsql)-)?\bworker_epoll_client_threshold[ \t]*[=:][ \t]*(?:"[^"\n]*"|[^\s;,}]+)[ \t]*[;,]?', '', text)
for module in ('mysql', 'pgsql'):
    line = '\n    worker_epoll_client_threshold=0\n'
    text, found = re.subn(r'(?m)^([ \t]*%s_variables\s*[=:]\s*\{)' % module,
                          lambda m: m.group(1) + line, text, count=1)
    if not found:
        text += '\n%s_variables=\n{%s}\n' % (module, line)
open(dst, 'w').write(text)
PYEOF
}

worker_engine_admin() {
    docker exec "proxysql.${INFRA_ID}" mysql -uadmin -padmin -h127.0.0.1 -P6032 -NB -e "$1"
}

# After ProxySQL starts: both runtime thresholds must be 0.
worker_engine_verify_runtime() {
    local rows expected
    expected=$'mysql-worker_epoll_client_threshold\t0\npgsql-worker_epoll_client_threshold\t0'
    rows=$(worker_engine_admin "SELECT variable_name, variable_value FROM runtime_global_variables WHERE variable_name IN ('mysql-worker_epoll_client_threshold','pgsql-worker_epoll_client_threshold') ORDER BY variable_name") || rows="<admin query failed>"
    if [ "${rows}" != "${expected}" ]; then
        echo "ERROR: CI_WORKER_ENGINE=epoll, but ProxySQL does not run with both client thresholds at 0. Runtime values:" >&2
        echo "${rows}" | sed 's/^/ERROR:     /' >&2
        return 1
    fi
    echo ">>> CI_WORKER_ENGINE=epoll: runtime mysql- and pgsql-worker_epoll_client_threshold are 0"
}

# At the end of a group: every worker thread of both protocols is in epoll mode,
# and has entered it. A run that never used epoll must not pass. The variables
# are reloaded from disk first, as before every test, so a value the last test
# changed at runtime does not count.
worker_engine_verify_used() {
    local module engine in_epoll switches threads deadline failed=0
    worker_engine_admin "LOAD MYSQL VARIABLES FROM DISK; LOAD MYSQL VARIABLES TO RUNTIME; LOAD PGSQL VARIABLES FROM DISK; LOAD PGSQL VARIABLES TO RUNTIME" \
        && worker_engine_verify_runtime || failed=1
    for module in mysql pgsql; do
        threads=$(worker_engine_admin "SELECT variable_value FROM runtime_global_variables WHERE variable_name='${module}-threads'") || threads=""
        # Threads change mode at their maintenance tick, once per second.
        deadline=$((SECONDS + 20))
        while :; do
            engine=$(worker_engine_admin "SELECT variable_value FROM stats_${module}_global WHERE variable_name='Worker_event_engine'") || engine=""
            in_epoll=$(worker_engine_admin "SELECT variable_value FROM stats_${module}_global WHERE variable_name='Worker_threads_epoll_mode'") || in_epoll=""
            switches=$(worker_engine_admin "SELECT variable_value FROM stats_${module}_global WHERE variable_name='Worker_mode_switches_to_epoll'") || switches=""
            [ "${in_epoll}" != "${threads}" ] && [ "${SECONDS}" -lt "${deadline}" ] || break
            sleep 1
        done
        echo ">>> CI_WORKER_ENGINE=epoll: ${module}: Worker_event_engine=${engine:-?} Worker_threads_epoll_mode=${in_epoll:-?}/${threads:-?} Worker_mode_switches_to_epoll=${switches:-?}"
        if [ "${engine}" != "epoll" ] || ! [[ "${threads}" =~ ^[1-9][0-9]*$ ]] \
            || [ "${in_epoll}" != "${threads}" ] || ! [[ "${switches}" =~ ^[1-9][0-9]*$ ]]; then
            echo "ERROR: CI_WORKER_ENGINE=epoll, but the ${module} worker threads did not run in epoll mode." >&2
            failed=1
        fi
    done
    return "${failed}"
}
