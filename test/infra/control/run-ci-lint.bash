#!/usr/bin/env bash

set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo_root="$(cd "${script_dir}/../../.." && pwd)"

# Several checks create fixture repositories with plain `git` commands. If the
# caller exported repository-local variables (GIT_DIR, GIT_WORK_TREE,
# GIT_INDEX_FILE, ...), as git does for hooks, those commands would operate on
# the caller's repository instead of the fixture. Clear them before any check.
while IFS= read -r variable_name; do
	unset "${variable_name}"
done < <(git rev-parse --local-env-vars)

if ! command -v envsubst >/dev/null 2>&1; then
	echo "CI lint prerequisite missing: envsubst (install gettext-base on Debian/Ubuntu or gettext on macOS)." >&2
	exit 1
fi

cd "${repo_root}"
CI_ENGINE_REF="$("${script_dir}/resolve-ci-engine-ref.bash")"
export CI_ENGINE_REF

run_check() {
	local label="$1"
	shift
	echo ">>> ${label}"
	"$@"
}

run_check "Lint groups.json format" \
	python3 test/tap/groups/lint_groups_json.py
run_check "Test staged CI workflow behavior" \
	python3 -m unittest discover -s .github/scripts/tests
run_check "Check AI TAP shard split" \
	python3 test/tap/groups/test_ai_group_shards.py
run_check "Check MySQL 8.4 TAP timeout partitions" \
	python3 test/tap/groups/test_mysql84_group_shards.py
run_check "Check MySQLX unit group registration" \
	python3 test/tap/groups/test_mysqlx_group_registration.py
run_check "Check MySQLX protobuf regeneration version" \
	test/infra/control/test-mysqlx-proto-regeneration.bash
run_check "Check TAP Makefile dependency graph" \
	python3 test/tap/groups/test_makefile_dependencies.py
run_check "Check binlog reader infrastructure contract" \
	python3 test/tap/groups/test_binlog_reader_infra.py
run_check "Check every TAP source is registered in groups.json" \
	python3 test/tap/groups/check_groups.py --source
run_check "Check cluster simulator coverage contract" \
	test/infra/control/test-cluster-simulator-coverage.bash
run_check "Test fork Codecov upload and artifact conditions" \
	python3 -m unittest discover -s test/infra/control -p test_codecov_fork_uploads.py
run_check "Check cluster launch, endpoints and direct polling sizes" \
	python3 test/infra/control/test_cluster_size.py
run_check "Check no-infra source asset restoration" \
	test/infra/control/test-no-infra-source-assets.bash
run_check "Check coverage collector invariants" \
	test/infra/control/validate-coverage-gcov-toolchain.bash
run_check "Check interface TAP disk-safety contract" \
	test/infra/control/validate-interface-tap-disk-safety.bash
run_check "Test interface TAP disk-safety validator" \
	test/infra/control/test-interface-tap-disk-safety.bash
run_check "Check pre-push lint hook contract" \
	test/infra/control/test-pre-push-lint-hook.bash
run_check "Check build version selection" \
	bash test/infra/control/test-build-version.bash
run_check "Check package tiers by release branch" \
	python3 test/infra/control/test_ci_package_tiers.py
run_check "Check package CI verification hook" \
	test/infra/control/test-package-ci-verification.bash
run_check "Check package release upload pagination" \
	python3 test/infra/control/test_package_upload_pagination.py
run_check "Check package install verifier" \
	test/infra/control/test-verify-package-install.bash
run_check "Check package license staging" \
	python3 test/infra/control/test_package_license_notices.py
run_check "Check system OpenSSL audit regressions" \
	test/infra/control/test-no-system-openssl-links-regressions.bash
run_check "Check RE2 platform and unit linker flags" \
	test/infra/control/test-re2-platform-link.bash
run_check "Check RE2 system-library link mode" \
	test/infra/control/test-re2-system-link.bash
run_check "Check configured DuckDB static archives" \
	python3 test/infra/control/test_duckdb_archives.py
run_check "Check DuckDB portable CPU profile" \
	python3 test/infra/control/test_duckdb_build_profile.py
run_check "Check Router vendored OpenSSL headers" \
	python3 test/infra/control/test_router_openssl_build.py
run_check "Check MariaDB TLS option patch portability" \
	python3 test/infra/control/test_mariadb_tls_patch.py
run_check "Check MariaDB Connector/C tier selection" \
	bash test/infra/control/test-mariadb-connector-selection.bash
run_check "Check DuckDB platform archive completeness" \
	test/infra/control/test-duckdb-platform-archives.bash
run_check "Check libusual incremental patch dependency" \
	test/infra/control/test-libusual-incremental.bash
run_check "Check vendored OpenSSL consumer flags" \
	test/infra/control/test-vendored-openssl-consumers.bash
# The fork isolation contract spans CI-builds.yml and CI-builds-fork.yml on this
# ref plus ci-builds.yml on GH-Actions, so it needs both refs fetched. The
# workflow fetches GH-Actions with a tolerated failure, so skip rather than fail
# the whole lint suite when it is momentarily unavailable.
if git rev-parse --verify --quiet "${CI_ENGINE_REF}" >/dev/null; then
	run_check "Check fork PR build isolation contract" \
		python3 test/infra/control/validate_fork_pr_builds.py HEAD "${CI_ENGINE_REF}"
	run_check "Check selected-tier fanout and migrated coverage" \
		python3 test/infra/control/check_ci_tier_fanout.py --callers-ref HEAD --engine-ref "${CI_ENGINE_REF}"
else
	echo ">>> Paired fork and tier coverage checks: SKIPPED (${CI_ENGINE_REF} not fetched)"
fi
run_check "Test fork PR build isolation validator" \
	python3 -m unittest discover -s test/infra/control -p test_validate_fork_pr_builds.py
run_check "Check group infra/workflow coverage (warn-only)" \
	python3 test/tap/groups/lint_group_coverage.py
run_check "Test paired engine-ref selection" \
	python3 -m unittest discover -s test/infra/control -p test_ci_engine_ref.py
run_check "Test selected-tier fanout validator" \
    python3 -m unittest discover -s test/infra/control -p test_check_ci_tier_fanout.py
run_check "Check nightly simulator build schedule" \
    python3 -m unittest discover -s test/infra/control -p test_maketest_schedule.py
run_check "Check superseded PR cancellation trigger" \
    python3 -m unittest discover -s test/infra/control -p test_cancel_superseded.py

run_check "Test CI skip-label gates" \
    python3 -m unittest discover -s test/infra/control -p test_ci_skip_label.py
run_check "Test unit suite dispatch" \
    python3 test/infra/control/test_unit_bundles.py
run_check "Test unit binary timeout and sanitizer failures" \
    python3 -m unittest discover -s test/infra/control -p test_unit_runner_timeout.py

run_check "Test dependency artifact and TSAN source build policies" \
    python3 -m unittest discover -s test/infra/control -p 'test_dependency_artifact_*.py'

echo ">>> CI lint suite: OK"
