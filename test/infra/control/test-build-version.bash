#!/usr/bin/env bash

set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/../../.."
unset MAKEFLAGS MFLAGS MAKELEVEL GIT_VERSION GIT_VERSION_BASE PROXYSQL31 PROXYSQL40

check_version() {
	local expected=$1
	shift
	local actual
	actual=$(make -s print-build-version "$@")
	if [[ "$actual" != "$expected" ]]; then
		printf 'make %s: expected %s, got %s\n' "$*" "$expected" "$actual" >&2
		exit 1
	fi
}

for base in 3.0.14 3.1.14 4.0.14; do
	check_version 3.1.14-7-g123abcd "GIT_VERSION_BASE=$base-7-g123abcd"
	check_version 3.1.14-7-g123abcd "GIT_VERSION_BASE=v$base-7-g123abcd" PROXYSQL31=1
	check_version 4.0.14-7-g123abcd "GIT_VERSION_BASE=v$base-7-g123abcd" PROXYSQL40=1
done

check_version 3.1.14 GIT_VERSION_BASE=v3.1.14
check_version 3.1.14 GIT_VERSION_BASE=v3.1.14 PROXYSQL31=1
check_version 4.0.14 GIT_VERSION_BASE=v4.0.14 PROXYSQL40=1
check_version 3.1.99-local GIT_VERSION_BASE=v3.0.14 GIT_VERSION=3.1.99-local PROXYSQL31=1

reject_maintenance_build() {
	local output
	if output=$(make -s "$@" 2>&1) || [[ "$output" != *"v3.0 branch"* ]]; then
		printf 'Expected make %s to direct 3.0 builds to the v3.0 branch, got %s\n' "$*" "$output" >&2
		exit 1
	fi
}

reject_maintenance_build print-build-version PROXYSQL31=0
PROXYSQL31=0 reject_maintenance_build print-build-version
reject_maintenance_build print-build-version GIT_VERSION=v3.0.14
reject_maintenance_build -n ubuntu24 CURVER=3.0.14
for dir in lib src; do
	reject_maintenance_build -C "$dir" -n PROXYSQL31=0
done

if make -s print-build-version GIT_VERSION_BASE=123abcd PROXYSQL31=1 >/dev/null 2>&1; then
	echo 'Expected make to reject a base version without a release number' >&2
	exit 1
fi

echo 'Build version checks passed'
