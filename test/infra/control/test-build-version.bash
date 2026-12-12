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
	check_version 3.0.14-7-g123abcd "GIT_VERSION_BASE=$base-7-g123abcd" PROXYSQL31=0
	check_version 3.1.14-7-g123abcd "GIT_VERSION_BASE=v$base-7-g123abcd" PROXYSQL31=1
	check_version 4.0.14-7-g123abcd "GIT_VERSION_BASE=v$base-7-g123abcd" PROXYSQL40=1
done

check_version 3.1.14 GIT_VERSION_BASE=v3.1.14
PROXYSQL31=0 check_version v3.0.14 GIT_VERSION_BASE=v3.0.14
check_version 3.1.14 GIT_VERSION_BASE=v3.1.14 PROXYSQL31=1
check_version 4.0.14 GIT_VERSION_BASE=v4.0.14 PROXYSQL40=1
check_version 3.1.99-local GIT_VERSION_BASE=v3.0.14 GIT_VERSION=3.1.99-local PROXYSQL31=1

if make -s print-build-version GIT_VERSION_BASE=123abcd PROXYSQL31=1 >/dev/null 2>&1; then
	echo 'Expected make to reject a base version without a release number' >&2
	exit 1
fi

echo 'Build version checks passed'
