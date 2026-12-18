#!/usr/bin/env bash
# Compatibility entry point for callers that verify a DEB.
set -euo pipefail
exec bash "$(dirname "$0")/verify-package-symbols.sh" "$@"
