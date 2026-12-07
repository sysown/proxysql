#!/usr/bin/env bash
# Pin the one-off legacy-g1 check for #6775 to the big5/big6 runner pool.
set -euo pipefail

if [[ "$ELIGIBLE" != true ]]; then
  echo 'The dispatch must be eligible for a self-hosted runner.' >&2
  exit 1
fi

echo 'runson=["self-hosted","proxysql-ci","proxysql-build"]' >> "$GITHUB_OUTPUT"
echo 'Using the big5/big6 self-hosted pool.'
