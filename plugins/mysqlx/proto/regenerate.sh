#!/usr/bin/env bash
set -euo pipefail

proto_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
protoc=${PROTOC:-protoc}
expected='libprotoc 3.21.12'

if ! version=$("$protoc" --version); then
    echo "Unable to run protoc. See schemas/README.md for the pinned compiler build instructions." >&2
    exit 1
fi
if [[ "$version" != "$expected" ]]; then
    echo "Expected $expected, found $version. Set PROTOC to the pinned compiler; see schemas/README.md." >&2
    exit 1
fi

"$protoc" --proto_path="$proto_dir/schemas" \
    --cpp_out="$proto_dir" \
    "$proto_dir/schemas/"*.proto
