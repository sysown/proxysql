#!/usr/bin/env bash
set -euo pipefail

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)
proto_dir="$repo_root/plugins/mysqlx/proto"
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
export PROTOC="$scratch/fake protoc"
export CALL_LOG="$scratch/calls"

cat > "$PROTOC" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
if [[ "$1" == --version ]]; then
    printf '%s\n' "$FAKE_PROTOC_VERSION"
else
    printf '%s\n' "$@" > "$CALL_LOG"
fi
STUB
chmod +x "$PROTOC"

# Reject a mismatched compiler before invoking generation.
export FAKE_PROTOC_VERSION='libprotoc 3.21.13'
if bash "$proto_dir/regenerate.sh" > "$scratch/error" 2>&1; then
    echo 'Expected regeneration to reject an incompatible protoc version' >&2
    exit 1
fi
grep -Fq 'Expected libprotoc 3.21.12, found libprotoc 3.21.13' "$scratch/error"
[[ ! -e "$CALL_LOG" ]]

export FAKE_PROTOC_VERSION='libprotoc 3.21.12'
bash "$proto_dir/regenerate.sh"
{
    printf '%s\n' "--proto_path=$proto_dir/schemas" "--cpp_out=$proto_dir"
    printf '%s\n' "$proto_dir/schemas/"*.proto
} > "$scratch/expected"
cmp "$scratch/expected" "$CALL_LOG"
echo 'MySQL X protobuf regeneration tests passed'
