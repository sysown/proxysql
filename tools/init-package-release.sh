#!/usr/bin/env bash
# Converge release-package workflows on the same staging draft for this commit.
set -euo pipefail
repo=${GITHUB_REPOSITORY:?}
sha=${GITHUB_SHA:?}
tag="${GITHUB_REF_NAME:?}-head"
release_name="$tag - $(git describe --long --abbrev=7 --tags)"
tools_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)

echo "Target: $release_name (sha $sha)"
find_drafts() {
    gh api "repos/$repo/releases?per_page=100" --paginate | \
        jq -r -L "$tools_dir" --arg sha "$sha" --arg tag "$tag" '
            include "package-release-match";
            .[] | select(package_release_matches($sha; $tag) and
                ((.body // "") | startswith("## Development Snapshot") | not)) | .id' | sort -n
}

# Stagger parallel producers so that they converge on the oldest matching draft.
sleep $((RANDOM % 10))
ids=""
for attempt in 1 2 3 4 5 6; do
    ids=$(find_drafts)
    if [[ -n "$ids" ]]; then break; fi
    echo "attempt $attempt: no matching draft; creating"
    gh api -X POST "repos/$repo/releases" -f tag_name="$tag" \
        -f name="$release_name" -f target_commitish="$sha" \
        -F draft=true -F prerelease=true >/dev/null || true
    sleep $((RANDOM % 4 + 2))
done
if [[ -z "$ids" ]]; then ids=$(find_drafts); fi
if [[ -z "$ids" ]]; then
    echo 'ERROR: could not find or create draft release after retries' >&2
    exit 1
fi
read -r release_id <<< "$ids"
echo "Using staging draft $release_id"
{
    echo "release_id=$release_id"
    echo "release_name=$release_name"
} >> "${GITHUB_OUTPUT:?}"
