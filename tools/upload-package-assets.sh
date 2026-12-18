#!/usr/bin/env bash
# Replace one complete runtime/symbol set at a time. Upload the runtime last
# so a failed sidecar upload cannot leave a runtime paired with stale symbols.
set -euo pipefail
release_id=$1
runtime=$2
repo=${GITHUB_REPOSITORY:?}
tools_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
artifacts=$(bash "$tools_dir/package-artifacts.sh" --build "$runtime")
mapfile -t files <<< "$artifacts"
for file in "${files[@]}"; do
    if [[ ! -s "$file" ]]; then echo "Missing release artifact: $file" >&2; exit 1; fi
done

release="repos/$repo/releases/$release_id"
tag="${PACKAGE_RELEASE_TAG:-${GITHUB_REF_NAME:?}-head}"
if ! gh api "$release" | jq -e -L "$tools_dir" --arg sha "${GITHUB_SHA:?}" --arg tag "$tag" \
    'include "package-release-match"; package_release_matches($sha; $tag)' >/dev/null; then
    echo "Release $release_id does not match staging tag $tag and commit $GITHUB_SHA" >&2
    exit 1
fi
existing_ids=()
for file in "$runtime" "${files[@]:0:${#files[@]}-1}"; do
    name=${file##*/}
    existing=$(gh api --paginate "$release/assets?per_page=100" | jq -r --arg name "$name" '.[] | select(.name == $name) | .id')
    if [[ -n "$existing" ]]; then
        mapfile -t ids <<< "$existing"
        existing_ids+=("${ids[@]}")
    fi
done
for id in "${existing_ids[@]}"; do
    gh api -X DELETE "repos/$repo/releases/assets/$id"
done
for file in "${files[@]}"; do
    name=${file##*/}
    encoded=$(jq -rn --arg name "$name" '$name | @uri')
    gh api -X POST "https://uploads.github.com/$release/assets?name=$encoded" \
        -H 'Content-Type: application/octet-stream' --input "$file" --silent
    echo "Uploaded $name"
done
