#!/usr/bin/env bash
set -euo pipefail

tag_commit() {
    local peeled
    peeled=$(git ls-remote origin "refs/tags/$RELEASE_TAG^{}" | cut -f1)
    if [[ -n "$peeled" ]]; then
        printf '%s\n' "$peeled"
    else
        git ls-remote origin "refs/tags/$RELEASE_TAG" | cut -f1
    fi
}

tagged_commit=$(tag_commit)
if [[ "$STABLE_RELEASE" == true || -n "$tagged_commit" ]]; then
    test "$tagged_commit" = "$GITHUB_SHA"
fi

releases=$(gh api --paginate "repos/$GITHUB_REPOSITORY/releases" --jq '.[] | {id,tag_name,draft,prerelease}')
release=$(jq -sc --arg tag "$RELEASE_TAG" 'map(select(.tag_name == $tag)) | first // empty' <<< "$releases")
if [[ -n "$release" && "$(jq -r '.draft' <<< "$release")" == false ]]; then
    test "$tagged_commit" = "$GITHUB_SHA"
    echo "Release $RELEASE_TAG already published."
    exit 0
fi

if [[ "$STABLE_RELEASE" == true ]]; then
    flags=(--verify-tag)
    title="BlazeCore $RELEASE_VERSION"
else
    flags=(--target "$GITHUB_SHA" --prerelease --latest=false)
    title="BlazeCore Nightly $RELEASE_VERSION"
fi

if [[ -z "$release" ]]; then
    gh release create "$RELEASE_TAG" --draft "${flags[@]}" --title "$title" --notes "Source commit: $GITHUB_SHA"
fi

files=(blazecore-x86_64-pc-windows-msvc.tar.gz blazecore-x86_64-unknown-linux-gnu.tar.gz SHA256SUMS)
for file in "${files[@]}"; do
    gh release upload "$RELEASE_TAG" "release-artifacts/$file" --clobber
done
release_id=$(gh api --paginate "repos/$GITHUB_REPOSITORY/releases" \
    --jq ".[] | select(.tag_name == \"$RELEASE_TAG\" and .draft) | .id")
[[ "$release_id" =~ ^[0-9]+$ ]]
assets=$(gh api "repos/$GITHUB_REPOSITORY/releases/$release_id/assets")
test "$(jq 'length' <<< "$assets")" -eq "${#files[@]}"
for file in "${files[@]}"; do
    expected=$(sha256sum "release-artifacts/$file" | cut -d' ' -f1)
    jq -e --arg file "$file" --arg digest "sha256:$expected" \
        'any(.[]; .name == $file and .state == "uploaded" and .digest == $digest)' <<< "$assets" > /dev/null
done

if [[ "$STABLE_RELEASE" == true ]]; then
    gh release edit "$RELEASE_TAG" --draft=false --prerelease=false --latest
else
    gh release edit "$RELEASE_TAG" --draft=false --prerelease --latest=false
fi
test "$(tag_commit)" = "$GITHUB_SHA"
