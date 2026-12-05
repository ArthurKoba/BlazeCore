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

if [[ "$STABLE_RELEASE" == true ]]; then
    stable_head=$(git ls-remote origin refs/heads/stable | cut -f1)
    if [[ "$stable_head" != "$GITHUB_SHA" ]]; then
        echo 'Stable skipped because the stable branch has moved.'
        exit 0
    fi
fi

tagged_commit=$(tag_commit)
if [[ -n "$tagged_commit" ]]; then
    test "$tagged_commit" = "$GITHUB_SHA"
fi

releases=$(gh api --paginate "repos/$GITHUB_REPOSITORY/releases" --jq '.[] | {id,tag_name,draft,prerelease}')
release=$(jq -sc --arg tag "$RELEASE_TAG" 'map(select(.tag_name == $tag)) | first // empty' <<< "$releases")
if [[ -n "$release" && "$(jq -r '.draft' <<< "$release")" == false ]]; then
    test "$tagged_commit" = "$GITHUB_SHA"
    jq -e --argjson stable "$STABLE_RELEASE" '.prerelease == ($stable | not)' <<< "$release" > /dev/null
    echo "Release $RELEASE_TAG already published."
    echo 'published=true' >> "$GITHUB_OUTPUT"
    exit 0
fi

flags=(--target "$GITHUB_SHA")
if [[ "$STABLE_RELEASE" == true ]]; then
    title="BlazeCore Stable $RELEASE_VERSION"
else
    flags+=(--prerelease --latest=false)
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
    gh release edit "$RELEASE_TAG" --target "$GITHUB_SHA" --draft=false --prerelease=false --latest
else
    gh release edit "$RELEASE_TAG" --target "$GITHUB_SHA" --draft=false --prerelease --latest=false
fi
test "$(tag_commit)" = "$GITHUB_SHA"
echo 'published=true' >> "$GITHUB_OUTPUT"
