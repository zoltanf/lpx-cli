#!/bin/sh
# release.sh — thin wrapper around `goreleaser release --clean`.
#
# You normally do NOT run this by hand: pushing a tag matching v* triggers
# .github/workflows/release.yaml, which runs GoReleaser in CI. Use this script
# only for an out-of-band manual release from a maintainer's machine.
#
# Usage: scripts/release.sh vX.Y.Z
#
# It refuses to run on a dirty tree, validates the tag format, creates the tag
# if it does not already exist, and then invokes GoReleaser. Set GITHUB_TOKEN
# (and HOMEBREW_TAP_GITHUB_TOKEN if a Homebrew tap is configured) in the
# environment first.
set -eu

err() {
	printf 'release.sh: %s\n' "$1" >&2
	exit 1
}

[ "$#" -eq 1 ] || err "usage: $0 vX.Y.Z"
tag="$1"

# Tag must be vMAJOR.MINOR.PATCH, optionally with a prerelease suffix.
case "$tag" in
	v[0-9]*.[0-9]*.[0-9]*) ;;
	*) err "tag must look like vX.Y.Z (got '$tag')" ;;
esac

command -v goreleaser >/dev/null 2>&1 || err "goreleaser not installed (https://goreleaser.com)"
[ "${GITHUB_TOKEN:-}" != "" ] || err "GITHUB_TOKEN must be set to publish the release"

# Clean tree only — a release must be reproducible from committed state.
if [ -n "$(git status --porcelain)" ]; then
	err "working tree is dirty; commit or stash before releasing"
fi

if git rev-parse -q --verify "refs/tags/${tag}" >/dev/null; then
	printf 'Tag %s already exists; releasing it.\n' "$tag" >&2
else
	printf 'Creating tag %s...\n' "$tag" >&2
	git tag -a "$tag" -m "Release $tag"
	git push origin "$tag"
fi

goreleaser release --clean
