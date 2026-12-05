#!/usr/bin/env bash
# Checks that the envoybinary image tag depends only on the build inputs in this
# dir: not on docs, CI helpers, the dir's location in the repo, or uncommitted
# edits. Runs in a throwaway git repo, so it never touches this checkout.

set -euo pipefail

src=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }

# A copy of the dir at <prefix>/envoybinary, with empty stand-ins for the
# repo-level includes so `echo-tag` needs nothing else.
make_repo() {
	local repo=$1 prefix=$2
	mkdir -p "$repo/$prefix"
	cp -R "$src" "$repo/$prefix/envoybinary"
	touch "$repo/metadata.mk" "$repo/lib.Makefile"
	git -C "$repo" init -q
	git -C "$repo" add -A
	git -C "$repo" -c user.name=t -c user.email=t@example.com commit -qm base
}

tag_of() { make -s -C "$1/$2/envoybinary" echo-tag 2>/dev/null; }

commit_all() {
	git -C "$1" add -A
	git -C "$1" -c user.name=t -c user.email=t@example.com commit -qm change
}

repo=$work/a
make_repo "$repo" third_party
base=$(tag_of "$repo" third_party) || fail "echo-tag failed"
version=$(sed -n 's/^ENVOY_VERSION=//p' "$src/Makefile")
[[ $base =~ ^${version//./\\.}-[0-9a-f]{10}$ ]] || fail "tag format: got '$base'"

echo "# doc edit" >> "$repo/third_party/envoybinary/README.md"
commit_all "$repo"
[[ $(tag_of "$repo" third_party) == "$base" ]] || fail "README.md edit changed the tag"

mkdir -p "$repo/third_party/envoybinary/ci"
echo "# helper edit" >> "$repo/third_party/envoybinary/ci/build.sh"
commit_all "$repo"
[[ $(tag_of "$repo" third_party) == "$base" ]] || fail "ci/ edit changed the tag"

echo "# test edit" >> "$repo/third_party/envoybinary/hack/test-input-hash.sh"
commit_all "$repo"
[[ $(tag_of "$repo" third_party) == "$base" ]] || fail "hack/ edit changed the tag"

echo "# ignore edit" >> "$repo/third_party/envoybinary/.gitignore"
commit_all "$repo"
[[ $(tag_of "$repo" third_party) == "$base" ]] || fail ".gitignore edit changed the tag"

# Where images are pushed is policy, not a build input, and a copy of this dir
# in another repo may set it differently.
policy=$(grep -rl --exclude-dir=hack 'ENVOYBINARY_REGISTRIES ?=' "$repo/third_party/envoybinary")
perl -pi -e 's/ENVOYBINARY_REGISTRIES \?=.*/ENVOYBINARY_REGISTRIES ?= quay.io\/example/' $policy
commit_all "$repo"
[[ $(tag_of "$repo" third_party) == "$base" ]] || fail "registry policy edit changed the tag"

other=$work/b
make_repo "$other" other
[[ $(tag_of "$other" other) == "$base" ]] || fail "same inputs at another path gave a different tag"

echo "# dirty" >> "$repo/third_party/envoybinary/Dockerfile"
[[ $(tag_of "$repo" third_party) == "$base" ]] || fail "uncommitted edit changed the tag"
make -s -C "$repo/third_party/envoybinary" echo-tag 2>&1 >/dev/null | grep -q '^warning:' \
	|| fail "no warning for uncommitted edit"
git -C "$repo" checkout -q -- third_party/envoybinary/Dockerfile

echo "# input edit" >> "$repo/third_party/envoybinary/patches/0002-bump-c-ares-1.34.9.patch"
commit_all "$repo"
[[ $(tag_of "$repo" third_party) != "$base" ]] || fail "patch edit did not change the tag"

echo "PASS: input hash"
