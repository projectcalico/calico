#!/usr/bin/env bash
# Checks that `make check-patches` passes on the real patches and fails, naming
# the patch, when one no longer applies without fuzz.

set -euo pipefail

dir=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }

before=$(git -C "$dir" status --porcelain --ignored -- . )

make -s -C "$dir" check-patches >"$work/good.log" 2>&1 \
	|| { tail -20 "$work/good.log" >&2; fail "check-patches failed on the real patches"; }

# Changing a context line makes the hunk apply only with fuzz.
mkdir "$work/patches"
cp "$dir"/patches/*.patch "$work/patches/"
stale=$work/patches/0002-bump-c-ares-1.34.9.patch
awk '/^@@/ { inhunk=1 } inhunk && !done && /^ ./ { print " stale-context-line"; done=1; next } { print }' \
	"$dir/patches/0002-bump-c-ares-1.34.9.patch" >"$stale"
cmp -s "$stale" "$dir/patches/0002-bump-c-ares-1.34.9.patch" && fail "test did not alter the patch"

if make -s -C "$dir" check-patches PATCHES_DIR="$work/patches" >"$work/bad.log" 2>&1; then
	fail "check-patches passed with a stale patch"
fi
grep -q '0002-bump-c-ares-1.34.9.patch' "$work/bad.log" || { cat "$work/bad.log" >&2; fail "failure output does not name the stale patch"; }

[[ $(git -C "$dir" status --porcelain --ignored -- . ) == "$before" ]] || fail "check-patches left files in the dir"

echo "PASS: check-patches"
