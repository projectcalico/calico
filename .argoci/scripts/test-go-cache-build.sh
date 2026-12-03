#!/usr/bin/env bash
# Copyright (c) 2026 Tigera, Inc. All rights reserved.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

# Tests for .argoci/scripts/go-cache-build.  CI runs them before the build they
# guard; to run them by hand:
#   .argoci/scripts/test-go-cache-build.sh
set -u
script="$(cd "$(dirname "$0")" && pwd)/go-cache-build"
fails=0

check() {
  local desc="$1"
  shift
  if "$@"; then echo "PASS: $desc"; else
    echo "FAIL: $desc"
    fails=$((fails + 1))
  fi
}

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# The fake build counts its runs. While stale outputs fill the build cache it
# fails as a full disk does; once they are gone it succeeds, unless told the
# disk stays full or to fail as a compile error does.
cat >"$work/build" <<'EOF'
#!/usr/bin/env bash
echo run >>"$WORK/runs"
case "$MODE" in
  compile-error) echo "felix/calc: undefined: foo" >&2; exit 2 ;;
  always-full) echo "write $CACHE/build/ab/x-d: no space left on device" >&2; exit 2 ;;
  other-disk) echo "write /tmp/go-build123/b001/_pkg_.a: no space left on device" >&2; exit 2 ;;
esac
if [ -e "$CACHE/build/ab/stale-d" ]; then
  echo "write $CACHE/build/cd/new-d: no space left on device" >&2
  exit 2
fi
mkdir -p "$CACHE/build/cd"
echo new >"$CACHE/build/cd/new-d"
EOF
chmod +x "$work/build"

# build <mode> [stale]: runs the fake build through the script, on a cache
# with a module download and, given "stale", a stale build output.
build() {
  rm -rf "$work/go" "$work/runs"
  mkdir -p "$work/go/build/ab" "$work/go/mod"
  echo mod >"$work/go/mod/m.zip"
  [ "${2:-}" != stale ] || echo old >"$work/go/build/ab/stale-d"
  WORK=$work CACHE=$work/go MODE=$1 "$script" "$work/go" "$work/build" >"$work/out" 2>&1
  rc=$?
  runs=$(wc -l <"$work/runs")
}

build ok
check "room to build: succeeds" [ "$rc" -eq 0 ]
check "room to build: builds once" [ "$runs" -eq 1 ]

build ok stale
check "disk fills: succeeds" [ "$rc" -eq 0 ]
check "disk fills: builds twice" [ "$runs" -eq 2 ]
check "disk fills: stale output gone" [ ! -e "$work/go/build/ab/stale-d" ]
check "disk fills: new output kept" [ -f "$work/go/build/cd/new-d" ]
check "disk fills: module cache kept" [ -f "$work/go/mod/m.zip" ]
check "disk fills: says why" grep -q "emptying the build cache" "$work/out"

build always-full stale
check "still full when cold: fails" [ "$rc" -ne 0 ]
check "still full when cold: builds only twice" [ "$runs" -eq 2 ]

build other-disk stale
check "another disk fills: fails" [ "$rc" -ne 0 ]
check "another disk fills: not retried" [ "$runs" -eq 1 ]
check "another disk fills: cache kept" [ -f "$work/go/build/ab/stale-d" ]

build compile-error stale
check "compile error: fails with the build's code" [ "$rc" -eq 2 ]
check "compile error: not retried" [ "$runs" -eq 1 ]
check "compile error: cache kept" [ -f "$work/go/build/ab/stale-d" ]
check "compile error: output shown" grep -q "undefined: foo" "$work/out"

if [ "$fails" -ne 0 ]; then
  echo "$fails check(s) failed"
  exit 1
fi
echo "All go-cache-build checks passed"
