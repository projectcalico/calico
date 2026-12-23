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

# Tests for .semaphore/vms/vm-snapshot.  CI runs them before planning; to run
# them by hand:
#   .semaphore/vms/test-vm-snapshot.sh
#
# The "VM" is the local machine with sudo stubbed out, so nothing privileged
# runs; the test process is a sleep this script starts.
set -u
vms_dir="$(cd "$(dirname "$0")" && pwd)"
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
sleep 60 &
sleeper=$!
trap 'kill "$sleeper" 2>/dev/null; rm -rf "$work"' EXIT
mkdir -p "$work/bin"
printf '#!/bin/sh\nexit 0\n' >"$work/bin/sudo"
chmod +x "$work/bin/sudo"

# snapshot <home> [args...]: runs vm-snapshot with HOME=<home>; output in out.
snapshot() {
  local home="$1"
  shift
  out="$(HOME="$home" PATH="$work/bin:$PATH" bash "$vms_dir/vm-snapshot" "$@" 2>&1)"
}

home="$work/runner"
mkdir -p "$home/vm-runner/j-1"
echo "$sleeper" >"$home/vm-runner/j-1/pid"
echo "runner-log-marker" >"$home/vm-runner/j-1/log"
snapshot "$home" vm-runner/j-1
check "an attempt dir: its process is walked" grep -q "test wrapper pid=$sleeper" <<<"$out"
check "an attempt dir: its log is tailed" grep -q "^runner-log-marker$" <<<"$out"

home="$work/fleet"
mkdir -p "$home"
echo "$sleeper" >"$home/test.pid"
echo "fleet-log-marker" >"$home/test.log"
snapshot "$home"
check "no attempt dir: test.pid is walked" grep -q "test wrapper pid=$sleeper" <<<"$out"
check "no attempt dir: test.log is tailed" grep -q "^fleet-log-marker$" <<<"$out"

if [ "$fails" -gt 0 ]; then
  echo "$fails check(s) failed"
  exit 1
fi
echo "All vm-snapshot checks passed"
