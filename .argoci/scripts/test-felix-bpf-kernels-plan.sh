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

# Smoke tests for felix-bpf-kernels-plan, run by felix-fv-plan.  Each case plans
# a range committed to a scratch repo.
set -u
scripts_dir="$(cd "$(dirname "$0")" && pwd)"
plan="$scripts_dir/felix-bpf-kernels-plan"
kernels_list="$scripts_dir/../../felix/hack/bpf-kernels/kernels.list"
fails=0

check() {
  local desc="$1"
  shift
  if "$@"; then echo "PASS: $desc"; else
    echo "FAIL: $desc"
    fails=$((fails + 1))
  fi
}

has() { grep -q -- "$1" "$2"; }
lacks() { ! grep -q -- "$1" "$2"; }

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
repo="$work/repo"
git init -q "$repo"
git -C "$repo" -c user.name=t -c user.email=t@t commit -q --allow-empty -m base
base=$(git -C "$repo" rev-parse HEAD)

out="$work/out"
err="$work/err"
rc=0
# plan_paths <path>...: commits the paths on a branch off base and plans base...it.
plan_paths() {
  git -C "$repo" checkout -q --detach "$base"
  for p in "$@"; do
    mkdir -p "$repo/$(dirname "$p")"
    echo x >"$repo/$p"
    git -C "$repo" add "$p"
  done
  git -C "$repo" -c user.name=t -c user.email=t@t commit -q -m change
  run_plan CI_GIT_COMMIT_RANGE="$base...$(git -C "$repo" rev-parse HEAD)"
}
run_plan() {
  rc=0
  (cd "$repo" && env -u CI_GIT_REF_TYPE -u CI_GIT_COMMIT_RANGE "$@" "$plan") >"$out" 2>"$err" || rc=$?
}

full_kernels=$(awk '!/^#/ && NF && $3 ~ /(^|,)full(,|$)/' "$kernels_list" | wc -l)
load_kernels=$(awk '!/^#/ && NF && $3 ~ /(^|,)load(,|$)/' "$kernels_list" | wc -l)
jit_kernels=$(awk '!/^#/ && NF && $5 == "yes"' "$kernels_list" | wc -l)
is_matrix() {
  [ "$rc" = 0 ] && [ "$(wc -l <"$out")" = 10 ] && has "^load SUITE=load PARALLEL=$load_kernels DEADLINE=8m$" "$out" &&
    [ "$(grep -c "^full-[a-z]* SUITE=full PARALLEL=$full_kernels DEADLINE=10m FOCUS=" "$out")" = 9 ] &&
    lacks "KERNELS=" "$out"
}
is_612() {
  [ "$rc" = 0 ] && [ "$(wc -l <"$out")" = 9 ] && lacks "^load" "$out" &&
    [ "$(grep -c "^full-6\.12-[a-z]* SUITE=full KERNELS=6\.12 DEADLINE=8m FOCUS=" "$out")" = 9 ]
}

for p in felix/bpf-gpl/tc.c felix/bpf/polprog/pol_prog_builder.go felix/bpf/asm/asm.go \
  felix/bpf/hook/load.go felix/bpf/libbpf/libbpf.go felix/bpf/tc/attach.go felix/bpf/xdp/attach.go \
  felix/bpf/attach.go felix/bpf/bpf.go felix/bpf/bpf_syscall.go felix/bpf/bpf_syscall.h \
  felix/bpf/filter/filter.go felix/bpf/nat/connecttime.go felix/bpf/conntrack/bpf_scanner.go \
  felix/bpf/maps/maps.go felix/bpf/maps/syscall.go felix/bpf/ringbuf/ringbuf.go \
  felix/bpf/ut/nat_test.go felix/bpf/bpf_test.go felix/bpf/bpf_defs.go felix/bpf/newpkg/new.go \
  felix/hack/bpf-kernels/kernels.list felix/hack/run-ut-bpf metadata.mk; do
  plan_paths "$p"
  check "$p runs the matrix" is_matrix
done

for p in felix/bpf/ipsets/map.go felix/bpf/proxy/syncer.go felix/bpf/routes/map.go felix/bpf/state/map.go \
  .semaphore/vms/run-vm-runner felix/.semaphore/clean-fv-vm hack/cmd/vm-runner/main.go \
  .argoci/modules/20-felix.yaml .argoci/scripts/felix-bpf-kernels-plan felix/Makefile lib.Makefile; do
  plan_paths "$p"
  check "$p runs 6.12 alone" is_612
done

plan_paths felix/bpf/ipsets/map.go felix/bpf/polprog/pol_prog_builder.go
check "a kernel-sensitive path among others runs the matrix" is_matrix
check "the matrix names the path that chose it" has "felix/bpf/polprog/pol_prog_builder.go" "$err"
plan_paths felix/bpf/ipsets/map.go felix/bpf/proxy/syncer.go felix/Makefile
check "userspace paths together run 6.12 alone" is_612

plan_paths felix/bpf/ipsets/map.go
run_plan CI_GIT_COMMIT_RANGE="$base...HEAD" CI_GIT_REF_TYPE=NIGHTLY
run_plan CI_GIT_COMMIT_RANGE="$base...HEAD" CI_GIT_REF_TYPE=NIGHTLY
check "a scheduled run adds the full suite on each jitharden kernel" \
  [ "$(grep -c "^full-[^ ]* SUITE=full KERNELS=rhel9\.7-jit DEADLINE=10m FOCUS=" "$out")" = 9 ]
check "there is a jitharden kernel to run" [ "$jit_kernels" -ge 1 ]
grep -v "KERNELS=" "$out" >"$work/sched" && cp "$work/sched" "$out"
check "a scheduled run runs the matrix" is_matrix
run_plan CI_GIT_COMMIT_RANGE="$base...HEAD" CI_GIT_REF_TYPE=PR
check "a PR runs what its changes call for" is_612

run_plan
check "no range runs the matrix" is_matrix
run_plan CI_GIT_COMMIT_RANGE=
check "an empty range runs the matrix" is_matrix
run_plan CI_GIT_COMMIT_RANGE="0123456789abcdef0123456789abcdef01234567...HEAD"
check "a range whose base is missing runs the matrix" is_matrix
run_plan CI_GIT_COMMIT_RANGE="HEAD...HEAD"
check "a range with no changes runs the matrix" is_matrix

plan_paths felix/bpf/ipsets/map.go
check "every 6.12 line is one id and make variables run-vm-runner accepts" \
  bash -c '! grep -vE "^[A-Za-z0-9._-]+( [A-Za-z0-9_]+=[^'"'"'\"\\\\\$\`]*)+$" "$1"' _ "$out"
cp "$out" "$work/612"
run_plan
check "every matrix line is one id and make variables run-vm-runner accepts" \
  bash -c '! grep -vE "^[A-Za-z0-9._-]+( [A-Za-z0-9_]+=[^'"'"'\"\\\\\$\`]*)+$" "$1"' _ "$out"
check "the matrix and 6.12 split the suite by the same ranges" \
  diff <(grep -o "FOCUS=.*" "$work/612" | sort) <(grep -o "FOCUS=.*" "$out" | sort)

if [ "$fails" -ne 0 ]; then
  echo "$fails check(s) failed"
  exit 1
fi
echo "All checks passed"
