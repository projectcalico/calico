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

# Smoke tests for .semaphore/vms/run-vm-runner.  CI runs them before planning;
# to run them by hand:
#   .semaphore/vms/test-run-vm-runner.sh
#
# vm-runner, artifact and gcloud are stubs: vm-runner logs its arguments and
# writes reports for the jobs it is given, and the memo cache is a local
# directory.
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
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/bin"
cat >"$work/bin/artifact" <<'STUB'
#!/usr/bin/env bash
case "$1 $2" in
  "cache store") key="$3"; shift 3; mkdir -p "$(dirname "$STUB_CACHE/$key")"; tar -cf "$STUB_CACHE/$key" -- "$@" ;;
  "cache has_key") [ -f "$STUB_CACHE/$3" ] ;;
  *) echo "unexpected: artifact $*" >&2; exit 1 ;;
esac
STUB
cat >"$work/bin/gcloud" <<'STUB'
#!/usr/bin/env bash
echo "gcloud $*" >>"$STUB_LOG"
if [ -n "${STUB_GCLOUD_READY:-}" ]; then
  touch "$STUB_GCLOUD_READY"
  sleep 1
fi
exit 1
STUB
# Cached batches come from STUB_CACHED; run reports every job it is given,
# adds a synthetic result when STUB_SYNTHETIC is set, and exits STUB_RC.
cat >"$work/bin/vm-runner" <<'STUB'
#!/usr/bin/env bash
echo "$*" >>"$STUB_LOG"
echo "env CLEAN_PROBE_IMAGE=${CLEAN_PROBE_IMAGE:-}" >>"$STUB_LOG"
echo "env SSH_AUTH_SOCK=${SSH_AUTH_SOCK:-}" >>"$STUB_LOG"
cmd="$1"
shift
declare -A f
ut=false
while [ $# -gt 0 ]; do
  case "$1" in
    --ut) ut=true; shift ;;
    --*=*) f[${1%%=*}]="${1#*=}"; shift ;;
    --*) f[$1]="$2"; shift 2 ;;
    *) shift ;;
  esac
done
report() { mkdir -p "${f[--artifacts]}/$1/report" && echo "<testsuite/>" >"${f[--artifacts]}/$1/report/x.xml"; }
case "$cmd" in
  felix-jobs)
    ids=()
    [ "$ut" = true ] && ids=(ut)
    ids+=($(seq 1 "${f[--batches]}"))
    left=()
    for id in "${ids[@]}"; do
      if [[ " ${STUB_CACHED:-} " == *" $id "* ]]; then
        report "$id"
        echo "$id" >>"${f[--cached-out]}"
      else
        left+=("{\"id\": \"$id\"}")
      fi
    done
    if [ ${#left[@]} -eq 0 ]; then echo null; else (IFS=,; echo "[${left[*]}]"); fi >"${f[--out]}" ;;
  run)
    cp "${f[--jobs]}" "$STUB_LOG.jobs"
    [ -z "${STUB_JOBS_COPY:-}" ] || cp "${f[--jobs]}" "$STUB_JOBS_COPY"
    if [ -n "${STUB_READY:-}" ]; then
      # Winds down only after a TERM, as vm-runner does.
      stopped=false
      trap 'stopped=true' TERM
      touch "$STUB_READY"
      until $stopped; do sleep 0.1; done
      sleep 0.5
      echo "vm-runner stub exited"
    fi
    [ -n "${STUB_FAILED_LOG:-}" ] && echo failed >"${f[--artifacts]}/test-002-FAILED.log"
    for id in $(grep -o '"id": *"[^"]*"' "${f[--jobs]}" | sed 's/.*"\([^"]*\)"$/\1/'); do
      report "$id"
      [ -n "${STUB_SYNTHETIC:-}" ] && echo "<testsuite/>" >"${f[--artifacts]}/$id/report/felix_fv_vm-runner_log-verdict_$id.xml"
    done
    exit "${STUB_RC:-0}" ;;
esac
STUB
chmod +x "$work/bin/"*
export PATH="$work/bin:$PATH" VM_RUNNER_BIN="$work/bin/vm-runner"

# run_lane <case> [VAR=value...] runs the wrapper in a fresh repo copy, keeping
# its output in $out, the stub's argument log in $log and its rc in $rc.
run_lane() {
  local name="$1"
  shift
  local root="$work/$name"
  mkdir -p "$root/.semaphore" "$root/.argoci" "$root/cache"
  cp -r "$vms_dir" "$root/.semaphore/vms"
  cp "$vms_dir/../../.argoci/config.yaml" "$root/.argoci/"
  out="$root/out" log="$root/log" cache="$root/cache"
  : >"$log"
  rc=0
  env STUB_LOG="$log" STUB_CACHE="$cache" COMPONENT=felix VM_POOL_SIZE=12 NUM_FV_BATCHES=3 RUN_UT=true \
    BATCH_MEMO_LANE=22.04-ipt BATCH_MEMO_PREFIX=memo/key BATCH_MEMO_KEY=key "$@" \
    "$root/.semaphore/vms/run-vm-runner" sem-calico-abc-ipt- >"$out" 2>&1 || rc=$?
}
has() { grep -q -- "$1" "$2"; }
lacks() { ! grep -q -- "$1" "$2"; }

run_lane pass
check "a passing lane exits 0" [ "$rc" = 0 ]
check "the prefix loses its dash" has "--prefix sem-calico-abc-ipt " "$log"
check "the pool and its on-demand cap" has "--vms 12 --ondemand-cap 6 " "$log"
check "felix VMs are cleaned between jobs" has "clean-fv-vm" "$log"
check "felix VMs are probed with felix-test" has "^env CLEAN_PROBE_IMAGE=$" "$log"
check "felix VMs are snapshotted after a failure" has "--snapshot .*snapshot-test-vm" "$log"
check "a deadline is passed" has "--deadline 20" "$log"
check "STANDARD skips the capacity scores" lacks "--capacity-scores" "$log"
check "the lane is recorded" [ -f "$cache/memo/key/lane" ]
check "the lane is reported" has "FV-MEMO-LANE lane=22.04-ipt outcome=miss batches=4 cached=0 ran=4 result=pass" "$out"

run_lane synthetic STUB_SYNTHETIC=1
check "a synthetic result still exits 0" [ "$rc" = 0 ]
check "a synthetic result keeps the lane out of the memo" [ ! -e "$cache/memo/key/lane" ]

run_lane failing STUB_RC=1
check "a failing lane exits 1" [ "$rc" = 1 ]
check "a failing lane isn't recorded" [ ! -e "$cache/memo/key/lane" ]
check "a failing lane reports its result" has "result=fail" "$out"

run_lane partial STUB_CACHED="ut 2"
check "cached batches are counted" has "outcome=partial batches=4 cached=2 ran=2" "$out"
check "a partly cached lane is recorded whole" [ -f "$cache/memo/key/lane" ]

run_lane cached STUB_CACHED="ut 1 2 3"
check "an all-cached lane runs nothing" lacks "^run " "$log"
check "an all-cached lane exits 0" [ "$rc" = 0 ]
check "an all-cached lane is recorded" [ -f "$cache/memo/key/lane" ]
check "an all-cached lane is reported" has "outcome=all-batches" "$out"

run_lane spot VM_PROVISIONING_MODEL=SPOT VM_SPOT_MACHINE_TYPES=c4d-standard-4
check "SPOT passes the capacity scores" has "--capacity-scores" "$log"

run_lane spotfallback VM_PROVISIONING_MODEL=SPOT VM_MACHINE_TYPES="c3-highcpu-4 n4-highcpu-4"
check "SPOT without spot types falls back to the on-demand ones" has "--spot-types c3-highcpu-4 n4-highcpu-4 " "$log"

run_lane node COMPONENT=node BATCH_MEMO_LANE= BATCH_MEMO_PREFIX= VM_POOL_SIZE=1 VM_DISK_SIZE=80GB \
  STUB_JOBS_COPY="$work/node-jobs.json"
check "node runs" [ "$rc" = 0 ]
check "node's VMs aren't cleaned" lacks "clean-fv-vm" "$log"
check "node's disk size" has "--disk-size-gb 80 " "$log"
check "node writes no memo line" lacks "FV-MEMO" "$out"

# vm-runner TERMs a timed-out job's process group; its partial reports must
# still be collected.
node_vm="$work/node-vm"
mkdir -p "$node_vm/bin" "$node_vm/calico/.semaphore"
cat >"$node_vm/bin/make" <<'STUB'
#!/usr/bin/env bash
trap 'exit 143' TERM
touch "$NODE_VM/make-started"
sleep 30 &
wait
STUB
# shellcheck disable=SC2016 # expands when the stub runs
printf '#!/usr/bin/env bash\ntouch "$NODE_VM/collected"\n' >"$node_vm/calico/.semaphore/collect-artifacts"
chmod +x "$node_vm/bin/make" "$node_vm/calico/.semaphore/collect-artifacts"
node_cmd="$(jq -r '.[0].command[2]' "$work/node-jobs.json")"
(cd "$node_vm" && NODE_VM="$node_vm" PATH="$node_vm/bin:$PATH" exec setsid bash -c "$node_cmd") &
node_pid=$!
for _ in $(seq 50); do [ -e "$node_vm/make-started" ] && break; sleep 0.1; done
kill -TERM -- "-$node_pid"
node_rc=0
wait "$node_pid" || node_rc=$?
check "a TERMed k8s-test still collects its artifacts" [ -e "$node_vm/collected" ]
check "a TERMed k8s-test exits 143" [ "$node_rc" = 143 ]

run_lane nopool VM_POOL_SIZE=
check "a lane without a pool size fails" [ "$rc" != 0 ]

check "felix VMs get the default service account" lacks "--service-account" "$work/pass/log"
check "felix VMs run no KVM guests" lacks "--nested-virtualization" "$work/pass/log"
check "felix VMs boot an image family" lacks "--image " "$work/pass/log"

kernel_jobs=$'load SUITE=load PARALLEL=4\nfull-6.12 SUITE=full KERNELS=6.12\nfull-c SUITE=full FOCUS=^([^T]|Test[^A-N])'
run_lane kernels COMPONENT=bpf-kernels BATCH_MEMO_LANE= BATCH_MEMO_PREFIX= VM_POOL_SIZE=2 \
  VM_NO_CREDENTIALS=false VM_NESTED_VIRTUALIZATION=false SSH_AUTH_SOCK=/run/agent.sock BPF_KERNEL_JOBS="$kernel_jobs"
check "bpf-kernels runs" [ "$rc" = 0 ]
check "bpf-kernels VMs host KVM guests" has "--nested-virtualization\( \|$\)" "$log"
check "bpf-kernels VMs hold no credentials" has "--service-account=\( \|$\)" "$log"
check "bpf-kernels VMs are cleaned between jobs" has "clean-fv-vm" "$log"
check "bpf-kernels hooks get no ssh agent" has "^env SSH_AUTH_SOCK=$" "$log"
check "bpf-kernels VMs are probed with the image their jobs run" has "^env CLEAN_PROBE_IMAGE=calico/go-build$" "$log"
go_build_image="ci-base-$(awk '$1 == "goBuildVersion:" { print $2 }' "$vms_dir/../../.argoci/config.yaml" | tr . -)"
check "bpf-kernels VMs boot the ci-base image with the repo's go-build" \
  has "--image $go_build_image --image-project unique-caldron-775" "$log"
check "bpf-kernels: a job per line" [ "$(grep -o '"id"' "$log.jobs" | wc -l)" = 3 ]
check "bpf-kernels: the load job's make" \
  has "\"bash\", \"-c\", \"make -C calico/felix -o ut-bpf-prereqs ut-bpf-kernels REPO_ROOT=\$HOME/calico 'SUITE=load' 'PARALLEL=4'\"" "$log.jobs"
check "bpf-kernels: the full job's make" has "REPO_ROOT=\$HOME/calico 'SUITE=full' 'KERNELS=6.12'\"" "$log.jobs"
check "bpf-kernels: a FOCUS regex reaches make whole" has "'SUITE=full' 'FOCUS=^(\[^T\]|Test\[^A-N\])'\"" "$log.jobs"
check "bpf-kernels: the kernel reports come back" has '"outputs": \["calico/felix/report/kernels"\]' "$log.jobs"
check "bpf-kernels writes no memo line" lacks "FV-MEMO" "$out"

run_lane nokernels COMPONENT=bpf-kernels BATCH_MEMO_LANE= BATCH_MEMO_PREFIX= VM_POOL_SIZE=2 BPF_KERNEL_JOBS=
check "bpf-kernels without jobs fails" [ "$rc" != 0 ]
check "bpf-kernels without jobs runs nothing" lacks "^run " "$log"

run_lane tightkernels COMPONENT=bpf-kernels BATCH_MEMO_LANE= BATCH_MEMO_PREFIX= VM_POOL_SIZE=2 \
  BPF_KERNEL_JOBS="$kernel_jobs" BPF_KERNEL_JOB_TIMEOUT_MINUTES=40 FV_STEP_TIMEOUT_MINUTES=60
check "bpf-kernels whose jobs can't fit the deadline fails" [ "$rc" != 0 ]
check "bpf-kernels whose jobs can't fit runs nothing" lacks "^run " "$log"
check "bpf-kernels whose jobs can't fit says so" has "BPF_KERNEL_JOB_TIMEOUT_MINUTES" "$out"

run_lane fitkernels COMPONENT=bpf-kernels BATCH_MEMO_LANE= BATCH_MEMO_PREFIX= VM_POOL_SIZE=2 \
  BPF_KERNEL_JOBS="$kernel_jobs" BPF_KERNEL_JOB_TIMEOUT_MINUTES=40 FV_STEP_TIMEOUT_MINUTES=75
check "bpf-kernels whose jobs fit with room to rerun runs" [ "$rc" = 0 ]

# Quotes and backslashes would break the JSON or the shell quoting; make
# would expand a $.
n=0
for bad in 'SUITE="load"' "SUITE='load'" 'FOCUS=a\b' 'FOCUS=Test$' 'FOCUS=`id`' 'SUITE'; do
  n=$((n + 1))
  run_lane "badkernels$n" COMPONENT=bpf-kernels BATCH_MEMO_LANE= BATCH_MEMO_PREFIX= VM_POOL_SIZE=2 \
    BPF_KERNEL_JOBS="load $bad"
  check "bpf-kernels rejects $bad" [ "$rc" != 0 ]
  check "bpf-kernels runs nothing for $bad" lacks "^run " "$log"
done
run_lane failedlog STUB_RC=1 STUB_FAILED_LOG=1 GCS_WORKFLOW_DIR=gs://bucket/wf
check "a failed batch's log goes to GCS" has "gcloud storage cp .*/test-002-FAILED.log gs://bucket/wf/felix/failed-fv-logs/" "$log"
run_lane failedlognocomp STUB_RC=1 STUB_FAILED_LOG=1 GCS_WORKFLOW_DIR=gs://bucket/wf COMPONENT=
check "an unset COMPONENT uploads as felix's" has "gcloud storage cp .* gs://bucket/wf/felix/failed-fv-logs/" "$log"

long_branch="Feature/$(printf 'x%.0s' $(seq 1 80))-"
run_lane longbranch SEMAPHORE_GIT_BRANCH="$long_branch"
check "a long branch's label fits GCE's 63 characters" grep -Eq -- "ci-branch=feature-x{55}(,| )" "$log"

# ArgoCI's stop TERMs the step's whole process group, more than once.
root="$work/term"
mkdir -p "$root/.semaphore" "$root/cache"
cp -r "$vms_dir" "$root/.semaphore/vms"
: >"$root/log"
setsid env STUB_LOG="$root/log" STUB_CACHE="$root/cache" STUB_READY="$root/ready" COMPONENT=felix \
  VM_POOL_SIZE=12 NUM_FV_BATCHES=3 BATCH_MEMO_LANE=22.04-ipt BATCH_MEMO_PREFIX=memo/key BATCH_MEMO_KEY=key \
  "$root/.semaphore/vms/run-vm-runner" sem-calico-abc-ipt- >"$root/out" 2>&1 &
pgid=$!
for _ in $(seq 100); do [ -e "$root/ready" ] && break; sleep 0.1; done
kill -TERM -- -"$pgid"
sleep 0.2
kill -TERM -- -"$pgid" 2>/dev/null
wait "$pgid"
check "a stopped lane waits for vm-runner to wind down" \
  [ "$(grep -n -m1 "vm-runner stub exited" "$root/out" | cut -d: -f1)" -lt "$(grep -n -m1 "Done, exiting" "$root/out" | cut -d: -f1)" ]
check "a stopped lane is still reported" grep -q "FV-MEMO-LANE" "$root/out"

# A TERM can still arrive while the lane is being reported.
root="$work/lateterm"
mkdir -p "$root/.semaphore" "$root/cache"
cp -r "$vms_dir" "$root/.semaphore/vms"
: >"$root/log"
setsid env STUB_LOG="$root/log" STUB_CACHE="$root/cache" STUB_GCLOUD_READY="$root/uploading" STUB_FAILED_LOG=1 \
  STUB_RC=1 GCS_WORKFLOW_DIR=gs://bucket/wf COMPONENT=felix VM_POOL_SIZE=12 NUM_FV_BATCHES=3 \
  BATCH_MEMO_LANE=22.04-ipt BATCH_MEMO_PREFIX=memo/key BATCH_MEMO_KEY=key \
  "$root/.semaphore/vms/run-vm-runner" sem-calico-abc-ipt- >"$root/out" 2>&1 &
pgid=$!
for _ in $(seq 100); do [ -e "$root/uploading" ] && break; sleep 0.1; done
kill -TERM -- -"$pgid" 2>/dev/null
wait "$pgid"
check "a TERM during reporting doesn't stop the report" grep -q "FV-MEMO-LANE" "$root/out"

if [ "$fails" -gt 0 ]; then
  echo "$fails check(s) failed"
  exit 1
fi
echo "All run-vm-runner checks passed"
