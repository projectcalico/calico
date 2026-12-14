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

# Runs vm-runner against real GCE with synthetic jobs and checks what it did:
#
#   outcomes  2 spot VMs, 6 jobs: pass, fail, timeout, and a job GCE is asked
#             to preempt while the other VM is busy, so the pool must create a
#             replacement.
#   cancel    2 on-demand VMs, SIGTERM mid-job: jobs end not-run, the process
#             exits inside a 30 s grace period.
#   nested    1 spot VM with nested virtualization and no service account: its
#             job needs /dev/kvm and must be refused a metadata-server token.
#
# All three run at once and take about 20 minutes and a few cents of VM time. Every
# VM is checked gone at the end, and the coverage of these runs is merged with
# the unit tests'.
#
# Needs go, jq, curl, gcloud application-default credentials with compute
# admin and actAs on the VM service account, and an SSH key. Settings:
#   PROJECT (unique-caldron-775), REGIONS ("us-central1 us-east1"),
#   MACHINE_TYPE (n2-standard-2), IMAGE_FAMILY (ubuntu-2404-lts-amd64),
#   SSH_KEY (~/.ssh/id_rsa), WORK_DIR (a new temp dir), COVERAGE (1).
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../../../.." && pwd)
export PROJECT=${PROJECT:-unique-caldron-775}
export SSH_KEY=${SSH_KEY:-$HOME/.ssh/id_rsa}
regions=${REGIONS:-us-central1 us-east1}
machine_type=${MACHINE_TYPE:-n2-standard-2}
image_family=${IMAGE_FAMILY:-ubuntu-2404-lts-amd64}
work=${WORK_DIR:-$(mktemp -d -t vm-runner-realtest.XXXXXX)}
mkdir -p "$work"
# A fresh prefix per invocation, so concurrent runs never sweep each other's VMs.
prefix=vmr-rt-$(od -An -N2 -tx1 /dev/urandom | tr -d ' \n')
export KNOWN_IPS=$work/known-ips
: > "$KNOWN_IPS"

for tool in go jq curl gcloud ssh ssh-keygen; do
  command -v "$tool" >/dev/null || { echo "missing $tool"; exit 2; }
done
gcloud auth application-default print-access-token >/dev/null ||
  { echo "no application-default credentials: run gcloud auth application-default login"; exit 2; }
[ -f "$SSH_KEY" ] || { echo "no SSH key at $SSH_KEY"; exit 2; }

forget_host_keys() {
  while read -r ip; do ssh-keygen -R "$ip" >/dev/null 2>&1 || true; done < "$KNOWN_IPS"
}
trap forget_host_keys EXIT

echo "Work dir $work, VM prefix $prefix, project $PROJECT."

# job <id> <sleep seconds> <rc> <timeout minutes> <failing report: 0|1> [precheck]
# A failing precheck fails the job with no report.
job() {
  local id=$1 secs=$2 rc=$3 timeout=$4 failures=$5 precheck=${6:-true}
  local tc='<testcase name="t"/>'
  [ "$failures" = 1 ] && tc='<testcase name="t"><failure message="x"/></testcase>'
  local xml="<testsuites><testsuite name=\"$id\" tests=\"1\" failures=\"$failures\">$tc</testsuite></testsuites>"
  local script="mkdir -p out-$id/report; echo start $id; { $precheck; } || exit 1; sleep $secs; printf '%s' '$xml' > out-$id/report/$id.xml; echo end $id; exit $rc"
  jq -n --arg id "$id" --arg s "$script" --argjson t "$timeout" \
    '{id: $id, command: ["bash", "-c", $s], timeoutMinutes: $t, outputs: ["out-" + $id]}'
}
# preempt outlasts GCE's ~2.5 min simulated-preemption delay; the others keep
# the second VM busy when it lands.
{
  job preempt 420 0 15 0; job pass 60 0 15 0; job fail 60 1 15 1
  job timeout 900 0 2 0; job a 240 0 15 0; job b 240 0 15 0
} | jq -s . > "$work/jobs-outcomes.json"
{ job c1 900 0 20 0; job c2 900 0 20 0; } | jq -s . > "$work/jobs-cancel.json"
# A VM with no service account gets a 404 from the token endpoint.
kvm_check='test -e /dev/kvm || { echo no /dev/kvm; exit 1; }
! curl -sf -m 10 -H Metadata-Flavor:Google http://169.254.169.254/computeMetadata/v1/instance/service-accounts/default/token || { echo VM holds credentials; exit 1; }'
job kvm 1 0 15 0 "$kvm_check" | jq -s . > "$work/jobs-nested.json"

echo "Building vm-runner with coverage..."
export GOCOVERDIR=$work/cov/real
mkdir -p "$GOCOVERDIR"
go build -C "$repo" -cover -coverpkg=./hack/cmd/vm-runner/... -o "$work/vm-runner" ./hack/cmd/vm-runner

deadline() { date -u -d '+50 min' +%Y-%m-%dT%H:%M:%SZ; }
common=(
  --profile realtest --image-family "$image_family" --project "$PROJECT"
  --spot-types "$machine_type" --ondemand-types "$machine_type"
  --startup-script "$repo/.semaphore/vms/vm-bootstrap.sh"
  --setup "$here/setup.sh" --clean "$here/clean.sh"
  --regions "$regions" --labels purpose=vm-runner-realtest --lane-id realtest
  --ssh-key "$SSH_KEY" --vms 2
)

echo "Starting the scenarios; logs in $work/{outcomes,cancel,nested}.log."
# Created up front: the wait below may read the log before the background
# redirect has made it.
: > "$work/outcomes.log"
: > "$work/cancel.log"
"$work/vm-runner" run "${common[@]}" --jobs "$work/jobs-nested.json" --prefix "$prefix-n" --vms 1 \
  --nested-virtualization --service-account= \
  --deadline "$(deadline)" --artifacts "$work/nested" --run-id realtest-n \
  > "$work/nested.log" 2>&1 &
nested_pid=$!
"$work/vm-runner" run "${common[@]}" --jobs "$work/jobs-outcomes.json" --prefix "$prefix-o" \
  --deadline "$(deadline)" --artifacts "$work/outcomes" --simulate-preempt preempt --run-id realtest-o \
  >> "$work/outcomes.log" 2>&1 &
outcomes_pid=$!
VM_PROVISIONING_MODEL=STANDARD "$work/vm-runner" run "${common[@]}" --jobs "$work/jobs-cancel.json" --prefix "$prefix-c" \
  --deadline "$(deadline)" --artifacts "$work/cancel" --run-id realtest-c \
  >> "$work/cancel.log" 2>&1 &
cancel_pid=$!

until [ "$(grep -c 'starting on' "$work/cancel.log")" -ge 2 ] || ! kill -0 "$cancel_pid" 2>/dev/null; do sleep 2; done
sleep 30
term_at=$(date +%s)
kill -TERM "$cancel_pid" 2>/dev/null || true
cancel_rc=0
wait "$cancel_pid" || cancel_rc=$?
cancel_secs=$(($(date +%s) - term_at))
echo "Cancel scenario exited $cancel_rc, ${cancel_secs}s after SIGTERM; waiting for the outcomes scenario..."
outcomes_rc=0
wait "$outcomes_pid" || outcomes_rc=$?
nested_rc=0
wait "$nested_pid" || nested_rc=$?

failures=0
# check <description> <command...>
check() {
  local what=$1
  shift
  if "$@"; then
    echo "ok    $what"
  else
    echo "FAIL  $what"
    failures=$((failures + 1))
  fi
}
rec() { jq -r --arg id "$2" ".jobs[] | select(.id == \$id) | $3" "$work/$1/vm-runner.json" 2>/dev/null; }

echo
echo "Checks:"
check "outcomes: exits 1 (a job failed)" [ "$outcomes_rc" = 1 ]
check "outcomes: pass passes first time" [ "$(rec outcomes pass '"\(.outcome) \(.attempts | length)"')" = "pass 1" ]
check "outcomes: fail fails, not retried" [ "$(rec outcomes fail '"\(.outcome) \(.attempts | length)"')" = "fail 1" ]
check "outcomes: timeout times out" [ "$(rec outcomes timeout .outcome)" = timeout ]
check "outcomes: timeout gets a failing JUnit" [ -f "$work/outcomes/timeout/report/vm-runner_timeout_timeout.xml" ]
check "outcomes: preempt is preempted, then passes" \
  [ "$(rec outcomes preempt '"\(.attempts[0].outcome) \(.outcome) \(.attempts | length)"')" = "preempted pass 2" ]
check "outcomes: a and b pass" [ "$(rec outcomes a .outcome) $(rec outcomes b .outcome)" = "pass pass" ]
check "outcomes: preemption is reported" grep -q "^FV-PREEMPT .*outcome=retried-pass" "$work/outcomes.log"
check "outcomes: the pool replaced a lost or retired VM" [ "$(grep -c "^Created .* spot " "$work/outcomes.log")" -ge 2 ]
check "cancel: VMs are on demand" grep -q "^Created .* on-demand " "$work/cancel.log"
check "cancel: jobs end not-run" [ "$(rec cancel c1 .outcome) $(rec cancel c2 .outcome)" = "not-run not-run" ]
check "cancel: exits within 30s of SIGTERM (${cancel_secs}s)" [ "$cancel_secs" -le 30 ]
check "nested: VM has /dev/kvm and no credentials" [ "$nested_rc $(rec nested kvm .outcome)" = "0 pass" ]

echo "Waiting for GCE to finish deleting the VMs..."
left=""
api=https://compute.googleapis.com/compute/v1/projects/$PROJECT/aggregated
filter="filter=name%20eq%20%22$prefix-.*%22&returnPartialSuccess=true"
# names <kind> is a jq program listing a kind's names, failing if a zone went
# unlisted: a partial listing could hide a leak.
names() {
  echo "if ((.unreachables // []) | length) > 0 then error(\"unreachable: \(.unreachables)\") else .items[]?.$1[]?.name end"
}
poll_left() {
  local tok inst disks
  if ! tok=$(gcloud auth application-default print-access-token) ||
    ! inst=$(curl -sf -H "Authorization: Bearer $tok" "$api/instances?$filter" | jq -r "$(names instances)") ||
    ! disks=$(curl -sf -H "Authorization: Bearer $tok" "$api/disks?$filter" | jq -r "$(names disks)"); then
    echo "(poll failed)"
    return
  fi
  printf '%s\n%s\n' "$inst" "$disks" | sort -u | xargs
}
for _ in $(seq 40); do
  # A failed poll must never read as "nothing left".
  left=$(poll_left)
  [ -z "$left" ] && break
  sleep 15
done
check "no VMs or disks left${left:+ (left: $left)}" [ -z "$left" ]

if [ "${COVERAGE:-1}" = 1 ]; then
  echo
  echo "Coverage (unit tests, these runs, both):"
  mkdir -p "$work/cov/unit"
  (cd "$repo" && go test -count=1 -cover -coverpkg=./hack/cmd/vm-runner/... ./hack/cmd/vm-runner/... -args -test.gocoverdir="$work/cov/unit" >/dev/null)
  for set in unit real both; do
    case $set in
      both) dirs=$work/cov/unit,$work/cov/real ;;
      *) dirs=$work/cov/$set ;;
    esac
    go tool covdata textfmt -i="$dirs" -o "$work/cov/$set.out"
    printf '  %-10s %s\n' "$set" "$(cd "$repo" && go tool cover -func="$work/cov/$set.out" | awk '/^total:/ {print $NF}')"
  done
  echo "  Per function: go tool cover -func=$work/cov/both.out"
fi

echo
if [ "$failures" -gt 0 ]; then
  echo "$failures check(s) failed; logs and records are in $work."
  exit 1
fi
echo "All checks passed; logs and records are in $work."
