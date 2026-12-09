#!/usr/bin/env bash

# Unit tests for ci-notify-outcome.sh.
# Run with:  bash .github/workflows/scripts/ci-notify-outcome_test.sh

set -o errexit
set -o nounset
set -o pipefail

if ! command -v jq >/dev/null; then
  echo "SKIP: ci-notify-outcome_test.sh needs jq"
  exit 0
fi

SCRIPT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/ci-notify-outcome.sh"
STATUS_JSON="$(mktemp)"
trap 'rm -f "$STATUS_JSON"' EXIT

PASS=0
FAIL=0

# st CONTEXT STATE [UPDATED_AT]
st() { printf '{"context":"%s","state":"%s","updated_at":"%s"}' "$1" "$2" "${3:-2026-12-08T10:00:00Z}"; }

# outcome STATUSES... — prints the script's output for those statuses.
outcome() {
  local IFS=,
  printf '{"statuses":[%s]}' "$*" >"$STATUS_JSON"
  bash "$SCRIPT" "$STATUS_JSON"
}

# check NAME EXPECTED ACTUAL
check() {
  if [[ "$3" == "$2" ]]; then
    PASS=$((PASS + 1))
  else
    echo "FAIL: $1"
    echo "  expected: $2"
    echo "  actual:   $3"
    FAIL=$((FAIL + 1))
  fi
}

# state_failed STATUSES... — "<state> <failed,...>"
state_failed() { outcome "$@" | jq -r '"\(.state) \(.failed | join(","))"'; }

check "only calico, passed" "success " \
  "$(state_failed "$(st continuous-integration/calico success)")"

check "e2e suite still running" "pending " \
  "$(state_failed "$(st continuous-integration/calico success)" \
    "$(st continuous-integration/non-cluster-hosts-e2e pending)")"

check "all suites passed" "success " \
  "$(state_failed "$(st continuous-integration/calico success)" \
    "$(st continuous-integration/non-cluster-hosts-e2e success)")"

check "e2e suite failed" "failure non-cluster-hosts-e2e" \
  "$(state_failed "$(st continuous-integration/calico success)" \
    "$(st continuous-integration/non-cluster-hosts-e2e failure)")"

check "error outranks failure" "error calico,rke2-e2e" \
  "$(state_failed "$(st continuous-integration/calico failure)" \
    "$(st continuous-integration/rke2-e2e error)")"

check "failure still waits for a running suite" "pending calico" \
  "$(state_failed "$(st continuous-integration/calico failure)" \
    "$(st continuous-integration/rke2-e2e pending)")"

check "basic-ci tier gate and other contexts ignored" "success " \
  "$(state_failed "$(st continuous-integration/calico success)" \
    "$(st continuous-integration/calico/basic pending)" \
    "$(st 'ci/semaphoreci/pr: Calico' failure)" \
    "$(st license/cla pending)")"

check "no ArgoCI status yet" "pending " "$(state_failed "$(st license/cla success)")"

key() { outcome "$@" | jq -r .key; }
A=$(key "$(st continuous-integration/calico success)" "$(st continuous-integration/e2e success)")
B=$(key "$(st continuous-integration/e2e success)" "$(st continuous-integration/calico success)" \
  "$(st license/cla success)")
C=$(key "$(st continuous-integration/calico success)" \
  "$(st continuous-integration/e2e success 2026-12-08T11:00:00Z)")
check "key ignores order and non-ArgoCI contexts" "$A" "$B"
[[ "$A" =~ ^[0-9a-f]{40}$ ]] && PASS=$((PASS + 1)) || { echo "FAIL: key format: $A"; FAIL=$((FAIL + 1)); }
[[ "$A" != "$C" ]] && PASS=$((PASS + 1)) || { echo "FAIL: rerun keeps the key"; FAIL=$((FAIL + 1)); }

echo "PASS: $PASS  FAIL: $FAIL"
[[ $FAIL -eq 0 ]]
