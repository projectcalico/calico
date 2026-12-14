#!/usr/bin/env bash
# Copyright (c) 2026 Tigera, Inc. All rights reserved.
#
# check_e2e_config.sh - end a scheduled e2e lane before provisioning when the
# latest hashrelease doesn't ship the configs the lane selects.
#
# A lane whose cron names a config merged after the last hashrelease can't run
# until the next one, so it skips (or fails, past the age limit in
# e2e_config.sh). Checking first makes that cost a download rather than a
# cluster. run_tests.sh repeats the check against the hashrelease it tests with.
#
# Required env:
#   CI_HOME, CI_GIT_DIR, HOME, REPORT_DIR, RELEASE_STREAM, TEST_TYPE
# Optional env:
#   E2E_TEST_CONFIG - the lane's selection
#   E2E_PRECHECK_EXTRA_CONFIG - entries for a second selection the body runs
#
# Sourced from body_*.sh. Exits 0 to skip or 1 to fail when an entry is missing.

source "$(dirname "${BASH_SOURCE[0]}")/../e2e_config.sh"

# Per-PR runs read configs from the checkout, which PR CI already checked.
# Other test types don't select specs with e2e configs.
if [[ -z "${RUN_LOCAL_TESTS:-}" && "${TEST_TYPE}" == "k8s-e2e" ]]; then
  # A failed lookup or download ends the lane before any cluster logs exist.
  # Marking it analyzed stops sandcat from diagnosing the prologue's log as a
  # build failure; the lane still fails red.
  _hashrel_url="$(e2e_hashrelease_url)" || { touch "${HOME}/.sandcat-analyzed"; exit 1; }
  echo "[INFO] checking e2e configs against hashrelease ${_hashrel_url}"
  e2e_fetch_config "${_hashrel_url}" "${CI_HOME}/${CI_GIT_DIR}/e2e" || { touch "${HOME}/.sandcat-analyzed"; exit 1; }

  # The selections are space-separated lists, so they split unquoted.
  # shellcheck disable=SC2086
  e2e_require_configs_published \
    "${CI_HOME}/${CI_GIT_DIR}/e2e/config" \
    "${_hashrel_url}" \
    ${E2E_TEST_CONFIG:-} \
    ${E2E_PRECHECK_EXTRA_CONFIG:-}
fi
