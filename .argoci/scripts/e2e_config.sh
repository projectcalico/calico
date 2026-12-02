#!/usr/bin/env bash
# Copyright (c) 2026 Tigera, Inc. All rights reserved.
#
# e2e_config.sh - fetch and check the e2e configs a scheduled lane tests with.
#
# Scheduled lanes run the hashrelease's e2e binary with the configs packaged
# beside it, because the binary's labels and the configs' exclusions must
# match. phases/check_e2e_config.sh runs these checks before provisioning, and
# phases/run_tests.sh runs them again before the tests.
#
# Sourced only; defines functions and runs nothing.

# e2e_hashrelease_url prints the URL of the latest hashrelease for the stream
# under test. Upgrade lanes set RELEASE_STREAM to the downlevel version they
# install first, but test the uplevel one.
e2e_hashrelease_url() {
  local stream="${UPLEVEL_RELEASE_STREAM:-${RELEASE_STREAM}}"
  curl --retry 9 --retry-all-errors -fsS "https://latest-os.hashrelease.tools.tigera.net/${stream}.txt"
}

# e2e_fetch_config unpacks a hashrelease's e2e config archive into
# <e2e_dir>/config, replacing the checkout's copy. It returns 1 when the
# hashrelease has no archive, and never falls back to the checkout.
e2e_fetch_config() {
  local hashrel_url="$1" e2e_dir="$2"
  local url="${hashrel_url}/files/e2e/config.tar.gz"
  local tarball
  tarball="$(mktemp)"
  echo "[INFO] downloading e2e config from hashrelease: ${url}"

  # No --retry-all-errors: a hashrelease built before the archive existed
  # answers 404, which should fail now rather than after minutes of backoff.
  if ! curl --retry 9 -fsSL "${url}" -o "${tarball}"; then
    echo "[ERROR] hashrelease has no e2e config at ${url}; not falling back to the branch checkout"
    rm -f "${tarball}"
    return 1
  fi
  rm -rf "${e2e_dir}/config"
  if ! tar -xzf "${tarball}" -C "${e2e_dir}"; then
    echo "[ERROR] could not unpack ${url}"
    rm -f "${tarball}"
    return 1
  fi
  rm -f "${tarball}"
  echo "[INFO] e2e config path: ${url} unpacked to ${e2e_dir}/config"
}

# e2e_require_configs_published ends the lane unless every config entry is in
# <config_dir>. A hashrelease up to E2E_UNPUBLISHED_MAX_DAYS old skips the lane
# with exit 0; an older one fails it.
e2e_require_configs_published() {
  local config_dir="$1" hashrel_url="$2"
  shift 2
  local entry cfg max_days hr_date hr_age_days skip_msg
  local missing=()

  # Entries resolve the way `make e2e-run` resolves E2E_TEST_CONFIG. PR CI
  # proves every entry exists in the checkout, so a missing one predates the
  # hashrelease.
  for entry in "$@"; do
    case "${entry}" in
      /*) cfg="${entry}" ;;
      e2e/config/*) cfg="${config_dir}/${entry#e2e/config/}" ;;
      *) cfg="${config_dir}/${entry}" ;;
    esac
    if [[ ! -f "${cfg}" ]]; then
      missing+=("${entry}")
    fi
  done
  if (( ${#missing[@]} == 0 )); then
    return 0
  fi

  # No test runs from here on, so the epilogue's sandcat fallback would only
  # file a diagnosis of nothing.
  touch "${HOME}/.sandcat-analyzed"

  # The wait is bounded by the hashrelease's age, read from the date in its
  # name, so a stalled or rarely rebuilt hashrelease fails the lane. Three days
  # covers a Friday merge waiting for Monday's build.
  max_days="${E2E_UNPUBLISHED_MAX_DAYS:-3}"
  hr_date="$(grep -o -E -m1 '[0-9]{4}-[0-9]{2}-[0-9]{2}' <<<"${hashrel_url}" || true)"
  if [[ -z "${hr_date}" ]]; then
    echo "[ERROR] e2e configs ${missing[*]} are not in ${hashrel_url}, and its name has no date to bound the wait by"
    exit 1
  fi
  hr_age_days=$(( ($(date -u +%s) - $(date -u -d "${hr_date}" +%s)) / 86400 ))

  # Past the limit, the missing entries are no longer a hashrelease in flight.
  if (( hr_age_days > max_days )); then
    echo "[ERROR] e2e configs ${missing[*]} are not in ${hashrel_url}, which is ${hr_age_days} days old (limit ${max_days}); check that hashreleases are still being built"
    exit 1
  fi

  # Within the limit the lane skips, recording why in a skipped JUnit case.
  skip_msg="lane waits for a hashrelease that ships ${missing[*]}; ${hashrel_url} predates them (${hr_age_days} of ${max_days} days)"
  echo "[WARN] skipping ${CI_STEP_NAME:-this lane}: ${skip_msg}"
  mkdir -p "${REPORT_DIR}"
  cat > "${REPORT_DIR}/junit.xml" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<testsuites tests="1" failures="0" errors="0" skipped="1">
  <testsuite name="e2e config publication" tests="1" failures="0" errors="0" skipped="1">
    <testcase name="e2e config published in hashrelease" classname="run_tests">
      <skipped message="${skip_msg}"/>
    </testcase>
  </testsuite>
</testsuites>
EOF
  exit 0
}
