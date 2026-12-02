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

# e2e_check_config_published returns 1, with a failed JUnit case, when a config
# entry is missing from <config_dir>. PR CI proves entries exist in the
# checkout, so a missing one predates the hashrelease.
e2e_check_config_published() {
  local config_dir="$1" hashrel_url="$2"
  shift 2
  local entry cfg msg
  local missing=()

  # Entries resolve the way `make e2e-run` resolves E2E_TEST_CONFIG.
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

  # The lane fails rather than passing untested: ArgoCI shows an exit-0 step
  # as green, which reads as a pass.
  msg="e2e configs ${missing[*]} are not in ${hashrel_url}; this lane can run only once a hashrelease built after they merged ships them"
  echo "[ERROR] ${msg}"
  mkdir -p "${REPORT_DIR}"
  cat > "${REPORT_DIR}/junit.xml" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<testsuites tests="1" failures="1" errors="0" skipped="0">
  <testsuite name="e2e config publication" tests="1" failures="1" errors="0" skipped="0">
    <testcase name="e2e config published in hashrelease" classname="run_tests">
      <failure message="${msg}"/>
    </testcase>
  </testsuite>
</testsuites>
EOF

  # No test ran, so the epilogue's sandcat fallback would only file a
  # diagnosis of nothing.
  touch "${HOME}/.sandcat-analyzed"
  return 1
}
