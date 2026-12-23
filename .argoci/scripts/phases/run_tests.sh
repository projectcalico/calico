#!/usr/bin/env bash
# run_tests.sh - acquire an e2e binary and run it, or defer to bz tests.
#
# Selection (automatic, matches Semaphore):
#   - TEST_TYPE == k8s-e2e → run the monorepo e2e binary via `make e2e-run`.
#     The binary is acquired first: built from local source when RUN_LOCAL_TESTS
#     is set (per-PR CI), otherwise downloaded from the hashrelease (scheduled
#     CI). E2E_TEST_CONFIG lists the YAML configs that select the specs. Per-PR
#     runs read them from the checkout; scheduled runs unpack e2e/config from the
#     same hashrelease over the checkout's, with no fallback. A lane naming a
#     config the hashrelease doesn't ship yet is skipped, with a skipped JUnit
#     case, until a hashrelease built after that config merged.
#   - Else (non-e2e test types: benchmarks, certification, etc.) → `bz tests`.
#
# Required env:
#   BZ_LOCAL_DIR, BZ_LOGS_DIR, HOME, REPORT_DIR, TEST_TYPE
# Required for local builds:
#   E2E_TEST_CONFIG
# Required for hashrelease downloads:
#   RELEASE_STREAM
#
# Sourced from body_*.sh. Exits with the test exit code.

# A child `bash` doesn't inherit the caller's pipefail, so `e2e | tee` would report tee's status.
set -o pipefail

for _var in BZ_LOCAL_DIR BZ_LOGS_DIR HOME REPORT_DIR TEST_TYPE; do
  if [[ -z "${!_var}" ]]; then echo "[ERROR] ${_var} is required but not set"; exit 1; fi
done

# check_component_logs - publish stern's verdict on the Calico component logs.
#
# `bz tests` used to do this; the direct-ginkgo path above bypasses it, so the
# check has been deployed-but-unread on OSS lanes since the switch. Everything
# here is advisory: errexit is on and the checker exits non-zero by design, so
# each fallible command is `rc=0; cmd || rc=$?` and the function always
# returns 0. The test exit code is never touched.
check_component_logs() {
  local mode rc scripts stern_scripts stern_log check_out check_err kube_err
  local stern_xml merge_dir

  mode="$(echo "${STERN_CHECK:-ERROR}" | tr '[:lower:]' '[:upper:]')"
  [[ "${mode}" == "DISABLED" ]] && return 0
  if [[ "${mode}" != "ERROR" && "${mode}" != "INFO" ]]; then
    echo "[WARN] unrecognised STERN_CHECK=${mode}; treating as ERROR"
    mode=ERROR
  fi

  local _v
  for _v in BZ_HOME BZ_LOCAL_DIR BZ_LOGS_DIR REPORT_DIR RUN_IMAGE; do
    if [[ -z "${!_v:-}" ]]; then
      echo "[WARN] component-log check skipped: ${_v} is not set"
      return 0
    fi
  done

  scripts="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
  stern_scripts="${BZ_HOME}/dependencies/stern/scripts"
  stern_log="${BZ_LOGS_DIR}/stern.log"
  check_out="${BZ_LOGS_DIR}/stern-check.out"
  check_err="${BZ_LOGS_DIR}/stern-check.err"
  kube_err="${BZ_LOGS_DIR}/stern-kubectl.err"
  stern_xml="${BZ_LOCAL_DIR}/junit-stern.xml"

  if [[ ! -d "${stern_scripts}" ]]; then
    echo "[WARN] component-log check skipped: ${stern_scripts} not found"
    return 0
  fi

  # --tail=-1 is required: with --selector, kubectl defaults to --tail=10.
  # KUBECONFIG is required: it is only ever set as container env for the e2e
  # run, never exported for the host shell.
  rc=0
  KUBECONFIG="${BZ_LOCAL_DIR}/kubeconfig" timeout 120 "${BZ_LOCAL_DIR}/bin/kubectl" \
    logs --selector app=stern -n stern --tail=-1 \
    > "${stern_log}" 2> "${kube_err}" || rc=$?
  if [[ ${rc} -ne 0 ]]; then
    echo "[WARN] component-log check skipped: could not read stern logs (rc=${rc})"
    tail -n 20 "${kube_err}" 2>/dev/null || true
    return 0
  fi

  # Read the filter config from where banzai-core rendered it, so the
  # include/exclude lists stay single-sourced (and pick up STERN_EXCLUDES).
  rc=0
  STERN_CONFIG="$("${BZ_LOCAL_DIR}/bin/yq" r "${BZ_HOME}/Taskvars.yml" STERN_CONFIG 2>/dev/null)" || rc=$?
  if [[ ${rc} -ne 0 || -z "${STERN_CONFIG}" ]]; then
    echo "[WARN] component-log check skipped: STERN_CONFIG not readable from Taskvars.yml"
    return 0
  fi
  # docker -e STERN_CONFIG forwards from the environment; unexported sends
  # nothing and log_checker would fatal on an empty config.
  export STERN_CONFIG

  # Run in the e2e image rather than on the host: the lanes have no Go, and
  # installing one costs an ~80MB fetch from a host outside the CI proxy. The
  # image runs as a non-root UID against a read-only mount, hence the writable
  # GOCACHE/HOME and -w /tmp.
  rc=0
  timeout 300 docker run --rm \
    -e STERN_CONFIG -e GOCACHE=/tmp/go-cache -e HOME=/tmp \
    -v "${stern_scripts}:/scripts:ro" \
    -v "${stern_log}:/stern.log:ro" \
    -w /tmp "${RUN_IMAGE}" \
    go run /scripts/log_checker.go /stern.log \
    > "${check_out}" 2> "${check_err}" || rc=$?

  if [[ ${rc} -eq 124 ]]; then
    echo "[WARN] component-log check timed out; not treating as a failure"
    return 0
  fi

  if [[ ${rc} -eq 0 ]]; then
    echo "[INFO] Calico component logs all clear"
    # Publish a passing case too: absence of this testcase is then a signal that
    # the check itself has broken, which is how it went unnoticed last time.
    rc=0
    python3 "${scripts}/stern_junit.py" --pass "${check_out}" "${stern_xml}" || rc=$?
  else
    echo "[ERROR] Found Calico component log ERRORs in stern log"
    rc=0
    python3 "${scripts}/stern_junit.py" "${check_out}" "${stern_xml}" || rc=$?
    if [[ ${rc} -eq 2 ]]; then
      # log_checker exits 1 for log.Fatalf as well as for a genuine hit.
      echo "[WARN] component-log check produced no parseable output; ignoring"
      tail -n 20 "${check_err}" 2>/dev/null || true
      return 0
    fi
  fi
  if [[ ${rc} -ne 0 ]]; then
    echo "[WARN] component-log check: could not build JUnit report"
    return 0
  fi

  [[ "${mode}" == "INFO" ]] && return 0

  if [[ ! -f "${REPORT_DIR}/junit.xml" ]]; then
    # ginkgo produced nothing; leave ours for the epilogue's own merge, which
    # runs precisely when junit.xml is absent.
    cp "${stern_xml}" "${REPORT_DIR}/junit-stern.xml" || true
    return 0
  fi

  # Merge from a directory holding only these two documents: merge_junit.py
  # recursively absorbs every *.xml it is pointed at, and REPORT_DIR is not ours
  # alone. It also skips its own output, so that must be a separate path.
  merge_dir="$(mktemp -d)" || return 0
  if cp "${stern_xml}" "${merge_dir}/junit-stern.xml" \
     && cp "${REPORT_DIR}/junit.xml" "${merge_dir}/junit-e2e.xml" \
     && python3 "${scripts}/merge_junit.py" "${merge_dir}" "${merge_dir}/merged.xml" \
     && python3 "${scripts}/stern_junit.py" --verify "${merge_dir}/merged.xml" "${REPORT_DIR}/junit.xml"; then
    cp "${merge_dir}/merged.xml" "${REPORT_DIR}/junit.xml" || true
  else
    echo "[WARN] stern result not merged; junit.xml left as-is"
  fi
  rm -rf "${merge_dir}" || true
  return 0
}

# install_calicoctl_pod - give the tests a kube-system/calicoctl pod to exec
# into, for clusters that serve no projectcalico.org/v3 API.
#
# Installing the cluster doesn't reliably create the pod: that depends on which
# addons the lane enables.
# Prefer the manifest URL bz installed the cluster from, so the pod's calicoctl
# matches the cluster; the latest hashrelease may have moved on since.
install_calicoctl_pod() {
  local url hashrel stream kubectl=("${BZ_LOCAL_DIR}/bin/kubectl" --kubeconfig "${BZ_LOCAL_DIR}/kubeconfig")

  url="${DOCS_MANIFEST_URL:-}"
  if [[ -z "${url}" ]]; then
    url="$("${BZ_LOCAL_DIR}/bin/yq" r "${BZ_HOME}/Taskvars.yml" DOCS_MANIFEST_URL 2>/dev/null)" || url=""
    [[ "${url}" == "null" ]] && url=""
  fi
  if [[ -z "${url}" ]]; then
    if [[ "${USE_HASH_RELEASE:-true}" != "true" ]]; then
      echo "[ERROR] CALICOCTL_INSTALL_TYPE=k8s-pod needs DOCS_MANIFEST_URL when USE_HASH_RELEASE is not true"
      exit 1
    fi
    stream="${UPLEVEL_RELEASE_STREAM:-${RELEASE_STREAM}}"
    hashrel="${HASHREL_URL:-$(curl --retry 9 --retry-all-errors -fsS "https://latest-os.hashrelease.tools.tigera.net/${stream}.txt")}" || hashrel=""
    [[ -n "${hashrel}" ]] || { echo "[ERROR] could not look up the hashrelease for calicoctl.yaml"; exit 1; }
    url="${hashrel%/}/manifests"
  fi
  url="${url%/}"

  echo "[INFO] installing calicoctl pod from ${url}/calicoctl.yaml"
  "${kubectl[@]}" apply -f "${url}/calicoctl.yaml" \
    && "${kubectl[@]}" wait --for=condition=Ready pod/calicoctl -n kube-system --timeout=5m \
    && "${kubectl[@]}" exec -n kube-system calicoctl -- calicoctl version \
    || { echo "[ERROR] calicoctl pod did not become usable"; exit 1; }
}

if [[ -n "${RUN_LOCAL_TESTS:-}" ]]; then
  pushd "${CI_HOME}/${CI_GIT_DIR}" || exit
  if [[ -n "${E2E_PREBUILT:-}" ]]; then
    echo "[INFO] using the prebuilt e2e binary"
  else
    echo "[INFO] building e2e binary from local source..."
    # A lane may set KIND_CONFIG to inline YAML, but make reads it as a file path.
    env -u KIND_CONFIG make -C e2e build |& tee >(gzip --stdout > "${BZ_LOGS_DIR}/${TEST_TYPE}-build.log.gz")
  fi
  E2E_BINARY=/go/src/github.com/projectcalico/calico/e2e/bin/k8s/e2e.test
  popd || exit
elif [[ "${TEST_TYPE}" == "k8s-e2e" ]]; then
  # Scheduled CI: download the pre-built e2e binary from the hashrelease.
  echo "[INFO] downloading e2e binary from hashrelease..."
  # Upgrade runs set RELEASE_STREAM to the downlevel version they install
  # first, but the tests run against the uplevel version.
  E2E_STREAM=${UPLEVEL_RELEASE_STREAM:-${RELEASE_STREAM}}
  # Preset when an upgrade job pins one hashrelease across its seed and
  # verify runs; a newer one published in between would bring different specs.
  HASHREL_URL=${HASHREL_URL:-$(curl --retry 9 --retry-all-errors -fsS "https://latest-os.hashrelease.tools.tigera.net/${E2E_STREAM}.txt")}
  echo "[INFO] hashrelease URL: ${HASHREL_URL}"
  ARCH=$(uname -m); [[ "$ARCH" == "x86_64" ]] && ARCH=amd64; [[ "$ARCH" == "aarch64" ]] && ARCH=arm64
  mkdir -p "${CI_HOME}/${CI_GIT_DIR}/e2e/bin/k8s"
  curl --retry 9 --retry-all-errors -fsSL "${HASHREL_URL}/files/e2e/e2e-linux-${ARCH}.test" -o "${CI_HOME}/${CI_GIT_DIR}/e2e/bin/k8s/e2e.test"
  chmod +x "${CI_HOME}/${CI_GIT_DIR}/e2e/bin/k8s/e2e.test"
  echo "[INFO] downloaded e2e binary to ${CI_HOME}/${CI_GIT_DIR}/e2e/bin/k8s/e2e.test"
  E2E_BINARY=/go/src/github.com/projectcalico/calico/e2e/bin/k8s/e2e.test

  # The configs come from the same hashrelease as the binary, never from this
  # checkout: the binary's labels and the configs' exclusions must match.
  E2E_CONFIG_URL="${HASHREL_URL}/files/e2e/config.tar.gz"
  E2E_CONFIG_DIR="${CI_HOME}/${CI_GIT_DIR}/e2e/config"
  E2E_CONFIG_TAR="$(mktemp)"
  echo "[INFO] downloading e2e config from hashrelease: ${E2E_CONFIG_URL}"

  # No --retry-all-errors: a hashrelease built before the archive existed
  # answers 404, which should fail now rather than after minutes of backoff.
  if ! curl --retry 9 -fsSL "${E2E_CONFIG_URL}" -o "${E2E_CONFIG_TAR}"; then
    echo "[ERROR] hashrelease has no e2e config at ${E2E_CONFIG_URL}; not falling back to the branch checkout"
    exit 1
  fi
  rm -rf "${E2E_CONFIG_DIR}"
  tar -xzf "${E2E_CONFIG_TAR}" -C "${CI_HOME}/${CI_GIT_DIR}/e2e" || { echo "[ERROR] could not unpack ${E2E_CONFIG_URL}"; exit 1; }
  rm -f "${E2E_CONFIG_TAR}"
  echo "[INFO] e2e config path: ${E2E_CONFIG_URL} unpacked to ${E2E_CONFIG_DIR}"

  # Resolved as `make e2e-run` does. PR CI proved every entry exists in the
  # checkout, so a missing one means the hashrelease predates it, and the lane
  # waits rather than run a mismatched selection.
  _unpublished=()
  for _entry in ${E2E_TEST_CONFIG:-}; do
    case "${_entry}" in
      /*) _cfg="${_entry}" ;;
      e2e/config/*) _cfg="${CI_HOME}/${CI_GIT_DIR}/${_entry}" ;;
      *) _cfg="${E2E_CONFIG_DIR}/${_entry}" ;;
    esac
    if [[ ! -f "${_cfg}" ]]; then
      _unpublished+=("${_entry}")
    fi
  done
  if (( ${#_unpublished[@]} > 0 )); then
    # The wait is bounded by the hashrelease's age, read from the date in its
    # name, so a stalled or rarely rebuilt hashrelease fails the lane.
    # Three days covers a Friday merge waiting for Monday's build.
    _max_days="${E2E_UNPUBLISHED_MAX_DAYS:-3}"
    _hr_date="$(grep -o -E -m1 '[0-9]{4}-[0-9]{2}-[0-9]{2}' <<<"${HASHREL_URL}" || true)"
    if [[ -z "${_hr_date}" ]]; then
      echo "[ERROR] e2e configs ${_unpublished[*]} are not in ${HASHREL_URL}, and its name has no date to bound the wait by"
      exit 1
    fi
    _hr_age_days=$(( ($(date -u +%s) - $(date -u -d "${_hr_date}" +%s)) / 86400 ))

    # Past the limit, the missing entries are no longer a hashrelease in flight.
    if (( _hr_age_days > _max_days )); then
      echo "[ERROR] e2e configs ${_unpublished[*]} are not in ${HASHREL_URL}, which is ${_hr_age_days} days old (limit ${_max_days}); check that hashreleases are still being built"
      exit 1
    fi
    _skip_msg="lane waits for a hashrelease that ships ${_unpublished[*]}; ${HASHREL_URL} predates them (${_hr_age_days} of ${_max_days} days)"
    echo "[WARN] skipping ${CI_STEP_NAME:-this lane}: ${_skip_msg}"
    mkdir -p "${REPORT_DIR}"
    cat > "${REPORT_DIR}/junit.xml" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<testsuites tests="1" failures="0" errors="0" skipped="1">
  <testsuite name="e2e config publication" tests="1" failures="0" errors="0" skipped="1">
    <testcase name="e2e config published in hashrelease" classname="run_tests">
      <skipped message="${_skip_msg}"/>
    </testcase>
  </testsuite>
</testsuites>
EOF
    exit 0
  fi
fi

# Once the downlevel cluster was seeded, the post-upgrade run also selects the
# scenarios' verify specs. The binary reads both variables.
if [[ -z "${E2E_UPGRADE_PHASE:-}" && -n "${E2E_UPGRADE_SEEDED:-}" ]]; then
  export E2E_UPGRADE_PHASE=verify E2E_UPGRADE_FROM="${RELEASE_STREAM}"
fi

# A downgrade cell runs only its downgrade scenarios; the binary reads this.
# Without a seed there is nothing to verify, so report that rather than let
# the binary reject its config with no junit for the lane.
if [[ -n "${DOWNGRADE_RELEASE_STREAM:-}" ]]; then
  if [[ -z "${E2E_UPGRADE_PHASE:-}" ]]; then
    echo "[ERROR] downgrade cell has no upgrade phase: the seed run wrote no results"
    mkdir -p "${REPORT_DIR}"
    cat > "${REPORT_DIR}/junit.xml" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<testsuites tests="1" failures="1" errors="0" skipped="0">
  <testsuite name="e2e upgrade downgrade" tests="1" failures="1" errors="0" skipped="0">
    <testcase name="downgrade scenarios were seeded" classname="run_tests">
      <failure message="the seed run wrote no results, so no downgrade scenario can be verified"/>
    </testcase>
  </testsuite>
</testsuites>
EOF
    exit 1
  fi
  export E2E_UPGRADE_DOWNGRADE=true
fi

# E2E_BINARY is a set/unset sentinel (its value is not used here -- make
# e2e-run locates the binary itself). Take the structured path whenever a
# k8s-e2e binary was acquired above; non-e2e test types fall through to bz
# tests below.
if [[ -n "${E2E_BINARY:-}" ]]; then
  echo "[INFO] starting e2e tests..."

  if [[ -z "${E2E_TEST_CONFIG:-}" ]]; then
    echo "[ERROR] E2E_TEST_CONFIG is not set; refusing to run the whole suite"
    exit 1
  fi

  pushd "${CI_HOME}/${CI_GIT_DIR}" || exit

  if [[ "${CALICOCTL_INSTALL_TYPE:-}" == "k8s-pod" ]]; then
    install_calicoctl_pod
  fi

  # Pick a runtime image. The local-build path already pulled
  # calico/go-build to compile the binary, so reusing it for the run
  # step is free. The hashrelease path didn't compile anything, so
  # there's no reason to drag in the build toolchain -- use the
  # official golang image (debian-bookworm base, glibc-compatible
  # with the binary, ~800MB vs ~2GB).
  # The e2e binary is CGO-linked against libbpf and dynamically depends on
  # libelf and libz at runtime; the test scripts also call uuidgen. The
  # calico/go-build image already has these; the upstream golang:bookworm
  # image does not, so install them on the fly when using that path.
  PRE_RUN=":"
  if [[ -n "${RUN_LOCAL_TESTS:-}" ]]; then
    GO_BUILD_VER=$(make --no-print-directory -f ./metadata.mk -f - <<<'print:; @echo $(GO_BUILD_VER)' print)
    RUN_IMAGE="calico/go-build:${GO_BUILD_VER}"
  else
    GO_VERSION=$(make --no-print-directory -f ./metadata.mk -f - <<<'print:; @echo $(GO_VERSION)' print)
    RUN_IMAGE="golang:${GO_VERSION}-bookworm"
    PRE_RUN="apt-get update -qq && apt-get install -y --no-install-recommends libelf1 zlib1g uuid-runtime"
  fi

  # The upstream k8s e2e framework shells out to `kubectl` for any
  # exec-into-pod step (RunHostCmd, etc.), so kubectl must be on PATH inside
  # the runner. Fetch a K8S_VERSION-pinned binary via the repo's `make
  # kubectl` target; it lands in hack/test/kind/ which is bind-mounted into
  # the container, and we prepend that to PATH inside the bash -c below.
  # A lane may set KIND_CONFIG to inline YAML, but make reads it as a file path.
  env -u KIND_CONFIG make kubectl

  # EKS kubeconfigs exec aws-iam-authenticator (PATH lookup), which the stock
  # golang image lacks, so client-go fails before any tests run. The aws-eks
  # provisioner installs it on the host; bind-mount it when present (no-op otherwise).
  # It also needs AWS creds in the container (else it exits 1 and
  # SynchronizedBeforeSuite fails). Mount ~/.aws (written by the prologue) and point
  # the SDK at it via env -- container runs as an arbitrary UID.
  auth_mount=()
  aws_cred_env=()
  if [[ -x "${BZ_LOCAL_DIR}/bin/aws-iam-authenticator" ]]; then
    auth_mount=(-v "${BZ_LOCAL_DIR}/bin/aws-iam-authenticator:/usr/local/bin/aws-iam-authenticator:ro")
    if [[ -d "${HOME}/.aws" ]]; then
      auth_mount+=(-v "${HOME}/.aws:/aws-config:ro")
      aws_cred_env=(-e AWS_SHARED_CREDENTIALS_FILE=/aws-config/credentials
                    -e AWS_CONFIG_FILE=/aws-config/config
                    -e "AWS_DEFAULT_REGION=${AWS_DEFAULT_REGION:-us-west-2}")
    fi
  fi

  # The go-build entrypoint useradds LOCAL_USER_ID and su-execs to that account,
  # which cannot work when the runner is already root. RUN_AS_ROOT skips it.
  run_as_root_env=()
  if [[ "$(id -u)" -eq 0 ]]; then
    run_as_root_env=(-e RUN_AS_ROOT=true)
  fi

  # Resolve the Go build cache the way lib.Makefile does, so the host-side
  # `make -C e2e build` above and this container share one cache rather than
  # compiling from cold in each: LOCAL_GO_PKG_CACHE, then GOCACHE when the Go
  # tools resolve it to an absolute path, then the repo-local default.
  go_cache="${LOCAL_GO_PKG_CACHE:-$(go env GOCACHE 2>/dev/null || true)}"
  case "${go_cache}" in
    /*) ;;
    *) go_cache="$(pwd)/.go-pkg-cache" ;;
  esac
  mkdir -p "${go_cache}"

  sandcat_sh="$(cd "$(dirname "${BASH_SOURCE[0]}")/../sandcat" && pwd)/sandcat.sh"
  rm -rf report/sandcat report/report.json "${HOME}/.sandcat-analyzed"
  sandcat_inline=()
  sandcat_xtrace=""
  [[ $- == *x* ]] && sandcat_xtrace=1 && set +x
  # A second run in one job must disable it: sandcat's job artifacts are
  # write-once, so the later run's push fails.
  if [[ "${SANDCAT:-}" != "DISABLED" ]] && sandcat_env=$(SANDCAT_TOTAL_BUDGET="${SANDCAT_TOTAL_BUDGET:-10m}" "${sandcat_sh}" inline-env \
      --kubeconfig "${BZ_LOCAL_DIR}/kubeconfig" --source-dir "$(pwd)"); then
    eval "${sandcat_env}"
    export SANDCAT_GEMINI_KEY="${SANDCAT_INLINE_GEMINI_KEY}"
    sandcat_inline=(
      -v "${SANDCAT_INLINE_BIN}:/usr/local/bin/sandcat:ro"
      -e SANDCAT_INLINE_DIAG=1
      -e SANDCAT_BIN=/usr/local/bin/sandcat
      -e SANDCAT_GEMINI_KEY
      -e E2E_SANDCAT_SOURCE_DIR=/go/src/github.com/projectcalico/calico
      -e E2E_SANDCAT_OUT_DIR=/go/src/github.com/projectcalico/calico/report/sandcat
      -e E2E_SANDCAT_E2E_BINARY=/go/src/github.com/projectcalico/calico/e2e/bin/k8s/e2e.test
      -e "E2E_SANDCAT_SHA=${SANDCAT_INLINE_SHA}"
      -e E2E_TEST_CONFIG
      -e "SANDCAT_SIG_DIR=${SANDCAT_SIG_DIR}"
      -e "SANDCAT_MAX_DIAGNOSES=${SANDCAT_MAX_DIAGNOSES}"
      -e "SANDCAT_TOTAL_BUDGET=${SANDCAT_TOTAL_BUDGET}"
      -e SANDCAT_SPEC_INCLUDE -e SANDCAT_SPEC_EXCLUDE
      -e SANDCAT_DB_URL -e SANDCAT_DB_TOKEN
      -e CI_WORKFLOW_NAME -e CI_WORKFLOW_URL -e CI_STEP_NAME -e CI_STEP_ID
      -e CI_GIT_REPO_SLUG -e CI_GIT_BRANCH -e CI_GIT_REF_TYPE
      -e CI_GIT_PR_BRANCH -e CI_GIT_PR_NUMBER -e CI_GIT_PR_TITLE
    )
    if [[ -n "${SANDCAT_INLINE_CALICO_MCP_BIN}" ]]; then
      sandcat_inline+=(
        -v "${SANDCAT_INLINE_CALICO_MCP_BIN}:/usr/local/bin/calico-mcp:ro"
        -e CALICO_MCP_BIN=/usr/local/bin/calico-mcp
      )
    fi
    if [[ -n "${SANDCAT_INLINE_PR_CONTEXT}" ]]; then
      sandcat_inline+=(
        -v "${SANDCAT_INLINE_PR_CONTEXT}:/tmp/sandcat-pr-context.json:ro"
        -e SANDCAT_PR_CONTEXT=/tmp/sandcat-pr-context.json
      )
    fi
  fi
  [[ -n "${sandcat_xtrace}" ]] && set -x

  # Capture the exit code so the JUnit copy below runs even when tests fail
  # (set -e would otherwise bail out before the cp).
  e2e_rc=0
  docker run --rm --init --net=host \
    -e LOCAL_USER_ID="$(id -u)" \
    "${run_as_root_env[@]}" \
    -e GOCACHE=/go-cache \
    -e GOPATH=/go \
    -e KUBECONFIG=/kubeconfig \
    -e PRODUCT=${PRODUCT:-calico} \
    -e WINDOWS_OS \
    -e E2E_UPGRADE_PHASE \
    -e E2E_UPGRADE_FROM \
    -e E2E_UPGRADE_DOWNGRADE \
    -e E2E_UPGRADE_ONEOFF \
    ${K8S_E2E_DOCKER_EXTRA_FLAGS:-} \
    "${auth_mount[@]}" \
    "${aws_cred_env[@]}" \
    ${sandcat_inline[@]+"${sandcat_inline[@]}"} \
    -v "$(pwd)":/go/src/github.com/projectcalico/calico:rw \
    -v "${go_cache}":/go-cache:rw \
    -v "${BZ_LOCAL_DIR}/kubeconfig:/kubeconfig:ro" \
    -w /go/src/github.com/projectcalico/calico \
    "${RUN_IMAGE}" \
    bash -c "${PRE_RUN} && \
      export PATH=/go/src/github.com/projectcalico/calico/hack/test/kind:\$PATH && \
      git config --global --add safe.directory '*' && \
      make e2e-run \
        KUBECONFIG=/kubeconfig \
        E2E_TEST_CONFIG='${E2E_TEST_CONFIG}' \
        E2E_OUTPUT_DIR=report \
        E2E_JUNIT_REPORT=junit.xml" \
    |& tee "${BZ_LOGS_DIR}/${TEST_TYPE}-tests.log" || e2e_rc=$?

  # Copy every JUnit file, the capability check's included, to REPORT_DIR so
  # the epilogue publishes them. The check's file is the only one when it stops
  # the lane before Ginkgo starts.
  mkdir -p "${REPORT_DIR}"
  cp report/*.xml "${REPORT_DIR}/" 2>/dev/null || true

  if [[ "${SANDCAT:-}" != "DISABLED" ]]; then
    ("${sandcat_sh}" push-specs --spec-dir report/sandcat) || true
    ("${sandcat_sh}" analyze \
      --report report/report.json \
      --log-file "${BZ_LOGS_DIR}/${TEST_TYPE}-tests.log" \
      --kubeconfig "${BZ_LOCAL_DIR}/kubeconfig" \
      --source-dir "$(pwd)") || true
  fi
  popd || exit

  check_component_logs

  # Propagate the original test exit code.
  exit ${e2e_rc}
else
  # Non-e2e test types (benchmarks, certification, etc.) -- defer to bz.
  echo "[INFO] starting bz testing..."
  bz tests ${VERBOSE} |& tee >(gzip --stdout > "${BZ_LOGS_DIR}/${TEST_TYPE}-tests.log.gz")
fi
