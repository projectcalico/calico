#!/usr/bin/env bash
# global_prologue.sh - ArgoCI e2e prologue for OSS Calico.
#
# Ported from the Semaphore equivalent (since deleted) and adapted for
# ArgoCI:
#   - secrets are materialised from mounted k8s Secrets via the platform
#     `createLocalSecret` helper (not Semaphore's ~/secrets copy);
#   - no `checkout`/`cache`, no gcloud/aws/az/bz install — the ArgoCI base
#     image already provides bz + the cloud CLIs;
#   - Semaphore vars (SEMAPHORE_*) become CI_*/ARGO_* equivalents;
#   - RELEASE_STREAM is derived from the checked-out branch.
#
# Sourced (not executed) by the e2e-test template, so no `set -e`/`exit` — the
# exceptions are the bz-install and bz-init hard-fails, where nothing later can
# succeed, so aborting the step is the intended outcome.
set -o pipefail

echo "[INFO] starting prologue"

# Stagger parallel jobs to spread cloud-API load.
sleep $((RANDOM % 60))

# Materialise the secrets the e2e flow needs into files bz/git expect.
createLocalSecret "marvin" "${HOME}/.keys/marvin" || true
createLocalSecret "banzai-google-service-account.json" "${HOME}/secrets/banzai-google-service-account.json" || true
createLocalSecret "docker_cfg.json" "${HOME}/.docker/config.json" || true
# bz init copies ~/secrets into the profile, where Calico installs look for the
# registry pull secret.
createLocalSecret "docker_cfg.json" "${HOME}/secrets/docker_cfg.json" || true
# Red Hat pull secret for aws-openshift provisioning; no-op until the secret is
# added to the argoci store (see aws-openshift:check-prereqs). Staged into the
# bz profile below.
createLocalSecret "redhat-pull-secret.txt" "${HOME}/secrets/redhat-pull-secret.txt" || true

# GCP auth for provisioning + docker registry auth (ported from Semaphore prologue
# lines 122-123 / 166; our first port dropped these, assuming ArgoCI provided them).
export GOOGLE_APPLICATION_CREDENTIALS="${GOOGLE_APPLICATION_CREDENTIALS:-${HOME}/secrets/banzai-google-service-account.json}"
if [[ -f "${GOOGLE_APPLICATION_CREDENTIALS}" ]]; then
  gcloud auth activate-service-account --key-file="${GOOGLE_APPLICATION_CREDENTIALS}" || echo "[WARN] gcloud auth activate-service-account failed"
else
  echo "[WARN] GOOGLE_APPLICATION_CREDENTIALS missing: ${GOOGLE_APPLICATION_CREDENTIALS}"
fi
# gcr.io is Artifact-Registry-backed; the static token in docker_cfg.json is
# short-lived, so a long job can no longer pull by the time the epilogue runs.
# The helper mints a token per pull (must follow the docker_cfg.json secret
# above, which it rewrites, and the service-account activation).
gcloud auth --quiet configure-docker gcr.io || echo "[WARN] gcloud configure-docker failed"

# Azure SP login for azr-* (bz's azure path needs an active az session).
# Creds via banzai-secrets: AZ_SP_ID/AZ_SP_PASSWORD/AZ_TENANT_ID/AZ_SUBSCRIPTION_ID.
if [[ "${PROVISIONER:-}" == azr-* ]]; then
  if command -v az >/dev/null 2>&1 && [[ -n "${AZ_SP_ID:-}" ]]; then
    az login --service-principal -u "${AZ_SP_ID}" -p "${AZ_SP_PASSWORD}" --tenant "${AZ_TENANT_ID}" >/dev/null \
      && az account set --subscription "${AZ_SUBSCRIPTION_ID}" \
      && echo "[INFO] az login OK (subscription ${AZ_SUBSCRIPTION_ID})" \
      || echo "[WARN] az login failed; azr-* provisioning will fail"
  else
    echo "[WARN] azr-* provisioner but az CLI or AZ_SP_ID missing; azure auth skipped"
  fi
fi

export DOCKER_AUTH_FILE="${DOCKER_AUTH_FILE:-${HOME}/.docker/config.json}"
chmod 0600 "${HOME}"/.keys/* 2>/dev/null || true
if [[ -f "${HOME}/.keys/marvin" ]]; then eval "$(ssh-agent -s)" >/dev/null 2>&1 || true; ssh-add "${HOME}/.keys/marvin" 2>/dev/null || true; fi

# AWS creds for aws-* provisioners. banzai-secrets ships them as $credentials, a
# ~/.aws/credentials ini blob; the SDK reads the file, so materialise it. Fall back
# to AWS_ACCESS_KEY_ID/AWS_SECRET_ACCESS_KEY env.
mkdir -p "${HOME}/.aws"
if [[ -n "${credentials:-}" ]]; then
  printf '%s\n' "${credentials}" > "${HOME}/.aws/credentials"
  chmod 0600 "${HOME}/.aws/credentials"
  echo "[INFO] wrote ~/.aws/credentials from banzai-secrets 'credentials' key"
elif [[ -n "${AWS_ACCESS_KEY_ID:-}" && -n "${AWS_SECRET_ACCESS_KEY:-}" ]]; then
  {
    echo "[default]"
    echo "aws_access_key_id=${AWS_ACCESS_KEY_ID}"
    echo "aws_secret_access_key=${AWS_SECRET_ACCESS_KEY}"
    [[ -n "${AWS_SESSION_TOKEN:-}" ]] && echo "aws_session_token=${AWS_SESSION_TOKEN}"
  } > "${HOME}/.aws/credentials"
  chmod 0600 "${HOME}/.aws/credentials"
  echo "[INFO] wrote ~/.aws/credentials from AWS_ACCESS_KEY_ID/AWS_SECRET_ACCESS_KEY env"
else
  echo "[WARN] no AWS creds in banzai-secrets ('credentials' or AWS_ACCESS_KEY_ID); aws-* provisioners will fail"
fi

# gobz install runs `gh`, which needs GH_TOKEN; banzai-secrets provides it as
# GITHUB_ACCESS_TOKEN.
export GH_TOKEN="${GH_TOKEN:-${GITHUB_ACCESS_TOKEN:-}}"

git config --global user.name "${GITHUB_USER_NAME:-marvin-tigera}"
git config --global user.email "${GITHUB_USER_EMAIL:-marvin@tigera.io}"

echo "[INFO] generating random token for unique cluster name..."
RANDOM_TOKEN1=$(LC_ALL=C tr -dc 'a-z0-9' </dev/urandom | head -c 5 || true)

echo "[INFO] exporting default env vars..."
export PRODUCT=${PRODUCT:-calico}
# bz sets the eksctl createdBy CFN tag from $USER; CFN rejects an empty tag and the
# runner leaves USER unset. Attribution only (custodian reaps on cluster name).
export USER="${USER:-argoci}"
export PROVISIONER=${PROVISIONER:-gcp-kubeadm}
export INSTALLER=${INSTALLER:-"manual"}
export DATAPLANE=${DATAPLANE:-CalicoIptables}

# Mirror banzai-core's TEST_TYPE defaulting: gcp-openstack profiles run the
# OpenStack e2e tests via `bz tests`; everything else runs k8s-e2e.
# run_tests.sh and REPORT_DIR below both key off this.
if [[ "${PROVISIONER}" == "gcp-openstack" ]]; then
  export TEST_TYPE=${TEST_TYPE:-openstack-e2e}
else
  export TEST_TYPE=${TEST_TYPE:-k8s-e2e}
fi
export GOOGLE_PROJECT=${GOOGLE_PROJECT:-unique-caldron-775}
# banzai-core's name for the Azure *subscription name*: azr-aso/azr-capi
# resolve the subscription id by matching it against `az account list`.
export AZ_PROJECT=${AZ_PROJECT:-tigera-dev-ci}

# GCP placement: gcp-openstack has its own defaults in banzai-core
# (europe-west3-c in the openstack-calico-test VPC, which carries the
# firewall rules the OpenStack nodes need), so leave the variables unset
# there and let those defaults apply.  Everything else spreads across the
# US regions on the semaphore-autotest network, as on Semaphore.
if [[ "${PROVISIONER}" != "gcp-openstack" ]]; then
  export GOOGLE_REGIONS=("us-central1" "us-west1")
  export GOOGLE_REGION=${GOOGLE_REGION:-${GOOGLE_REGIONS[RANDOM%${#GOOGLE_REGIONS[@]}]}}
  # --project is required: without it gcloud uses the runner's default project
  # (tigera-cc-dev on ArgoCI, where the SA can't list zones) instead of the e2e
  # project, and GOOGLE_ZONE fails to resolve for every unpinned gcp job.
  export GOOGLE_ZONE=${GOOGLE_ZONE:-$(gcloud compute zones list --project "${GOOGLE_PROJECT}" --filter="region~'$GOOGLE_REGION'" --format="value(name)" | awk 'BEGIN {srand()} {a[NR]=$0} rand() * NR < 1 {zone=$0} END {print zone}')}
  export GOOGLE_NETWORK=${GOOGLE_NETWORK:-semaphore-autotest}
fi
export AWS_DEFAULT_REGION=${AWS_DEFAULT_REGION:-us-west-2}

# banzai-core defaults these to the tigera-dev developer account (the
# kops-tigera-dev bucket and the *.crc.aws.eng.tigera.net zones), which the CI
# IAM user cannot reach: kops 403s reading its state store and the OpenShift
# installer finds no matching Route53 zone. Semaphore set them in its own
# prologue, so the ArgoCI port has to as well.
export KOPS_STATE_STORE_NAME=${KOPS_STATE_STORE_NAME:-kops-tigera-dev-ci}
export KOPS_AWS_DNS_ZONE=${KOPS_AWS_DNS_ZONE:-kops.ci.aws.eng.tigera.net}
export OPENSHIFT_BASE_DOMAIN=${OPENSHIFT_BASE_DOMAIN:-openshift.ci.aws.eng.tigera.net}

# RELEASE_STREAM: release-vX.Y -> vX.Y, else master. BRANCH is passed by the
# workflow (from the cron's `branch` parameter).
# Branch comes from the ArgoCI handler (CI_GIT_CLONED_BRANCH); fall back to
# BRANCH then master. release-vX.Y -> vX.Y, else master.
export RELEASE_STREAM=${RELEASE_STREAM:-$( _b="${CI_GIT_CLONED_BRANCH:-${BRANCH:-master}}"; [[ "${_b}" =~ ^release-(v[0-9]+\.[0-9]+)$ ]] && echo "${BASH_REMATCH[1]}" || echo "master" )}

export K8S_VERSION=${K8S_VERSION:-stable-3}
export K8S_E2E_EXTRA_FLAGS=${K8S_E2E_EXTRA_FLAGS:-" --e2ecfg.calicoctl-opensource-image=calico/ctl:release-${RELEASE_STREAM} "}
export HELM_PATCH=${HELM_PATCH:-"0"}
export CALICOCTL_INSTALL_TYPE=${CALICOCTL_INSTALL_TYPE:-"binary"}

export CLUSTER_NAME=${CLUSTER_NAME:-bz-${PRODUCT}-${RANDOM_TOKEN1}}
export DIAGS_ARCHIVE_FILENAME=${DIAGS_ARCHIVE_FILENAME:-${PROVISIONER}-${CLUSTER_NAME}-diags.tgz}

# Recorded before anything exists, so the exit handler can still find a cluster
# whose step never reached its teardown. bz labels nothing it creates, but every
# name starts with CLUSTER_NAME — which only holds for the gcp-* provisioners.
if [[ "${PROVISIONER}" == gcp-* && -n "${CI_ARTIFACT_STORAGE:-}" ]]; then
  printf 'CLUSTER_NAME=%s\nGOOGLE_PROJECT=%s\n' "${CLUSTER_NAME}" "${GOOGLE_PROJECT}" > "/tmp/${CLUSTER_NAME}.info"
  artifact push workflow "/tmp/${CLUSTER_NAME}.info" --destination "bz-clusters/${CLUSTER_NAME}.info" ||
    echo "[WARN] could not record ${CLUSTER_NAME} for the exit-handler sweep"
fi

# bz working directories and artifact bucket.
# 'bz init profile -n NAME' creates the profile at <cwd>/NAME, and bz provision/
# install/destroy must run from that dir. Init from $HOME (in a subshell so the
# parent stays at repo root for the relative body_standard.sh call); BZ_HOME=$HOME/NAME.
# HCP hosting stages (setup-hosting/destroy-hosting) must land on the SAME BZ_HOME
# path across steps: the hosting BZ_HOME is handed off whole (see design/hcp.md),
# and a restored Python venv hardcodes absolute paths, so a per-step random name
# would leave bz destroy calling a venv pip that no longer exists. Pin it
# deterministically from the run + hosting cluster (both stages share these).
if [[ "${HCP_STAGE:-}" == *-hosting ]]; then
  export BZ_PROFILE_NAME="${BZ_PROFILE_NAME:-${ARGO_WORKFLOW_NAME}-hosting-${HOSTING_CLUSTER}}"
fi
export BZ_PROFILE_NAME="${BZ_PROFILE_NAME:-${ARGO_WORKFLOW_NAME:-local}-${RANDOM_TOKEN1}}"
export BZ_HOME="${BZ_HOME:-${HOME}/${BZ_PROFILE_NAME}}"
export USE_HASH_RELEASE="${USE_HASH_RELEASE:-true}"
export USE_LATEST_RELEASE="${USE_LATEST_RELEASE:-false}"
export BZ_LOCAL_DIR=${BZ_LOCAL_DIR:-${BZ_HOME}/.local}
export BZ_LOGS_DIR=${BZ_LOGS_DIR:-${HOME}/.bz/logs}
export REPORT_DIR=${REPORT_DIR:-${BZ_LOCAL_DIR}/report/${TEST_TYPE}}
mkdir -p "${BZ_LOGS_DIR}"   # BZ_HOME + .local are created by "bz init profile"

# --- Install the banzai (bz) CLI: the ArgoCI runner image does not ship it ---
# (Semaphore installed bz the same way; our earlier port wrongly assumed the
#  base image provided it.) BZ_REPO + GITHUB_ACCESS_TOKEN come from banzai-secrets.
export BZ_GLOBAL_BIN="${BZ_GLOBAL_BIN:-${HOME}/.local/bin}"
mkdir -p "${BZ_GLOBAL_BIN}"
export PATH="${BZ_GLOBAL_BIN}:${PATH}"
if ! command -v bz >/dev/null 2>&1; then
  echo "[INFO] bz not on PATH; BZ_REPO=${BZ_REPO:-<UNSET>} GITHUB_ACCESS_TOKEN=$( [ -n "${GITHUB_ACCESS_TOKEN:-}" ] && echo SET || echo EMPTY ) jq=$(command -v jq || echo none) curl=$(command -v curl || echo none)"
  : "${BZ_REPO:?BZ_REPO not set (expected from banzai-secrets)}"
  : "${GITHUB_ACCESS_TOKEN:?GITHUB_ACCESS_TOKEN not set (expected from banzai-secrets)}"
  [[ -n "${BZ_VERSION:-}" ]] && BZ_RELEASE="tags/${BZ_VERSION}" || BZ_RELEASE="latest"
  # GitHub rate-limits (esp. the secondary/concurrent limit) when the whole
  # pipeline fans out ~50 pods at once. A 403 returns a JSON error body, not a
  # curl error, so plain `curl -s` (no -f) let it through and `jq '.assets[]'`
  # hit "Cannot iterate over null" -> empty asset id -> bz never installed and
  # the job died pre-provision. Retry with backoff + per-pod jitter, fail curl
  # on HTTP errors, validate the asset id is numeric and the binary is sane.
  bz_ok=""
  bz_body=$(mktemp) bz_headers=$(mktemp) bz_err=$(mktemp)
  for attempt in $(seq 1 8); do
    bz_code=$(curl -sS --retry 3 --retry-all-errors -D "${bz_headers}" -o "${bz_body}" -w '%{http_code}' \
            -H "Authorization: token ${GITHUB_ACCESS_TOKEN}" \
            -H "Accept: application/vnd.github+json" \
            "https://api.github.com/repos/${BZ_REPO}/releases/${BZ_RELEASE}" 2>"${bz_err}" || true)
    api=""
    [[ "${bz_code}" == 200 ]] && api=$(cat "${bz_body}")
    BZ_ASSET_ID=$(printf '%s' "${api}" | jq -r 'if (type=="object" and (.assets|type)=="array") then (.assets[]|select(.name|test("^bz.*linux-amd64"))|.id) else empty end' 2>/dev/null | head -1)
    if [[ ! "${BZ_ASSET_ID}" =~ ^[0-9]+$ ]]; then
      echo "[WARN] release lookup failed: HTTP ${bz_code:-none} $(jq -r '.message // empty' "${bz_body}" 2>/dev/null) $(head -c 200 "${bz_err}")"
      # The token's hourly limit is shared by every lane and outlasts all of the
      # retries below, so waiting here only delays the failure.
      bz_remaining=$(tr -d '\r' < "${bz_headers}" | awk -F': ' 'tolower($1)=="x-ratelimit-remaining" {print $2}')
      if [[ "${bz_remaining}" == 0 ]]; then
        bz_reset=$(tr -d '\r' < "${bz_headers}" | awk -F': ' 'tolower($1)=="x-ratelimit-reset" {print $2}')
        echo "[ERROR] GitHub rate limit for this token is exhausted until $(date -u -d "@${bz_reset:-0}" +%H:%M:%SZ)"
        break
      fi
    fi
    # wget forwards in-URL creds across the 302 to the signed asset host (token leak,
    # and S3 400s on double auth); curl drops the header cross-host.
    if [[ "${BZ_ASSET_ID}" =~ ^[0-9]+$ ]] \
       && curl -fsSL --retry 3 --retry-delay 5 --retry-all-errors \
            -H "Authorization: token ${GITHUB_ACCESS_TOKEN}" \
            -H "Accept: application/octet-stream" \
            -o "${BZ_GLOBAL_BIN}/bz" \
            "https://api.github.com/repos/${BZ_REPO}/releases/assets/${BZ_ASSET_ID}" \
       && [[ $(stat -c%s "${BZ_GLOBAL_BIN}/bz" 2>/dev/null || echo 0) -gt 1000000 ]]; then
      chmod +x "${BZ_GLOBAL_BIN}/bz"
      echo "[INFO] bz installed (asset id=${BZ_ASSET_ID}, attempt ${attempt})"
      bz_ok=1; break
    fi
    if [[ ${attempt} -lt 8 ]]; then
      sleep_s=$(( attempt * 5 + RANDOM % 10 ))
      echo "[WARN] bz install attempt ${attempt}/8 failed (asset_id='${BZ_ASSET_ID:-}'); retrying in ${sleep_s}s"
      sleep "${sleep_s}"
    else
      echo "[WARN] bz install attempt ${attempt}/8 failed (asset_id='${BZ_ASSET_ID:-}')"
    fi
  done
  rm -f "${bz_body}" "${bz_headers}" "${bz_err}"
  [[ -n "${bz_ok}" ]] || { echo "[ERROR] failed to install bz from ${BZ_REPO}"; exit 1; }
fi
echo "[INFO] bz resolved at $(command -v bz || echo '<none>')"

# bz's destroy path imports yaml (cleanup.py); the runner's system python lacks it,
# so bz destroy fails and leaks the cluster. Install if missing.
if ! python3 -c 'import yaml' 2>/dev/null; then
  echo "[INFO] installing pyyaml for bz provisioner scripts..."
  python3 -m pip install --quiet pyyaml 2>/dev/null \
    || python3 -m pip install --quiet --break-system-packages pyyaml 2>/dev/null \
    || echo "[WARN] could not install pyyaml; bz destroy for local-kind may fail"
fi

# bz builds its provisioner venv with python3.10, but the runner image ships only
# python3.7/3.8-venv, so venv creation fails. Guard on python3.10 (default python3
# is 3.7 and has ensurepip). Stopgap until the runner image adds it (argoci-images).
if command -v python3.10 >/dev/null 2>&1 && ! python3.10 -c 'import ensurepip' 2>/dev/null; then
  echo "[INFO] installing python3.10-venv (runner image lacks it)..."
  sudo apt-get update -qq 2>/dev/null || true
  sudo apt-get install -y python3.10-venv 2>/dev/null \
    || echo "[WARN] could not install python3.10-venv; bz venv creation may fail"
fi

# Windows jobs' check-prereqs runs puttygen (Windows SSH-key conversion); the
# runner image lacks putty-tools (Semaphore's agent shipped it). Only needed when
# provisioning Windows nodes. Stopgap until the runner image adds it (argoci-images).
if [[ "${CREATE_WINDOWS_NODES:-false}" == "true" ]] && ! command -v puttygen >/dev/null 2>&1; then
  echo "[INFO] installing putty-tools (runner image lacks puttygen; needed by windows:check-prereqs)..."
  sudo apt-get update -qq 2>/dev/null || true
  sudo apt-get install -y putty-tools 2>/dev/null \
    || echo "[WARN] could not install putty-tools; windows check-prereqs may fail"
fi

echo "[INFO] initialising bz profile..."
# A half-initialised directory is not a profile, so provision, diags and destroy
# would each fail with "is not a cluster profile directory" and bury the real
# cause. pipefail is set above, so tee cannot mask bz's status.
( cd "${HOME}" && bz init profile -n "${BZ_PROFILE_NAME}" --skip-prompt --secretsPath "${HOME}/secrets" ) \
  |& tee "${BZ_LOGS_DIR}/initialize.log" \
  || { echo "[ERROR] bz init profile failed — see ${BZ_LOGS_DIR}/initialize.log"; exit 1; }
mkdir -p "${BZ_LOCAL_DIR}" "${REPORT_DIR}" "${BZ_LOCAL_DIR}/config"
# bz provision prereq wants the docker auth at <profile>/.local/config/docker_auth.json
# (the DOCKER_AUTH_FILE env alone does not redirect the prereq check).
if [[ -f "${HOME}/.docker/config.json" ]]; then
  cp "${HOME}/.docker/config.json" "${BZ_LOCAL_DIR}/config/docker_auth.json"
  echo "[INFO] staged docker_auth.json into ${BZ_LOCAL_DIR}/config"
else
  echo "[WARN] ${HOME}/.docker/config.json missing; docker_auth not staged"
fi
# aws-openshift:check-prereqs expects the Red Hat pull secret at this path.
if [[ -f "${HOME}/secrets/redhat-pull-secret.txt" ]]; then
  install -m 0600 "${HOME}/secrets/redhat-pull-secret.txt" "${BZ_LOCAL_DIR}/config/redhat-pull-secret.txt"
  echo "[INFO] staged redhat-pull-secret.txt into ${BZ_LOCAL_DIR}/config"
fi

# HCP cross-stage handoff (see .argoci/design/hcp.md). Semaphore passes the
# hosting cluster between stages via cache (whole BZ_HOME) + artifact (just the
# kubeconfig); ArgoCI has neither, so both go to GCS. setup-hosting pushes them
# in the epilogue.
if [[ -n "${HCP_STAGE:-}" ]]; then
  HCP_BLOB="gs://${GS_BUCKET}/${ARGO_WORKFLOW_NAME}/hcp/${HOSTING_CLUSTER}/hosting-bzhome.tgz"
  HCP_KUBECONFIG="gs://${GS_BUCKET}/${ARGO_WORKFLOW_NAME}/hcp/${HOSTING_CLUSTER}/hosting-kubeconfig"
  case "${HCP_STAGE}" in
    hosted)
      # Join the existing hosting cluster: pull just its kubeconfig.
      if gsutil cp "${HCP_KUBECONFIG}" "${BZ_LOCAL_DIR}/hosting-kubeconfig"; then
        export OPENSHIFT_HOSTING_KUBECONFIG="${BZ_LOCAL_DIR}/hosting-kubeconfig"
        echo "[INFO] hcp: hosting kubeconfig at ${OPENSHIFT_HOSTING_KUBECONFIG}"
      else
        echo "[ERROR] hcp: hosting kubeconfig not found at ${HCP_KUBECONFIG}"; exit 1
      fi
      ;;
    destroy-hosting)
      # Restore the hosting BZ_HOME so bz destroy has its terraform state. BZ_HOME
      # is pinned to the same path setup-hosting used (see above), so the restored
      # venv's hardcoded absolute paths resolve. The pip install mirrors Semaphore
      # global_prologue.sh:195 (refresh destroy-time deps); non-fatal.
      if gsutil -q stat "${HCP_BLOB}"; then
        gsutil cp "${HCP_BLOB}" - | tar xzf - -C "${BZ_HOME}"
        python3 -m pip install -r "${BZ_HOME}/scripts/requirements.txt" || \
          echo "[WARN] hcp: destroy-deps pip install failed (continuing)"
      else
        echo "[INFO] hcp: no hosting state to destroy"
      fi
      ;;
  esac
fi

echo "[INFO] exiting prologue (PROVISIONER=${PROVISIONER} RELEASE_STREAM=${RELEASE_STREAM} CLUSTER_NAME=${CLUSTER_NAME})"
