#!/usr/bin/env bash
# body_standard.sh - ArgoCI orchestrator for the standard OSS e2e flow.
#
# Dispatches to the phase scripts in phases/. Ported from the Semaphore
# equivalent (since deleted) and trimmed to the OSS path: that version's MCM
# branch is Calico-Enterprise-only and is dropped here. The certification
# pipeline's HCP_STAGE gating is kept; see .argoci/design/hcp.md.
# Each phase is self-contained; see phases/*.sh.
set -eo pipefail

PHASES="$(cd "$(dirname "$0")" && pwd)/phases"

echo "[INFO] starting job (PROVISIONER=${PROVISIONER} DATAPLANE=${DATAPLANE} RELEASE_STREAM=${RELEASE_STREAM})"

# bz commands must run from the profile dir (== BZ_HOME); PHASES is absolute above.
cd "${BZ_HOME}"

source "${PHASES}/check_e2e_config.sh"
# HCP hosting/destroy-hosting stages join an existing cluster provisioned by a
# prior workflow step, so they skip provisioning and install entirely.
if [[ "${HCP_STAGE:-}" != "hosting" && "${HCP_STAGE:-}" != "destroy-hosting" ]]; then
  source "${PHASES}/provision.sh"
  source "${PHASES}/install.sh"
  # Seed images as part of setting up the downlevel cluster: upgrade scenarios
  # start workloads before the upgrade, and the kubeadm nodes can't pull them.
  source "${PHASES}/seed_images.sh"
fi
source "${PHASES}/configure.sh"
source "${PHASES}/pre_upgrade.sh"
source "${PHASES}/migrate.sh"

# Hosting stages only stand up infrastructure for other jobs to test against;
# they don't run tests themselves.
if [[ "${HCP_STAGE:-}" == *-hosting* ]]; then
  exit 0
fi

source "${PHASES}/load_images.sh"
source "${PHASES}/run_tests.sh"
