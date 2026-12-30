# shellcheck shell=bash
# Sourced, so its logins and exports reach the commands and the epilogue.

# shellcheck source=.argoci/scripts/release/hashrelease_setup.sh
source "${CI_HOME}/${CI_GIT_DIR}/.argoci/scripts/release/hashrelease_setup.sh"

echo "$QUAY_TOKEN" | docker login --username "$QUAY_USER" --password-stdin quay.io
if [ -n "${DOCKER_USER:-}" ]; then
  echo "$DOCKER_TOKEN" | docker login --username "$DOCKER_USER" --password-stdin
fi

REAL_DOCKER="$(command -v docker)"
OPERATOR_DOCKER_CONFIG="$(mktemp -d)"
export REAL_DOCKER OPERATOR_DOCKER_CONFIG
echo "$OPERATOR_QUAY_TOKEN" | docker --config "$OPERATOR_DOCKER_CONFIG" login --username "$OPERATOR_QUAY_USER" --password-stdin quay.io
export PATH="${CI_HOME}/${CI_GIT_DIR}/.argoci/scripts/release/docker-wrapper:${PATH}"

# shellcheck source=.argoci/scripts/release/helm_login.sh
source "${CI_HOME}/${CI_GIT_DIR}/.argoci/scripts/release/helm_login.sh"
# The release tool's default chart registry is on quay.io.
echo "$QUAY_TOKEN" | "${CI_HOME}/${CI_GIT_DIR}/bin/helm" registry login --username "$QUAY_USER" --password-stdin quay.io
