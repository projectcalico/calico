# shellcheck shell=bash
# Sourced, so its logins and exports reach the commands and the epilogue.

# shellcheck source=.argoci/scripts/release/hashrelease_setup.sh
source "${CI_HOME}/${CI_GIT_DIR}/.argoci/scripts/release/hashrelease_setup.sh"

# A PR shares its base branch's stream. A merge build has a PR number too.
if [ "${CI_GIT_REF_TYPE}" = PR ]; then
  export LATEST=false
fi

echo "$QUAY_TOKEN" | docker login --username "$QUAY_USER" --password-stdin quay.io
echo "$DOCKER_TOKEN" | docker login --username "$DOCKER_USER" --password-stdin
# Helm keeps its own credential store, and comes from ./bin rather than the
# image.
make -C "${CI_HOME}/${CI_GIT_DIR}" bin/helm
echo "$QUAY_TOKEN" | "${CI_HOME}/${CI_GIT_DIR}/bin/helm" registry login \
  --username "$QUAY_USER" --password-stdin quay.io
