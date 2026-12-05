# shellcheck shell=bash
# Sourced, so its logins and exports reach the commands and the epilogue.

# shellcheck source=.argoci/scripts/release/hashrelease_setup.sh
source "${CI_HOME}/${CI_GIT_DIR}/.argoci/scripts/release/hashrelease_setup.sh"

# A PR shares its base branch's stream. A merge build has a PR number too.
if [ "${CI_GIT_REF_TYPE}" = PR ]; then
  export LATEST=false
fi

echo "$QUAY_TOKEN" | docker login --username "$QUAY_USER" --password-stdin quay.io
if [ -n "${DOCKER_USER:-}" ]; then
  echo "$DOCKER_TOKEN" | docker login --username "$DOCKER_USER" --password-stdin
fi
# Helm keeps its own credential store, and comes from ./bin rather than the
# image.
make -C "${CI_HOME}/${CI_GIT_DIR}" bin/helm
helm="${CI_HOME}/${CI_GIT_DIR}/bin/helm"
# The release tool's default chart registry is on quay.io.
echo "$QUAY_TOKEN" | "${helm}" registry login --username "$QUAY_USER" --password-stdin quay.io
IFS=, read -ra registries <<< "${HELM_REGISTRIES:-}"
for registry in "${registries[@]}"; do
  host="${registry%%/*}"
  case "${host}" in
    quay.io) ;;
    gcr.io | *-docker.pkg.dev)
      gcloud auth print-access-token | "${helm}" registry login --username oauth2accesstoken --password-stdin "${host}"
      ;;
    *)
      echo "no helm credentials for ${host}" >&2
      exit 1
      ;;
  esac
done
