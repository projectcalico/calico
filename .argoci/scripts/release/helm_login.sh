# shellcheck shell=bash
# Sourced after gcloud is logged in, so `helm` stays set for the caller.

# Helm keeps its own credential store, and comes from ./bin rather than the
# image.
make -C "${CI_HOME}/${CI_GIT_DIR}" bin/helm
helm="${CI_HOME}/${CI_GIT_DIR}/bin/helm"
IFS=, read -ra registries <<< "${HELM_REGISTRIES:-}"
for registry in "${registries[@]}"; do
  host="${registry%%/*}"
  case "${host}" in
    # quay.io needs the publisher's token, so the publishing prologue logs in there.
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
