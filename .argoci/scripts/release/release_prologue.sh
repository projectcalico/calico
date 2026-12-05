# shellcheck shell=bash
# Sourced, so its logins and ssh-agent reach the step's commands.

# shellcheck source=.argoci/scripts/release/checkout_branch.sh
source "${CI_HOME}/${CI_GIT_DIR}/.argoci/scripts/release/checkout_branch.sh"

# shellcheck source=.argoci/scripts/release/ssh_keys.sh
source "${CI_HOME}/${CI_GIT_DIR}/.argoci/scripts/release/ssh_keys.sh" /root/.keys/git_ssh_rsa || exit 1

gcloud auth activate-service-account --key-file="${GOOGLE_APPLICATION_CREDENTIALS}"
# `artifact` is gsutil, which would otherwise follow gcloud to this account and
# lose the artifact store.
gcloud config set pass_credentials_to_gsutil false

echo "$QUAY_TOKEN" | docker login --username "$QUAY_USERNAME" --password-stdin quay.io
echo "$DOCKERHUB_PASSWORD" | docker login --username "$DOCKERHUB_USERNAME" --password-stdin
gcloud auth configure-docker --quiet gcr.io,eu.gcr.io,asia.gcr.io,us.gcr.io
# Helm keeps its own credential store, and comes from ./bin rather than the
# image.
make -C "${CI_HOME}/${CI_GIT_DIR}" bin/helm
echo "$QUAY_TOKEN" | "${CI_HOME}/${CI_GIT_DIR}/bin/helm" registry login \
  --username "$QUAY_USERNAME" --password-stdin quay.io
