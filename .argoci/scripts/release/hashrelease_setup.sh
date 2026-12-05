# shellcheck shell=bash
# Sourced, so its logins and exports reach the commands and the epilogue.

# shellcheck source=.argoci/scripts/release/ssh_keys.sh
source "${CI_HOME}/${CI_GIT_DIR}/.argoci/scripts/release/ssh_keys.sh" /root/.keys/private-repo || exit 1

# shellcheck source=.argoci/scripts/release/checkout_branch.sh
source "${CI_HOME}/${CI_GIT_DIR}/.argoci/scripts/release/checkout_branch.sh"

gcloud auth activate-service-account --key-file="${GOOGLE_APPLICATION_CREDENTIALS}"
gcloud auth configure-docker --quiet gcr.io,eu.gcr.io,asia.gcr.io,us.gcr.io
# `artifact` is gsutil, which would otherwise follow gcloud to this account and
# lose the artifact store.
gcloud config set pass_credentials_to_gsutil false
