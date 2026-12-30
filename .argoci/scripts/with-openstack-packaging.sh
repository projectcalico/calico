#!/usr/bin/env bash
# Readies the host to publish the OpenStack packages, then runs MAKE_TARGET in
# MAKE_DIR, with VERSION if set.
set -euo pipefail

: "${MAKE_TARGET:?MAKE_TARGET names the make target to run}"

# rpm reads the built packages' names on the host during publish.
apt-get update -y
apt-get install -y --no-install-recommends devscripts moreutils patchelf jq rpm

git config --global user.email marvin@tigera.io
git config --global user.name Marvin

export GCLOUD_ARGS="--zone us-east1-c --project tigera-wp-tcp-redirect"
export HOST=ubuntu@binaries-projectcalico-org
gcloud config set project tigera-wp-tcp-redirect
gcloud auth activate-service-account --key-file="${GOOGLE_APPLICATION_CREDENTIALS}"

make -C "${MAKE_DIR:-.}" "${MAKE_TARGET}" ${VERSION:+VERSION="${VERSION}"}
