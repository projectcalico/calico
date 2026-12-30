# shellcheck shell=bash
# Sourced. Whether a missing image is a failure depends on the release tag existing.
git fetch -q --tags "https://github.com/${CI_GIT_REPO_SLUG}.git"
