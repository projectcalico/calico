# shellcheck shell=bash
# Sourced. Image tags and the hashrelease stream must agree on BRANCH_NAME.

# Checkout leaves HEAD detached. A PR's head branch may be a fork's master, so PRs use pr-<N>.
if [ "${CI_GIT_REF_TYPE}" = PR ]; then
  export BRANCH_NAME="pr-${CI_GIT_PR_NUMBER}"
else
  export BRANCH_NAME="${CI_GIT_BRANCH}"
fi
git -C "${CI_HOME}/${CI_GIT_DIR}" checkout -q -B "${BRANCH_NAME}"
