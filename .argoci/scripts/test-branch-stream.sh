#!/usr/bin/env bash
# Checks that the e2e crons test the branch they run from. No cluster, no
# network.
set -euo pipefail

cd "$(git rev-parse --show-toplevel)"
fails=0

# check <label> <want> <got>
check() {
  if [[ "$3" != "$2" ]]; then
    printf 'FAIL %s\n  want %s\n  got  %s\n' "$1" "$2" "$3"
    fails=$((fails + 1))
  fi
}

# stream <env>...
stream() {
  env -i PATH="${PATH}" "$@" .argoci/scripts/branch_stream.sh
}

# cron_env <cron> <var> <env>...
# Leaves out the shared prologue, which needs cloud credentials.
cron_env() {
  local cron="$1" var="$2" prologue
  shift 2
  prologue=$(sed -n '/^globalPrologue: |$/,/^globalEpilogue: |$/p' ".argoci/cron/${cron}.yaml" |
    sed -e '/^global/d' -e '/^  cd /d' -e '/^  source /d')
  env -i PATH="${PATH}" "$@" bash -euo pipefail -c "${prologue}
printenv ${var} || echo unset"
}

check "no branch" master "$(stream)"
check "master" master "$(stream CI_GIT_CLONED_BRANCH=master)"
check "release branch" v3.35 "$(stream CI_GIT_CLONED_BRANCH=release-v3.35)"
check "BRANCH fallback" v3.35 "$(stream BRANCH=release-v3.35)"
check "cloned branch first" master "$(stream CI_GIT_CLONED_BRANCH=master BRANCH=release-v3.35)"
check "feature branch" master "$(stream CI_GIT_CLONED_BRANCH=fix-release-v3.35)"

release=CI_GIT_CLONED_BRANCH=release-v3.35
check "upgrade on master" master "$(cron_env e2e-upgrade UPLEVEL_RELEASE_STREAM)"
check "upgrade on release" v3.35 "$(cron_env e2e-upgrade UPLEVEL_RELEASE_STREAM "${release}")"
check "upgrade set by a lane" v3.30 "$(cron_env e2e-upgrade UPLEVEL_RELEASE_STREAM "${release}" UPLEVEL_RELEASE_STREAM=v3.30)"

check "openstack packages on master" unset "$(cron_env e2e-openstack INSTALL_SOURCE)"
check "openstack node on master" unset "$(cron_env e2e-openstack CALICO_NODE_IMAGE)"
check "openstack calicoctl on master" unset "$(cron_env e2e-openstack CALICOCTL_IMAGE)"
check "openstack packages on release" ppa:project-calico/release-3.35 "$(cron_env e2e-openstack INSTALL_SOURCE "${release}")"
check "openstack node on release" quay.io/calico/node:release-v3.35 "$(cron_env e2e-openstack CALICO_NODE_IMAGE "${release}")"
check "openstack calicoctl on release" quay.io/calico/calico:release-v3.35 "$(cron_env e2e-openstack CALICOCTL_IMAGE "${release}")"

if [[ "${fails}" -ne 0 ]]; then
  echo "${fails} check(s) failed"
  exit 1
fi
echo OK
