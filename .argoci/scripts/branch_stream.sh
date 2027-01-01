#!/usr/bin/env bash
# Prints vX.Y on a release-vX.Y branch, and master on any other.
set -euo pipefail

branch="${CI_GIT_CLONED_BRANCH:-${BRANCH:-master}}"
if [[ "${branch}" =~ ^release-(v[0-9]+\.[0-9]+)$ ]]; then
  echo "${BASH_REMATCH[1]}"
else
  echo master
fi
