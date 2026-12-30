#!/usr/bin/env bash

# Copyright (c) 2025 Tigera, Inc. All rights reserved.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

# This script is executed as a startup script for our GCP VMs. It runs at
# instance boot time as root.  Logs go to the VM's serial console.

set -xeo pipefail

# Function to retry a command up to n times with a delay.  When we run more than
# 30 or so VMs, apt-get failures become common.
retry() {
  local n=10
  for i in $(seq 1 $n); do
    "$@" && return 0
    echo "Command '$*' failed, retrying ($i/$n)..."
    sleep 5
  done
  return 1
}

# Nothing reads the translations, and on a crawling mirror they cost minutes.
echo 'Acquire::Languages "none";' > /etc/apt/apt.conf.d/99-no-translations

# Everything here is in main; universe's index alone is 14MB on a slow mirror.
if [ -f /etc/apt/sources.list ]; then
  sed -i -E '/^deb(-src)? /{s/ (universe|multiverse)\b//g; /^deb(-src)? +(\[[^]]*\] +)?[^ ]+ +[^ ]+ *$/d}' /etc/apt/sources.list
fi
if [ -f /etc/apt/sources.list.d/ubuntu.sources ]; then
  sed -i -E '/^Components:/s/ (universe|multiverse)\b//g' /etc/apt/sources.list.d/ubuntu.sources
fi

retry apt-get update -y
retry apt-get install -y --no-install-recommends ca-certificates curl software-properties-common

# An image with Docker already installed keeps it: apt won't downgrade to our pin.
docker_pkgs=()
if ! command -v docker >/dev/null; then
  # Add Docker's official GPG key:
  install -m 0755 -d /etc/apt/keyrings
  retry curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
  chmod a+r /etc/apt/keyrings/docker.asc

  ubuntu_codename=$(. /etc/os-release && echo "${UBUNTU_CODENAME:-$VERSION_CODENAME}")

  # Add the repository to Apt sources:
  tee /etc/apt/sources.list.d/docker.sources <<EOF
Types: deb
URIs: https://download.docker.com/linux/ubuntu
Suites: $ubuntu_codename
Components: stable
Signed-By: /etc/apt/keyrings/docker.asc
EOF

  # Pinned so a docker release can't change the test environment under a PR.
  # buildx is pinned too: a newer one can need a newer daemon API than the
  # pinned engine serves.
  docker_version=""
  buildx_version=""
  if [ "$ubuntu_codename" = "jammy" ]; then
    docker_version="=5:27.5.1-1~ubuntu.22.04~jammy"
    buildx_version="=0.39.1-1~ubuntu.22.04~jammy"
  elif [ "$ubuntu_codename" = "noble" ]; then
    docker_version="=5:27.5.1-1~ubuntu.24.04~noble"
    buildx_version="=0.39.1-1~ubuntu.24.04~noble"
  elif [ "$ubuntu_codename" = "plucky" ]; then
    docker_version="=5:28.3.3-1~ubuntu.25.04~plucky"
    buildx_version="=0.31.1-1~ubuntu.25.04~plucky"
  elif [ "$ubuntu_codename" = "resolute" ]; then
    # 26.04's repo starts at docker 29.
    docker_version="=5:29.10.1-1~ubuntu.26.04~resolute"
    buildx_version="=0.39.1-1~ubuntu.26.04~resolute"
  fi
  docker_pkgs=(docker-ce"${docker_version}" docker-ce-cli"${docker_version}" docker-buildx-plugin"${buildx_version}" containerd.io)
fi

retry apt-get update -y
retry apt-get install -y --no-install-recommends git "${docker_pkgs[@]}" make iproute2 wireguard-tools zstd
usermod -a -G docker ubuntu

# The IPIP module is loaded on demand, but pre-loading it prevents flakes in
# the first test that needs it.
modprobe ipip

# nftables flowtable offload needs these modules. Without them Felix's feature
# probe disables offload, so the flowtable FV tests fail (they assert the
# flowtable is programmed) instead of exercising the feature.
modprobe nf_flow_table
modprobe nft_flow_offload

if [ -s /etc/docker/daemon.json ] ; then
  cat /etc/docker/daemon.json | sed "\$d" | sed "\$s/\$/,/" > /tmp/daemon.json
else
  echo -en '{' > /tmp/daemon.json
fi
cat >> /tmp/daemon.json << EOF
  "ipv6": true,
  "fixed-cidr-v6": "2001:db8:1::/64"
}
EOF


# FIXME some tests rely on this.  Tests used to run on SempahoreCI, which uses
# loose by default, but GCP defaults to strict mode, which breaks some tests.
# Fixing the dependency on loose is tracked by https://tigera.atlassian.net/browse/CORE-12146
sysctl -w net.ipv4.conf.all.rp_filter=2

mv /tmp/daemon.json /etc/docker/daemon.json
systemctl restart docker
touch /var/run/startup-script-complete
