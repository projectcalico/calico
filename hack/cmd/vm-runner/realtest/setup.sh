#!/usr/bin/env bash
# Copyright (c) 2026 Tigera, Inc. All rights reserved.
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

# Minimal per-VM setup for run.sh: trust the VM's host key, then wait for its
# startup script. Uses the REST API with application-default credentials, so
# an expired gcloud login doesn't matter.
set -euo pipefail

vm=$1
api="https://compute.googleapis.com/compute/v1/projects/$PROJECT/zones/$ZONE/instances/$vm"
tok() { gcloud auth application-default print-access-token; }

key=""
for _ in $(seq 90); do
  key=$(curl -sf -H "Authorization: Bearer $(tok)" "$api/getGuestAttributes?queryPath=hostkeys/" |
    jq -r '.queryValue.items[]? | select(.key=="ssh-ed25519") | .value' || true)
  [ -n "$key" ] && break
  sleep 2
done
[ -n "$key" ] || { echo "no host key"; exit 22; }

ip=$(curl -sf -H "Authorization: Bearer $(tok)" "$api" | jq -r '.networkInterfaces[0].accessConfigs[0].natIP')
# vm-runner's ssh checks host keys strictly and reads only ~/.ssh/known_hosts;
# run.sh removes these entries again.
echo "$ip ssh-ed25519 $key" >> ~/.ssh/known_hosts
echo "$ip" >> "$KNOWN_IPS"

for _ in $(seq 72); do
  if ssh -i "$SSH_KEY" -o StrictHostKeyChecking=yes -o BatchMode=yes -o ConnectTimeout=10 -n "ubuntu@$ip" \
      test -e /var/run/startup-script-complete; then
    echo ready
    exit 0
  fi
  sleep 5
done
echo "startup script not complete"
exit 1
