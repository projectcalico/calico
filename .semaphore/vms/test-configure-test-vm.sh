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

# Tests for .semaphore/vms/configure-test-vm.  CI runs them before planning;
# to run them by hand:
#   .semaphore/vms/test-configure-test-vm.sh
#
# gcloud, ssh and scp are stubs that log what the script asks of the VM.
set -u
script="$(cd "$(dirname "$0")" && pwd)/configure-test-vm"
fails=0

check() {
  local desc="$1"
  shift
  if "$@"; then echo "PASS: $desc"; else
    echo "FAIL: $desc"
    fails=$((fails + 1))
  fi
}

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/bin" "$work/home/.ssh"
cat >"$work/bin/gcloud" <<'STUB'
#!/usr/bin/env bash
echo "gcloud $*" >>"$STUB_LOG"
case "$*" in
  *get-guest-attributes*) echo AAAAkey ;;
  *"instances describe"*) echo 192.0.2.7 ;;
esac
STUB
cat >"$work/bin/ssh" <<'STUB'
#!/usr/bin/env bash
echo "ssh agent=${SSH_AUTH_SOCK:-none} $*" >>"$STUB_LOG"
STUB
cat >"$work/bin/scp" <<'STUB'
#!/usr/bin/env bash
echo "scp $*" >>"$STUB_LOG"
STUB
chmod +x "$work/bin/"*
echo tgz >"$work/working-copy.tgz"

n=0
# configure [VAR=value...] runs the script against a fresh VM name, keeping
# the stubs' log in $log and its rc in $rc.
configure() {
  n=$((n + 1))
  log="$work/log.$n"
  : >"$log"
  rm -f "/tmp/vm_ip_test-configure-$$-${n}_zone-a"
  rc=0
  env PATH="$work/bin:$PATH" HOME="$work/home" STUB_LOG="$log" ZONE=zone-a \
    GCS_WORKFLOW_DIR=gs://bucket/wf COMPONENT=felix CALICO_DIR_NAME=calico \
    DOCKERHUB_USERNAME=u DOCKERHUB_PASSWORD=p "$@" \
    "$script" "test-configure-$$-$n" >"$work/out.$n" 2>&1 || rc=$?
  rm -f "/tmp/vm_ip_test-configure-$$-${n}_zone-a"
}
has() { grep -q -- "$1" "$2"; }
lacks() { ! grep -q -- "$1" "$2"; }

configure
check "default: configures" [ "$rc" = 0 ]
check "default: copies the secrets" has "/secrets ubuntu@192.0.2.7:" "$log"
check "default: logs in to docker" has "docker login" "$log"
check "default: fetches the artifacts with the VM's credentials" has "gcloud storage cp" "$log"

configure VM_NO_CREDENTIALS=true WORKING_COPY_TGZ="$work/working-copy.tgz" SSH_AUTH_SOCK=/run/agent.sock
check "no credentials: configures" [ "$rc" = 0 ]
check "no credentials: marks setup done, for the clean hook" has "touch /var/tmp/vm-runner-setup-done" "$log"
check "no credentials: never forwards the agent" lacks "agent=/run/agent.sock" "$log"
check "no credentials: copies the working copy from the pod" has "scp .*$work/working-copy.tgz ubuntu@192.0.2.7:" "$log"
check "no credentials: unpacks it" has "tar -xzf working-copy.tgz" "$log"
check "no credentials: copies no secrets" lacks "/secrets" "$log"
check "no credentials: no docker login" lacks "docker login" "$log"
check "no credentials: nothing asks the VM for credentials" lacks "gcloud \(storage\|auth\|config\)" "$log"

configure VM_NO_CREDENTIALS=true
check "no credentials without a working copy fails" [ "$rc" != 0 ]
check "no credentials without a working copy copies nothing" lacks "^scp" "$log"

if [ "$fails" -ne 0 ]; then
  echo "$fails check(s) failed"
  exit 1
fi
echo "All configure-test-vm checks passed"
