#!/bin/bash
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

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "${SCRIPT_DIR}"

: "${ASO_DIR:=${SCRIPT_DIR}/../aso}"
: "${UTILS_DIR:=${SCRIPT_DIR}/../util}"

. "${UTILS_DIR}/utils.sh"
. "${ASO_DIR}/export-env.sh"
. ${ASO_DIR}/vmss.sh info

: "${KUBECTL:=${ASO_DIR}/bin/kubectl}"
: "${GOMPLATE:=${ASO_DIR}/bin/gomplate}"
: "${FV_TYPE:?Error: FV_TYPE is not set}"

: "${CALICO_HOME:=${SCRIPT_DIR}/../../..}"

: "${KUBECONFIG:=${ASO_DIR}/kubeconfig}"

function upload_fv_scripts() {
  mkdir -p ./windows
  ${GOMPLATE} --file ./run-fv-felix.ps1 --out ./windows/run-fv.ps1

  ${ASO_DIR}/scp-to-windows.sh 0 ./windows/run-fv.ps1 'c:\k\run-fv.ps1'
  echo "Copied run-fv.ps1 to Windows node"

  make -C "$CALICO_HOME/felix" fv/win-fv.exe

  ${ASO_DIR}/scp-to-windows.sh 0 $CALICO_HOME/felix/fv/win-fv.exe 'c:\k\win-fv.exe'
  echo "Copied win-fv.exe to Windows node"
}

function start_test_infra(){
  # Enable felix debug logging, wait for felixconfiguration to exist first
  timeout --foreground 180 bash -c "while ! ${KUBECTL} --kubeconfig=${KUBECONFIG} wait felixconfiguration default --for=jsonpath='{.spec}' --timeout=30s; do sleep 5; done"
  ${KUBECTL} --kubeconfig="${KUBECONFIG}" patch felixconfiguration default --type merge --patch='{"spec":{"logSeverityScreen":"Debug"}}'

  # DO NOT MERGE: HNS state before the first workload pod is added.
  mkdir -p ./pod-logs-pre
  ${WINDOWS_CONNECT_COMMAND} 'Write-Host "== hnsdiag =="; hnsdiag list all -d; Write-Host "== cni.log =="; Get-Content c:\var\log\calico\cni\cni.log -ErrorAction SilentlyContinue' > ./pod-logs-pre/win-hns-state-pre-porter.log 2>&1 || true
  echo "================ Windows HNS state before porter ================"
  tr -d '\r' < ./pod-logs-pre/win-hns-state-pre-porter.log || true

  # DO NOT MERGE: copy c1 forces the race: remove Calico_ep, then make
  # kube-proxy sync while it is missing.
  if [[ "${WINFV_COPY:-}" == c1 ]]; then
    echo "================ Forcing Calico_ep gap ================"
    ${ASO_DIR}/scp-to-windows.sh 0 ./delete-host-ep.ps1 'c:\k\delete-host-ep.ps1' || true
    ${WINDOWS_CONNECT_COMMAND} "c:\\k\\delete-host-ep.ps1" 2>&1 | tr -d '\r' || true
    ${KUBECTL} --kubeconfig="${KUBECONFIG}" create service clusterip forcesync --tcp=80:80 -n default || true
    sleep 30
    echo "================ HNS endpoints after forced gap ================"
    ${WINDOWS_CONNECT_COMMAND} 'hnsdiag list endpoints -d' 2>&1 | tr -d '\r' || true
  fi

  ${KUBECTL} --kubeconfig="${KUBECONFIG}" create ns demo
  ${KUBECTL} --kubeconfig="${KUBECONFIG}" apply -f "${SCRIPT_DIR}/infra/"

  # Wait for porter pod to be running on windows node.  The long timeout
  # covers the image pull (a ~2GB image that takes several minutes); repeated
  # sandbox failures mean the CNI is broken, which no amount of waiting fixes.
  local sandbox_failures
  for i in $(seq 1 40); do
    if [[ $(${KUBECTL} --kubeconfig="${KUBECONFIG}" -n demo get pods porter --no-headers -o custom-columns=NAMESPACE:metadata.namespace,POD:metadata.name,PodIP:status.podIP,READY-true:status.containerStatuses[*].ready | awk -v OFS='\t\t' '{print $4}') = "true" ]] ; then
      echo "Porter is ready after $i tries"
      return
    fi
    sandbox_failures=$(count_porter_sandbox_failures)
    if (( sandbox_failures >= 5 )); then
      echo "Porter windows failed to create its pod sandbox ${sandbox_failures} times; giving up. Latest error:"
      ${KUBECTL} --kubeconfig="${KUBECONFIG}" -n demo get events \
        --field-selector involvedObject.name=porter,reason=FailedCreatePodSandBox \
        --sort-by=.lastTimestamp -o jsonpath='{.items[-1:].message}{"\n"}' || true
      exit 1
    fi
    echo "Waiting for porter to be ready"
    sleep 30
  done
  echo "Porter windows did not start after $i tries"
  exit 1
}

function count_porter_sandbox_failures() {
  # Kubelet aggregates repeats into one event with a count, so sum the counts.
  ${KUBECTL} --kubeconfig="${KUBECONFIG}" -n demo get events \
    --field-selector involvedObject.name=porter,reason=FailedCreatePodSandBox \
    -o jsonpath='{range .items[*]}{.count}{"\n"}{end}' 2>/dev/null |
    awk '{ total += $1 } END { print total + 0 }'
}

function run_windows_fv(){
  ${WINDOWS_CONNECT_COMMAND} "c:\\k\\run-fv.ps1"
  echo
}

function get_logs(){
  rm -r ./pod-logs || true
  mkdir -p ./pod-logs

  # Dump cluster state and container logs to stdout as well as files so that
  # when the job's pod-logs/ directory isn't uploaded as an artifact, the
  # diagnostic output is still captured in the main job log.
  local sections=(
    "kubectl get pods -A -o wide"
    "kubectl get nodes -o wide"
    "kubectl describe ds -n calico-system calico-node-windows"
    "kubectl describe pods -n calico-system -l k8s-app=calico-node-windows"
    "kubectl get events -n calico-system --sort-by=.lastTimestamp"
    "kubectl get events -n demo --sort-by=.lastTimestamp"
  )
  for cmd in "${sections[@]}"; do
    echo "================ ${cmd} ================"
    ${KUBECTL} --kubeconfig="${KUBECONFIG}" ${cmd#kubectl } || echo "Failed: ${cmd}"
  done

  # Container logs: capture to files (for artifact upload) and stdout (for job log).
  local win_containers=(uninstall-calico install-cni node felix)
  for c in "${win_containers[@]}"; do
    local out="./pod-logs/win-${c}.log"
    ${KUBECTL} --kubeconfig="${KUBECONFIG}" logs -n calico-system -l k8s-app=calico-node-windows -c "${c}" > "${out}" 2>&1 || echo "Failed to get logs for win-${c}"
    echo "================ calico-node-windows container=${c} ================"
    cat "${out}" || true
  done

  ${KUBECTL} --kubeconfig="${KUBECONFIG}" logs -n calico-system -l k8s-app=calico-node -c calico-node > ./pod-logs/linux-calico-node.log 2>&1 || echo "Failed to get logs for linux-calico-node"
  echo "================ calico-node (linux) ================"
  cat ./pod-logs/linux-calico-node.log || true

  # kube-proxy takes the CNI's host endpoint IP as its source VIP and creates its
  # own HNS endpoint for it if that endpoint is missing.
  ${KUBECTL} --kubeconfig="${KUBECONFIG}" logs -n kube-system ds/kube-proxy-windows --all-containers > ./pod-logs/win-kube-proxy.log 2>&1 || echo "Failed to get logs for win-kube-proxy"
  echo "================ kube-proxy-windows ================"
  tail -n 100 ./pod-logs/win-kube-proxy.log || true

  # The CNI plugin runs under kubelet, so its log only exists on the node.
  ${WINDOWS_CONNECT_COMMAND} 'Get-Content c:\var\log\calico\cni\cni.log -ErrorAction SilentlyContinue' > ./pod-logs/win-cni.log 2>&1 || echo "Failed to fetch Windows CNI log"
  echo "================ Windows CNI log (tail) ================"
  tail -n 200 ./pod-logs/win-cni.log | tr -d '\r' || true

  # HNS state: which networks exist, their management IPs, and every endpoint
  # with its IP, so an "address invalid or reserved" error can be matched to
  # whatever holds the address.
  ${WINDOWS_CONNECT_COMMAND} 'Write-Host "== hnsdiag =="; hnsdiag list all -d; Write-Host "== ipconfig =="; ipconfig /all' > ./pod-logs/win-hns-state.log 2>&1 || echo "Failed to fetch Windows HNS state"
  echo "================ Windows HNS state ================"
  tr -d '\r' < ./pod-logs/win-hns-state.log || true

  # Pull Windows-side service logs from the VM. When calico.exe crashes
  # before Kubernetes can capture container logs (e.g., bad argv parsing), the
  # only trace lives in CalicoWindows/logs on the host.
  echo "================ Windows node CalicoWindows logs ================"
  # Use a `foreach` statement rather than the pipeline form (`| ForEach-Object`):
  # the ssh command is handed to cmd.exe on the Windows side, which treats
  # `|` as its own pipe separator before powershell ever sees it.
  ${WINDOWS_CONNECT_COMMAND} 'foreach ($f in (Get-ChildItem c:\CalicoWindows\logs -Recurse -File -ErrorAction SilentlyContinue)) { Write-Host "---- $($f.FullName) ----"; Get-Content $f.FullName -Tail 500 -ErrorAction SilentlyContinue }' || echo "Failed to fetch Windows service logs"

  # Felix on Windows logs only to stdout (LogSeverityFile is "none" under HPC),
  # so its Debug-level stream is at the mercy of containerd log rotation: the
  # `kubectl logs` above returns only the most recent rotated segment, which is
  # far too small to span a whole spec. Pull the full set of on-disk container
  # log files for the felix container straight from the node instead - kubelet
  # keeps several rotations, which is enough to cover the test window. A tree of
  # the pod-log root goes in first so a wrong glob is self-diagnosing.
  #
  # No pipes in the remote command: ssh hands it to cmd.exe, which eats a `|`
  # before powershell sees it (same gotcha as the CalicoWindows block above).
  ${WINDOWS_CONNECT_COMMAND} 'Write-Host "== pod-log tree =="; foreach ($f in (Get-ChildItem C:\var\log\pods -Recurse -File -ErrorAction SilentlyContinue)) { Write-Host $f.FullName }; Write-Host "== felix logs =="; foreach ($f in (Get-ChildItem C:\var\log\pods\*calico-node-windows*\felix\* -File -ErrorAction SilentlyContinue)) { Write-Host "---- $($f.FullName) ----"; Get-Content $f.FullName -ErrorAction SilentlyContinue }' > ./pod-logs/win-felix-full.log 2>&1 || echo "Failed to fetch full Windows felix log"
  # The full log is large, so don't echo it to the job log (it's uploaded as an
  # artifact). Surface just the DNS-cache save lines, which are what we usually
  # need: whether SaveMappingsV1 ran, the file path it used, and any save error.
  echo "================ Windows felix DNS-cache save lines ================"
  local dns_lines
  dns_lines=$(grep -aE "Saving DNS mappings|Finished saving DNS mappings|Failed to save mappings|felix-dns-cache" ./pod-logs/win-felix-full.log || true)
  if [[ -n "${dns_lines}" ]]; then
    echo "${dns_lines}" | tr -d '\r'
  else
    echo "No DNS-cache save lines found in felix log"
  fi
}

# Main execution
# Always collect pod logs on exit so failures during test infrastructure setup
# don't leave us without diagnostic data. Component images are imported and
# Calico installed before this script runs (see run-win-fv.sh).
trap get_logs EXIT

upload_fv_scripts
start_test_infra
run_windows_fv
