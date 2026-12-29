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

GIT_VERSION=$(git describe --tags --dirty --long --always --abbrev=12)

function upload_fv_scripts() {
  mkdir -p ./windows
  ${GOMPLATE} --file ./run-fv-felix.ps1 --out ./windows/run-fv.ps1

  ${ASO_DIR}/scp-to-windows.sh 0 ./windows/run-fv.ps1 'c:\k\run-fv.ps1'
  echo "Copied run-fv.ps1 to Windows node"

  make -C "$CALICO_HOME/felix" fv/win-fv.exe

  ${ASO_DIR}/scp-to-windows.sh 0 $CALICO_HOME/felix/fv/win-fv.exe 'c:\k\win-fv.exe'
  echo "Copied win-fv.exe to Windows node"
}

function upload_calico_images(){
  make -C "$CALICO_HOME/node" image-windows WINDOWS_IMAGE=node-windows
  make -C "$CALICO_HOME/cni-plugin" image-windows WINDOWS_IMAGE=cni-windows

  if [[ $WINDOWS_SERVER_VERSION == "windows-2022" ]]; then
    CALICO_NODE_IMAGE="node-windows-$GIT_VERSION-ltsc2022.tar"
    CALICO_CNI_IMAGE="cni-windows-$GIT_VERSION-ltsc2022.tar"
  else # $WINDOWS_SERVER_VERSION == "windows-2019"
    CALICO_NODE_IMAGE="node-windows-$GIT_VERSION-ltsc2019.tar"
    CALICO_CNI_IMAGE="cni-windows-$GIT_VERSION-ltsc2019.tar"
  fi

  ${ASO_DIR}/scp-to-windows.sh 0 "${CALICO_HOME}/node/dist/windows/${CALICO_NODE_IMAGE}" 'c:\calico-node-windows.tar'
  ${ASO_DIR}/scp-to-windows.sh 0 "${CALICO_HOME}/cni-plugin/dist/windows/${CALICO_CNI_IMAGE}" 'c:\calico-cni-plugin-windows.tar'

  #Import images from locally built images
  ${WINDOWS_CONNECT_COMMAND} 'c:\bin\ctr.exe --namespace k8s.io images import --base-name calico/node-windows c:\calico-node-windows.tar --all-platforms'
  ${WINDOWS_CONNECT_COMMAND} 'c:\bin\ctr.exe --namespace k8s.io images import --base-name calico/cni-windows c:\calico-cni-plugin-windows.tar --all-platforms'

  ${KUBECTL} --kubeconfig="${KUBECONFIG}" annotate ds -n calico-system calico-node-windows unsupported.operator.tigera.io/ignore="true"
  ${KUBECTL} --kubeconfig="${KUBECONFIG}" patch ds -n calico-system calico-node-windows --patch-file "${SCRIPT_DIR}/calico-node-windows.yaml"

  echo "Waiting for calico-node-windows to be ready after image replacement..."
  ${KUBECTL} --kubeconfig="${KUBECONFIG}" rollout status ds -n calico-system calico-node-windows --timeout=600s
}

function start_test_infra(){
  # Enable felix debug logging, wait for felixconfiguration to exist first
  timeout --foreground 180 bash -c "while ! ${KUBECTL} --kubeconfig=${KUBECONFIG} wait felixconfiguration default --for=jsonpath='{.spec}' --timeout=30s; do sleep 5; done"
  ${KUBECTL} --kubeconfig="${KUBECONFIG}" patch felixconfiguration default --type merge --patch='{"spec":{"logSeverityScreen":"Debug"}}'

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

  # Get logs from windows pod
  ${KUBECTL} --kubeconfig="${KUBECONFIG}" logs -n calico-system -l k8s-app=calico-node-windows -c uninstall-calico > ./pod-logs/win-uninstall-calico.log || echo "Failed to get logs for win-uninstall-calico"
  ${KUBECTL} --kubeconfig="${KUBECONFIG}" logs -n calico-system -l k8s-app=calico-node-windows -c install-cni > ./pod-logs/win-install-cni.log || echo "Failed to get logs for win-install-cni"
  ${KUBECTL} --kubeconfig="${KUBECONFIG}" logs -n calico-system -l k8s-app=calico-node-windows -c node > ./pod-logs/win-node.log || echo "Failed to get logs for win-node"
  ${KUBECTL} --kubeconfig="${KUBECONFIG}" logs -n calico-system -l k8s-app=calico-node-windows -c felix > ./pod-logs/win-felix.log || echo "Failed to get logs for win-felix"

  # Get logs from linux pod
  ${KUBECTL} --kubeconfig="${KUBECONFIG}" logs -n calico-system -l k8s-app=calico-node -c calico-node > ./pod-logs/linux-calico-node.log || echo "Failed to get logs for linux-calico-node"

  ${KUBECTL} --kubeconfig="${KUBECONFIG}" get events -n demo --sort-by=.lastTimestamp > ./pod-logs/demo-events.log 2>&1 || echo "Failed to get events for demo"
  echo "================ demo events ================"
  cat ./pod-logs/demo-events.log || true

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
}

# Main execution
upload_fv_scripts
upload_calico_images
start_test_infra
run_windows_fv
get_logs
