#!/usr/bin/env bash
# body_flannel-migration.sh - flannel-to-Calico migration test flow.
#
# Provisions a cluster, installs flannel + a CNI plugin helper, runs a basic
# connectivity smoke test, applies Calico + the flannel-migration job, waits
# for the migration to complete, then runs the full e2e suite on Calico.
#
# Both test runs go through phases/run_tests.sh, the same `make e2e-run` path
# body_standard.sh uses.
set -exo pipefail

PHASES="$(cd "$(dirname "$0")" && pwd)/phases"

echo "[INFO] starting job..."

export CNI_VERSION=${CNI_VERSION:-"v1.1.1"}
export DOCS_BASE=${DOCS_BASE:-"https://github.com/projectcalico/calico"}
export DOWNLEVEL_MANIFEST=${DOWNLEVEL_MANIFEST:-"https://github.com/projectcalico/calico/raw/release-${RELEASE_STREAM}/manifests/canal.yaml"}
export CALICO_MANIFEST=${CALICO_MANIFEST:-"manifests/flannel-migration/calico.yaml"}
export MIGRATION_MANIFEST=${MIGRATION_MANIFEST:-"manifests/flannel-migration/migration-job.yaml"}

if [ "${USE_HASH_RELEASE}" == "true" ]; then
  echo "[INFO] Using hash release for flannel migration"
  LATEST_HASHREL="https://latest-os.hashrelease.tools.tigera.net/${RELEASE_STREAM}.txt"
  echo "Checking ${LATEST_HASHREL} for latest hash release url..."
  DOCS_URL=$(curl --retry 9 --retry-all-errors -fsS ${LATEST_HASHREL})
  echo "Using $DOCS_URL for hash release base url"
else
  if [[ "${RELEASE_STREAM}" == "master" ]]; then
    echo "Cannot use latest release on master branch"
    exit 1
  else
    echo "[INFO] Using latest release for flannel migration"
    export DOCS_URL=$DOCS_BASE/raw/release-${RELEASE_STREAM}
  fi
fi

export BZ_LOCAL=${BZ_HOME}/.local
export KUBECONFIG=$BZ_LOCAL/kubeconfig
export PATH=$PATH:$BZ_LOCAL/bin

# Modern OSes no longer include br_netfilter by default, which breaks flannel.
# Only the kind cell runs flannel on this host, and the runner image has no
# modprobe, so a failed load warns rather than ending the job.
if [[ ! -d /sys/module/br_netfilter ]]; then
  echo "[INFO] installing br_netfilter..."
  sudo modprobe br_netfilter || echo "[WARN] could not load br_netfilter on the runner; only a kind cluster needs it here"
fi

mkdir -p "$BZ_LOGS_DIR"
cd "${BZ_HOME}"

# The pre-migration smoke run selects its own configs, so check those too.
SMOKE_E2E_CONFIG='ci-base.yaml suite/pre-migration-smoke.yaml cluster/ip-family/ipv4.yaml'
export E2E_PRECHECK_EXTRA_CONFIG="${SMOKE_E2E_CONFIG}"
source "${PHASES}/check_e2e_config.sh"
source "${PHASES}/provision.sh"

# Install bridge CNI plugin (needed by kube-flannel manifest).
kubectl apply -f - <<EOF
apiVersion: apps/v1
kind: DaemonSet
metadata:
  name: cni-installer
  namespace: kube-system
  labels:
    app: cni-installer
spec:
  selector:
    matchLabels:
      app: cni-installer
  template:
    metadata:
      labels:
        app: cni-installer
    spec:
      nodeSelector:
        kubernetes.io/os: linux
      hostNetwork: true
      terminationGracePeriodSeconds: 0
      tolerations:
        - effect: NoSchedule
          operator: Exists
        - key: CriticalAddonsOnly
          operator: Exists
        - effect: NoExecute
          operator: Exists
      terminationGracePeriodSeconds: 0
      priorityClassName: system-node-critical
      securityContext:
        seccompProfile:
          type: RuntimeDefault
      initContainers:
      - name: cni-installer
        image: quay.io/dosmith/cni-plugins:gen4
        command: ["/bin/bash", "-c", "cp -f /usr/src/plugins/bin/* /opt/cni/bin"]
        volumeMounts:
        - name: bindir
          mountPath: /opt/cni/bin
        securityContext:
          privileged: true
        resources:
          requests:
            cpu: 10m
            memory: 10Mi
      containers:
      - name: pause
        image: registry.k8s.io/pause
        resources:
          requests:
            cpu: 10m
            memory: 10Mi
      volumes:
      - name: bindir
        hostPath:
          path: /opt/cni/bin
EOF

# Update flannel.yaml to use the podCIDR that CRC sets up.
wget -O flannel.yaml "$DOWNLEVEL_MANIFEST"
sed -i "s?10.244.0.0/16?192.168.0.0/16?g" ./flannel.yaml
kubectl apply -f - < ./flannel.yaml
sleep 30 # wait for flannel to come up
kubectl get po -A -owide

# Run a basic services test to check that flannel networking is working. The
# job's own config selects the post-migration run, so override it here. Calico
# is not installed yet, so its component-log check has nothing to read.
# run_tests.sh exits when it finishes, hence a child shell.
E2E_TEST_CONFIG="${SMOKE_E2E_CONFIG}" STERN_CHECK=DISABLED bash "${PHASES}/run_tests.sh"

# A post-migration run that never reaches Ginkgo must not publish these passes.
rm -rf "${REPORT_DIR}/junit.xml" "${CI_HOME}/${CI_GIT_DIR}/report/junit.xml" \
  "${REPORT_DIR}/junit-capability.xml" "${CI_HOME}/${CI_GIT_DIR}/report/junit-capability.xml" \
  "${CI_HOME}/${CI_GIT_DIR}/report/report.json" "${CI_HOME}/${CI_GIT_DIR}/report/sandcat" \
  "${HOME}/.sandcat-analyzed"

kubectl delete -n kube-system ds cni-installer || true  # remove the CNI installer daemonset
kubectl apply -f "$DOCS_URL/$CALICO_MANIFEST"
wget -O calico-migration.yaml "$DOCS_URL/$MIGRATION_MANIFEST"
kubectl apply -f - < ./calico-migration.yaml
sleep 5  # make sure the job has started before we check its status
kubectl -n kube-system get jobs flannel-migration
kubectl -n kube-system describe jobs flannel-migration
kubectl get po -A -owide
kubectl wait --for=condition=complete --timeout=600s -n kube-system job/flannel-migration
kubectl -n kube-system get jobs flannel-migration
kubectl -n kube-system describe jobs flannel-migration
kubectl -n kube-system logs -l k8s-app=flannel-migration-controller --tail=-1
kubectl get po -A -owide

# A migration that finds nothing to migrate still completes, so require Calico on every node.
kubectl -n kube-system rollout status ds/calico-node --timeout=5m
nodes=$(kubectl get nodes --no-headers | wc -l)
ready=$(kubectl -n kube-system get ds calico-node -o jsonpath='{.status.numberReady}')
if [[ "${ready}" != "${nodes}" ]]; then
  echo "[ERROR] calico-node is ready on ${ready:-0} of ${nodes} nodes after migration"
  exit 1
fi

# Delete the migration job because the presence of a non-Running pod in
# kube-system upsets the e2es.
kubectl -n kube-system delete job/flannel-migration || true
kubectl -n kube-system delete po -l k8s-app=flannel-migration-controller || true

# Run e2e on uplevel calico. Nothing serves projectcalico.org/v3 after migration, so
# always use the calicoctl pod, not the prologue's "binary" default.
export CALICOCTL_INSTALL_TYPE=k8s-pod
# Take calicoctl from the same release as the Calico applied above.
export DOCS_MANIFEST_URL="${DOCS_MANIFEST_URL:-${DOCS_URL%/}/manifests}"
source "${PHASES}/run_tests.sh"
