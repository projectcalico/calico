#!/usr/bin/env bash
# migrate.sh - optional cluster modifications before tests run.
#
# Handles three independent migration/upgrade workflows, each gated on its
# own env var:
#   OPERATOR_MIGRATE     - run the operator migration script
#     (see https://projectcalico.docs.tigera.io/maintenance/operator-migration)
#   DESIRED_POLICY       - run the AKS migration add-on
#     (see https://docs.tigera.io/calico/latest/getting-started/kubernetes/managed-public-cloud/aks-migrate)
#   UPLEVEL_RELEASE_STREAM - run bz upgrade
#   DOWNGRADE_RELEASE_STREAM - after the upgrade, roll back to this stream
#     (DOWNGRADE_RELEASE_PATCH, or the patch originally installed)
#
# Required env:
#   BZ_LOGS_DIR, CI_HOME, CI_GIT_DIR (and BZ_LOCAL_DIR for an upgrade)
# Optional env:
#   VERBOSE
#
# Sourced from body_*.sh.

for _var in BZ_LOGS_DIR CI_HOME CI_GIT_DIR; do
  if [[ -z "${!_var}" ]]; then echo "[ERROR] ${_var} is required but not set"; exit 1; fi
done

if [[ -n "${OPERATOR_MIGRATE}" ]]; then
  "${CI_HOME}/${CI_GIT_DIR}/.argoci/scripts/test_scripts/operator_migrate.sh" \
    |& tee >(gzip --stdout > "${BZ_LOGS_DIR}/operator_migrate.log.gz")
fi

if [[ -n "${DESIRED_POLICY}" ]]; then
  echo "[INFO] starting AKS migration..."
  bz addons run aks-migrate:setup
fi

# upgrade_kubectl - the host shell never exports KUBECONFIG; only the e2e
# container gets one.
upgrade_kubectl() {
  KUBECONFIG="${BZ_LOCAL_DIR}/kubeconfig" "${BZ_LOCAL_DIR}/bin/kubectl" "$@"
}

# record_upgrade_window - tell the upgrade scenarios' verify specs when the
# upgrade ran; they read this ConfigMap by name. Called with no argument at the
# start, and with the result (and any downgrade result) at the end.
record_upgrade_window() {
  local args=(--from-literal=start="${_upgrade_start}")
  if [[ -n "${1:-}" ]]; then
    args+=(--from-literal=end="$(date -u +%Y-%m-%dT%H:%M:%SZ)" --from-literal=result="$1")
  fi
  if [[ -n "${2:-}" ]]; then
    args+=(--from-literal=downgrade="$2")
  fi
  if ! { upgrade_kubectl create namespace e2e-upgrade-system --dry-run=client -o yaml | upgrade_kubectl apply -f - >/dev/null &&
         upgrade_kubectl -n e2e-upgrade-system create configmap upgrade-window "${args[@]}" --dry-run=client -o yaml \
           | upgrade_kubectl apply -f - >/dev/null; }; then
    echo "[WARN] could not record the upgrade window; upgrade scenarios will fail to verify"
  fi
}

# wait_for_rollout - the window must end when Calico has finished rolling out,
# not when bz returns, or probes would be judged mid-rollout.
wait_for_rollout() {
  local ns img rc=0 deadline=$(( $(date +%s) + 600 ))
  # The operator rewrites calico-node some time after bz returns. Until then
  # the old DaemonSet reports rolled out and every check below passes at once.
  # A failed read prints nothing, which must not pass for a new image.
  if [[ -n "${_pre_image}" ]]; then
    until img="$(calico_node_image || true)"; [[ -n "${img}" && "${img}" != "${_pre_image}" ]]; do
      if (( $(date +%s) > deadline )); then
        echo "[ERROR] calico-node still runs ${_pre_image} 10 minutes after bz upgrade"
        return 1
      fi
      sleep 5
    done
  else
    echo "[WARN] couldn't read calico-node's image before the upgrade; the window may end before the rollout starts"
  fi
  # A transient read error must not settle on the wrong namespace.
  until ns="$(calico_ns)"; do
    if (( $(date +%s) > deadline )); then
      echo "[ERROR] no calico-node DaemonSet in calico-system or kube-system"
      return 1
    fi
    sleep 5
  done
  upgrade_kubectl -n "${ns}" rollout status ds/calico-node --timeout=15m || rc=1
  upgrade_kubectl -n "${ns}" rollout status deploy/calico-kube-controllers --timeout=15m || rc=1
  if upgrade_kubectl -n "${ns}" get deploy calico-typha >/dev/null 2>&1; then
    upgrade_kubectl -n "${ns}" rollout status deploy/calico-typha --timeout=15m || rc=1
  fi
  # Only the statuses covering the dataplane and the API scenarios use; a
  # degraded optional component (goldmane, whisker) is for the tests to report,
  # not a reason to stop the job.
  # Available stays True from before the upgrade while the operator is still
  # progressing, so it alone says nothing about the rollout.
  local ts
  for ts in calico apiserver; do
    if upgrade_kubectl get tigerastatus "${ts}" >/dev/null 2>&1; then
      upgrade_kubectl wait tigerastatus "${ts}" --for=condition=Progressing=False --timeout=15m || rc=1
      upgrade_kubectl wait tigerastatus "${ts}" --for=condition=Available --timeout=15m || rc=1
    fi
  done
  return ${rc}
}

calico_ns() {
  local ns
  for ns in calico-system kube-system; do
    if upgrade_kubectl -n "${ns}" get ds calico-node >/dev/null 2>&1; then echo "${ns}"; return 0; fi
  done
  return 1
}

calico_node_image() {
  upgrade_kubectl -n "$(calico_ns)" get ds calico-node -o jsonpath='{.spec.template.spec.containers[?(@.name=="calico-node")].image}' 2>/dev/null
}

# prepare_downgrade_from_334 - the "Downgrade from 3.34" steps in the upgrade
# notes (operations/upgrading/upgrade-notes). Without them the older CNP CRD is
# rejected (v1beta1 stays in storedVersions) and v3.34's admission policies
# deny the older CNI plugin on every pod sandbox. Output goes to stderr.
prepare_downgrade_from_334() {
  local crd=clusternetworkpolicies.policy.networking.k8s.io
  # Stopped first, or it would re-create what the next steps change.
  upgrade_kubectl -n tigera-operator scale deployment tigera-operator --replicas=0 || return 1
  upgrade_kubectl patch crd "${crd}" --type=json -p '[
    {"op":"test","path":"/spec/versions/0/name","value":"v1alpha2"},
    {"op":"replace","path":"/spec/versions/0/storage","value":true},
    {"op":"replace","path":"/spec/versions/1/storage","value":false}
  ]' || return 1
  # replace refuses an empty list, which is why the docs make this step optional.
  if [[ -n "$(upgrade_kubectl get clusternetworkpolicies -o name)" ]]; then
    upgrade_kubectl get clusternetworkpolicies -o json | upgrade_kubectl replace -f - || return 1
  fi
  upgrade_kubectl patch crd "${crd}" --subresource=status --type=merge \
    -p '{"status":{"storedVersions":["v1alpha2"]}}' || return 1
  upgrade_kubectl delete validatingadmissionpolicybinding,validatingadmissionpolicy --ignore-not-found \
    protect-cni-annotations.projectcalico.org protect-aws-vpc-annotations.projectcalico.org || return 1
  # --ignore-not-found doesn't cover a resource type the server lacks.
  if upgrade_kubectl api-resources -o name | grep -qx 'mutatingadmissionpolicies.admissionregistration.k8s.io'; then
    upgrade_kubectl delete mutatingadmissionpolicybinding,mutatingadmissionpolicy --ignore-not-found \
      strip-cni-annotations.projectcalico.org || return 1
  fi
}

# run_downgrade - roll the upgraded cluster back the way the docs tell a user
# to: the preparation a downgrade from 3.34 needs, then bz applies the older
# release's operator CRDs and tigera-operator.yaml. Prints only the result for
# the upgrade window; everything else goes to stderr.
run_downgrade() {
  local patch="${DOWNGRADE_RELEASE_PATCH:-}" rc=0 key tag
  # By default, back to exactly what was installed, so a patch released
  # mid-run can't change the target. Taken from the image that ran, since bz
  # records an empty patch when the cell didn't pin one.
  if [[ -z "${patch}" && "${DOWNGRADE_RELEASE_STREAM}" == "${RELEASE_STREAM}" ]]; then
    tag="${_installed_image##*:}"
    if [[ "${tag}" =~ ^${RELEASE_STREAM//./\\.}\.([0-9]+)$ ]]; then
      patch="${BASH_REMATCH[1]}"
    else
      echo "[ERROR] can't tell the installed ${RELEASE_STREAM} patch from calico-node image '${_installed_image}'" >&2
      echo "failed (installed patch unknown)"
      return
    fi
  fi
  # bz appends these on every upgrade, and a second copy is a duplicate YAML
  # key that stops it parsing the profile.
  for key in PRODUCT RELEASE_STREAM RELEASE_PATCH DOCS_MANIFEST_URL RELEASE_ARTIFACTS_URL DOCS_URL; do
    "${BZ_LOCAL_DIR}/bin/yq" d -i Taskvars.yml "DOWNLEVEL_${key}" >&2 || true
  done
  if [[ "$(printf '%s\n' "${DOWNGRADE_RELEASE_STREAM}" v3.34 | sort -V | head -1)" != v3.34 ]]; then
    echo "[INFO] preparing the cluster for a downgrade from 3.34..." >&2
    if ! prepare_downgrade_from_334 >&2; then
      echo "failed (downgrade preparation)"
      return
    fi
  fi
  echo "[INFO] downgrading to ${DOWNGRADE_RELEASE_STREAM}${patch:+.${patch}}..." >&2
  _pre_image="$(calico_node_image || true)"
  UPLEVEL_RELEASE_STREAM="${DOWNGRADE_RELEASE_STREAM}" UPLEVEL_RELEASE_PATCH="${patch}" UPLEVEL_PRE_RELEASE=false \
    bz upgrade ${VERBOSE} |& tee >(gzip --stdout > "${BZ_LOGS_DIR}/downgrade.log.gz") >&2 || rc=$?
  if [[ ${rc} -ne 0 ]]; then
    echo "failed (bz upgrade, rc=${rc})"
  # The older manifest scales the operator back up; the docs' last check.
  elif ! upgrade_kubectl -n tigera-operator rollout status deployment tigera-operator --timeout=5m >&2; then
    echo "failed (tigera-operator not running)"
  elif ! wait_for_rollout >&2; then
    echo "failed (rollout didn't settle)"
  else
    echo "succeeded"
  fi
}

if [[ -n "${UPLEVEL_RELEASE_STREAM}" ]]; then
  echo "[INFO] starting bz upgrade..."
  _pre_image="$(calico_node_image || true)"
  _installed_image="${_pre_image}"
  _upgrade_start="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  record_upgrade_window
  _upgrade_rc=0
  bz upgrade ${VERBOSE} |& tee >(gzip --stdout > "${BZ_LOGS_DIR}/upgrade.log.gz") || _upgrade_rc=$?
  if [[ ${_upgrade_rc} -ne 0 ]]; then
    record_upgrade_window failed
    exit ${_upgrade_rc}
  fi
  # A slow rollout still runs the suite, so the failure shows what the cluster
  # looks like; each scenario's verify fails on the recorded window.
  _result=succeeded
  if ! wait_for_rollout; then
    echo "[ERROR] Calico didn't finish rolling out after bz upgrade"
    _result=failed
  fi
  if [[ -n "${DOWNGRADE_RELEASE_STREAM:-}" ]]; then
    # A failed downgrade doesn't stop the job: the downgrade scenarios' verify
    # specs report it, with what the cluster looks like afterwards.
    record_upgrade_window "${_result}" "$(run_downgrade)"
  else
    record_upgrade_window "${_result}"
  fi
fi
