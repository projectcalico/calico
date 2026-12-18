#!/bin/bash

set -e

export LC_ALL=C

# Filter out Helm symlink warnings (walk.go).  The charts/calico directory
# intentionally uses symlinks to reference CRDs and admission configs from
# their source-of-truth locations; the warnings are noise.
exec 2> >(grep --line-buffered -v 'walk\.go.*symbolic link' >&2)

# This script updates the manifests in this directory using helm.
# Values files for the manifests in this directory can be found in
# ../calico/charts/values.

# Helm binary to use. Default to the one installed by the Makefile.
HELM=${HELM:-../bin/helm}

# yq binary to use. Default to the one installed by the Makefile.
YQ=${YQ:-../bin/yq}

if [[ ! -f $HELM ]]; then
  echo "[ERROR] Helm binary ${HELM} not found."
  exit 1
fi
if [[ ! -f $YQ ]]; then
  echo "[ERROR] yq binary ${YQ} not found."
  exit 1
fi

# Get versions to install.
defaultCalicoVersion=$($YQ .version <../charts/calico/values.yaml)
CALICO_VERSION=${PRODUCT_VERSION:-$defaultCalicoVersion}

defaultRegistry=$($YQ .node.registry <../charts/calico/values.yaml)
REGISTRY=${REGISTRY:-$defaultRegistry}

defaultOperatorVersion=$($YQ .tigeraOperator.version <../charts/tigera-operator/values.yaml)
OPERATOR_VERSION=${OPERATOR_VERSION:-$defaultOperatorVersion}

defaultOperatorRegistry=$($YQ .tigeraOperator.registry <../charts/tigera-operator/values.yaml)
OPERATOR_REGISTRY=${OPERATOR_REGISTRY_OVERRIDE:-$defaultOperatorRegistry}

defaultOperatorImage=$($YQ .tigeraOperator.image <../charts/tigera-operator/values.yaml)
OPERATOR_IMAGE=${OPERATOR_IMAGE_OVERRIDE:-$defaultOperatorImage}

NON_HELM_MANIFEST_IMAGES="node-windows calico"

echo "Generating manifests for Calico=$CALICO_VERSION and tigera-operator=$OPERATOR_VERSION"

##########################################################################
# Build the operator manifest.
##########################################################################
cat <<EOF > tigera-operator.yaml
apiVersion: v1
kind: Namespace
metadata:
  name: tigera-operator
  labels:
    name: tigera-operator
    pod-security.kubernetes.io/enforce: privileged
EOF

${HELM} -n tigera-operator template \
	--no-hooks \
	--set installation.enabled=false \
	--set apiServer.enabled=false \
	--set whisker.enabled=false \
	--set goldmane.enabled=false \
	--set tigeraOperator.version=$OPERATOR_VERSION \
	--set tigeraOperator.image=$OPERATOR_IMAGE \
	--set tigeraOperator.registry=$OPERATOR_REGISTRY \
	--set calicoctl.tag=$CALICO_VERSION \
	--set calicoctl.image=$REGISTRY/calico \
	../charts/tigera-operator >> tigera-operator.yaml

##########################################################################
# Build CRD manifest.
#
# This manifest is used in "Calico the hard way" documentation.
##########################################################################
echo "# CustomResourceDefinitions for Calico the Hard Way" > crds.yaml
for FILE in $(ls ../charts/calico/crds/*.yaml | xargs -n1 basename); do
	${HELM} template ../charts/calico \
		--include-crds \
		--show-only "crds/$FILE" \
		--set version=$CALICO_VERSION \
		--set calico.registry=$REGISTRY \
		--set node.registry=$REGISTRY \
		--set flannelMigration.registry=$REGISTRY \
		-f ../charts/values/calico.yaml >> crds.yaml
done

##########################################################################
# Build manifest which includes both Calico and Operator CRDs.
##########################################################################
# The operator CRDs a Calico install ships come from the operator's own generated
# copies. A test asserts this list matches what the operator installs.
OPERATOR_CRD_DIR=../operator/pkg/crds/operator
append_operator_crds() {
	local out=$1
	for FILE in $(grep -v '^#' ../operator/pkg/crds/calico_operator_crds.txt); do
		echo "---" >> $out
		echo "# Source: operator/pkg/crds/operator/$FILE" >> $out
		cat $OPERATOR_CRD_DIR/$FILE >> $out
	done
}

echo "# crd.projectcalico.org/v1 and operator.tigera.io/v1 APIs" > v1_crd_projectcalico_org.yaml
append_operator_crds v1_crd_projectcalico_org.yaml
for FILE in $(ls ../charts/crd.projectcalico.org.v1/templates/calico/*.yaml | xargs -n1 basename); do
	${HELM} template \
		--show-only templates/calico/$FILE \
		--set version=$CALICO_VERSION \
		../charts/crd.projectcalico.org.v1 >> v1_crd_projectcalico_org.yaml
done

# A crd.projectcalico.org/v1 cluster moves to v3 CRDs through a DatastoreMigration,
# so the v1 bundle carries its CRD too.
${HELM} template \
	--show-only templates/migration.projectcalico.org_datastoremigrations.yaml \
	--set version=$CALICO_VERSION \
	../charts/crd.projectcalico.org.v1 >> v1_crd_projectcalico_org.yaml

# Maintain legacy operator-crds.yaml for a while.
cp v1_crd_projectcalico_org.yaml operator-crds.yaml

# Clusters whose v1 CRDs predate the bundle above install the DatastoreMigration
# CRD as its own step, so it is also published as a standalone manifest.
cp ../kube-controllers/pkg/apis/migration/v1/crd/migration.projectcalico.org_datastoremigrations.yaml \
	migration.projectcalico.org_datastoremigrations.yaml

# MutatingAdmissionPolicy is v1 on Kubernetes 1.36 and later, and v1beta1 on 1.34 and 1.35.
generate_v3_bundle() {
	local out=$1
	local map_version=$2
	echo "# projectcalico.org/v3 and operator.tigera.io/v1 APIs" > $out

	# The chart links the operator CRDs in for Helm installs; append_operator_crds adds them here.
	for FILE in $(ls ../charts/projectcalico.org.v3/templates/*.yaml | xargs -n1 basename | grep -v '^operator\.tigera\.io_'); do
		${HELM} template \
			--show-only templates/$FILE \
			--set version=$CALICO_VERSION \
			--api-versions admissionregistration.k8s.io/$map_version/MutatingAdmissionPolicy \
			../charts/projectcalico.org.v3 >> $out
	done
	append_operator_crds $out
	for FILE in $(ls ../charts/projectcalico.org.v3/templates/calico/*.yaml | xargs -n1 basename); do
		${HELM} template \
			--show-only templates/calico/$FILE \
			--set version=$CALICO_VERSION \
			../charts/projectcalico.org.v3 >> $out
	done
}
generate_v3_bundle v3_projectcalico_org.yaml v1
generate_v3_bundle v3_projectcalico_org-v1beta1.yaml v1beta1

##########################################################################
# Build Calico manifests.
#
# To add a new manifest to this directory, define
# a new values file in ../charts/values/
##########################################################################
VALUES_FILES=$(cd ../charts/values && find . -type f -name "*.yaml")

for FILE in $VALUES_FILES; do
	echo "Generating manifest from charts/values/$FILE"
	${HELM} -n kube-system template \
		../charts/calico \
		--set version=$CALICO_VERSION \
		--api-versions admissionregistration.k8s.io/v1/MutatingAdmissionPolicy \
		-f ../charts/values/$FILE > $FILE
done

# Only calico-v3-crds.yaml gets a v1beta1 build, for its v3 admission policies. The other manifests
# carry strip-cni-annotations at v1 only: on Kubernetes 1.34 and 1.35 that document fails to apply,
# and pods created with the protected CNI annotations are refused instead of having them stripped.
${HELM} -n kube-system template \
	../charts/calico \
	--set version=$CALICO_VERSION \
	--api-versions admissionregistration.k8s.io/v1beta1/MutatingAdmissionPolicy \
	-f ../charts/values/calico-v3-crds.yaml > calico-v3-crds-v1beta1.yaml

##########################################################################
# Build tigera-operator manifests for OCP.
#
# OCP requires resources in their own yaml files, so output to a dir.
# Then do a bit of cleanup to reduce the directory depth to 1.
##########################################################################
${HELM} template \
	-n tigera-operator \
	../charts/tigera-operator/ \
	--output-dir ocp \
	--no-hooks \
	--set installation.kubernetesProvider=OpenShift \
	--set installation.enabled=false \
	--set apiServer.enabled=false \
	--set goldmane.enabled=false \
	--set whisker.enabled=false \
	--set tigeraOperator.image=$OPERATOR_IMAGE \
	--set tigeraOperator.version=$OPERATOR_VERSION \
	--set tigeraOperator.registry=$OPERATOR_REGISTRY \
	--set calicoctl.image=$REGISTRY/calico \
	--set calicoctl.tag=$CALICO_VERSION
# The first two lines are a newline and a yaml separator - remove them.
find ocp/tigera-operator -name "*.yaml" -print0 | xargs -0 sed -i -e 1,2d
mv $(find ocp/tigera-operator -name "*.yaml") ocp/ && rm -r ocp/tigera-operator

# Generating the upgrade manifest for OCP.
# It excludes files specific to configuring the BPF dataplane, CRs (03-cr-*) and CRDs to maintain compatibility and not change the existing configuration in already installed clusters.
OCP_VALUES_FILES=$(ls ocp | grep -v -e '01-configmap-kubernetes-services-endpoint\.yaml' -e '02-configmap-calico-resources\.yaml' -e '^03-cr-' -e 'cluster-network-operator\.yaml' -e '\.*crd\.*' -e 'mutatingadmissionpolicy')
rm -f tigera-operator-ocp-upgrade.yaml
for FILE in $OCP_VALUES_FILES; do
  cat "ocp/$FILE" >> tigera-operator-ocp-upgrade.yaml
  echo -e "---" >> tigera-operator-ocp-upgrade.yaml  # Add separator
done

##########################################################################
# Replace image registry and/or versions for "static" Calico manifests.
##########################################################################
echo "Replacing image versions for static manifests"
for img in $NON_HELM_MANIFEST_IMAGES; do
  new_img=${REGISTRY}/${img}
  echo "Update $img image to $new_img:$CALICO_VERSION"
  find . -type f -exec sed -i "s|image: [a-zA-Z0-9/._:-]*/${img}:[A-Za-z0-9_.-]*|image: ${new_img}:$CALICO_VERSION|g" {} \;
done

# Version the manifest header comments, which carry no "image:" prefix.
find . -type f -name "*.yaml" -exec sed -i -E \
  -e "s|^(#[[:space:]]+)calico/calico:[A-Za-z0-9_.-]*|\1calico/calico:$CALICO_VERSION|g" \
  -e "s|^(#[[:space:]]*Calico Version[[:space:]]+)[A-Za-z0-9_.-]*|\1$CALICO_VERSION|g" \
  -e "s|^(#[[:space:]]*https://\S*/releases#)[A-Za-z0-9_.-]*|\1$CALICO_VERSION|g" {} \;
