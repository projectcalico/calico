// Copyright (c) 2026 Tigera, Inc. All rights reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package utils

import (
	"context"
	"fmt"
	"regexp"

	corev1 "k8s.io/api/core/v1"

	"k8s.io/kubernetes/test/e2e/framework"
	ctrlclient "sigs.k8s.io/controller-runtime/pkg/client"

	operatorv1 "github.com/projectcalico/calico/operator/api/v1"
)

// GetInstallation returns the operator Installation resource if available.
// Returns nil if the Installation resource cannot be retrieved (e.g., on
// manifest-based installs where the operator CRD may not exist).
func GetInstallation(cli ctrlclient.Client) *operatorv1.Installation {
	installation := &operatorv1.Installation{}
	err := cli.Get(context.Background(), ctrlclient.ObjectKey{Name: "default"}, installation)
	if err != nil {
		return nil
	}
	return installation
}

// InstallationConfig returns the defaulted installation config the operator publishes on the
// status. Nil if the cluster isn't operator managed, or if the operator hasn't reconciled yet.
func InstallationConfig(cli ctrlclient.Client) *operatorv1.InstallationSpec {
	installation := GetInstallation(cli)
	if installation == nil {
		return nil
	}
	return installation.Status.Computed
}

// UsesCalicoIPAM reports whether the cluster uses Calico IPAM. Defaults to true when the IPAM
// type can't be determined.
func UsesCalicoIPAM(cli ctrlclient.Client) bool {
	calico, known, _ := CalicoIPAM(cli)
	return calico || !known
}

// The manifests template the CNI config (e.g. an unquoted __CNI_MTU__), so it isn't valid
// JSON to parse; only the IPAM type is needed.
var cniIPAMType = regexp.MustCompile(`"ipam"\s*:\s*\{[^}]*?"type"\s*:\s*"([^"]+)"`)

// CalicoIPAM reports whether Calico IPAM hands out pod addresses, whether anything recorded
// the IPAM plugin at all, and which record decided it. The operator's computed Installation
// covers operator and Helm installs; a manifest install records the plugin in the CNI config
// it ships in kube-system/calico-config.
func CalicoIPAM(cli ctrlclient.Client) (calico, known bool, source string) {
	if config := InstallationConfig(cli); config != nil && config.CNI != nil && config.CNI.IPAM != nil && config.CNI.IPAM.Type != "" {
		t := config.CNI.IPAM.Type
		return t == operatorv1.IPAMPluginCalico, true, fmt.Sprintf("the Installation's IPAM plugin is %s", t)
	}
	cm := &corev1.ConfigMap{}
	err := cli.Get(context.Background(), ctrlclient.ObjectKey{Namespace: "kube-system", Name: "calico-config"}, cm)
	if err == nil {
		if m := cniIPAMType.FindStringSubmatch(cm.Data["cni_network_config"]); m != nil {
			return m[1] == "calico-ipam", true, fmt.Sprintf("kube-system/calico-config's CNI IPAM type is %s", m[1])
		}
	}
	return false, false, "neither a computed Installation nor kube-system/calico-config records the IPAM plugin"
}

// RequireBGPEnabled fails the test unless the operator installed the cluster with BGP
// networking enabled. Lanes whose clusters run in another networking mode must not
// provide BGP, which keeps these tests off them.
func RequireBGPEnabled(cli ctrlclient.Client) {
	config := InstallationConfig(cli)
	if config == nil {
		framework.Failf("No computed configuration on the Installation; is this cluster operator managed?")
	}
	network := config.CalicoNetwork
	if network == nil || network.BGP == nil || *network.BGP != operatorv1.BGPEnabled {
		framework.Failf("BGP is not enabled in this cluster, so the lane must not provide BGP")
	}
}
