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
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/kubernetes/test/e2e/framework"
	ctrlclient "sigs.k8s.io/controller-runtime/pkg/client"

	operatorv1 "github.com/projectcalico/calico/operator/api/v1"
)

// GetInstallation returns the operator Installation resource if available.
// Returns nil if the Installation resource cannot be retrieved (e.g., on
// manifest-based installs where the operator CRD may not exist).
func GetInstallation(cli ctrlclient.Client) *operatorv1.Installation {
	inst, _ := installation(context.Background(), cli)
	return inst
}

// installation is nil, with no error, when the cluster has no Installation or doesn't serve
// the kind at all.
func installation(ctx context.Context, cli ctrlclient.Client) (*operatorv1.Installation, error) {
	// The client retries an unserved kind for minutes, to outlast a calico-apiserver restart;
	// the operator's kinds are CRDs, so the mapper's answer is already final.
	gk := operatorv1.GroupVersion.WithKind("Installation").GroupKind()
	if _, err := cli.RESTMapper().RESTMapping(gk, operatorv1.GroupVersion.Version); meta.IsNoMatchError(err) {
		return nil, nil
	}
	inst := &operatorv1.Installation{}
	if err := cli.Get(ctx, ctrlclient.ObjectKey{Name: "default"}, inst); err != nil {
		if apierrors.IsNotFound(err) || meta.IsNoMatchError(err) {
			return nil, nil
		}
		return nil, err
	}
	return inst, nil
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
// type can't be determined, including when reading it fails.
func UsesCalicoIPAM(cli ctrlclient.Client) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	calico, known, _, err := CalicoIPAM(ctx, cli)
	return calico || !known || err != nil
}

// The manifests template the CNI config (e.g. an unquoted __CNI_MTU__), so it isn't valid
// JSON to parse. Every shipped config puts the ipam block's own "type" first, before any
// nested object that could carry another "type".
var cniIPAMType = regexp.MustCompile(`"ipam"\s*:\s*\{[^}]*?"type"\s*:\s*"([^"]+)"`)

// CalicoIPAM reports whether Calico IPAM hands out pod addresses, whether anything recorded
// the IPAM plugin at all, and which record decided it. The operator's computed Installation
// covers operator and Helm installs; a manifest install records the plugin in the CNI config
// it ships in kube-system/calico-config. An API error is returned rather than read as a
// missing record, so a stale calico-config left by a migration can't decide in its place.
func CalicoIPAM(ctx context.Context, cli ctrlclient.Client) (calico, known bool, source string, err error) {
	inst, err := installation(ctx, cli)
	if err != nil {
		return false, false, "", fmt.Errorf("reading the Installation: %w", err)
	}
	if inst != nil {
		if c := inst.Status.Computed; c != nil && c.CNI != nil && c.CNI.IPAM != nil && c.CNI.IPAM.Type != "" {
			t := c.CNI.IPAM.Type
			return t == operatorv1.IPAMPluginCalico, true, fmt.Sprintf("the Installation's IPAM plugin is %s", t), nil
		}
	}
	cm := &corev1.ConfigMap{}
	err = cli.Get(ctx, ctrlclient.ObjectKey{Namespace: "kube-system", Name: "calico-config"}, cm)
	if err != nil && !apierrors.IsNotFound(err) {
		return false, false, "", fmt.Errorf("reading kube-system/calico-config: %w", err)
	}
	if err == nil {
		if m := cniIPAMType.FindStringSubmatch(cm.Data["cni_network_config"]); m != nil {
			return m[1] == "calico-ipam", true, fmt.Sprintf("kube-system/calico-config's CNI IPAM type is %s", m[1]), nil
		}
	}
	return false, false, "neither a computed Installation nor kube-system/calico-config records the IPAM plugin", nil
}

// RequireBGPEnabled fails the test unless the operator installed the cluster with BGP
// networking enabled. Lanes whose clusters run in another networking mode should exclude
// the RequiresBGP label instead of running these tests.
func RequireBGPEnabled(cli ctrlclient.Client) {
	config := InstallationConfig(cli)
	if config == nil {
		framework.Failf("No computed configuration on the Installation; is this cluster operator managed?")
	}
	network := config.CalicoNetwork
	if network == nil || network.BGP == nil || *network.BGP != operatorv1.BGPEnabled {
		framework.Failf("BGP is not enabled in this cluster, so the lane should exclude the RequiresBGP label")
	}
}
