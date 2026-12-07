// Copyright (c) 2025-2026 Tigera, Inc. All rights reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package describe

import (
	"fmt"
	"strings"

	"github.com/onsi/ginkgo/v2"
	"k8s.io/kubernetes/test/e2e/framework"
)

// CalicoDescribe is a SIGDescribe for the Calico e2e tests.
var CalicoDescribe = framework.SIGDescribe("calico")

type Team string

const (
	Core Team = "CORE"
)

// TODO: We shouldn't need a Team label - we can maintain a mapping of feature / category -> team.
func WithTeam(team Team) any {
	return framework.WithLabel(fmt.Sprintf("Team:%s", team))
}

// TODO: These categories are largely inherited from organically grown feature categories.
//
//	Is this really the right breakdown?
type Category string

const (
	// Policy is used for tests that verify policy enforcement behavior in the dataplane.
	Policy        Category = "Policy"
	Configuration Category = "Configuration"
	Operator      Category = "Operator"
	Networking    Category = "Networking"
)

func WithCategory(cat Category) any {
	return framework.WithLabel(fmt.Sprintf("Category:%s", cat))
}

// features is the set of high level features that are tested by the e2e tests.
// All tests must be marked with one of these features.
//
// If you are unsure which feature to use, please ask!
var features = map[string]bool{
	"NetworkPolicy":        true,
	"Tiered-Policy":        true,
	"IPPool":               true,
	"IPAM":                 true,
	"AutoHEPs":             true,
	"Host-Protection":      true,
	"HostPorts":            true,
	"OwnerReferences":      true,
	"MTU":                  true,
	"Maglev":               true,
	"BGPPeer":              true,
	"IPIP":                 true,
	"Tiered-RBAC":          true,
	"Pods":                 true,
	"QoS":                  true,
	"Datapath":             true,
	"IngressGateway":       true,
	"Istio":                true,
	"KubeVirt":             true,
	"Wireguard":            true,
	"Flow-Logs":            true,
	"ClusterNetworkPolicy": true,
	"Operator":             true,
}

// RequiresRealKubeVirt marks tests that need a real KubeVirt installation with
// actual QEMU-backed VMs. Tests with this label require a guest OS that boots
// and runs services (e.g., TCP servers via cloud-init) and cannot run against
// MockVirt/simulated KubeVirt on KIND clusters.
func RequiresRealKubeVirt() any {
	return framework.WithLabel("RequiresRealKubeVirt")
}

// RequiresMockVirt marks tests that can only run on clusters with MockVirt
// (simulated KubeVirt). These tests use MockVirt-specific infrastructure such
// as local Docker containers for eBGP peering and only validate ICMP-level
// connectivity (no guest OS). Exclude on real KubeVirt clusters via the
// RequiresMockVirt label in the test config.
func RequiresMockVirt() any {
	return framework.WithLabel("RequiresMockVirt")
}

// RequiresCalicoAPIServer marks tests that depend on the aggregated Calico API
// server (calico-apiserver) being deployed. In v3 CRD mode, Calico resources
// are served directly by the K8s CRD controller, and GET/LIST/WATCH requests
// bypass tier RBAC entirely because the admission webhook only covers mutating
// operations. These tests verify read-path tier RBAC enforcement, which only
// works when the aggregated API server is handling requests.
func RequiresCalicoAPIServer() any {
	return framework.WithLabel("RequiresCalicoAPIServer")
}

// RequiresV3CRDs marks tests that need kube-apiserver to serve projectcalico.org/v3
// itself, from the v3 CRDs. Tests that disable the BGP mesh withdraw the route to the
// calico-apiserver pod, so on a lane running the aggregated API server they lose the
// Calico API mid-test and cannot restore the mesh. Exclude it on those lanes.
func RequiresV3CRDs() any {
	return framework.WithLabel("RequiresV3CRDs")
}

// RequiresNoEncap marks tests that require unencapsulated traffic to function.
// This is typically used for tests that verify BGP functionality without IPIP, or other similar tests.
// Such tests must be run on clusters that support unencapsulated traffic, such as bare-metal clusters
// or cloud clusters with appropriate configuration.
func RequiresNoEncap() any {
	return framework.WithLabel("NoEncap")
}

// RequiresVXLAN marks tests that need the cluster's pod traffic to cross nodes
// over VXLAN, such as checks on the vxlan.calico device. Exclude it on lanes
// that route unencapsulated or over IPIP.
func RequiresVXLAN() any {
	return framework.WithLabel("Encap:VXLAN")
}

// RequiresDualStack marks tests that need pods to have both an IPv4 and an IPv6
// address. Exclude it on single-stack lanes.
func RequiresDualStack() any {
	return framework.WithLabel("IPFamily:Dual")
}

// RequiresGoldmane marks tests that depend on Goldmane (and Whisker) being installed
// in the cluster. These tests read flow logs via the Whisker API, which requires
// the Goldmane flow aggregation backend. Skip on clusters without Goldmane
// via --ginkgo.skip=RequiresGoldmane.
func RequiresGoldmane() any {
	return framework.WithLabel("RequiresGoldmane")
}

// RequiresBGPMesh marks tests that depend on the BGP node-to-node mesh being the sole
// routing mechanism. These tests disable the mesh and expect connectivity to break, which
// only works when there's no other routing path (e.g., VXLAN). Skip these on VXLAN clusters
// via --ginkgo.skip=RequiresBGPMesh.
func RequiresBGPMesh() any {
	return framework.WithLabel("RequiresBGPMesh")
}

// RequiresBGP marks tests that need Calico to be doing BGP at all, i.e. BIRD is
// running and programming routes. Weaker than RequiresBGPMesh, which additionally
// needs the node-to-node mesh to be the *only* routing path.
//
// Clusters that fail this: Felix routing (no BIRD), and managed clusters using
// their provider's CNI (AzureVNET, AmazonVPC), where Calico runs policy-only.
// Carry this rather than leaving each config to know which spec files are
// BGP-shaped -- that knowledge was previously spread across every lane.
func RequiresBGP() any {
	return framework.WithLabel("RequiresBGP")
}

// RequiresOperator marks tests that need an operator-managed cluster: they create a
// CR for tigera-operator to reconcile, or read an operator resource such as the
// Installation. Manifest-installed clusters (INSTALLER=manual/packaged, i.e. a
// MANIFEST_FILE like calico.yaml) have neither, so such a test fails or waits out
// its timeout rather than skipping.
func RequiresOperator() any {
	return framework.WithLabel("RequiresOperator")
}

// RequiresCalicoIPAM marks tests that need Calico to be the IPAM plugin. Clusters
// running a provider's CNI and IPAM (AWS VPC, Azure, GKE host-local) keep no
// Calico IPAM state for these specs to read.
func RequiresCalicoIPAM() any {
	return framework.WithLabel("RequiresCalicoIPAM")
}

// RequiresCalicoCNI marks tests that need Calico as the CNI plugin, not a provider's
// (AWS VPC, Azure, GKE).
func RequiresCalicoCNI() any {
	return framework.WithLabel("RequiresCalicoCNI")
}

// IsFeature reports whether WithFeature accepts name, for callers that must
// validate before ginkgo is running (WithFeature fails the spec instead).
func IsFeature(name string) bool {
	return features[name]
}

// WithFeature marks tests as verifying a specific feature.
func WithFeature(feature string) any {
	if !features[feature] {
		framework.Failf("%s is not a supported feature", feature)
	}
	return framework.WithLabel(fmt.Sprintf("Feature:%s", feature))
}

// WithNoTierPrefix marks tests that use bare policy names (without tier prefix).
// This naming style is only supported in v3.32+. Older branches should skip
// these tests via -skip=NoTierPrefix.
func WithNoTierPrefix() any {
	return framework.WithLabel("NoTierPrefix")
}

// WithWindows marks tests that can run on clusters with Windows nodes.
func WithWindows() any {
	return framework.WithLabel("RunsOnWindows")
}

// RequiresAzure marks tests that can only run on Azure.
func RequiresAzure() any {
	return framework.WithLabel("RequiresAzure")
}

// RequiresAWS marks tests that can only run on AWS.
func RequiresAWS() any {
	return framework.WithLabel("RequiresAWS")
}

// WithExternalNode marks tests that require an external node outside of the base cluster,
// and additional configuration passed to the e2e code in order to run commands on that node.
func WithExternalNode() any {
	return framework.WithLabel("ExternalNode")
}

// RequiresAzureIPAM marks tests that require a cluster with Azure IPAM.
func RequiresAzureIPAM() any {
	return framework.WithLabel("AzureIPAM")
}

// RequiresRKE2 marks tests that require an RKE2 environment.
func RequiresRKE2() any {
	return framework.WithLabel("RunsOnRKE2")
}

// RequiresRKE marks tests that require RHEL nodes.
func RequiresRHEL() any {
	return framework.WithLabel("RunsOnRHEL")
}

// RequiresXtables marks tests that only work on xtables-based dataplanes
// (iptables or nftables). These tests exercise behavior that doesn't exist
// on BPF or VPP dataplanes. Exclude on BPF clusters via the RequiresXtables
// label in the test config.
func RequiresXtables() any {
	return framework.WithLabel("RequiresXtables")
}

// WithSmokeTest marks tests that are considered smoke tests.
// A Smoke test must pass in under a minute, and is expected to pass on all platforms regardless of configuration.
func WithSmokeTest() any {
	return framework.WithLabel("SmokeTest")
}

// Dataplane defines a dataplane requirement.
type Dataplane string

const (
	BPF Dataplane = "BPF"
	LB  Dataplane = "LB"
)

func WithDataplane(d Dataplane) any {
	return framework.WithLabel(fmt.Sprintf("Dataplane:%s", d))
}

// WithObserve marks tests that may be obsolete or insuitable for e2e testing.
// These are tests that either are duplicated by another e2e test, are suitably covered via UTs / FVs, or
// just generally don't apply to the current state of the codebase.
func WithObserve() any {
	return framework.WithLabel("Observe")
}

// Import of framework functions to keep imports in test files simpler.
var (
	WithSerial     = framework.WithSerial
	WithDisruptive = framework.WithDisruptive
)

// IncludesFocus returns true if the focus string used to run the tests includes the given substring.
// This is useful to allow tests to modify their behavior based on whether or not they are being focused. For example,
// tests should not self-skip if they are actively focused.
func IncludesFocus(s string) bool {
	suiteConfig, _ := ginkgo.GinkgoConfiguration()
	for _, focus := range suiteConfig.FocusStrings {
		if strings.Contains(focus, s) {
			return true
		}
	}
	return false
}
