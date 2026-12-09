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

package scenarios

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/onsi/ginkgo/v2"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/projectcalico/calico/e2e/pkg/area"
	"github.com/projectcalico/calico/e2e/pkg/capability"
	"github.com/projectcalico/calico/e2e/pkg/describe"
	"github.com/projectcalico/calico/e2e/pkg/tests/upgrade"
)

//go:embed testdata/vxlan-vni-recreate
var vxlanVNIFS embed.FS

var (
	ipPoolGVR = schema.GroupVersionResource{Group: "projectcalico.org", Version: "v3", Resource: "ippools"}
	// logrus quotes the device name.
	vxlanRecreateRE = regexp.MustCompile(`vxlan\.calico\\?"? exists with incompatible configuration`)
)

// Upgrading eBPF mode adds a VNI filter to vxlan.calico, which the kernel
// can only do by recreating the device once per node. Traffic must survive
// that, established flows included: the stream probe holds one connection
// across the recreate, so it stays red while CORE-14014 (BPF conntrack
// keeping the old ifindex) is open.
//
// One-off: the recreate happens once per cluster, and needs cells (dual-stack
// eBPF over VXLAN, four EKS nodes) not worth running every week.
//
// Retire once no supported from-stream creates the device without a filter.
func init() {
	upgrade.Register(upgrade.Scenario{
		Name:     "vxlan-vni-recreate",
		OneOff:   true,
		Area:     area.Datapath,
		From:     []string{"v3.32", "v3.33"},
		Labels:   []any{describe.Requires(capability.BPF), describe.Requires(capability.VXLAN)},
		Fixtures: upgrade.Sub(vxlanVNIFS, "testdata/vxlan-vni-recreate"),
		Probes:   vxlanProbes("pod"),
		Seed:     seedVXLANIfindexes,
		Verify:   verifyVXLANRecreate,
	})

	// The same over IPv6: eBPF carries both families on the one device.
	upgrade.Register(upgrade.Scenario{
		Name:     "vxlan-vni-recreate-dual",
		OneOff:   true,
		Area:     area.Datapath,
		From:     []string{"v3.32", "v3.33"},
		Labels:   []any{describe.Requires(capability.BPF), describe.Requires(capability.VXLAN), describe.Requires(capability.IPv4), describe.Requires(capability.IPv6)},
		Fixtures: upgrade.Sub(vxlanVNIFS, "testdata/vxlan-vni-recreate"),
		Probes:   vxlanProbes("pod6"),
		Seed:     seedVXLANIfindexes,
		Verify: func(ctx context.Context, e *upgrade.Env) error {
			if err := expectIPv6VXLANPool(ctx, e); err != nil {
				return err
			}
			return verifyVXLANRecreate(ctx, e)
		},
	})
}

// vxlanProbes keeps cli's probers off srv's node, so pod traffic crosses
// vxlan.calico, and runs the NodePort prober on a third node.
func vxlanProbes(podKind string) []upgrade.Probe {
	return []upgrade.Probe{
		{Name: "fresh", Client: "cli", Target: podKind + ":srv:8080", Protocol: "http", Expect: upgrade.AlwaysAllowed,
			MaxConsecutiveFails: 5, NotOnNodesOf: []string{"srv"}},
		{Name: "flow", Client: "cli", Target: podKind + ":srv:7", Protocol: "stream", Expect: upgrade.AlwaysAllowed,
			MaxConsecutiveFails: 10, NotOnNodesOf: []string{"srv"}},
		{Name: "nodeport", HostNetwork: true, Target: "nodeport:srv-np:8080@cli", Protocol: "http", Expect: upgrade.AlwaysAllowed,
			MaxConsecutiveFails: 5, NotOnNodesOf: []string{"srv", "cli"}},
	}
}

func expectIPv6VXLANPool(ctx context.Context, e *upgrade.Env) error {
	pools, err := e.Dynamic.Resource(ipPoolGVR).List(ctx, metav1.ListOptions{})
	if err != nil {
		return fmt.Errorf("listing IP pools: %w", err)
	}
	for _, p := range pools.Items {
		cidr, _, _ := unstructured.NestedString(p.Object, "spec", "cidr")
		mode, _, _ := unstructured.NestedString(p.Object, "spec", "vxlanMode")
		if strings.Contains(cidr, ":") && mode == "Always" {
			return nil
		}
	}
	return fmt.Errorf("cell is not dual-stack VXLAN: no IPv6 IP pool has vxlanMode Always")
}

// seedVXLANIfindexes records each node's device. A same-version calico-node
// restart keeps the device, so a new ifindex after the upgrade proves the
// recreate happened.
func seedVXLANIfindexes(ctx context.Context, e *upgrade.Env) error {
	nodes, err := linuxNodes(ctx, e)
	if err != nil {
		return err
	}
	idx := map[string]string{}
	for _, n := range nodes {
		out, err := upgrade.ExecOnNode(ctx, e, n, "cat", "/sys/class/net/vxlan.calico/ifindex")
		if err != nil {
			return fmt.Errorf("reading vxlan.calico's ifindex: %w: %s", err, out)
		}
		idx[n] = strings.TrimSpace(out)
	}
	data, err := json.Marshal(idx)
	if err != nil {
		return err
	}
	e.Record.Values["ifindexes"] = string(data)
	return nil
}

func verifyVXLANRecreate(ctx context.Context, e *upgrade.Env) error {
	var before map[string]string
	if err := json.Unmarshal([]byte(e.Record.Values["ifindexes"]), &before); err != nil {
		return fmt.Errorf("seed record ifindexes: %w", err)
	}
	nodes, err := linuxNodes(ctx, e)
	if err != nil {
		return err
	}
	if seeded := slices.Sorted(maps.Keys(before)); !slices.Equal(seeded, nodes) {
		return &upgrade.Inconclusive{Reason: fmt.Sprintf("the nodes changed between seed (%v) and verify (%v)", seeded, nodes)}
	}

	ginkgo.By("Checking every node recreated vxlan.calico with a VNI filter")
	var errs []error
	for _, n := range nodes {
		out, err := upgrade.ExecOnNode(ctx, e, n, "sh", "-c", "cat /sys/class/net/vxlan.calico/ifindex; ip -d link show vxlan.calico; uname -r")
		if err != nil {
			errs = append(errs, fmt.Errorf("node %s: %w: %s", n, err, out))
			continue
		}
		lines := strings.Split(strings.TrimSpace(out), "\n")
		ifindex, kernel := strings.TrimSpace(lines[0]), lines[len(lines)-1]
		if !strings.Contains(out, "vnifilter") {
			errs = append(errs, fmt.Errorf("node %s (kernel %s): vxlan.calico has no VNI filter:\n%s", n, kernel, out))
		}
		if ifindex == before[n] {
			errs = append(errs, fmt.Errorf("node %s: vxlan.calico kept ifindex %s, so the upgrade never recreated it", n, ifindex))
		}
	}

	// A pod that logged none can be the second of two rollouts, after an
	// earlier pod did the recreate; the ifindex check above already proves
	// it happened. More than one means calico-node kept tearing it down.
	ginkgo.By("Checking no calico-node recreated vxlan.calico more than once")
	matches, err := upgrade.LogMatches(ctx, e, e.CalicoNamespace, "k8s-app=calico-node", vxlanRecreateRE, e.Window.Start)
	if err != nil {
		return errors.Join(append(errs, err)...)
	}
	pods, err := e.Kube.CoreV1().Pods(e.CalicoNamespace).List(ctx, metav1.ListOptions{LabelSelector: "k8s-app=calico-node"})
	if err != nil {
		return errors.Join(append(errs, err)...)
	}
	for _, p := range pods.Items {
		if n := len(matches[p.Name]); n > 1 {
			errs = append(errs, fmt.Errorf("calico-node %s on %s logged %d vxlan.calico recreates since the upgrade began, want at most 1: %q",
				p.Name, p.Spec.NodeName, n, matches[p.Name]))
		}
	}
	return errors.Join(errs...)
}

// linuxNodes lists every Linux node by name, sorted; calico-node runs on all
// of them, control plane included.
func linuxNodes(ctx context.Context, e *upgrade.Env) ([]string, error) {
	nodes, err := e.Kube.CoreV1().Nodes().List(ctx, metav1.ListOptions{LabelSelector: "kubernetes.io/os=linux"})
	if err != nil {
		return nil, err
	}
	var out []string
	for _, n := range nodes.Items {
		out = append(out, n.Name)
	}
	slices.Sort(out)
	return out, nil
}
