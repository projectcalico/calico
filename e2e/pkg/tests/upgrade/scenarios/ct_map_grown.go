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
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"time"

	"github.com/onsi/ginkgo/v2"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/client-go/kubernetes"

	"github.com/projectcalico/calico/e2e/pkg/area"
	"github.com/projectcalico/calico/e2e/pkg/capability"
	"github.com/projectcalico/calico/e2e/pkg/describe"
	"github.com/projectcalico/calico/e2e/pkg/tests/upgrade"
)

//go:embed testdata/ct-map-grown
var ctMapGrownFS embed.FS

const (
	ctMapSizeDir = "/var/lib/calico"
	// What one DoubleIfFull growth from the default 512000 records.
	ctMapGrownSize = 1024000
	ctRestartWait  = 5 * time.Minute
)

// Older releases record a grown conntrack map in one shared size file that
// sizes both families. The upgrade must carry that size into the per-family
// files rather than recreate the maps at the configured size, which would
// drop every tracked connection on the node.
//
// Seed writes the file Felix's growth would have written, rather than filling
// the map: growth only fires once the map is nearly full, which drops new
// flows on that node under every other scenario's probes.
//
// Retire once no supported from-stream predates the per-family size files.
func init() {
	upgrade.Register(upgrade.Scenario{
		Name:   "ct-map-grown",
		Area:   area.Datapath,
		From:   []string{"v3.32", "v3.33"},
		Labels: []any{describe.Requires(capability.BPF), describe.Requires(capability.IPv4), describe.Requires(capability.IPv6)},
		// Seed restarts a calico-node. Verify reads calico-node's upgrade-time
		// logs, so it must not wait behind Serial Restores that roll it.
		SerialSeed: true,
		OneOff:     true,
		Fixtures:   upgrade.Sub(ctMapGrownFS, "testdata/ct-map-grown"),
		Seed:       seedGrownCTMap,
		Verify:     verifyGrownCTMap,
	})
}

func seedGrownCTMap(ctx context.Context, e *upgrade.Env) error {
	node, err := scheduledNode(ctx, e.Kube, e.Namespace, "srv", time.Second, 2*time.Minute)
	if err != nil {
		return err
	}
	size := strconv.Itoa(ctMapGrownSize)

	ginkgo.By(fmt.Sprintf("Recording a grown conntrack map of %s on node %s", size, node))
	if err := upgrade.WriteNodeFile(ctx, e, node, ctMapSizeDir, "bpf_ct_map_size", size); err != nil {
		return err
	}

	ginkgo.By(fmt.Sprintf("Restarting calico-node on %s so Felix resizes to it", node))
	start := time.Now()
	pods := e.Kube.CoreV1().Pods(e.CalicoNamespace)
	list, err := pods.List(ctx, metav1.ListOptions{
		LabelSelector: "k8s-app=calico-node",
		FieldSelector: fields.OneTermEqualSelector("spec.nodeName", node).String(),
	})
	if err != nil {
		return err
	}
	if len(list.Items) != 1 {
		return fmt.Errorf("found %d calico-node pods on %s, want 1", len(list.Items), node)
	}
	if err := pods.Delete(ctx, list.Items[0].Name, metav1.DeleteOptions{}); err != nil {
		return fmt.Errorf("restarting calico-node on %s: %w", node, err)
	}

	// The older Felix logs this only when the file beats the configured size.
	resized := regexp.MustCompile(`Overriding bpfMapSizeConntrack \(\d+\) with map size growth \(` + size + `\)`)
	err = wait.PollUntilContextTimeout(ctx, 10*time.Second, ctRestartWait, false, func(ctx context.Context) (bool, error) {
		found, err := upgrade.LogsContain(ctx, e, e.CalicoNamespace, "k8s-app=calico-node", resized, start)
		return found && err == nil, nil
	})
	if err != nil {
		return fmt.Errorf("calico-node on %s didn't log %q within %s of restarting: %w", node, resized, ctRestartWait, err)
	}
	e.Record.Values["ctNode"] = node
	e.Record.Values["ctMapSize"] = size
	return nil
}

// scheduledNode waits for the pod to be bound: seed runs straight after the
// fixtures are applied, and only probed pods are waited for first.
func scheduledNode(ctx context.Context, kube kubernetes.Interface, ns, name string, interval, timeout time.Duration) (string, error) {
	var node string
	err := wait.PollUntilContextTimeout(ctx, interval, timeout, true, func(ctx context.Context) (bool, error) {
		pod, err := kube.CoreV1().Pods(ns).Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			return false, err
		}
		node = pod.Spec.NodeName
		return node != "", nil
	})
	if err != nil {
		return "", fmt.Errorf("waiting for pod %s/%s to be scheduled: %w", ns, name, err)
	}
	return node, nil
}

func verifyGrownCTMap(ctx context.Context, e *upgrade.Env) error {
	node, want := e.Record.Values["ctNode"], e.Record.Values["ctMapSize"]
	var errs []error

	ginkgo.By(fmt.Sprintf("Checking both families' size files on %s carry the grown size %s", node, want))
	files, err := upgrade.NodeFiles(ctx, e, node, ctMapSizeDir, "bpf_ct_map_size", "bpf_ct4_map_size", "bpf_ct6_map_size")
	if err != nil {
		return err
	}
	for _, f := range []string{"bpf_ct4_map_size", "bpf_ct6_map_size"} {
		if files[f] != want {
			errs = append(errs, fmt.Errorf("%s on %s is %q, want the pre-upgrade size %s (all files: %v)", f, node, files[f], want, files))
		}
	}

	ginkgo.By("Checking calico-node picked up the grown size without migrating the map")
	used := regexp.MustCompile(`Using IPv4 conntrack map size ` + regexp.QuoteMeta(want) + ` recorded by`)
	found, err := upgrade.LogsContain(ctx, e, e.CalicoNamespace, "k8s-app=calico-node", used, e.Window.Start)
	if err != nil {
		return errors.Join(append(errs, err)...)
	}
	if !found {
		errs = append(errs, fmt.Errorf("no calico-node logged %q since the upgrade started", used))
	}
	migrated := regexp.MustCompile(`need to migrate.*cali_v[46]_ct`)
	if found, err := upgrade.LogsContain(ctx, e, e.CalicoNamespace, "k8s-app=calico-node", migrated, e.Window.Start); err != nil {
		errs = append(errs, err)
	} else if found {
		errs = append(errs, fmt.Errorf("calico-node migrated a conntrack map to a new size during the upgrade (%q)", migrated))
	}
	return errors.Join(errs...)
}
