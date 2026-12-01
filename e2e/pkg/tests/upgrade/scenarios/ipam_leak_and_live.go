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
	"math/big"
	"net"
	"sort"
	"strings"
	"time"

	"github.com/onsi/ginkgo/v2"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/client-go/util/retry"
	"k8s.io/kubernetes/test/e2e/framework"
	"k8s.io/utils/ptr"

	"github.com/projectcalico/calico/e2e/pkg/area"
	"github.com/projectcalico/calico/e2e/pkg/capability"
	"github.com/projectcalico/calico/e2e/pkg/describe"
	"github.com/projectcalico/calico/e2e/pkg/tests/upgrade"
	"github.com/projectcalico/calico/e2e/pkg/utils/images"
	"github.com/projectcalico/calico/libcalico-go/lib/apiconfig"
	"github.com/projectcalico/calico/libcalico-go/lib/clientv3"
	cerrors "github.com/projectcalico/calico/libcalico-go/lib/errors"
	cnet "github.com/projectcalico/calico/libcalico-go/lib/net"
)

//go:embed testdata/ipam-leak-and-live
var ipamLeakFS embed.FS

var (
	kccGVR = schema.GroupVersionResource{Group: "projectcalico.org", Version: "v3", Resource: "kubecontrollersconfigurations"}
	ipamV1 = schema.GroupVersion{Group: "crd.projectcalico.org", Version: "v1"}
	ipamV3 = schema.GroupVersion{Group: "projectcalico.org", Version: "v3"}
)

// ipamGroup is where the cluster stores IPAM: crd.projectcalico.org/v1 if
// served, else projectcalico.org/v3 (v3 CRD mode), the choice libcalico-go
// makes. Both carry the same fields.
func ipamGroup(e *upgrade.Env) schema.GroupVersion {
	if _, err := e.Mapper.RESTMapping(schema.GroupKind{Group: ipamV1.Group, Kind: "IPAMBlock"}, ipamV1.Version); err == nil {
		return ipamV1
	}
	return ipamV3
}

const (
	leakHandlePrefix = "e2e-upgrade-ipam-leak-and-live-leak-"
	// Every scenario's pods stay up from seed to verify, so this stays small
	// enough for EKS's per-node pod limit.
	livePods        = 12
	leakReleaseBy   = 8 * time.Minute
	reclaimedMetric = "ipam_allocations_gc_reclamations"
)

// A leak inherited from the old version must be released by the new version's
// GC, whichever way it leaked, and no live pod's allocation may be touched.
// The three leak kinds are the ones the GC has to tell apart from live state:
// an allocation naming a finished pod, one naming a pod that never existed,
// and a second allocation naming a running pod that doesn't hold it.
//
// Seed turns GC off (leakGracePeriod 0s) so the old kube-controllers can't
// release the leaks mid-upgrade; verify turns it back on.
func init() {
	upgrade.Register(upgrade.Scenario{
		Name:     "ipam-leak-and-live",
		Area:     area.IPAM,
		From:     []string{"v3.32", "v3.33"},
		Labels:   []any{describe.Requires(capability.CalicoIPAM)},
		Serial:   true, // changes the cluster-wide leak grace period
		Fixtures: upgrade.Sub(ipamLeakFS, "testdata/ipam-leak-and-live"),
		Seed:     seedIPAMLeak,
		Verify:   verifyIPAMLeak,
		Restore:  restoreLeakGracePeriod,
	})
}

func restoreLeakGracePeriod(ctx context.Context, e *upgrade.Env) error {
	old, ok := e.Record.Values["oldLeakGracePeriod"]
	if !ok {
		return nil // seed stopped before changing it
	}
	return setLeakGracePeriod(ctx, e, old)
}

// leak is one planted allocation.
type leak struct {
	Handle string `json:"handle"`
	IP     string `json:"ip"`
	Node   string `json:"node"`
	// Pod is the pod the allocation names.
	Pod string `json:"pod"`
}

func seedIPAMLeak(ctx context.Context, e *upgrade.Env) error {
	live, err := livePodIPs(ctx, e)
	if err != nil {
		return err
	}
	ips, err := json.Marshal(live)
	if err != nil {
		return err
	}
	e.Record.Values["livePodIPs"] = string(ips)
	names := make([]string, 0, len(live))
	for name := range live {
		names = append(names, name)
	}
	sort.Strings(names)
	if err := upgrade.GuardPods(ctx, e, names...); err != nil {
		return err
	}

	old, err := leakGracePeriod(ctx, e)
	if err != nil {
		return err
	}
	if old == "0s" {
		// Left by an earlier seed that never reached verify; restoring it
		// would leave GC off for good.
		old = ""
	}
	e.Record.Values["oldLeakGracePeriod"] = old
	if err := setLeakGracePeriod(ctx, e, "0s"); err != nil {
		return err
	}

	// The seed's start time keeps handles unique, so re-seeding a dev cluster
	// after a failed verify doesn't collide with an earlier, unreleased leak.
	suffix := fmt.Sprint(time.Now().Unix())
	handle := func(kind string, n int) string { return fmt.Sprintf("%s%s-%d-%s", leakHandlePrefix, kind, n, suffix) }
	var leaks []leak

	ginkgo.By("Planting a leak naming a finished pod")
	finished, node, err := runFinishedPod(ctx, e)
	if err != nil {
		return err
	}
	// Kubelet's CNI DEL already released the pod's real address, so the leak
	// has to be planted for it.
	l, err := plantLeak(ctx, e, handle("finished", 1), finished, node, false)
	if err != nil {
		return err
	}
	leaks = append(leaks, l)

	ginkgo.By("Planting leaks naming pods that don't exist")
	for n := 1; n <= 3; n++ {
		l, err := plantLeak(ctx, e, handle("ghost", n), fmt.Sprintf("ghost-%d", n), "", false)
		if err != nil {
			return err
		}
		leaks = append(leaks, l)
	}

	ginkgo.By("Planting second addresses for running pods")
	for n, name := range names[:3] {
		pod, err := e.Kube.CoreV1().Pods(e.Namespace).Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			return err
		}
		// On the pod's own node, where a real second allocation would be.
		l, err := plantLeak(ctx, e, handle("second", n+1), name, pod.Spec.NodeName, true)
		if err != nil {
			return err
		}
		leaks = append(leaks, l)
	}

	if err := checkLeaksHeld(ctx, e, leaks); err != nil {
		return err
	}
	data, err := json.Marshal(leaks)
	if err != nil {
		return err
	}
	e.Record.Values["leaks"] = string(data)
	for _, l := range leaks {
		framework.Logf("planted leaked IP %s on node %s naming pod %s under handle %s", l.IP, l.Node, l.Pod, l.Handle)
	}
	return nil
}

// runFinishedPod runs a Job to completion and returns its Succeeded pod and
// that pod's node. The Job, unlike a bare pod, keeps its pod after it ends.
func runFinishedPod(ctx context.Context, e *upgrade.Env) (pod, node string, err error) {
	job := &batchv1.Job{
		ObjectMeta: metav1.ObjectMeta{Name: "finished", Namespace: e.Namespace},
		Spec: batchv1.JobSpec{
			BackoffLimit: ptr.To[int32](0),
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{"app": "finished"}},
				Spec: corev1.PodSpec{
					RestartPolicy: corev1.RestartPolicyNever,
					Containers: []corev1.Container{{
						Name: "finished", Image: images.Alpine, ImagePullPolicy: corev1.PullIfNotPresent,
						Command: []string{"sleep", "5"},
					}},
				},
			},
		},
	}
	if _, err := e.Kube.BatchV1().Jobs(e.Namespace).Create(ctx, job, metav1.CreateOptions{}); err != nil {
		return "", "", fmt.Errorf("creating Job finished: %w", err)
	}
	var lastErr error
	err = waitPoll(ctx, func(ctx context.Context) (bool, error) {
		pods, err := e.Kube.CoreV1().Pods(e.Namespace).List(ctx, metav1.ListOptions{LabelSelector: "app=finished"})
		if err != nil || len(pods.Items) != 1 {
			lastErr = fmt.Errorf("%d pods (%v)", len(pods.Items), err)
			return false, nil
		}
		p := pods.Items[0]
		if p.Status.Phase == corev1.PodFailed {
			return false, fmt.Errorf("job pod %s failed", p.Name)
		}
		pod, node = p.Name, p.Spec.NodeName
		lastErr = fmt.Errorf("pod %s is %s", p.Name, p.Status.Phase)
		return p.Status.Phase == corev1.PodSucceeded, nil
	})
	if err != nil {
		return "", "", fmt.Errorf("waiting for the finished Job's pod to succeed: %w", errors.Join(err, lastErr))
	}
	return pod, node, nil
}

// checkLeaksHeld reads back every planted handle, so a leak that never took
// can't later pass as one the GC released.
func checkLeaksHeld(ctx context.Context, e *upgrade.Env, leaks []leak) error {
	for _, l := range leaks {
		if _, err := e.Dynamic.Resource(ipamGroup(e).WithResource("ipamhandles")).Get(ctx, l.Handle, metav1.GetOptions{}); err != nil {
			return fmt.Errorf("planted handle %s isn't there: %w", l.Handle, err)
		}
	}
	return nil
}

func verifyIPAMLeak(ctx context.Context, e *upgrade.Env) error {
	var leaks []leak
	if err := json.Unmarshal([]byte(e.Record.Values["leaks"]), &leaks); err != nil {
		return fmt.Errorf("seed record leaks: %w", err)
	}
	var want map[string]string
	if err := json.Unmarshal([]byte(e.Record.Values["livePodIPs"]), &want); err != nil {
		return fmt.Errorf("seed record livePodIPs: %w", err)
	}

	ginkgo.By("Reading the GC reclamation count before re-enabling GC")
	kcPod, baseline, err := reclamations(ctx, e)
	if err != nil {
		return err
	}

	ginkgo.By("Re-enabling GC and waiting for every leak to be released")
	if err := setLeakGracePeriod(ctx, e, "2m"); err != nil {
		return err
	}
	lcgc, err := calicoClient()
	if err != nil {
		return err
	}
	var held []string
	err = wait.PollUntilContextTimeout(ctx, 10*time.Second, leakReleaseBy, true, func(ctx context.Context) (bool, error) {
		held = held[:0]
		for _, l := range leaks {
			ips, err := lcgc.IPAM().IPsByHandle(ctx, l.Handle)
			var dne cerrors.ErrorResourceDoesNotExist
			if errors.As(err, &dne) || (err == nil && len(ips) == 0) {
				continue
			}
			held = append(held, fmt.Sprintf("%s (%s naming %s, err %v)", l.Handle, l.IP, l.Pod, err))
		}
		return len(held) == 0, nil
	})
	if err != nil {
		return fmt.Errorf("leaks not released within %s of re-enabling GC: %s", leakReleaseBy, strings.Join(held, "; "))
	}

	ginkgo.By("Checking live pods kept their IPs")
	got, err := livePodIPs(ctx, e)
	if err != nil {
		return err
	}
	var errs []error
	for pod, ip := range want {
		if got[pod] != ip {
			errs = append(errs, fmt.Errorf("live pod %s had IP %s before the upgrade and has %q after", pod, ip, got[pod]))
		}
	}

	ginkgo.By("Checking no two running pods share an address")
	errs = append(errs, checkNoSharedIPs(ctx, e)...)

	ginkgo.By("Checking each live pod's allocation still names it")
	for pod, ip := range want {
		attrs, err := lcgc.IPAM().GetAssignmentAttributes(ctx, cnet.MustParseIP(ip))
		if err != nil {
			errs = append(errs, fmt.Errorf("live pod %s's IP %s has no allocation: %w", pod, ip, err))
			continue
		}
		if o := attrs.ActiveOwnerAttrs; o["pod"] != pod || o["namespace"] != e.Namespace {
			errs = append(errs, fmt.Errorf("live pod %s's IP %s is allocated to %v", pod, ip, o))
		}
	}

	ginkgo.By("Checking the GC counted every reclamation")
	kcPodNow, now, err := reclamations(ctx, e)
	if err != nil {
		return errors.Join(append(errs, err)...)
	}
	switch {
	case kcPodNow != kcPod:
		// A new process starts its counter from zero.
		errs = append(errs, &upgrade.Inconclusive{Reason: fmt.Sprintf("kube-controllers pod changed from %s to %s, resetting %s", kcPod, kcPodNow, reclaimedMetric)})
	case now < baseline+float64(len(leaks)):
		errs = append(errs, fmt.Errorf("%s rose from %v to %v, want at least %d more", reclaimedMetric, baseline, now, len(leaks)))
	}
	return errors.Join(errs...)
}

// livePodIPs maps each live pod to its IP once all of them are Ready.
func livePodIPs(ctx context.Context, e *upgrade.Env) (map[string]string, error) {
	out := map[string]string{}
	poll := func(ctx context.Context) (bool, error) {
		if err := upgrade.PodsReady(ctx, e, "app=live"); err != nil {
			return false, nil
		}
		pods, err := e.Kube.CoreV1().Pods(e.Namespace).List(ctx, metav1.ListOptions{LabelSelector: "app=live"})
		if err != nil {
			return false, nil
		}
		clear(out)
		for _, p := range pods.Items {
			out[p.Name] = p.Status.PodIP
		}
		return len(out) == livePods, nil
	}
	if err := waitPoll(ctx, poll); err != nil {
		return nil, fmt.Errorf("waiting for %d Ready live pods: %w", livePods, err)
	}
	return out, nil
}

// checkNoSharedIPs looks cluster-wide, because a leak released while still
// in use would hand its address to some other pod. Finished pods keep a stale
// podIP, so only running ones count.
func checkNoSharedIPs(ctx context.Context, e *upgrade.Env) []error {
	pods, err := e.Kube.CoreV1().Pods("").List(ctx, metav1.ListOptions{FieldSelector: "status.phase=Running"})
	if err != nil {
		return []error{err}
	}
	owner := map[string]string{}
	var errs []error
	for _, p := range pods.Items {
		if p.Spec.HostNetwork {
			continue
		}
		for _, a := range p.Status.PodIPs {
			if ip := net.ParseIP(a.IP); ip == nil || ip.To4() == nil {
				continue
			}
			name := p.Namespace + "/" + p.Name
			if other, dup := owner[a.IP]; dup {
				errs = append(errs, fmt.Errorf("running pods %s and %s share IP %s", other, name, a.IP))
				continue
			}
			owner[a.IP] = name
		}
	}
	return errs
}

func calicoClient() (clientv3.Interface, error) {
	cfg := apiconfig.NewCalicoAPIConfig()
	cfg.Spec.DatastoreType = apiconfig.Kubernetes
	cfg.Spec.Kubeconfig = framework.TestContext.KubeConfig
	c, err := clientv3.New(*cfg)
	if err != nil {
		return nil, fmt.Errorf("libcalico-go client: %w", err)
	}
	return c, nil
}

// reclamations sums the GC reclamation counter across pools and nodes, and
// names the kube-controllers pod it came from.
func reclamations(ctx context.Context, e *upgrade.Env) (string, float64, error) {
	port, err := kubeControllersMetricsPort(ctx, e)
	if err != nil {
		return "", 0, err
	}
	pods, err := e.Kube.CoreV1().Pods(e.CalicoNamespace).List(ctx, metav1.ListOptions{LabelSelector: "k8s-app=calico-kube-controllers"})
	if err != nil {
		return "", 0, err
	}
	var running []corev1.Pod
	for _, p := range pods.Items {
		if p.Status.Phase == corev1.PodRunning && p.DeletionTimestamp == nil {
			running = append(running, p)
		}
	}
	if len(running) != 1 {
		return "", 0, fmt.Errorf("found %d running kube-controllers pods, want 1", len(running))
	}
	text, err := upgrade.ScrapeMetrics(ctx, e, e.CalicoNamespace, running[0].Name, port)
	if err != nil {
		return "", 0, fmt.Errorf("scraping kube-controllers metrics: %w", err)
	}
	sum := 0.0
	for _, s := range parseMetrics(text, reclaimedMetric) {
		sum += s.value
	}
	return running[0].Name, sum, nil
}

// kubeControllersMetricsPort is the configured port; the API defaults it to
// 9094, and 0 turns metrics off.
func kubeControllersMetricsPort(ctx context.Context, e *upgrade.Env) (int, error) {
	kcc, err := e.Dynamic.Resource(kccGVR).Get(ctx, "default", metav1.GetOptions{})
	if err != nil {
		return 0, fmt.Errorf("reading KubeControllersConfiguration: %w", err)
	}
	port, found, _ := unstructured.NestedInt64(kcc.Object, "spec", "prometheusMetricsPort")
	if !found {
		return 9094, nil
	}
	if port == 0 {
		return 0, fmt.Errorf("kube-controllers metrics are off (prometheusMetricsPort 0)")
	}
	return int(port), nil
}

func waitPoll(ctx context.Context, f wait.ConditionWithContextFunc) error {
	return wait.PollUntilContextTimeout(ctx, 2*time.Second, 3*time.Minute, true, f)
}

func leakGracePeriod(ctx context.Context, e *upgrade.Env) (string, error) {
	kcc, err := e.Dynamic.Resource(kccGVR).Get(ctx, "default", metav1.GetOptions{})
	if err != nil {
		return "", fmt.Errorf("reading KubeControllersConfiguration: %w", err)
	}
	v, _, _ := unstructured.NestedString(kcc.Object, "spec", "controllers", "node", "leakGracePeriod")
	return v, nil
}

// setLeakGracePeriod sets the value; "" removes it, restoring the default.
func setLeakGracePeriod(ctx context.Context, e *upgrade.Env, v string) error {
	var val any = v
	if v == "" {
		val = nil
	}
	patch, err := json.Marshal(map[string]any{"spec": map[string]any{"controllers": map[string]any{"node": map[string]any{"leakGracePeriod": val}}}})
	if err != nil {
		return err
	}
	_, err = e.Dynamic.Resource(kccGVR).Patch(ctx, "default", types.MergePatchType, patch, metav1.PatchOptions{})
	return err
}

// plantLeak records an allocation naming pod, the way the IPAM client would,
// without using master's client on the old datastore. With onNode it must
// come from a block affine to node; otherwise node is only a preference.
func plantLeak(ctx context.Context, e *upgrade.Env, handleID, pod, node string, onNode bool) (leak, error) {
	l := leak{Handle: handleID, Pod: pod}
	err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		blocks, err := e.Dynamic.Resource(ipamGroup(e).WithResource("ipamblocks")).List(ctx, metav1.ListOptions{})
		if err != nil {
			return err
		}
		items := blocks.Items
		// The preferred node's blocks first, keeping the list order otherwise.
		sort.SliceStable(items, func(i, j int) bool {
			return blockNode(&items[i]) == node && blockNode(&items[j]) != node
		})
		for i := range items {
			b := &items[i]
			if onNode && blockNode(b) != node {
				continue
			}
			var ok bool
			if l.IP, l.Node, ok, err = allocateLeak(b, e.Namespace, handleID, pod); err != nil {
				return err
			}
			if !ok {
				continue
			}
			// Handle first, as the IPAM client does: a block entry whose handle
			// is missing can never be released.
			cidr, _, _ := unstructured.NestedString(b.Object, "spec", "cidr")
			handle := &unstructured.Unstructured{Object: map[string]any{
				"apiVersion": ipamGroup(e).String(),
				"kind":       "IPAMHandle",
				"metadata":   map[string]any{"name": handleID},
				"spec":       map[string]any{"handleID": handleID, "block": map[string]any{cidr: int64(1)}, "deleted": false},
			}}
			if _, err := e.Dynamic.Resource(ipamGroup(e).WithResource("ipamhandles")).Create(ctx, handle, metav1.CreateOptions{}); err != nil {
				return err
			}
			if _, err := e.Dynamic.Resource(ipamGroup(e).WithResource("ipamblocks")).Update(ctx, b, metav1.UpdateOptions{}); err != nil {
				// A retry on conflict re-creates the handle, possibly for another block.
				if derr := e.Dynamic.Resource(ipamGroup(e).WithResource("ipamhandles")).Delete(ctx, handleID, metav1.DeleteOptions{}); derr != nil {
					return errors.Join(err, derr)
				}
				return err
			}
			return nil
		}
		if onNode {
			return fmt.Errorf("no IPv4 IPAM block affine to node %s has a free address", node)
		}
		return fmt.Errorf("no IPv4 IPAM block with a host affinity and a free address")
	})
	return l, err
}

func blockNode(b *unstructured.Unstructured) string {
	affinity, _, _ := unstructured.NestedString(b.Object, "spec", "affinity")
	node, ok := strings.CutPrefix(affinity, "host:")
	if !ok {
		return ""
	}
	return node
}

// allocateLeak takes the first free ordinal of an IPv4 host-affine block.
func allocateLeak(b *unstructured.Unstructured, ns, handleID, pod string) (ip, node string, ok bool, err error) {
	spec, _, _ := unstructured.NestedMap(b.Object, "spec")
	cidrStr, _ := spec["cidr"].(string)
	unalloc, _ := spec["unallocated"].([]any)
	allocs, _ := spec["allocations"].([]any)
	attrs, _ := spec["attributes"].([]any)
	_, cidr, perr := net.ParseCIDR(cidrStr)
	node = blockNode(b)
	if node == "" || perr != nil || cidr.IP.To4() == nil || len(unalloc) == 0 {
		return "", "", false, nil
	}
	ord, isInt := unalloc[0].(int64)
	if !isInt || ord < 0 || int(ord) >= len(allocs) {
		return "", "", false, fmt.Errorf("block %s: unexpected unallocated entry %v", cidrStr, unalloc[0])
	}

	allocs[ord] = int64(len(attrs))
	spec["allocations"] = allocs
	spec["unallocated"] = unalloc[1:]
	spec["attributes"] = append(attrs, map[string]any{
		"handle_id": handleID,
		"secondary": map[string]any{
			"namespace": ns,
			"pod":       pod,
			"node":      node,
			"timestamp": time.Now().UTC().Format("2006-01-02 15:04:05.999999999 -0700 MST"),
		},
	})
	// Newer blocks track per-allocation sequence numbers; these exceed 2^53,
	// so they must stay int64 end to end.
	if seq, ok := spec["sequenceNumber"].(int64); ok {
		perAlloc, _ := spec["sequenceNumberForAllocation"].(map[string]any)
		if perAlloc == nil {
			perAlloc = map[string]any{}
		}
		perAlloc[fmt.Sprint(ord)] = seq
		spec["sequenceNumberForAllocation"] = perAlloc
		spec["sequenceNumber"] = seq + 1
	}
	if err := unstructured.SetNestedMap(b.Object, spec, "spec"); err != nil {
		return "", "", false, err
	}

	addr := new(big.Int).Add(new(big.Int).SetBytes(cidr.IP.To4()), big.NewInt(ord))
	return net.IP(addr.FillBytes(make([]byte, 4))).String(), node, true, nil
}
