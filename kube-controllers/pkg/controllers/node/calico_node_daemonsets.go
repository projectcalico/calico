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

package node

import (
	"slices"

	"github.com/sirupsen/logrus"
	appsv1 "k8s.io/api/apps/v1"
	v1 "k8s.io/api/core/v1"
	"k8s.io/client-go/tools/cache"
	corev1helpers "k8s.io/component-helpers/scheduling/corev1"
	"k8s.io/component-helpers/scheduling/corev1/nodeaffinity"
	"k8s.io/klog/v2"

	"github.com/projectcalico/calico/kube-controllers/pkg/converter"
	"github.com/projectcalico/calico/libcalico-go/lib/nodestatus"
)

// calicoNodeWindowsDaemonSetName names the Windows calico-node DaemonSet. Its pods have no container
// called calico-node, so it is recognized by name instead.
const calicoNodeWindowsDaemonSetName = "calico-node-windows"

// calicoNodeDaemonSets answers whether Calico's node agent is meant to run on a node, from the
// calico-node DaemonSets' own scheduling rules. It is how the node condition controller tells a node
// still waiting for its calico-node pod from one Calico will never run on, such as a virtual-kubelet
// or Fargate node, or every node once Calico is uninstalled.
type calicoNodeDaemonSets struct {
	indexer   cache.Indexer
	hasSynced cache.InformerSynced
}

// newCalicoNodeDaemonSets reads calico-node DaemonSets from the informer's cache. The informer may
// cache other DaemonSets in the namespace too; they are skipped.
func newCalicoNodeDaemonSets(informer cache.SharedIndexInformer) calicoNodeDaemonSets {
	return calicoNodeDaemonSets{indexer: informer.GetIndexer(), hasSynced: informer.HasSynced}
}

// runOn reports whether any calico-node DaemonSet would run a pod on the node, judged as the
// DaemonSet controller judges it.
func (d calicoNodeDaemonSets) runOn(node *v1.Node) bool {
	for _, obj := range d.indexer.List() {
		// The cache holds every DaemonSet in the namespace, so skip the ones that aren't calico-node.
		ds, ok := obj.(*appsv1.DaemonSet)
		if !ok || !isCalicoNodeDaemonSet(ds) {
			continue
		}

		// One calico-node DaemonSet running here is enough, whether the Linux or the Windows one.
		if daemonSetRunsOn(ds, node) {
			return true
		}
	}
	return false
}

// isCalicoNodeDaemonSet reports whether a DaemonSet runs calico-node: on Linux its template has the
// calico-node container (Canal's DaemonSet included), and on Windows it has the Windows name.
func isCalicoNodeDaemonSet(ds *appsv1.DaemonSet) bool {
	return ds.Name == calicoNodeWindowsDaemonSetName || converter.RunsCalicoNode(&ds.Spec.Template.Spec)
}

// daemonSetRunsOn reports whether the DaemonSet controller would run this DaemonSet's pod on
// the node. It follows upstream's NodeShouldRunDaemonPod in pkg/controller/daemon: the template's
// node name, its nodeSelector and required node affinity, and its tolerations against the node's
// NoSchedule and NoExecute taints.
func daemonSetRunsOn(ds *appsv1.DaemonSet, node *v1.Node) bool {
	spec := &ds.Spec.Template.Spec

	// A template pinned to another node never runs here.
	if spec.NodeName != "" && spec.NodeName != node.Name {
		return false
	}

	// A selector that fails to parse matches nothing, as upstream treats it.
	fits, err := nodeaffinity.NewRequiredNodeAffinity(spec.NodeSelector, spec.Affinity).Match(node)
	if err != nil {
		logrus.WithError(err).WithField("daemonset", ds.Name).Warn("Failed to parse the DaemonSet's node affinity")
		return false
	}
	if !fits {
		// The node's labels fall outside the nodeSelector or required affinity, as a virtual-kubelet node does.
		return false
	}

	// The DaemonSet controller adds its own tolerations to every pod it creates, on top of the template's.
	tolerations := append(slices.Clone(spec.Tolerations), defaultDaemonPodTolerations(spec.HostNetwork)...)
	_, untolerated := corev1helpers.FindMatchingUntoleratedTaint(klog.Background(), node.Spec.Taints, tolerations, blocksDaemonPod, false)
	return !untolerated
}

// blocksDaemonPod reports whether a taint can keep the DaemonSet controller from placing a pod, as
// NoSchedule and NoExecute do. Calico's own network-ready taint is left out: calico-node must
// tolerate it to clear it, and counting it would release a node because it is still waiting.
func blocksDaemonPod(taint *v1.Taint) bool {
	// Calico's own taint never counts, whatever the template tolerates.
	if taint.Key == nodestatus.NetworkReadyTaintKey {
		return false
	}
	return taint.Effect == v1.TaintEffectNoSchedule || taint.Effect == v1.TaintEffectNoExecute
}

// defaultDaemonPodTolerations returns the tolerations the DaemonSet controller adds to every daemon
// pod, copied from AddOrUpdateDaemonPodTolerations in upstream's pkg/controller/daemon/util. They
// aren't in the template, so leaving them out would read a not-ready node as one calico-node skips.
func defaultDaemonPodTolerations(hostNetwork bool) []v1.Toleration {
	tolerations := []v1.Toleration{
		{Key: v1.TaintNodeNotReady, Operator: v1.TolerationOpExists, Effect: v1.TaintEffectNoExecute},
		{Key: v1.TaintNodeUnreachable, Operator: v1.TolerationOpExists, Effect: v1.TaintEffectNoExecute},
		{Key: v1.TaintNodeDiskPressure, Operator: v1.TolerationOpExists, Effect: v1.TaintEffectNoSchedule},
		{Key: v1.TaintNodeMemoryPressure, Operator: v1.TolerationOpExists, Effect: v1.TaintEffectNoSchedule},
		{Key: v1.TaintNodePIDPressure, Operator: v1.TolerationOpExists, Effect: v1.TaintEffectNoSchedule},
		{Key: v1.TaintNodeUnschedulable, Operator: v1.TolerationOpExists, Effect: v1.TaintEffectNoSchedule},
	}

	// Only a host-network pod can start on a node whose own pod network is down.
	if hostNetwork {
		tolerations = append(tolerations, v1.Toleration{Key: v1.TaintNodeNetworkUnavailable, Operator: v1.TolerationOpExists, Effect: v1.TaintEffectNoSchedule})
	}
	return tolerations
}
