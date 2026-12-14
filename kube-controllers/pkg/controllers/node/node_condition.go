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
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"time"

	log "github.com/sirupsen/logrus"
	appsv1 "k8s.io/api/apps/v1"
	v1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	kerrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	uruntime "k8s.io/apimachinery/pkg/util/runtime"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/client-go/kubernetes"
	v1lister "k8s.io/client-go/listers/core/v1"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/util/workqueue"

	"github.com/projectcalico/calico/kube-controllers/pkg/converter"
	"github.com/projectcalico/calico/libcalico-go/lib/nodestatus"
)

const (
	// notReadyGracePeriod is how long a node goes without a Ready calico-node pod before we
	// call its network unavailable. Long enough to ride out a calico-node restart.
	notReadyGracePeriod = 30 * time.Second

	// calicoNodePodsByNodeIndex indexes calico-node pods by node name.
	calicoNodePodsByNodeIndex = "calicoNodePodsByNode"

	// daemonSetSyncRetry is how soon a node with no calico-node pod is looked at again while the
	// DaemonSet cache is still listing.
	daemonSetSyncRetry = 5 * time.Second
)

// nodeConditionController keeps the NetworkUnavailable condition, and optionally the
// network-ready taint, in step with calico-node pod readiness. See node/DESIGN.md for why this
// lives here rather than in calico-node.
type nodeConditionController struct {
	k8sClientset kubernetes.Interface
	nodeLister   v1lister.NodeLister
	podIndexer   cache.Indexer
	workqueue    workqueue.TypedRateLimitingInterface[string]

	gracePeriod time.Duration

	// daemonSets says which nodes calico-node is meant to run on, so a node with no pod can be told
	// apart as waiting for one or never getting one.
	daemonSets calicoNodeDaemonSets

	// manageTaint controls whether we add the network-ready taint alongside the condition.
	// Removal is unconditional, so turning the feature off drains the taint.
	manageTaint bool

	// warnedBackendRefs holds the ConfigMap keys already logged as unreadable. Only the single
	// worker touches it, so it needs no lock.
	warnedBackendRefs map[string]bool

	nowFn func() time.Time
}

// newNodeConditionController builds the controller and registers its pod, node and DaemonSet event
// handlers. daemonSetInformer covers the namespace calico-node runs in.
func newNodeConditionController(k8sClientset kubernetes.Interface, nodeInformer, podInformer, daemonSetInformer cache.SharedIndexInformer) *nodeConditionController {
	ctrl := &nodeConditionController{
		k8sClientset: k8sClientset,
		nodeLister:   v1lister.NewNodeLister(nodeInformer.GetIndexer()),
		podIndexer:   podInformer.GetIndexer(),
		workqueue:    workqueue.NewTypedRateLimitingQueue(workqueue.DefaultTypedControllerRateLimiter[string]()),
		gracePeriod:  notReadyGracePeriod,
		daemonSets:   newCalicoNodeDaemonSets(daemonSetInformer),
		manageTaint:  nodestatus.AddNetworkReadyTaintEnabled(),
		nowFn:        time.Now,
	}
	indexers := cache.Indexers{calicoNodePodsByNodeIndex: nodeNameOfCalicoNodePod}
	if err := podInformer.AddIndexers(indexers); err != nil {
		log.WithError(err).Fatal("Failed to index calico-node pods by node")
	}
	ctrl.registerHandlers(nodeInformer, podInformer, daemonSetInformer)
	return ctrl
}

// registerHandlers queues a node for sync on any calico-node pod event, on node add or delete, and
// when a node's labels or taints change. A calico-node DaemonSet change queues every node.
func (c *nodeConditionController) registerHandlers(nodeInformer, podInformer, daemonSetInformer cache.SharedIndexInformer) {
	podHandlers := cache.ResourceEventHandlerFuncs{
		AddFunc:    func(obj any) { c.enqueuePod(obj) },
		UpdateFunc: func(_, obj any) { c.enqueuePod(obj) },
		DeleteFunc: func(obj any) { c.enqueuePod(obj) },
	}
	if _, err := podInformer.AddEventHandler(podHandlers); err != nil {
		log.WithError(err).Fatal("Failed to watch pods for the node condition controller")
	}

	nodeHandlers := cache.ResourceEventHandlerFuncs{
		AddFunc:    func(obj any) { c.enqueueNode(obj) },
		UpdateFunc: c.enqueueNodeIfSchedulingChanged,
		DeleteFunc: func(obj any) { c.enqueueNode(obj) },
	}
	if _, err := nodeInformer.AddEventHandler(nodeHandlers); err != nil {
		log.WithError(err).Fatal("Failed to watch nodes for the node condition controller")
	}

	daemonSetHandlers := cache.ResourceEventHandlerFuncs{
		AddFunc:    c.enqueueAllNodesForDaemonSet,
		UpdateFunc: c.enqueueAllNodesIfDaemonSetSpecChanged,
		DeleteFunc: c.enqueueAllNodesForDaemonSet,
	}
	if _, err := daemonSetInformer.AddEventHandler(daemonSetHandlers); err != nil {
		log.WithError(err).Fatal("Failed to watch DaemonSets for the node condition controller")
	}
}

// enqueueNodeIfSchedulingChanged queues a node whose labels or taints changed, since either can move
// it into or out of the set of nodes calico-node runs on. Other node updates, such as the status
// heartbeats, would only add churn.
func (c *nodeConditionController) enqueueNodeIfSchedulingChanged(oldObj, newObj any) {
	oldNode, oldOK := oldObj.(*v1.Node)
	newNode, newOK := newObj.(*v1.Node)
	if !oldOK || !newOK {
		log.WithFields(log.Fields{"old": fmt.Sprintf("%T", oldObj), "new": fmt.Sprintf("%T", newObj)}).Warn("Node informer sent an update that isn't a node")
		return
	}

	// If the labels and taints are unchanged, which nodes calico-node runs on is unchanged too.
	if maps.Equal(oldNode.Labels, newNode.Labels) && equality.Semantic.DeepEqual(oldNode.Spec.Taints, newNode.Spec.Taints) {
		return
	}
	c.workqueue.Add(newNode.Name)
}

// enqueueAllNodesForDaemonSet queues every node when a calico-node DaemonSet appears or goes away,
// since that changes which nodes calico-node runs on, cluster-wide.
func (c *nodeConditionController) enqueueAllNodesForDaemonSet(obj any) {
	// A delete the informer missed arrives as a tombstone wrapping the last DaemonSet it saw.
	ds, ok := obj.(*appsv1.DaemonSet)
	if tombstone, isTombstone := obj.(cache.DeletedFinalStateUnknown); isTombstone {
		ds, ok = tombstone.Obj.(*appsv1.DaemonSet)
	}
	if !ok {
		log.WithField("type", fmt.Sprintf("%T", obj)).Warn("DaemonSet informer sent an object that isn't a DaemonSet")
		return
	}

	// Other DaemonSets in the namespace, such as csi-node-driver, say nothing about calico-node.
	if !isCalicoNodeDaemonSet(ds) {
		return
	}
	c.enqueueAllNodes()
}

// enqueueAllNodesIfDaemonSetSpecChanged queues every node when a calico-node DaemonSet's spec
// changes. Its status changes with every pod readiness change, which must not requeue the cluster.
func (c *nodeConditionController) enqueueAllNodesIfDaemonSetSpecChanged(oldObj, newObj any) {
	oldDS, oldOK := oldObj.(*appsv1.DaemonSet)
	newDS, newOK := newObj.(*appsv1.DaemonSet)
	if !oldOK || !newOK {
		log.WithFields(log.Fields{"old": fmt.Sprintf("%T", oldObj), "new": fmt.Sprintf("%T", newObj)}).Warn("DaemonSet informer sent an update that isn't a DaemonSet")
		return
	}

	// The API server bumps the generation only when the spec changes, so an equal one means status alone moved.
	if oldDS.Generation == newDS.Generation {
		return
	}
	c.enqueueAllNodesForDaemonSet(newDS)
}

// enqueueAllNodes queues every node in the cache.
func (c *nodeConditionController) enqueueAllNodes() {
	nodes, err := c.nodeLister.List(labels.Everything())
	if err != nil {
		log.WithError(err).Error("Failed to list nodes after a calico-node DaemonSet change")
		return
	}
	for _, node := range nodes {
		c.workqueue.Add(node.Name)
	}
}

func (c *nodeConditionController) enqueuePod(obj any) {
	pod, ok := obj.(*v1.Pod)
	if !ok {
		tombstone, ok := obj.(cache.DeletedFinalStateUnknown)
		if !ok {
			return
		}
		if pod, ok = tombstone.Obj.(*v1.Pod); !ok {
			return
		}
	}
	if pod.Spec.NodeName == "" || !converter.IsCalicoNodePod(pod) {
		return
	}
	c.workqueue.Add(pod.Spec.NodeName)
}

func (c *nodeConditionController) enqueueNode(obj any) {
	node, ok := obj.(*v1.Node)
	if !ok {
		tombstone, ok := obj.(cache.DeletedFinalStateUnknown)
		if !ok {
			return
		}
		if node, ok = tombstone.Obj.(*v1.Node); !ok {
			return
		}
	}
	c.workqueue.Add(node.Name)
}

// Start runs the controller in the background until stopCh closes.
func (c *nodeConditionController) Start(stopCh chan struct{}) {
	go c.Run(stopCh)
}

// Run sweeps every node once, then syncs queued nodes until stopCh closes.
func (c *nodeConditionController) Run(stopCh chan struct{}) {
	defer uruntime.HandleCrash()
	defer c.workqueue.ShutDown()

	log.Info("Starting node condition controller")

	// The informer caches are already synced by the parent node controller, but the initial
	// List events fired before our handlers were registered on a restart, so sweep once.
	nodes, err := c.nodeLister.List(labels.Everything())
	if err != nil {
		log.WithError(err).Error("Failed to list nodes; the first sweep will be skipped")
	}
	for _, node := range nodes {
		c.workqueue.Add(node.Name)
	}

	go wait.Until(c.runWorker, time.Second, stopCh)

	<-stopCh
	log.Info("Stopping node condition controller")
}

func (c *nodeConditionController) runWorker() {
	for c.processNextItem() {
	}
}

func (c *nodeConditionController) processNextItem() bool {
	nodeName, quit := c.workqueue.Get()
	if quit {
		return false
	}
	defer c.workqueue.Done(nodeName)

	c.handleErr(c.syncNode(context.Background(), nodeName), nodeName)
	return true
}

func (c *nodeConditionController) handleErr(err error, nodeName string) {
	if err != nil {
		// Keep retrying with backoff rather than dropping the node. Nothing resyncs it periodically,
		// so a dropped node would keep a stale condition or taint until its next event.
		log.WithError(err).WithField("node", nodeName).Error("Failed to sync node network status")
		c.workqueue.AddRateLimited(nodeName)
		return
	}

	c.workqueue.Forget(nodeName)
}

// syncNode reconciles one node's condition and taint against its calico-node pod readiness. It
// reads the node's current state rather than tracking what it wrote, so a restart of this
// process doesn't re-mark or strand anything.
func (c *nodeConditionController) syncNode(ctx context.Context, nodeName string) error {
	node, err := c.nodeLister.Get(nodeName)
	if err != nil {
		// The node is gone, so there is nothing to mark or clear.
		if kerrors.IsNotFound(err) {
			return nil
		}
		return err
	}

	pods, err := c.calicoNodePodsOn(nodeName)
	if err != nil {
		return err
	}
	if len(pods) == 0 {
		return c.syncNodeWithoutPod(ctx, node)
	}

	if !calicoOwnsNetworking(pods) {
		// Another CNI provides pod networking here, so NetworkUnavailable is not ours to set.
		// The taint and any condition Calico set are still ours to clear.
		return c.markAvailable(ctx, node)
	}

	if anyPodReady(pods) {
		return c.markAvailable(ctx, node)
	}

	if remaining := c.gracePeriod - c.nowFn().Sub(notReadySince(pods)); remaining > 0 {
		log.WithField("node", nodeName).WithField("remaining", remaining).Info("No Ready calico-node pod")
		c.workqueue.AddAfter(nodeName, remaining)
		return nil
	}

	// calico-node clears the condition once it is ready, a probe period before kubelet marks the
	// pod Ready. Don't undo a clear that recent; a pod still not Ready after the window gets marked.
	if remaining := c.untilClearExpires(node); remaining > 0 {
		log.WithField("node", nodeName).WithField("remaining", remaining).Info("calico-node just cleared NetworkUnavailable")
		c.workqueue.AddAfter(nodeName, remaining)
		return nil
	}

	// calico.yaml sets the backend from a ConfigMap, which the pod cache doesn't hold. Read it only
	// here, for a node about to be marked, so a healthy node never costs a GET.
	otherCNI, err := c.configMapNamesOtherCNI(ctx, pods)
	if err != nil {
		return err
	}
	if otherCNI {
		// The ConfigMap names no Calico backend, so clear anything Calico wrote, as for another CNI.
		return c.markAvailable(ctx, node)
	}

	return c.markUnavailable(ctx, node)
}

// configMapNamesOtherCNI reports whether a calico-node pod reads CALICO_NETWORKING_BACKEND from a
// ConfigMap key that says "none". A missing ConfigMap or key leaves Calico as the CNI, as kubelet
// would with an optional reference, and is logged once. Any other read error is returned to retry.
func (c *nodeConditionController) configMapNamesOtherCNI(ctx context.Context, pods []*v1.Pod) (bool, error) {
	for _, pod := range pods {
		// A pod that sets the backend as a literal was already judged from the pod cache.
		_, ref := converter.CalicoNodeNetworkingBackend(pod)
		if ref == nil {
			continue
		}
		cm, err := c.k8sClientset.CoreV1().ConfigMaps(pod.Namespace).Get(ctx, ref.Name, metav1.GetOptions{})

		// A missing ConfigMap reads the same as a missing key: no backend set, so Calico's own.
		if kerrors.IsNotFound(err) {
			c.warnBackendUnreadable(pod.Namespace, ref)
			continue
		}
		if err != nil {
			return false, fmt.Errorf("read networking backend from ConfigMap %s/%s: %w", pod.Namespace, ref.Name, err)
		}

		// The key may be missing from the ConfigMap; treat it as unset, like a missing ConfigMap.
		backend, ok := cm.Data[ref.Key]
		if !ok {
			c.warnBackendUnreadable(pod.Namespace, ref)
			continue
		}

		// "none" means calico-node runs policy only and another CNI provides networking.
		if backend == "none" {
			return true, nil
		}
	}
	return false, nil
}

// warnBackendUnreadable logs, once per ConfigMap key, that calico-node's networking backend can't be
// read. The unhealthy node is retried on every pod event, so logging each time would flood.
func (c *nodeConditionController) warnBackendUnreadable(namespace string, ref *v1.ConfigMapKeySelector) {
	key := namespace + "/" + ref.Name + "/" + ref.Key

	// This key was already logged once; stay quiet.
	if c.warnedBackendRefs[key] {
		return
	}
	if c.warnedBackendRefs == nil {
		c.warnedBackendRefs = map[string]bool{}
	}
	c.warnedBackendRefs[key] = true
	log.WithField("configMapKey", key).Warn("Can't read calico-node's networking backend; treating Calico as the CNI")
}

// untilClearExpires returns how much of the grace period is left since Calico set the node's
// NetworkUnavailable condition to False, or zero if it isn't False, Calico didn't set it, or the
// period has passed. It lets kubelet catch up with a calico-node that cleared the condition
// itself, while still re-marking one that cleared it and then died.
func (c *nodeConditionController) untilClearExpires(node *v1.Node) time.Duration {
	// Only a False condition that Calico itself wrote counts as calico-node's clear.
	if nodestatus.NetworkUnavailable(node) != v1.ConditionFalse || !nodestatus.OwnsNetworkUnavailable(node) {
		return 0
	}
	for _, cond := range node.Status.Conditions {
		if cond.Type == v1.NodeNetworkUnavailable {
			return max(c.gracePeriod-c.nowFn().Sub(cond.LastTransitionTime.Time), 0)
		}
	}
	return 0
}

// syncNodeWithoutPod handles a node with no calico-node pod, where there is no readiness to read. A
// node calico-node is meant to run on keeps its taint and condition until its pod is up, however
// long that takes. Any other node, or every node once Calico is uninstalled, is cleared at once.
func (c *nodeConditionController) syncNodeWithoutPod(ctx context.Context, node *v1.Node) error {
	// Until the DaemonSets are listed, an empty cache would look like Calico uninstalled.
	if !c.daemonSets.hasSynced() {
		c.workqueue.AddAfter(node.Name, daemonSetSyncRetry)
		return nil
	}

	// calico-node will run here, so the admission-time taint and any condition preStop set stay
	// until its pod is Ready. A pod event queues the node again.
	if c.daemonSets.runOn(node) {
		log.WithField("node", node.Name).Debug("Waiting for a calico-node pod")
		return nil
	}

	// calico-node never runs here, so nothing else will ever clear what Calico wrote.
	return c.markAvailable(ctx, node)
}

// markAvailable clears the taint and the condition, but only touches a condition Calico set.
func (c *nodeConditionController) markAvailable(ctx context.Context, node *v1.Node) error {
	if nodestatus.HasNetworkReadyTaint(node) {
		updated := node.DeepCopy()
		updated.Spec.Taints = nodestatus.WithoutNetworkReadyTaint(updated.Spec.Taints)
		if err := c.updateTaints(ctx, updated); err != nil {
			return err
		}
	}
	if nodestatus.NetworkUnavailable(node) != v1.ConditionTrue || !nodestatus.OwnsNetworkUnavailable(node) {
		return nil
	}

	log.WithField("node", node.Name).Info("Clearing the NetworkUnavailable condition Calico set")
	return c.patchCondition(ctx, node.Name, false)
}

// markUnavailable adds the taint, if we manage it, and sets the condition to True.
func (c *nodeConditionController) markUnavailable(ctx context.Context, node *v1.Node) error {
	// Taint the node on top of the admission-time taint, in case it was removed since.
	if c.manageTaint && !nodestatus.HasNetworkReadyTaint(node) {
		updated := node.DeepCopy()
		updated.Spec.Taints = append(updated.Spec.Taints, v1.Taint{
			Key:    nodestatus.NetworkReadyTaintKey,
			Effect: v1.TaintEffectNoSchedule,
		})
		if err := c.updateTaints(ctx, updated); err != nil {
			return err
		}
	}

	// The condition is already True, so there is nothing to patch.
	if nodestatus.NetworkUnavailable(node) == v1.ConditionTrue {
		return nil
	}

	log.WithField("node", node.Name).Warn("No Ready calico-node pod, setting NetworkUnavailable=True")
	return c.patchCondition(ctx, node.Name, true)
}

// patchCondition sets NetworkUnavailable to True or False, with Calico's reason and message.
func (c *nodeConditionController) patchCondition(ctx context.Context, nodeName string, unavailable bool) error {
	condition := nodestatus.NetworkAvailableCondition()
	if unavailable {
		condition = nodestatus.NetworkUnavailableCondition(nodestatus.NetworkDownUnhealthy)
	}

	raw, err := json.Marshal(&[]v1.NodeCondition{condition})
	if err != nil {
		return fmt.Errorf("marshal node condition: %w", err)
	}
	patch := fmt.Appendf(nil, `{"status":{"conditions":%s}}`, raw)
	_, err = c.k8sClientset.CoreV1().Nodes().PatchStatus(ctx, nodeName, patch)
	return err
}

// updateTaints writes the node's taint list back to the API server.
func (c *nodeConditionController) updateTaints(ctx context.Context, node *v1.Node) error {
	log.WithField("node", node.Name).Info("Updating the network-ready taint")
	_, err := c.k8sClientset.CoreV1().Nodes().Update(ctx, node, metav1.UpdateOptions{})
	return err
}

// calicoNodePodsOn returns the calico-node pods scheduled to a node.
func (c *nodeConditionController) calicoNodePodsOn(nodeName string) ([]*v1.Pod, error) {
	objs, err := c.podIndexer.ByIndex(calicoNodePodsByNodeIndex, nodeName)
	if err != nil {
		return nil, err
	}

	pods := make([]*v1.Pod, 0, len(objs))
	for _, obj := range objs {
		pod, ok := obj.(*v1.Pod)
		if !ok {
			return nil, fmt.Errorf("expected *v1.Pod in the pod index, got %T", obj)
		}
		pods = append(pods, pod)
	}
	return pods, nil
}

// nodeNameOfCalicoNodePod is the cache.IndexFunc behind calicoNodePodsByNodeIndex, so client-go
// fixes its signature. It returns the node a calico-node pod runs on, and nothing for any other
// pod. Pods are matched on the container name rather than a label, because Canal labels the same
// DaemonSet "canal". Look pods up with calicoNodePodsOn.
func nodeNameOfCalicoNodePod(obj any) ([]string, error) {
	pod, ok := obj.(*v1.Pod)
	if !ok || pod.Spec.NodeName == "" || !converter.IsCalicoNodePod(pod) {
		return nil, nil
	}
	return []string{pod.Spec.NodeName}, nil
}

// calicoOwnsNetworking reports whether Calico provides pod networking on the node these pods run
// on, read off calico-node's own environment. Under CALICO_NETWORKING_BACKEND=none another CNI
// owns it, and NetworkUnavailable describes that CNI rather than Calico.
func calicoOwnsNetworking(pods []*v1.Pod) bool {
	for _, pod := range pods {
		if backend, _ := converter.CalicoNodeNetworkingBackend(pod); backend == "none" {
			return false
		}
	}
	return true
}

// anyPodReady reports whether at least one of the pods is Ready and not shutting down. A
// terminating pod can still report Ready after its preStop marked the node down, and counting it
// would clear that shutdown condition.
func anyPodReady(pods []*v1.Pod) bool {
	for _, pod := range pods {
		if pod.DeletionTimestamp == nil && reportsReady(pod) {
			return true
		}
	}
	return false
}

// reportsReady reports whether the pod's own Ready condition is True, terminating or not.
func reportsReady(pod *v1.Pod) bool {
	for _, cond := range pod.Status.Conditions {
		if cond.Type == v1.PodReady {
			return cond.Status == v1.ConditionTrue
		}
	}
	return false
}

// notReadySince returns the most recent moment one of these pods could still have been Ready.
// Reading the clock off the pods keeps the grace period honest across a restart of this
// controller.
func notReadySince(pods []*v1.Pod) time.Time {
	var latest time.Time
	for _, pod := range pods {
		since := pod.CreationTimestamp.Time
		for _, cond := range pod.Status.Conditions {
			if cond.Type == v1.PodReady && !cond.LastTransitionTime.IsZero() {
				since = cond.LastTransitionTime.Time
				break
			}
		}

		// A pod that was Ready until it was deleted stopped counting at deletion, so a restart
		// gets the full grace period from then.
		if pod.DeletionTimestamp != nil && reportsReady(pod) {
			since = pod.DeletionTimestamp.Time
		}
		if since.After(latest) {
			latest = since
		}
	}
	return latest
}
