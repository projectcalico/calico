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
	"errors"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	v1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/kubernetes/fake"
	v1lister "k8s.io/client-go/listers/core/v1"
	k8stesting "k8s.io/client-go/testing"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/util/workqueue"

	"github.com/projectcalico/calico/kube-controllers/pkg/converter"
	"github.com/projectcalico/calico/libcalico-go/lib/nodestatus"
)

// The node under test, plus two pod ages either side of the 30s grace period.
const (
	testNodeName = "node-a"
	withinGrace  = 5 * time.Second
	pastGrace    = 45 * time.Second
)

var _ = Describe("nodeConditionController", func() {
	var (
		ctrl       *nodeConditionController
		fakeClient *fake.Clientset
		podIndexer cache.Indexer
		nodeStore  cache.Store
	)

	// syncNode reconciles one node and returns it as held by the API server afterwards.
	syncNode := func(name string) *v1.Node {
		GinkgoHelper()
		Expect(ctrl.syncNode(context.Background(), name)).To(Succeed())
		node, err := fakeClient.CoreV1().Nodes().Get(context.Background(), name, metav1.GetOptions{})
		Expect(err).NotTo(HaveOccurred())
		return node
	}

	sync := func() *v1.Node {
		GinkgoHelper()
		return syncNode(testNodeName)
	}

	// addNode puts a node in both the informer store and the fake API server.
	addNode := func(node *v1.Node) {
		GinkgoHelper()
		Expect(nodeStore.Add(node)).To(Succeed())
		_, err := fakeClient.CoreV1().Nodes().Create(context.Background(), node, metav1.CreateOptions{})
		Expect(err).NotTo(HaveOccurred())
	}

	// addPod caches the pod the way production does, through PodTransformer, so a field the
	// transformer drops fails these tests too.
	addPod := func(pod *v1.Pod) {
		GinkgoHelper()
		slim, err := converter.PodTransformer(false)(pod)
		Expect(err).NotTo(HaveOccurred())
		Expect(podIndexer.Add(slim)).To(Succeed())
	}

	BeforeEach(func() {
		fakeClient = fake.NewSimpleClientset()
		factory := informers.NewSharedInformerFactory(fakeClient, 0)
		nodeInformer := factory.Core().V1().Nodes().Informer()
		podInformer := factory.Core().V1().Pods().Informer()
		Expect(podInformer.AddIndexers(cache.Indexers{calicoNodePodsByNodeIndex: nodeNameOfCalicoNodePod})).To(Succeed())

		nodeStore = nodeInformer.GetIndexer()
		podIndexer = podInformer.GetIndexer()

		ctrl = &nodeConditionController{
			k8sClientset:         fakeClient,
			nodeLister:           v1lister.NewNodeLister(nodeInformer.GetIndexer()),
			podIndexer:           podIndexer,
			workqueue:            workqueue.NewTypedRateLimitingQueue(workqueue.DefaultTypedControllerRateLimiter[string]()),
			gracePeriod:          notReadyGracePeriod,
			unmanagedGracePeriod: unmanagedGracePeriod,
			nowFn:                time.Now,
		}
	})

	AfterEach(func() {
		ctrl.workqueue.ShutDown()
	})

	Describe("deciding which nodes it speaks for", func() {
		It("marks a node whose calico-node pod has been not Ready past the grace period", func() {
			addNode(node(testNodeName))
			addPod(calicoNodePod("calico-node-xyz", testNodeName, notReady, pastGrace))

			Expect(networkUnavailable(sync())).To(Equal(v1.ConditionTrue))
		})

		It("holds off while the pod is still inside the grace period", func() {
			addNode(node(testNodeName))
			addPod(calicoNodePod("calico-node-xyz", testNodeName, notReady, withinGrace))

			Expect(sync().Status.Conditions).To(BeEmpty())
		})

		It("leaves a node with no calico-node pod alone", func() {
			// Windows, virtual-kubelet and Fargate nodes are skipped by the DaemonSet's node
			// selector, so Calico has nothing to say about their networking.
			addNode(node("windows-node"))

			Expect(syncNode("windows-node").Status.Conditions).To(BeEmpty())
		})

		It("recognises a Canal pod, which carries a different k8s-app label", func() {
			addNode(node(testNodeName))
			pod := calicoNodePod("canal-xyz", testNodeName, notReady, pastGrace)
			pod.Labels = map[string]string{"k8s-app": "canal"}
			addPod(pod)

			Expect(networkUnavailable(sync())).To(Equal(v1.ConditionTrue))
		})

		It("ignores a pod that is not owned by a DaemonSet", func() {
			addNode(node(testNodeName))
			pod := calicoNodePod("impostor", testNodeName, notReady, pastGrace)
			pod.OwnerReferences = nil
			addPod(pod)

			Expect(sync().Status.Conditions).To(BeEmpty())
		})

		It("treats a node as healthy while any of its calico-node pods is Ready", func() {
			// A rolling update leaves the old and new pods side by side for a few seconds.
			addNode(nodeWithCondition(testNodeName, v1.ConditionTrue, nodestatus.NetworkDownReason))
			addPod(calicoNodePod("calico-node-old", testNodeName, ready, pastGrace))
			addPod(calicoNodePod("calico-node-new", testNodeName, notReady, pastGrace))

			Expect(networkUnavailable(sync())).To(Equal(v1.ConditionFalse))
		})

		It("does not mark a node where another CNI provides networking", func() {
			// Calico for policy over AWS VPC CNI or Azure CNI. Pod networking is not Calico's,
			// so NetworkUnavailable describes the other CNI rather than us.
			addNode(node(testNodeName))
			addPod(policyOnlyPod("calico-node-xyz", testNodeName, notReady, pastGrace))

			Expect(sync().Status.Conditions).To(BeEmpty())
		})

		Describe("with the networking backend read from a ConfigMap, as calico.yaml sets it", func() {
			addBackendConfigMap := func(backend string) {
				GinkgoHelper()
				cm := &v1.ConfigMap{
					ObjectMeta: metav1.ObjectMeta{Name: "calico-config", Namespace: "kube-system"},
					Data:       map[string]string{"calico_backend": backend},
				}
				_, err := fakeClient.CoreV1().ConfigMaps("kube-system").Create(context.Background(), cm, metav1.CreateOptions{})
				Expect(err).NotTo(HaveOccurred())
			}

			It("does not mark a node whose ConfigMap names another CNI", func() {
				addBackendConfigMap("none")
				addNode(node(testNodeName))
				addPod(backendFromConfigMapPod("calico-node-xyz", testNodeName, notReady, pastGrace))

				Expect(sync().Status.Conditions).To(BeEmpty())
			})

			It("marks a node whose ConfigMap names Calico's own backend", func() {
				addBackendConfigMap("bird")
				addNode(node(testNodeName))
				addPod(backendFromConfigMapPod("calico-node-xyz", testNodeName, notReady, pastGrace))

				Expect(networkUnavailable(sync())).To(Equal(v1.ConditionTrue))
			})

			It("treats Calico as the CNI when the ConfigMap is missing", func() {
				addNode(node(testNodeName))
				addPod(backendFromConfigMapPod("calico-node-xyz", testNodeName, notReady, pastGrace))

				Expect(networkUnavailable(sync())).To(Equal(v1.ConditionTrue))
				Expect(fakeClient.Actions()).To(ContainElement(Satisfy(func(a k8stesting.Action) bool {
					return a.GetVerb() == "get" && a.GetResource().Resource == "configmaps"
				})))
			})

			It("reads nothing for a healthy node", func() {
				addNode(node(testNodeName))
				addPod(backendFromConfigMapPod("calico-node-xyz", testNodeName, ready, withinGrace))
				sync()

				for _, action := range fakeClient.Actions() {
					Expect(action.GetResource().Resource).NotTo(Equal("configmaps"))
				}
			})
		})

		It("still clears the taint on a policy-only node", func() {
			// Admission tainted the node and nothing else will clear it.
			tainted := node(testNodeName)
			tainted.Spec.Taints = []v1.Taint{{Key: nodestatus.NetworkReadyTaintKey, Effect: v1.TaintEffectNoSchedule}}
			addNode(tainted)
			addPod(policyOnlyPod("calico-node-xyz", testNodeName, ready, withinGrace))

			Expect(nodestatus.HasNetworkReadyTaint(sync())).To(BeFalse())
		})

		It("gives a replacement pod its own grace period", func() {
			// The old pod has been gone a while, but the new one only just started, so the node
			// is not yet unavailable.
			addNode(node(testNodeName))
			addPod(calicoNodePod("calico-node-old", testNodeName, notReady, pastGrace))
			addPod(calicoNodePod("calico-node-new", testNodeName, notReady, withinGrace))

			Expect(sync().Status.Conditions).To(BeEmpty())
		})
	})

	Describe("a node whose calico-node pod is gone entirely", func() {
		var now time.Time

		// markedOldNode is a day-old node that Calico marked down and tainted, as preStop leaves
		// it when its calico-node pod is deleted.
		markedOldNode := func() *v1.Node {
			marked := nodeWithCondition(testNodeName, v1.ConditionTrue, nodestatus.NetworkDownReason)
			marked.CreationTimestamp = metav1.NewTime(now.Add(-24 * time.Hour))
			marked.Spec.Taints = []v1.Taint{{Key: nodestatus.NetworkReadyTaintKey, Effect: v1.TaintEffectNoSchedule}}
			return marked
		}

		BeforeEach(func() {
			now = time.Now()
			ctrl.nowFn = func() time.Time { return now }
		})

		It("releases a node it had marked once the pod stays gone, so an uninstall doesn't strand it", func() {
			// Calico uninstalled, or the node drained: the DaemonSet replaces a deleted pod
			// within seconds, so a sustained absence means Calico is gone from this node.
			addNode(markedOldNode())
			sync()

			now = now.Add(unmanagedGracePeriod + time.Second)
			released := sync()
			Expect(networkUnavailable(released)).To(Equal(v1.ConditionFalse))
			Expect(nodestatus.HasNetworkReadyTaint(released)).To(BeFalse())
		})

		It("keeps an old node marked while its deleted pod is being replaced", func() {
			// The node's age says nothing about how long its pod has been gone. A rolling update
			// deletes the pod on a day-old node, and preStop's condition has to survive the gap.
			addNode(markedOldNode())

			held := sync()
			Expect(networkUnavailable(held)).To(Equal(v1.ConditionTrue))
			Expect(nodestatus.HasNetworkReadyTaint(held)).To(BeTrue())
		})

		It("starts the wait over when a pod comes and goes again", func() {
			addNode(markedOldNode())
			sync()

			// A replacement pod shows up inside the window, then goes too.
			now = now.Add(unmanagedGracePeriod - time.Minute)
			pod := calicoNodePod("calico-node-xyz", testNodeName, notReady, withinGrace)
			addPod(pod)
			sync()
			Expect(podIndexer.Delete(pod)).To(Succeed())

			now = now.Add(2 * time.Minute)
			Expect(networkUnavailable(sync())).To(Equal(v1.ConditionTrue), "the second absence is only two minutes old")
		})

		It("leaves the admission taint on a new node still waiting for its first pod", func() {
			fresh := node(testNodeName)
			fresh.CreationTimestamp = metav1.NewTime(now)
			fresh.Spec.Taints = []v1.Taint{{Key: nodestatus.NetworkReadyTaintKey, Effect: v1.TaintEffectNoSchedule}}
			addNode(fresh)

			Expect(nodestatus.HasNetworkReadyTaint(sync())).To(BeTrue())
		})

		It("writes nothing on a node Calico never touched", func() {
			// A Windows or Fargate node never gets a pod, so it takes the release path. It
			// carries no Calico condition and no Calico taint, so there is nothing to write.
			windows := node("windows-node")
			windows.CreationTimestamp = metav1.NewTime(now.Add(-24 * time.Hour))
			addNode(windows)
			syncNode("windows-node")

			now = now.Add(unmanagedGracePeriod + time.Second)
			Expect(syncNode("windows-node").Status.Conditions).To(BeEmpty())
			Expect(fakeClient.Actions()).NotTo(ContainElement(HaveField("Verb", "patch")))
		})
	})

	Describe("recovering", func() {
		It("clears a condition it set once the pod goes Ready again", func() {
			addNode(nodeWithCondition(testNodeName, v1.ConditionTrue, nodestatus.NetworkDownReason))
			addPod(calicoNodePod("calico-node-xyz", testNodeName, ready, withinGrace))

			Expect(networkUnavailable(sync())).To(Equal(v1.ConditionFalse))
		})

		It("leaves a condition set by a cloud route controller alone", func() {
			// Calico is up here, but the cloud routes are not, so clearing the condition would
			// tell the scheduler the node is routable when it isn't.
			addNode(nodeWithCondition(testNodeName, v1.ConditionTrue, "NoRouteCreated"))
			addPod(calicoNodePod("calico-node-xyz", testNodeName, ready, withinGrace))

			Expect(networkUnavailable(sync())).To(Equal(v1.ConditionTrue))
		})

		It("keeps retrying a node whose writes keep failing", func() {
			// The default rate limiter burns through a handful of retries in well under a second,
			// so a capped retry count would drop the node on a brief API server outage.
			for range 10 {
				ctrl.handleErr(errors.New("apiserver unavailable"), testNodeName)
			}
			Expect(ctrl.workqueue.NumRequeues(testNodeName)).To(Equal(10))

			ctrl.handleErr(nil, testNodeName)
			Expect(ctrl.workqueue.NumRequeues(testNodeName)).To(BeZero(), "a successful sync should reset the backoff")
		})
	})

	Describe("a calico-node that cleared the condition itself", func() {
		It("waits for kubelet to mark a pod Ready that just cleared it after a restart", func() {
			// The restart outlasted the grace period, but calico-node is up and cleared the
			// condition a moment ago; kubelet just hasn't probed it yet.
			ctrl.manageTaint = true
			addNode(nodeClearedAgo(testNodeName, nodestatus.NetworkReadyReason, withinGrace))
			addPod(calicoNodePod("calico-node-xyz", testNodeName, notReady, pastGrace))

			synced := sync()
			Expect(networkUnavailable(synced)).To(Equal(v1.ConditionFalse))
			Expect(nodestatus.HasNetworkReadyTaint(synced)).To(BeFalse())
		})

		It("re-marks a node whose calico-node cleared it and then died", func() {
			ctrl.manageTaint = true
			addNode(nodeClearedAgo(testNodeName, nodestatus.NetworkReadyReason, pastGrace))
			addPod(calicoNodePod("calico-node-xyz", testNodeName, notReady, pastGrace))

			synced := sync()
			Expect(networkUnavailable(synced)).To(Equal(v1.ConditionTrue))
			Expect(nodestatus.HasNetworkReadyTaint(synced)).To(BeTrue())
		})

		It("does not wait on a recent clear that another controller made", func() {
			addNode(nodeClearedAgo(testNodeName, "RouteCreated", withinGrace))
			addPod(calicoNodePod("calico-node-xyz", testNodeName, notReady, pastGrace))

			Expect(networkUnavailable(sync())).To(Equal(v1.ConditionTrue))
		})
	})

	Describe("a calico-node pod shutting down", func() {
		It("keeps the shutdown condition while a terminating pod still reports Ready", func() {
			// preStop marked the node down, but kubelet hasn't flipped Ready yet. Counting the pod
			// as Ready here would clear the condition calico-node just wrote.
			addNode(nodeWithCondition(testNodeName, v1.ConditionTrue, nodestatus.NetworkDownReason))
			addPod(terminatingPod("calico-node-xyz", testNodeName, time.Hour, withinGrace))

			Expect(networkUnavailable(sync())).To(Equal(v1.ConditionTrue))
		})

		It("marks a node whose pod has been terminating past the grace period", func() {
			addNode(node(testNodeName))
			addPod(terminatingPod("calico-node-xyz", testNodeName, time.Hour, pastGrace))

			Expect(networkUnavailable(sync())).To(Equal(v1.ConditionTrue))
		})

		It("times the grace period from deletion, not from the pod's last Ready transition", func() {
			// The pod has been Ready for an hour, so timing from its Ready transition would mark
			// the node the moment a restart begins.
			addNode(node(testNodeName))
			addPod(terminatingPod("calico-node-xyz", testNodeName, time.Hour, withinGrace))

			Expect(sync().Status.Conditions).To(BeEmpty())
		})
	})

	Describe("managing the taint", func() {
		It("adds the taint alongside the condition when the feature is on", func() {
			ctrl.manageTaint = true
			addNode(node(testNodeName))
			addPod(calicoNodePod("calico-node-xyz", testNodeName, notReady, pastGrace))

			Expect(nodestatus.HasNetworkReadyTaint(sync())).To(BeTrue())
		})

		It("does not add the taint when the feature is off", func() {
			ctrl.manageTaint = false
			addNode(node(testNodeName))
			addPod(calicoNodePod("calico-node-xyz", testNodeName, notReady, pastGrace))

			marked := sync()
			Expect(networkUnavailable(marked)).To(Equal(v1.ConditionTrue))
			Expect(nodestatus.HasNetworkReadyTaint(marked)).To(BeFalse())
		})

		It("removes an existing taint even when the feature is off, so disabling it drains", func() {
			ctrl.manageTaint = false
			tainted := node(testNodeName)
			tainted.Spec.Taints = []v1.Taint{
				{Key: "other-taint", Effect: v1.TaintEffectNoSchedule},
				{Key: nodestatus.NetworkReadyTaintKey, Effect: v1.TaintEffectNoSchedule},
			}
			addNode(tainted)
			addPod(calicoNodePod("calico-node-xyz", testNodeName, ready, withinGrace))

			cleared := sync()
			Expect(nodestatus.HasNetworkReadyTaint(cleared)).To(BeFalse())
			Expect(cleared.Spec.Taints).To(HaveLen(1), "unrelated taints should be left in place")
		})
	})
})

func node(name string) *v1.Node {
	return &v1.Node{ObjectMeta: metav1.ObjectMeta{Name: name}}
}

func nodeWithCondition(name string, status v1.ConditionStatus, reason string) *v1.Node {
	n := node(name)
	n.Status.Conditions = []v1.NodeCondition{
		{
			Type:   v1.NodeNetworkUnavailable,
			Status: status,
			Reason: reason,
		},
	}
	return n
}

// nodeClearedAgo builds a node whose NetworkUnavailable condition went False `ago` with the given reason.
func nodeClearedAgo(name, reason string, ago time.Duration) *v1.Node {
	n := nodeWithCondition(name, v1.ConditionFalse, reason)
	n.Status.Conditions[0].LastTransitionTime = metav1.NewTime(time.Now().Add(-ago))
	return n
}

const (
	ready    = true
	notReady = false
)

// calicoNodePod builds a calico-node pod whose PodReady condition last changed `since` ago.
func calicoNodePod(name, nodeName string, isReady bool, since time.Duration) *v1.Pod {
	status := v1.ConditionFalse
	if isReady {
		status = v1.ConditionTrue
	}
	changed := metav1.NewTime(time.Now().Add(-since))
	return &v1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:              name,
			Namespace:         "kube-system",
			CreationTimestamp: changed,
			OwnerReferences:   []metav1.OwnerReference{{Kind: "DaemonSet", Name: "calico-node"}},
		},
		Spec: v1.PodSpec{
			NodeName:   nodeName,
			Containers: []v1.Container{{Name: "calico-node"}},
		},
		Status: v1.PodStatus{
			Conditions: []v1.PodCondition{
				{
					Type:               v1.PodReady,
					Status:             status,
					LastTransitionTime: changed,
				},
			},
		},
	}
}

// terminatingPod is a calico-node pod that has been Ready for readyFor and was deleted deletedAgo,
// still reporting Ready because kubelet hasn't caught up with the shutdown.
func terminatingPod(name, nodeName string, readyFor, deletedAgo time.Duration) *v1.Pod {
	pod := calicoNodePod(name, nodeName, ready, readyFor)
	deleted := metav1.NewTime(time.Now().Add(-deletedAgo))
	pod.DeletionTimestamp = &deleted
	return pod
}

// policyOnlyPod is a calico-node pod on a node where another CNI provides pod networking.
func policyOnlyPod(name, nodeName string, isReady bool, since time.Duration) *v1.Pod {
	pod := calicoNodePod(name, nodeName, isReady, since)
	pod.Spec.Containers[0].Env = []v1.EnvVar{{Name: "CALICO_NETWORKING_BACKEND", Value: "none"}}
	return pod
}

// backendFromConfigMapPod is a calico-node pod that reads CALICO_NETWORKING_BACKEND from the
// calico_backend key of the calico-config ConfigMap.
func backendFromConfigMapPod(name, nodeName string, isReady bool, since time.Duration) *v1.Pod {
	pod := calicoNodePod(name, nodeName, isReady, since)
	ref := &v1.ConfigMapKeySelector{LocalObjectReference: v1.LocalObjectReference{Name: "calico-config"}, Key: "calico_backend"}
	pod.Spec.Containers[0].Env = []v1.EnvVar{
		{Name: "CALICO_NETWORKING_BACKEND", ValueFrom: &v1.EnvVarSource{ConfigMapKeyRef: ref}},
	}
	return pod
}

func networkUnavailable(node *v1.Node) v1.ConditionStatus {
	for _, cond := range node.Status.Conditions {
		if cond.Type == v1.NodeNetworkUnavailable {
			return cond.Status
		}
	}
	return ""
}
