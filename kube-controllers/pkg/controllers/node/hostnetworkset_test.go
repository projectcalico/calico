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
	"sync"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	api "github.com/projectcalico/api/pkg/apis/projectcalico/v3"
	v1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/projectcalico/calico/kube-controllers/pkg/controllers/utils"
	"github.com/projectcalico/calico/libcalico-go/lib/apis/internalapi"
	bapi "github.com/projectcalico/calico/libcalico-go/lib/backend/api"
	"github.com/projectcalico/calico/libcalico-go/lib/backend/model"
	"github.com/projectcalico/calico/libcalico-go/lib/clientv3"
	cerrors "github.com/projectcalico/calico/libcalico-go/lib/errors"
	"github.com/projectcalico/calico/libcalico-go/lib/options"
	"github.com/projectcalico/calico/libcalico-go/lib/watch"
)

const hostNetworkNS = "openshift-host-network"

var _ = Describe("Host-network NetworkSet controller", func() {
	var (
		sets *fakeNetworkSets
		c    *hostNetworkSetController
	)

	BeforeEach(func() {
		sets = newFakeNetworkSets()
		c = NewHostNetworkSetController(&networkSetTestClient{FakeCalicoClient: NewFakeCalicoClient(), sets: sets})
	})

	// process feeds updates to the controller and runs the sync they ask for, without the
	// controller's goroutine.
	process := func(updates ...any) {
		for _, u := range updates {
			c.handleUpdate(u)
		}
		select {
		case <-c.syncChan:
			c.sync()
		default:
		}
	}

	expectedLabels := map[string]string{
		"projectcalico.org/orchestrator": "k8s",
		"projectcalico.org/created-by":   "calico-kube-controllers",
	}

	It("writes nothing before the datastore is in sync", func() {
		process(namespaceUpdate{name: hostNetworkNS, labelled: true}, nodeKV("n1", "10.0.0.1"))
		Expect(sets.all()).To(BeEmpty())
	})

	It("creates a set of every node's addresses in each labelled namespace", func() {
		n2 := nodeKV("n2", "10.0.0.2", "fd00::2")
		n2.Value.(*internalapi.Node).Spec.IPv4VXLANTunnelAddr = "192.168.2.0"
		n2.Value.(*internalapi.Node).Spec.Interfaces = []internalapi.NodeInterface{{Name: "eth1", Addresses: []string{"10.1.0.2"}}}

		process(
			namespaceUpdate{name: hostNetworkNS, labelled: true},
			namespaceUpdate{name: "second", labelled: true},
			namespaceUpdate{name: "default", labelled: false},
			nodeKV("n1", "10.0.0.1"), n2,
			bapi.InSync,
		)

		want := []string{"10.0.0.1/32", "10.0.0.2/32", "10.1.0.2/32", "192.168.2.0/32", "fd00::2/128"}
		for _, ns := range []string{hostNetworkNS, "second"} {
			s := sets.get(ns, hostNetworkSetName)
			Expect(s).NotTo(BeNil(), ns)
			Expect(s.Spec.Nets).To(Equal(want))
			Expect(s.Labels).To(Equal(expectedLabels))
		}
		Expect(sets.get("default", hostNetworkSetName)).To(BeNil())
	})

	It("follows nodes being added and deleted", func() {
		process(namespaceUpdate{name: hostNetworkNS, labelled: true}, nodeKV("n1", "10.0.0.1"), bapi.InSync)
		process(nodeKV("n2", "10.0.0.2"))
		Expect(sets.get(hostNetworkNS, hostNetworkSetName).Spec.Nets).To(Equal([]string{"10.0.0.1/32", "10.0.0.2/32"}))

		process(model.KVPair{Key: model.ResourceKey{Kind: internalapi.KindNode, Name: "n1"}})
		Expect(sets.get(hostNetworkNS, hostNetworkSetName).Spec.Nets).To(Equal([]string{"10.0.0.2/32"}))
	})

	It("doesn't call the API for node updates that change no address", func() {
		process(namespaceUpdate{name: hostNetworkNS, labelled: true}, nodeKV("n1", "10.0.0.1"), bapi.InSync)
		calls := sets.calls()

		n1 := nodeKV("n1", "10.0.0.1")
		n1.Value.(*internalapi.Node).Labels = map[string]string{"changed": "true"}
		process(n1)
		Expect(sets.calls()).To(Equal(calls))
	})

	It("removes the set when the namespace loses the label", func() {
		process(namespaceUpdate{name: hostNetworkNS, labelled: true}, nodeKV("n1", "10.0.0.1"), bapi.InSync)
		Expect(sets.get(hostNetworkNS, hostNetworkSetName)).NotTo(BeNil())

		process(namespaceUpdate{name: hostNetworkNS, labelled: false})
		Expect(sets.get(hostNetworkNS, hostNetworkSetName)).To(BeNil())
	})

	It("removes a set left behind while kube-controllers was down", func() {
		sets.put(&api.NetworkSet{
			ObjectMeta: metav1.ObjectMeta{Name: hostNetworkSetName, Namespace: "was-labelled", Labels: expectedLabels},
			Spec:       api.NetworkSetSpec{Nets: []string{"10.0.0.9/32"}},
		})
		process(namespaceUpdate{name: hostNetworkNS, labelled: true}, nodeKV("n1", "10.0.0.1"), bapi.InSync)
		Expect(sets.get("was-labelled", hostNetworkSetName)).To(BeNil())
		Expect(sets.get(hostNetworkNS, hostNetworkSetName)).NotTo(BeNil())
	})

	It("leaves alone a set with the same name that it didn't create", func() {
		userSet := &api.NetworkSet{
			ObjectMeta: metav1.ObjectMeta{Name: hostNetworkSetName, Namespace: hostNetworkNS, Labels: map[string]string{"owner": "user"}},
			Spec:       api.NetworkSetSpec{Nets: []string{"10.9.9.9/32"}},
		}
		sets.put(userSet)

		process(namespaceUpdate{name: hostNetworkNS, labelled: true}, nodeKV("n1", "10.0.0.1"), bapi.InSync)
		Expect(sets.get(hostNetworkNS, hostNetworkSetName)).To(Equal(userSet))

		process(namespaceUpdate{name: hostNetworkNS, labelled: false})
		Expect(sets.get(hostNetworkNS, hostNetworkSetName)).To(Equal(userSet))
	})

	It("repairs an edited set on the next full sync", func() {
		process(namespaceUpdate{name: hostNetworkNS, labelled: true}, nodeKV("n1", "10.0.0.1"), bapi.InSync)
		edited := sets.get(hostNetworkNS, hostNetworkSetName)
		edited.Spec.Nets = []string{"10.9.9.9/32"}
		sets.put(edited)

		c.fullSyncPending = true
		c.sync()
		Expect(sets.get(hostNetworkNS, hostNetworkSetName).Spec.Nets).To(Equal([]string{"10.0.0.1/32"}))
	})

	It("reads only the labelled namespaces' sets on the periodic full sync", func() {
		process(namespaceUpdate{name: hostNetworkNS, labelled: true}, nodeKV("n1", "10.0.0.1"), bapi.InSync)
		calls := sets.calls()

		c.fullSyncPending = true
		c.sync()
		Expect(sets.calls()).To(Equal(calls + 1))
	})

	It("writes the set again after a failed write", func() {
		sets.failNextWrite()
		process(namespaceUpdate{name: hostNetworkNS, labelled: true}, nodeKV("n1", "10.0.0.1"), bapi.InSync)
		Expect(sets.get(hostNetworkNS, hostNetworkSetName)).To(BeNil())

		c.sync()
		Expect(sets.get(hostNetworkNS, hostNetworkSetName).Spec.Nets).To(Equal([]string{"10.0.0.1/32"}))
	})

	It("follows the namespace label through the informer and the data feed", func() {
		k8s := fake.NewClientset()
		nsInformer := informers.NewSharedInformerFactory(k8s, 0).Core().V1().Namespaces().Informer()
		feed := utils.NewDataFeed(NewFakeCalicoClient(), "kubernetes")
		Expect(c.RegisterWith(feed, nsInformer)).To(Succeed())

		stop := make(chan struct{})
		defer close(stop)
		go nsInformer.Run(stop)
		c.Start(stop)

		feed.OnUpdates([]bapi.Update{{KVPair: nodeKV("n1", "10.0.0.1")}})
		feed.OnStatusUpdated(bapi.InSync)

		ctx := context.Background()
		ns := &v1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: hostNetworkNS, Labels: map[string]string{hostNetworkLabel: ""}}}
		_, err := k8s.CoreV1().Namespaces().Create(ctx, ns, metav1.CreateOptions{})
		Expect(err).NotTo(HaveOccurred())
		Eventually(func() *api.NetworkSet { return sets.get(hostNetworkNS, hostNetworkSetName) }, 5*time.Second).ShouldNot(BeNil())

		ns.Labels = nil
		_, err = k8s.CoreV1().Namespaces().Update(ctx, ns, metav1.UpdateOptions{})
		Expect(err).NotTo(HaveOccurred())
		Eventually(func() *api.NetworkSet { return sets.get(hostNetworkNS, hostNetworkSetName) }, 5*time.Second).Should(BeNil())
	})
})

func nodeKV(name string, internalIPs ...string) model.KVPair {
	n := internalapi.NewNode()
	n.Name = name
	for _, ip := range internalIPs {
		n.Spec.Addresses = append(n.Spec.Addresses, internalapi.NodeAddress{Address: ip, Type: internalapi.InternalIP})
	}
	return model.KVPair{Key: model.ResourceKey{Kind: internalapi.KindNode, Name: name}, Value: n}
}

type networkSetTestClient struct {
	*FakeCalicoClient
	sets *fakeNetworkSets
}

func (c *networkSetTestClient) NetworkSets() clientv3.NetworkSetInterface {
	return c.sets
}

type fakeNetworkSets struct {
	lock      sync.Mutex
	sets      map[string]*api.NetworkSet
	numCalls  int
	failWrite bool
}

func newFakeNetworkSets() *fakeNetworkSets {
	return &fakeNetworkSets{sets: map[string]*api.NetworkSet{}}
}

func (f *fakeNetworkSets) put(s *api.NetworkSet) {
	f.lock.Lock()
	defer f.lock.Unlock()
	f.sets[s.Namespace+"/"+s.Name] = s.DeepCopy()
}

func (f *fakeNetworkSets) get(namespace, name string) *api.NetworkSet {
	f.lock.Lock()
	defer f.lock.Unlock()
	if s, ok := f.sets[namespace+"/"+name]; ok {
		return s.DeepCopy()
	}
	return nil
}

func (f *fakeNetworkSets) all() []*api.NetworkSet {
	f.lock.Lock()
	defer f.lock.Unlock()
	var out []*api.NetworkSet
	for _, s := range f.sets {
		out = append(out, s.DeepCopy())
	}
	return out
}

func (f *fakeNetworkSets) calls() int {
	f.lock.Lock()
	defer f.lock.Unlock()
	return f.numCalls
}

func (f *fakeNetworkSets) failNextWrite() {
	f.lock.Lock()
	defer f.lock.Unlock()
	f.failWrite = true
}

func (f *fakeNetworkSets) write(s *api.NetworkSet, mustExist bool) (*api.NetworkSet, error) {
	f.lock.Lock()
	defer f.lock.Unlock()
	f.numCalls++
	if f.failWrite {
		f.failWrite = false
		return nil, errors.New("injected write error")
	}
	key := s.Namespace + "/" + s.Name
	if _, ok := f.sets[key]; ok != mustExist {
		if mustExist {
			return nil, cerrors.ErrorResourceDoesNotExist{Identifier: key}
		}
		return nil, cerrors.ErrorResourceAlreadyExists{Identifier: key}
	}
	f.sets[key] = s.DeepCopy()
	return s.DeepCopy(), nil
}

func (f *fakeNetworkSets) Create(_ context.Context, s *api.NetworkSet, _ options.SetOptions) (*api.NetworkSet, error) {
	return f.write(s, false)
}

func (f *fakeNetworkSets) Update(_ context.Context, s *api.NetworkSet, _ options.SetOptions) (*api.NetworkSet, error) {
	return f.write(s, true)
}

func (f *fakeNetworkSets) Delete(_ context.Context, namespace, name string, _ options.DeleteOptions) (*api.NetworkSet, error) {
	f.lock.Lock()
	defer f.lock.Unlock()
	f.numCalls++
	key := namespace + "/" + name
	s, ok := f.sets[key]
	if !ok {
		return nil, cerrors.ErrorResourceDoesNotExist{Identifier: key}
	}
	delete(f.sets, key)
	return s, nil
}

func (f *fakeNetworkSets) Get(_ context.Context, namespace, name string, _ options.GetOptions) (*api.NetworkSet, error) {
	f.lock.Lock()
	defer f.lock.Unlock()
	f.numCalls++
	key := namespace + "/" + name
	s, ok := f.sets[key]
	if !ok {
		return nil, cerrors.ErrorResourceDoesNotExist{Identifier: key}
	}
	return s.DeepCopy(), nil
}

func (f *fakeNetworkSets) List(_ context.Context, _ options.ListOptions) (*api.NetworkSetList, error) {
	f.lock.Lock()
	defer f.lock.Unlock()
	f.numCalls++
	list := &api.NetworkSetList{}
	for _, s := range f.sets {
		list.Items = append(list.Items, *s.DeepCopy())
	}
	return list, nil
}

func (f *fakeNetworkSets) Watch(context.Context, options.ListOptions) (watch.Interface, error) {
	panic("not implemented")
}
