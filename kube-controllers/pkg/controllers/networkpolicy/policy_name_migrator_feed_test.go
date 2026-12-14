// Copyright (c) 2026 Tigera, Inc. All rights reserved.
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

package networkpolicy

import (
	"context"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	v3 "github.com/projectcalico/api/pkg/apis/projectcalico/v3"
	appsv1 "k8s.io/api/apps/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/projectcalico/calico/kube-controllers/pkg/controllers/node"
	"github.com/projectcalico/calico/kube-controllers/pkg/controllers/utils"
	bapi "github.com/projectcalico/calico/libcalico-go/lib/backend/api"
	"github.com/projectcalico/calico/libcalico-go/lib/backend/model"
)

// createRecordingBackend is a backend client that reports the key of every Create on a channel
// and accepts every delete. The migrator makes no other backend calls, so the rest panic.
type createRecordingBackend struct {
	bapi.Client
	created chan model.Key
}

// Create records the key the migrator is writing the policy under.
func (b *createRecordingBackend) Create(_ context.Context, kvp *model.KVPair) (*model.KVPair, error) {
	b.created <- kvp.Key
	return kvp, nil
}

// DeleteKVP accepts removal of the policy's old datastore entry.
func (b *createRecordingBackend) DeleteKVP(_ context.Context, kvp *model.KVPair) (*model.KVPair, error) {
	return kvp, nil
}

// calicoNodeDaemonSet returns a calico-node DaemonSet whose rollout has finished apart from the
// given number of unavailable pods.
func calicoNodeDaemonSet(unavailable int32) *appsv1.DaemonSet {
	return &appsv1.DaemonSet{
		ObjectMeta: metav1.ObjectMeta{Name: "calico-node", Namespace: "calico-system", Generation: 1},
		Status: appsv1.DaemonSetStatus{
			ObservedGeneration:     1,
			DesiredNumberScheduled: 2,
			CurrentNumberScheduled: 2,
			UpdatedNumberScheduled: 2,
			NumberAvailable:        2 - unavailable,
			NumberUnavailable:      unavailable,
		},
	}
}

var _ = Describe("policy name migrator on the shared DataFeed", func() {
	var (
		ctx       context.Context
		k8sClient *fake.Clientset
		feed      *utils.DataFeed
		backend   *createRecordingBackend
		statuses  chan bapi.SyncStatus
	)

	// A default-tier policy still stored under its old tier-prefixed name, so it needs migrating.
	oldKey := model.ResourceKey{Kind: v3.KindGlobalNetworkPolicy, Name: "default.allow-dns"}
	newKey := model.ResourceKey{Kind: v3.KindGlobalNetworkPolicy, Name: "allow-dns"}
	policy := &v3.GlobalNetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "allow-dns"},
		Spec:       v3.GlobalNetworkPolicySpec{Tier: "default"},
	}

	BeforeEach(func() {
		var cancel context.CancelFunc
		ctx, cancel = context.WithCancel(context.Background())
		DeferCleanup(cancel)

		// One calico-node pod is unavailable, so the rollout wait can't finish yet.
		k8sClient = fake.NewClientset(calicoNodeDaemonSet(1))
		feed = utils.NewDataFeed(node.NewFakeCalicoClient(), "kubernetes")

		// Use the real constructor so the test sees the same channels production does. Pin the
		// fields it reads from the pod's environment.
		migrator, ok := NewMigratorController(ctx, k8sClient, node.NewFakeCalicoClient(), feed).(*policyMigrator)
		Expect(ok).To(BeTrue(), "NewMigratorController should return a *policyMigrator")
		backend = &createRecordingBackend{created: make(chan model.Key, 10)}
		migrator.bc = backend
		migrator.namespace = "calico-system"
		migrator.nodeDaemonSet = "calico-node"
		migrator.skipRollout = false

		// Stands in for another controller sharing the feed, such as IPAM or auto HostEndpoints.
		statuses = make(chan bapi.SyncStatus, 10)
		feed.RegisterForSyncStatus(func(s bapi.SyncStatus) { statuses <- s })

		stop := make(chan struct{})
		DeferCleanup(func() { close(stop) })
		go migrator.Run(stop)

		// Replay a watchersyncer's startup on its own goroutine, as the real syncer does, so a
		// handler that blocks the feed fails the test instead of hanging it.
		go func() {
			defer GinkgoRecover()
			feed.OnStatusUpdated(bapi.WaitForDatastore)
			feed.OnStatusUpdated(bapi.ResyncInProgress)
			feed.OnUpdates([]bapi.Update{{
				KVPair:     model.KVPair{Key: oldKey, Value: policy},
				UpdateType: bapi.UpdateTypeKVNew,
			}})
			feed.OnStatusUpdated(bapi.InSync)
		}()
	})

	It("should let other controllers reach InSync while a calico-node pod is unavailable", func() {
		Eventually(statuses, 2*time.Second).Should(Receive(Equal(bapi.InSync)))
	})

	It("should hold back migration until every calico-node pod is available", func() {
		Eventually(statuses, 2*time.Second).Should(Receive(Equal(bapi.InSync)))

		// The migrator has the policy and is InSync, so only the rollout wait stops it migrating.
		Consistently(backend.created, 2*time.Second).ShouldNot(Receive())

		// Bring the last pod up. The wait polls every 5 seconds, so allow for two polls.
		_, err := k8sClient.AppsV1().DaemonSets("calico-system").UpdateStatus(ctx, calicoNodeDaemonSet(0), metav1.UpdateOptions{})
		Expect(err).NotTo(HaveOccurred())
		Eventually(backend.created, 12*time.Second).Should(Receive(Equal(model.Key(newKey))))
	})
})
