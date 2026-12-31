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

package migration

import (
	"context"
	"sync"
	"testing"
	"time"

	. "github.com/onsi/gomega"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	fakeapiregclient "k8s.io/kube-aggregator/pkg/client/clientset_generated/clientset/fake"

	migrationv1 "github.com/projectcalico/calico/kube-controllers/pkg/apis/migration/v1"
)

// kube-controllers may list and watch DaemonSets and Deployments only while a DatastoreMigration
// exists, so informers started any earlier fail and log on every retry.
func TestAppsInformers_OnlyWatchDuringMigration(t *testing.T) {
	g := NewWithT(t)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	bc := &mockBackendClient{
		resources:   mainlineV1Resources(),
		clusterInfo: mainlineV1ClusterInfo(),
	}
	fakeAPIReg := fakeapiregclient.NewSimpleClientset(newAggregatedAPIServiceObj())
	dyn := &recordingDynamicClient{Interface: fvDynamicClient}
	m := newTestController(ctx, bc, fakeAPIReg, fvRTClient, 0)
	m.dynamicClient = dyn
	go m.RunWithContext(ctx)

	// The controller is up once it has listed DatastoreMigrations.
	g.Eventually(func() int {
		return dyn.requests(migrationv1.DatastoreMigrationGVR)
	}, 10*time.Second, 50*time.Millisecond).Should(BeNumerically(">", 0))
	g.Consistently(func() int {
		return dyn.requests(daemonSetGVR) + dyn.requests(deploymentGVR)
	}, time.Second, 50*time.Millisecond).Should(BeZero())

	createMigrationCR(t, ctx)
	g.Eventually(func() bool {
		return dyn.requests(daemonSetGVR) > 0 && dyn.requests(deploymentGVR) > 0
	}, 10*time.Second, 50*time.Millisecond).Should(BeTrue())
}

func TestDemandRunner(t *testing.T) {
	g := NewWithT(t)
	parent, cancelParent := context.WithCancel(context.Background())
	defer cancelParent()

	var runs []context.Context
	r := &demandRunner{ctx: parent, run: func(ctx context.Context) { runs = append(runs, ctx) }}

	r.set(false)
	g.Expect(runs).To(BeEmpty())

	r.set(true)
	r.set(true)
	g.Expect(runs).To(HaveLen(1))
	g.Expect(runs[0].Err()).NotTo(HaveOccurred())

	r.set(false)
	g.Expect(runs[0].Err()).To(HaveOccurred())

	// A stopped informer can't be restarted, so each start has to be a fresh run.
	r.set(true)
	g.Expect(runs).To(HaveLen(2))
	g.Expect(runs[1].Err()).NotTo(HaveOccurred())

	cancelParent()
	g.Expect(runs[1].Err()).To(HaveOccurred())
}

// recordingDynamicClient counts the requests made for each resource.
type recordingDynamicClient struct {
	dynamic.Interface

	mu    sync.Mutex
	count map[schema.GroupVersionResource]int
}

func (c *recordingDynamicClient) Resource(gvr schema.GroupVersionResource) dynamic.NamespaceableResourceInterface {
	c.mu.Lock()
	if c.count == nil {
		c.count = map[schema.GroupVersionResource]int{}
	}
	c.count[gvr]++
	c.mu.Unlock()
	return c.Interface.Resource(gvr)
}

func (c *recordingDynamicClient) requests(gvr schema.GroupVersionResource) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.count[gvr]
}
