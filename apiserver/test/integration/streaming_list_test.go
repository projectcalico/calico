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

package integration

import (
	"context"
	"net/http"
	"os"
	"sync"
	"testing"
	"time"

	v3 "github.com/projectcalico/api/pkg/apis/projectcalico/v3"
	calicoclient "github.com/projectcalico/api/pkg/client/clientset_generated/clientset"
	calicoinformers "github.com/projectcalico/api/pkg/client/informers_generated/externalversions"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/apimachinery/pkg/watch"
	restclient "k8s.io/client-go/rest"
	"k8s.io/client-go/tools/cache"
	"k8s.io/utils/ptr"
)

const streamingListTimeout = 30 * time.Second

var streamingListSeedNames = []string{"streaming-list-a", "streaming-list-b"}

// seedGlobalNetworkSets creates the named sets and removes them when the test ends.
func seedGlobalNetworkSets(t *testing.T, apiServer *testServer, names ...string) {
	t.Helper()
	networkSets := apiServer.client.ProjectcalicoV3().GlobalNetworkSets()
	for _, name := range names {
		_ = networkSets.Delete(context.Background(), name, metav1.DeleteOptions{})
		networkSet := &v3.GlobalNetworkSet{ObjectMeta: metav1.ObjectMeta{Name: name}}
		if _, err := networkSets.Create(context.Background(), networkSet, metav1.CreateOptions{}); err != nil {
			t.Fatalf("Creating GlobalNetworkSet %s: %v", name, err)
		}
	}
	t.Cleanup(func() {
		for _, name := range names {
			_ = networkSets.Delete(context.Background(), name, metav1.DeleteOptions{})
		}
	})
}

// TestStreamingListEndsWithBookmark checks what a client relies on to treat a streaming list as complete: the
// existing objects, then the bookmark that ends them, and only then later changes.
func TestStreamingListEndsWithBookmark(t *testing.T) {
	apiServer := startTestServer(t, NewTestServerConfig(), nil)
	defer apiServer.stop()
	seedGlobalNetworkSets(t, apiServer, streamingListSeedNames...)

	watcher, err := apiServer.client.ProjectcalicoV3().GlobalNetworkSets().Watch(context.Background(), metav1.ListOptions{
		SendInitialEvents:    ptr.To(true),
		AllowWatchBookmarks:  true,
		ResourceVersionMatch: metav1.ResourceVersionMatchNotOlderThan,
	})
	if err != nil {
		t.Fatalf("Opening a streaming list: %v", err)
	}
	defer watcher.Stop()

	seenBeforeBookmark := map[string]bool{}
	deadline := time.After(streamingListTimeout)
	endBookmarkSeen := false
	for !endBookmarkSeen {
		select {
		case event, open := <-watcher.ResultChan():
			if !open {
				t.Fatal("The watch closed before the end-of-list bookmark")
			}
			networkSet, isNetworkSet := event.Object.(*v3.GlobalNetworkSet)
			if !isNetworkSet {
				t.Fatalf("Unexpected %s event with object %v", event.Type, event.Object)
			}
			switch event.Type {
			case watch.Added:
				seenBeforeBookmark[networkSet.Name] = true
			case watch.Bookmark:
				if networkSet.Annotations[metav1.InitialEventsAnnotationKey] != "true" {
					t.Fatalf("Bookmark does not end the initial events, annotations %v", networkSet.Annotations)
				}
				if networkSet.ResourceVersion == "" {
					t.Fatal("End-of-list bookmark has no resource version")
				}
				endBookmarkSeen = true
			default:
				t.Fatalf("Unexpected %s event before the end-of-list bookmark", event.Type)
			}
		case <-deadline:
			t.Fatalf("No end-of-list bookmark after %v, saw %v", streamingListTimeout, seenBeforeBookmark)
		}
	}
	for _, name := range streamingListSeedNames {
		if !seenBeforeBookmark[name] {
			t.Fatalf("GlobalNetworkSet %s was not sent before the end-of-list bookmark, saw %v", name, seenBeforeBookmark)
		}
	}

	const laterName = "streaming-list-later"
	seedGlobalNetworkSets(t, apiServer, laterName)
	deadline = time.After(streamingListTimeout)
	for {
		select {
		case event, open := <-watcher.ResultChan():
			if !open {
				t.Fatal("The watch closed before the change made after the bookmark")
			}
			if networkSet, isNetworkSet := event.Object.(*v3.GlobalNetworkSet); isNetworkSet && event.Type == watch.Added && networkSet.Name == laterName {
				return
			}
		case <-deadline:
			t.Fatalf("No ADDED event for %s after the end-of-list bookmark", laterName)
		}
	}
}

// TestInformerSyncsFromStreamingList guards against an informer that receives the objects but never the signal
// that it has them all, which leaves it unsynced with an empty store. Each case reaches the datastore differently,
// so each could lose that signal, or the changes that follow it, in its own way.
func TestInformerSyncsFromStreamingList(t *testing.T) {
	apiServer := startTestServer(t, NewTestServerConfig(), nil)
	defer apiServer.stop()
	ctx := context.Background()
	calicoClient := apiServer.client.ProjectcalicoV3()

	t.Run("cluster-scoped resource", func(t *testing.T) {
		seedGlobalNetworkSets(t, apiServer, streamingListSeedNames...)

		recordingClient, requests := newRecordingClient(t, apiServer)
		factory := calicoinformers.NewSharedInformerFactory(recordingClient, 0)
		informer := factory.Projectcalico().V3().GlobalNetworkSets().Informer()
		startAndSyncInformer(t, factory, informer)
		requests.requireOnlyStreamingList(t)
		requireInStore(t, informer, streamingListSeedNames...)

		seedGlobalNetworkSets(t, apiServer, "streaming-list-later")
		requireEventuallyInStore(t, informer, "streaming-list-later")
	})

	t.Run("namespaced resource", func(t *testing.T) {
		const watchedNamespace, otherNamespace = "default", "namespace-1"
		createNetworkPolicy(t, apiServer, watchedNamespace, "streaming-list-watched", "default")
		createNetworkPolicy(t, apiServer, otherNamespace, "streaming-list-other", "default")

		recordingClient, requests := newRecordingClient(t, apiServer)
		factory := calicoinformers.NewSharedInformerFactoryWithOptions(recordingClient, 0, calicoinformers.WithNamespace(watchedNamespace))
		informer := factory.Projectcalico().V3().NetworkPolicies().Informer()
		startAndSyncInformer(t, factory, informer)
		requests.requireOnlyStreamingList(t)
		requireInStore(t, informer, watchedNamespace+"/streaming-list-watched")
		requireNotInStore(t, informer, otherNamespace+"/streaming-list-other")

		createNetworkPolicy(t, apiServer, watchedNamespace, "streaming-list-later", "default")
		requireEventuallyInStore(t, informer, watchedNamespace+"/streaming-list-later")
	})

	t.Run("policies of one tier", func(t *testing.T) {
		const watchedTier = "streaming-list-tier"
		tierOrder := float64(100)
		tier := &v3.Tier{ObjectMeta: metav1.ObjectMeta{Name: watchedTier}, Spec: v3.TierSpec{Order: &tierOrder}}
		_ = calicoClient.Tiers().Delete(ctx, watchedTier, metav1.DeleteOptions{})
		if _, err := calicoClient.Tiers().Create(ctx, tier, metav1.CreateOptions{}); err != nil {
			t.Fatalf("Creating tier %s: %v", watchedTier, err)
		}
		t.Cleanup(func() { _ = calicoClient.Tiers().Delete(ctx, watchedTier, metav1.DeleteOptions{}) })
		createGlobalNetworkPolicy(t, apiServer, watchedTier+".streaming-list-watched", watchedTier)
		createGlobalNetworkPolicy(t, apiServer, "default.streaming-list-other", "default")

		selectTier := func(listOptions *metav1.ListOptions) { listOptions.FieldSelector = "spec.tier=" + watchedTier }
		recordingClient, requests := newRecordingClient(t, apiServer)
		factory := calicoinformers.NewSharedInformerFactoryWithOptions(recordingClient, 0, calicoinformers.WithTweakListOptions(selectTier))
		informer := factory.Projectcalico().V3().GlobalNetworkPolicies().Informer()
		startAndSyncInformer(t, factory, informer)
		requests.requireOnlyStreamingList(t)
		requireInStore(t, informer, watchedTier+".streaming-list-watched")
		requireNotInStore(t, informer, "default.streaming-list-other")

		createGlobalNetworkPolicy(t, apiServer, watchedTier+".streaming-list-later", watchedTier)
		requireEventuallyInStore(t, informer, watchedTier+".streaming-list-later")
	})

	t.Run("profiles", func(t *testing.T) {
		if os.Getenv("DATASTORE_TYPE") != "kubernetes" {
			t.Skip("Profiles are derived from namespaces only with the Kubernetes datastore")
		}
		recordingClient, requests := newRecordingClient(t, apiServer)
		factory := calicoinformers.NewSharedInformerFactory(recordingClient, 0)
		informer := factory.Projectcalico().V3().Profiles().Informer()
		startAndSyncInformer(t, factory, informer)
		requests.requireOnlyStreamingList(t)
		requireInStore(t, informer, "kns.namespace-1")

		// A profile's version combines those of the namespaces and service accounts behind it, so this is
		// where resuming the watch from the list's version is least like the other resources.
		const laterNamespace = "streaming-list-later"
		namespaces := newKubeClient(t).CoreV1().Namespaces()
		_ = namespaces.Delete(ctx, laterNamespace, metav1.DeleteOptions{})
		t.Cleanup(func() { _ = namespaces.Delete(ctx, laterNamespace, metav1.DeleteOptions{}) })
		namespace := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: laterNamespace}}
		if err := wait.PollUntilContextTimeout(ctx, time.Second, streamingListTimeout, true, func(ctx context.Context) (bool, error) {
			// An earlier run's namespace may still be terminating.
			_, err := namespaces.Create(ctx, namespace, metav1.CreateOptions{})
			return err == nil, nil
		}); err != nil {
			t.Fatalf("Creating namespace %s: %v", laterNamespace, err)
		}
		requireEventuallyInStore(t, informer, "kns."+laterNamespace)
	})
}

// requestRecorder notes how an informer fetched its state. An informer whose streaming list fails falls back to
// a plain list and still syncs, so syncing alone does not show the streaming list worked.
type requestRecorder struct {
	lock                    sync.Mutex
	streamingListsSucceeded int
	plainLists              []string
	next                    http.RoundTripper
}

func (recorder *requestRecorder) RoundTrip(request *http.Request) (*http.Response, error) {
	response, err := recorder.next.RoundTrip(request)
	query := request.URL.Query()
	recorder.lock.Lock()
	defer recorder.lock.Unlock()
	switch {
	case request.Method != http.MethodGet:
	case query.Get("watch") != "true":
		recorder.plainLists = append(recorder.plainLists, request.URL.RequestURI())
	case query.Get("sendInitialEvents") == "true" && err == nil && response.StatusCode == http.StatusOK:
		recorder.streamingListsSucceeded++
	}
	return response, err
}

func (recorder *requestRecorder) requireOnlyStreamingList(t *testing.T) {
	t.Helper()
	recorder.lock.Lock()
	defer recorder.lock.Unlock()
	if recorder.streamingListsSucceeded == 0 {
		t.Fatal("Informer synced without a successful streaming list")
	}
	if len(recorder.plainLists) != 0 {
		t.Fatalf("Informer fell back to plain lists: %v", recorder.plainLists)
	}
}

// newRecordingClient returns a client for the test server, and a record of the requests made through it.
func newRecordingClient(t *testing.T, apiServer *testServer) (calicoclient.Interface, *requestRecorder) {
	t.Helper()
	recorder := &requestRecorder{}
	config := restclient.CopyConfig(apiServer.config)
	config.Wrap(func(next http.RoundTripper) http.RoundTripper {
		recorder.next = next
		return recorder
	})
	client, err := calicoclient.NewForConfig(config)
	if err != nil {
		t.Fatalf("Creating a recording client: %v", err)
	}
	return client, recorder
}

func startAndSyncInformer(t *testing.T, factory calicoinformers.SharedInformerFactory, informer cache.SharedIndexInformer) {
	t.Helper()
	stop := make(chan struct{})
	t.Cleanup(func() { close(stop) })
	factory.Start(stop)

	ctx, cancel := context.WithTimeout(context.Background(), streamingListTimeout)
	defer cancel()
	if !cache.WaitForCacheSync(ctx.Done(), informer.HasSynced) {
		t.Fatalf("Informer did not sync within %v", streamingListTimeout)
	}
}

func requireInStore(t *testing.T, informer cache.SharedIndexInformer, keys ...string) {
	t.Helper()
	for _, key := range keys {
		if _, exists, err := informer.GetStore().GetByKey(key); err != nil || !exists {
			t.Fatalf("Synced informer is missing %s (err %v), has %v", key, err, informer.GetStore().ListKeys())
		}
	}
}

func requireNotInStore(t *testing.T, informer cache.SharedIndexInformer, key string) {
	t.Helper()
	if _, exists, _ := informer.GetStore().GetByKey(key); exists {
		t.Fatalf("Informer holds %s, which its list and watch should have left out", key)
	}
}

func requireEventuallyInStore(t *testing.T, informer cache.SharedIndexInformer, key string) {
	t.Helper()
	err := wait.PollUntilContextTimeout(context.Background(), 100*time.Millisecond, streamingListTimeout, true, func(context.Context) (bool, error) {
		_, exists, err := informer.GetStore().GetByKey(key)
		return exists, err
	})
	if err != nil {
		t.Fatalf("Informer never saw %s, created after it synced: %v, has %v", key, err, informer.GetStore().ListKeys())
	}
}

// createNetworkPolicy creates a policy and removes it when the test ends.
func createNetworkPolicy(t *testing.T, apiServer *testServer, namespace, name, tier string) {
	t.Helper()
	policies := apiServer.client.ProjectcalicoV3().NetworkPolicies(namespace)
	_ = policies.Delete(context.Background(), name, metav1.DeleteOptions{})
	policy := &v3.NetworkPolicy{ObjectMeta: metav1.ObjectMeta{Name: name}, Spec: v3.NetworkPolicySpec{Tier: tier}}
	if _, err := policies.Create(context.Background(), policy, metav1.CreateOptions{}); err != nil {
		t.Fatalf("Creating NetworkPolicy %s/%s: %v", namespace, name, err)
	}
	t.Cleanup(func() { _ = policies.Delete(context.Background(), name, metav1.DeleteOptions{}) })
}

// createGlobalNetworkPolicy creates a policy and removes it when the test ends.
func createGlobalNetworkPolicy(t *testing.T, apiServer *testServer, name, tier string) {
	t.Helper()
	policies := apiServer.client.ProjectcalicoV3().GlobalNetworkPolicies()
	_ = policies.Delete(context.Background(), name, metav1.DeleteOptions{})
	policy := &v3.GlobalNetworkPolicy{ObjectMeta: metav1.ObjectMeta{Name: name}, Spec: v3.GlobalNetworkPolicySpec{Tier: tier}}
	if _, err := policies.Create(context.Background(), policy, metav1.CreateOptions{}); err != nil {
		t.Fatalf("Creating GlobalNetworkPolicy %s: %v", name, err)
	}
	t.Cleanup(func() { _ = policies.Delete(context.Background(), name, metav1.DeleteOptions{}) })
}
