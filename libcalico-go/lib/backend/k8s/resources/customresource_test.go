// Copyright (c) 2017-2026 Tigera, Inc. All rights reserved.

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

package resources

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	apiv3 "github.com/projectcalico/api/pkg/apis/projectcalico/v3"
	dto "github.com/prometheus/client_model/go"
	"github.com/sirupsen/logrus"
	logrustest "github.com/sirupsen/logrus/hooks/test"
	kerrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/runtime/serializer"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest/fake"

	calischeme "github.com/projectcalico/calico/libcalico-go/lib/apis/crd.projectcalico.org/v1/scheme"
	"github.com/projectcalico/calico/libcalico-go/lib/backend/api"
	"github.com/projectcalico/calico/libcalico-go/lib/backend/model"
	"github.com/projectcalico/calico/libcalico-go/lib/net"
)

func init() {
	// Need to set up the scheme in order to use the fake REST client.
	calischeme.AddCalicoResourcesToGlobalScheme()
}

var _ = Describe("Custom resource conversion methods (tested using BGPPeer)", func() {
	// Create an empty client since we are only testing conversion functions.
	client := NewBGPPeerClient(nil, BackingAPIGroupV1).(*customResourceClient)

	// Define some useful test data.
	listIncomplete := model.ResourceListOptions{}

	// Compatible set of list, key and name
	list1 := model.ResourceListOptions{
		Name: "1-2-3-4",
		Kind: apiv3.KindBGPPeer,
	}

	name1 := "1-2-3-4"
	peerIP1 := net.MustParseIP("1.2.3.4")

	key1 := model.ResourceKey{
		Name: name1,
		Kind: apiv3.KindBGPPeer,
	}

	name2 := "11-22"
	key2 := model.ResourceKey{
		Name: name2,
		Kind: apiv3.KindBGPPeer,
	}

	// Define a UID and its converted equivalent.
	baseUID := types.UID("41cb1fde-57e7-42c1-a73b-0acaf38c7737")
	convertedUID := types.UID("82d3f87b-eae7-4283-a7dc-5053cf31eeec")

	// Compatible set of KVPair and Kubernetes Resource.
	value1 := apiv3.NewBGPPeer()
	value1.ObjectMeta.Name = name1
	value1.ObjectMeta.ResourceVersion = "rv"
	value1.ObjectMeta.UID = baseUID
	value1.Spec = apiv3.BGPPeerSpec{
		PeerIP:   peerIP1.String(),
		ASNumber: 1212,
	}
	kvp1 := &model.KVPair{
		Key:      key1,
		Value:    value1,
		Revision: "rv",
	}
	res1 := &apiv3.BGPPeer{
		TypeMeta: metav1.TypeMeta{
			Kind:       apiv3.KindBGPPeer,
			APIVersion: apiv3.GroupVersionCurrent,
		},
		ObjectMeta: metav1.ObjectMeta{
			Name:            name1,
			ResourceVersion: "rv",
			UID:             convertedUID,
		},
		Spec: apiv3.BGPPeerSpec{
			ASNumber: 1212,
			PeerIP:   peerIP1.String(),
			Node:     "",
		},
	}

	It("should convert an incomplete ListInterface to no Key", func() {
		Expect(client.listInterfaceToKey(listIncomplete)).To(BeNil())
	})

	It("should convert a qualified ListInterface to the equivalent Key", func() {
		Expect(client.listInterfaceToKey(list1)).To(Equal(key1))
	})

	It("should convert a Key to the equivalent resource name", func() {
		n, err := client.keyToName(key1)
		Expect(err).NotTo(HaveOccurred())
		Expect(n).To(Equal(name1))
	})

	It("should convert a resource name to the equivalent Key", func() {
		k, err := client.nameToKey(name2)
		Expect(err).NotTo(HaveOccurred())
		Expect(k).To(Equal(key2))
	})

	It("should convert between a KVPair and the equivalent Kubernetes resource", func() {
		r, err := client.convertKVPairToResource(kvp1)
		Expect(err).NotTo(HaveOccurred())
		Expect(r.GetObjectMeta().GetName()).To(Equal(res1.ObjectMeta.Name))
		Expect(r.GetObjectMeta().GetResourceVersion()).To(Equal(res1.ObjectMeta.ResourceVersion))
		Expect(r).To(BeAssignableToTypeOf(&apiv3.BGPPeer{}))
		Expect(r.(*apiv3.BGPPeer).Spec).To(Equal(res1.Spec))

		// UID is populated by Kubernetes on write. Add one here to simulate that before converting back.
		r.GetObjectMeta().SetUID(baseUID)

		err = ConvertK8sResourceToCalicoResource(r)
		Expect(err).NotTo(HaveOccurred())
	})

	It("should convert between a Kubernetes resource and the equivalent KVPair", func() {
		// Make sure it returns the same resource if a resource is given without Calico metadata annotations.
		kvp, err := client.convertResourceToKVPair(res1)
		Expect(err).NotTo(HaveOccurred())
		Expect(kvp.Value).To(Equal(res1))

		// Convert the values into the annotations.
		resConverted, err := ConvertCalicoResourceToK8sResource(res1)
		Expect(err).NotTo(HaveOccurred())

		kvp, err = client.convertResourceToKVPair(resConverted)
		Expect(err).NotTo(HaveOccurred())
		Expect(kvp.Key).To(Equal(kvp1.Key))
		Expect(kvp.Revision).To(Equal(kvp1.Revision))
		Expect(kvp.Value).To(BeAssignableToTypeOf(&apiv3.BGPPeer{}))
		Expect(kvp.Value).To(Equal(kvp1.Value))
	})

	It("should handle converting labels and annotations from v3 -> v1", func() {
		// Create a v3 object with labels and annotations set.
		res1 := &apiv3.BGPPeer{
			TypeMeta: metav1.TypeMeta{
				Kind:       apiv3.KindBGPPeer,
				APIVersion: apiv3.GroupVersionCurrent,
			},
			ObjectMeta: metav1.ObjectMeta{
				Name:            name1,
				ResourceVersion: "rv",
				UID:             convertedUID,
				Labels: map[string]string{
					"foo":                    "bar",
					"projectcalico.org/foo":  "bar",
					"operator.tigera.io/foo": "bar",
				},
				Annotations: map[string]string{
					"foo":                    "bar",
					"projectcalico.org/foo":  "bar",
					"operator.tigera.io/foo": "bar",
				},
			},
			Spec: apiv3.BGPPeerSpec{},
		}

		// Convert resource.
		resConverted, err := ConvertCalicoResourceToK8sResource(res1)
		Expect(err).NotTo(HaveOccurred())

		// Assert that labels we own are maintained, but others are removed.
		Expect(resConverted.(*apiv3.BGPPeer).ObjectMeta.Labels).To(Equal(map[string]string{
			"projectcalico.org/foo":  "bar",
			"operator.tigera.io/foo": "bar",
		}))

		// Assert that annotations we own are maintained, but others are removed.
		Expect(resConverted.(*apiv3.BGPPeer).ObjectMeta.Annotations).To(HaveKeyWithValue("projectcalico.org/foo", "bar"))
		Expect(resConverted.(*apiv3.BGPPeer).ObjectMeta.Annotations).To(HaveKeyWithValue("operator.tigera.io/foo", "bar"))
		Expect(resConverted.(*apiv3.BGPPeer).ObjectMeta.Annotations).NotTo(HaveKey("foo"))

		// Assert that labels we own are maintained, but others are removed.
		Expect(resConverted.(*apiv3.BGPPeer).ObjectMeta.Labels).To(HaveKeyWithValue("projectcalico.org/foo", "bar"))
		Expect(resConverted.(*apiv3.BGPPeer).ObjectMeta.Labels).To(HaveKeyWithValue("operator.tigera.io/foo", "bar"))
		Expect(resConverted.(*apiv3.BGPPeer).ObjectMeta.Labels).NotTo(HaveKey("foo"))

		// Add some labels and annotations to the v1 resource, then convert back to make sure they are handled correctly.
		resConverted.(*apiv3.BGPPeer).ObjectMeta.Labels["foo2"] = "bar2"
		resConverted.(*apiv3.BGPPeer).ObjectMeta.Labels["operator.tigera.io/foo2"] = "bar2"
		resConverted.(*apiv3.BGPPeer).ObjectMeta.Annotations["foo2"] = "bar2"
		resConverted.(*apiv3.BGPPeer).ObjectMeta.Annotations["projectcalico.org/foo2"] = "bar2"

		// Convert back to v3.
		ConvertK8sResourceToCalicoResource(resConverted)

		// Expect the original annotations plus the new ones.
		Expect(resConverted.(*apiv3.BGPPeer).ObjectMeta.Annotations).To(HaveKeyWithValue("foo", "bar"))
		Expect(resConverted.(*apiv3.BGPPeer).ObjectMeta.Annotations).To(HaveKeyWithValue("projectcalico.org/foo", "bar"))
		Expect(resConverted.(*apiv3.BGPPeer).ObjectMeta.Annotations).To(HaveKeyWithValue("operator.tigera.io/foo", "bar"))
		Expect(resConverted.(*apiv3.BGPPeer).ObjectMeta.Annotations).To(HaveKeyWithValue("projectcalico.org/foo2", "bar2"))
		Expect(resConverted.(*apiv3.BGPPeer).ObjectMeta.Annotations).To(HaveKeyWithValue("foo2", "bar2"))

		// Expect the original labels, plus the new one.
		Expect(resConverted.(*apiv3.BGPPeer).ObjectMeta.Labels).To(HaveKeyWithValue("projectcalico.org/foo", "bar"))
		Expect(resConverted.(*apiv3.BGPPeer).ObjectMeta.Labels).To(HaveKeyWithValue("operator.tigera.io/foo", "bar"))
		Expect(resConverted.(*apiv3.BGPPeer).ObjectMeta.Labels).To(HaveKeyWithValue("foo", "bar"))
		Expect(resConverted.(*apiv3.BGPPeer).ObjectMeta.Labels).To(HaveKeyWithValue("foo2", "bar2"))
		Expect(resConverted.(*apiv3.BGPPeer).ObjectMeta.Labels).To(HaveKeyWithValue("operator.tigera.io/foo2", "bar2"))

		// Converting this resource back into v1 should sanitize the v1 labels and annotations, removing any that aren't ours.
		resConverted, err = ConvertCalicoResourceToK8sResource(resConverted)
		Expect(err).NotTo(HaveOccurred())

		// Assert that annotations we own are maintained, but others are removed.
		Expect(resConverted.(*apiv3.BGPPeer).ObjectMeta.Annotations).To(HaveKeyWithValue("projectcalico.org/foo", "bar"))
		Expect(resConverted.(*apiv3.BGPPeer).ObjectMeta.Annotations).To(HaveKeyWithValue("operator.tigera.io/foo", "bar"))
		Expect(resConverted.(*apiv3.BGPPeer).ObjectMeta.Annotations).NotTo(HaveKey("foo"))
		Expect(resConverted.(*apiv3.BGPPeer).ObjectMeta.Annotations).NotTo(HaveKey("foo2"))

		// Assert that labels we own are maintained, but others are removed.
		Expect(resConverted.(*apiv3.BGPPeer).ObjectMeta.Labels).To(HaveKeyWithValue("projectcalico.org/foo", "bar"))
		Expect(resConverted.(*apiv3.BGPPeer).ObjectMeta.Labels).To(HaveKeyWithValue("operator.tigera.io/foo", "bar"))
		Expect(resConverted.(*apiv3.BGPPeer).ObjectMeta.Labels).NotTo(HaveKey("foo"))
		Expect(resConverted.(*apiv3.BGPPeer).ObjectMeta.Labels).NotTo(HaveKey("foo2"))
	})
})

var _ = Describe("Custom resource conversion methods (tested using namespaced NetworkSet)", func() {
	var client *customResourceClient
	var fakeREST *fake.RESTClient

	BeforeEach(func() {
		fakeREST = &fake.RESTClient{
			NegotiatedSerializer: serializer.WithoutConversionCodecFactory{CodecFactory: scheme.Codecs},
			GroupVersion: schema.GroupVersion{
				Group:   "crd.projectcalico.org",
				Version: "v1",
			},
			VersionedAPIPath: "/apis",
		}
		client = NewNetworkSetClient(fakeREST, BackingAPIGroupV1).(*customResourceClient)
	})

	It("should get by name", func() {
		o, err := client.Get(context.TODO(), model.ResourceKey{
			Name:      "mynetset",
			Namespace: "mynamespace",
			Kind:      apiv3.KindNetworkSet,
		}, "")

		// Expect an error since the client is not implemented.
		Expect(err).To(HaveOccurred())
		Expect(o).To(BeNil())

		// But we should be able to check the request...
		url := fakeREST.Req.URL
		logrus.Debug("URL: ", url)
		Expect(url.Path).To(Equal("/apis/namespaces/mynamespace/networksets/mynetset"))
	})

	It("should list all", func() {
		l, err := client.List(context.TODO(), model.ResourceListOptions{
			Kind: apiv3.KindNetworkSet,
		}, "")

		// Expect an error since the client is not implemented.
		Expect(err).To(HaveOccurred())
		Expect(l).To(BeNil())

		// But we should be able to check the request...
		url := fakeREST.Req.URL
		logrus.Debug("URL: ", url)
		Expect(url.Path).To(Equal("/apis/networksets"))
		Expect(url.Query()).NotTo(HaveKey("metadata.name"))
	})

	It("should use a fieldSelector for a list name match", func() {
		l, err := client.List(context.TODO(), model.ResourceListOptions{
			Name:      "foo",
			Namespace: "mynamespace",
			Kind:      apiv3.KindNetworkSet,
		}, "")

		// Expect an error since the client is not implemented.
		Expect(err).To(HaveOccurred())
		Expect(l).To(BeNil())

		// But we should be able to check the request...
		url := fakeREST.Req.URL
		logrus.Debug("URL: ", url)
		Expect(url.Path).To(Equal("/apis/namespaces/mynamespace/networksets"))
		Expect(url.Query().Get("fieldSelector")).To(Equal("metadata.name=foo"))
	})

	netSetKVP := func() *model.KVPair {
		return &model.KVPair{
			Key: model.ResourceKey{Name: "mynetset", Namespace: "mynamespace", Kind: apiv3.KindNetworkSet},
			Value: &apiv3.NetworkSet{
				ObjectMeta: metav1.ObjectMeta{Name: "mynetset", Namespace: "mynamespace"},
			},
			Revision: "1",
		}
	}

	It("should ask the API server for a dry run on a dry-run create", func() {
		_, err := client.Create(api.WithDryRun(context.TODO()), netSetKVP())
		Expect(err).To(HaveOccurred())
		Expect(fakeREST.Req.Method).To(Equal("POST"))
		Expect(fakeREST.Req.URL.Query().Get("dryRun")).To(Equal(metav1.DryRunAll))
	})

	It("should not ask for a dry run on a normal create", func() {
		_, err := client.Create(context.TODO(), netSetKVP())
		Expect(err).To(HaveOccurred())
		Expect(fakeREST.Req.Method).To(Equal("POST"))
		Expect(fakeREST.Req.URL.Query()).NotTo(HaveKey("dryRun"))
	})

	It("should ask the API server for a dry run on a dry-run update", func() {
		_, err := client.Update(api.WithDryRun(context.TODO()), netSetKVP())
		Expect(err).To(HaveOccurred())
		Expect(fakeREST.Req.Method).To(Equal("PUT"))
		Expect(fakeREST.Req.URL.Query().Get("dryRun")).To(Equal(metav1.DryRunAll))
	})

	It("should not ask for a dry run on a normal update", func() {
		_, err := client.Update(context.TODO(), netSetKVP())
		Expect(err).To(HaveOccurred())
		Expect(fakeREST.Req.Method).To(Equal("PUT"))
		Expect(fakeREST.Req.URL.Query()).NotTo(HaveKey("dryRun"))
	})
})

func skippedResourceCount(resource string) float64 {
	m := &dto.Metric{}
	Expect(gaugeVecSkippedResources.WithLabelValues(resource).Write(m)).To(Succeed())
	return m.GetGauge().GetValue()
}

// resetSkippedResources gives a spec a clean count, as the tracker is shared by the whole process.
func resetSkippedResources() {
	skipped = &skippedResources{byResource: map[string]*skippedSet{}}
	gaugeVecSkippedResources.Reset()
}

var _ = Describe("Custom resource List with items that can't be decoded (tested using BGPPeer)", func() {
	var hook *logrustest.Hook

	BeforeEach(func() {
		hook = &logrustest.Hook{}
		logrus.AddHook(hook)
		DeferCleanup(func() { logrus.StandardLogger().ReplaceHooks(logrus.LevelHooks{}) })
		apiv3.AddToGlobalScheme()
		resetSkippedResources()
	})

	peer := func(name, spec string) string {
		return fmt.Sprintf(`{"apiVersion":"projectcalico.org/v3","kind":"BGPPeer","metadata":{"name":%q},"spec":%s}`, name, spec)
	}
	list := func(items ...string) string {
		return `{"apiVersion":"projectcalico.org/v3","kind":"BGPPeerList","metadata":{"resourceVersion":"10"},"items":[` +
			strings.Join(items, ",") + `]}`
	}
	listPeers := func(statusCode int, body string) (*model.KVPairList, error) {
		fakeREST := &fake.RESTClient{
			NegotiatedSerializer: serializer.WithoutConversionCodecFactory{CodecFactory: scheme.Codecs},
			GroupVersion:         schema.GroupVersion{Group: "projectcalico.org", Version: "v3"},
			VersionedAPIPath:     "/apis",
			Resp: &http.Response{
				StatusCode: statusCode,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(strings.NewReader(body)),
			},
		}
		client := NewBGPPeerClient(fakeREST, BackingAPIGroupV3)
		return client.List(context.TODO(), model.ResourceListOptions{Kind: apiv3.KindBGPPeer}, "")
	}
	names := func(l *model.KVPairList) []string {
		var out []string
		for _, kvp := range l.KVPairs {
			out = append(out, kvp.Key.(model.ResourceKey).Name)
		}
		return out
	}
	skipWarnings := func() []*logrus.Entry {
		var out []*logrus.Entry
		for _, e := range hook.AllEntries() {
			if e.Level == logrus.WarnLevel && strings.Contains(e.Message, "can't be decoded") {
				out = append(out, e)
			}
		}
		return out
	}

	const good = `{"peerIP":"10.0.0.1","asNumber":64512,"ttlSecurity":1}`

	It("should return every item when all of them can be decoded", func() {
		l, err := listPeers(200, list(peer("a", good), peer("b", good)))
		Expect(err).NotTo(HaveOccurred())
		Expect(names(l)).To(Equal([]string{"a", "b"}))
		Expect(l.Revision).To(Equal("10"))
		Expect(skipWarnings()).To(BeEmpty())
		Expect(skippedResourceCount("BGPPeers")).To(BeZero())
	})

	It("should skip an item with a value outside its Go type and return the rest", func() {
		l, err := listPeers(200, list(
			peer("good", good),
			peer("bad", `{"peerIP":"10.0.0.2","asNumber":64512,"ttlSecurity":256}`),
			peer("good2", good),
		))
		Expect(err).NotTo(HaveOccurred())
		Expect(names(l)).To(Equal([]string{"good", "good2"}))
		Expect(l.Revision).To(Equal("10"))

		warnings := skipWarnings()
		Expect(warnings).To(HaveLen(1))
		Expect(warnings[0].Data).To(HaveKeyWithValue("name", "bad"))
		Expect(fmt.Sprint(warnings[0].Data["error"])).To(ContainSubstring("ttlSecurity"))
		Expect(skippedResourceCount("BGPPeers")).To(Equal(1.0))
	})

	It("should skip every item that can't be decoded", func() {
		l, err := listPeers(200, list(
			peer("negative", `{"peerIP":"10.0.0.2","asNumber":64512,"ttlSecurity":-1}`),
			peer("good", good),
			peer("too-big", `{"peerIP":"10.0.0.3","asNumber":64512,"ttlSecurity":256}`),
		))
		Expect(err).NotTo(HaveOccurred())
		Expect(names(l)).To(Equal([]string{"good"}))
		Expect(skipWarnings()).To(HaveLen(2))
		Expect(skippedResourceCount("BGPPeers")).To(Equal(2.0))
	})

	It("should stop counting an item once a later list finds it fixed or gone", func() {
		bad := `{"peerIP":"10.0.0.2","asNumber":64512,"ttlSecurity":256}`
		_, err := listPeers(200, list(peer("a", bad), peer("b", bad), peer("c", good)))
		Expect(err).NotTo(HaveOccurred())
		Expect(skippedResourceCount("BGPPeers")).To(Equal(2.0))

		// "a" was fixed and "b" was deleted.
		_, err = listPeers(200, list(peer("a", good), peer("c", good)))
		Expect(err).NotTo(HaveOccurred())
		Expect(skippedResourceCount("BGPPeers")).To(BeZero())
	})

	It("should return an empty list when no item can be decoded", func() {
		l, err := listPeers(200, list(peer("bad", `{"peerIP":"10.0.0.2","asNumber":64512,"ttlSecurity":256}`)))
		Expect(err).NotTo(HaveOccurred())
		Expect(l.KVPairs).To(BeEmpty())
		Expect(l.Revision).To(Equal("10"))
	})

	It("should still fail when the response itself can't be parsed", func() {
		body := list(peer("good", good))
		l, err := listPeers(200, body[:len(body)-10])
		Expect(err).To(HaveOccurred())
		Expect(l).To(BeNil())
	})

	It("should still fail when the API server returns an error", func() {
		l, err := listPeers(500, `{"kind":"Status","apiVersion":"v1","status":"Failure","message":"boom","code":500}`)
		Expect(err).To(HaveOccurred())
		Expect(l).To(BeNil())
		Expect(skipWarnings()).To(BeEmpty())
	})
})

var _ = Describe("Custom resource Watch with events that can't be decoded (tested using BGPPeer)", func() {
	var hook *logrustest.Hook

	BeforeEach(func() {
		hook = &logrustest.Hook{}
		logrus.AddHook(hook)
		DeferCleanup(func() { logrus.StandardLogger().ReplaceHooks(logrus.LevelHooks{}) })
		apiv3.AddToGlobalScheme()
		resetSkippedResources()
	})

	event := func(typ, name, spec string) string {
		return fmt.Sprintf(`{"type":%q,"object":{"apiVersion":"projectcalico.org/v3","kind":"BGPPeer","metadata":{"name":%q,"resourceVersion":"11"},"spec":%s}}`,
			typ, name, spec) + "\n"
	}
	watchPeers := func(statusCode int, body string) (api.WatchInterface, error) {
		fakeREST := &fake.RESTClient{
			NegotiatedSerializer: serializer.WithoutConversionCodecFactory{CodecFactory: scheme.Codecs},
			GroupVersion:         schema.GroupVersion{Group: "projectcalico.org", Version: "v3"},
			VersionedAPIPath:     "/apis",
			Resp: &http.Response{
				StatusCode: statusCode,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(strings.NewReader(body)),
			},
		}
		w, err := NewBGPPeerClient(fakeREST, BackingAPIGroupV3).Watch(
			context.TODO(), model.ResourceListOptions{Kind: apiv3.KindBGPPeer}, api.WatchOptions{})
		if w != nil {
			DeferCleanup(w.Stop)
		}
		return w, err
	}
	// drain reads events until the stream ends.
	drain := func(w api.WatchInterface) []api.WatchEvent {
		var out []api.WatchEvent
		timeout := time.After(5 * time.Second)
		for {
			select {
			case e, ok := <-w.ResultChan():
				if !ok {
					return out
				}
				out = append(out, e)
			case <-timeout:
				Fail("the watch did not end")
			}
		}
	}
	summary := func(events []api.WatchEvent) []string {
		var out []string
		for _, e := range events {
			name := ""
			switch {
			case e.New != nil && e.New.Key != nil:
				name = e.New.Key.(model.ResourceKey).Name
			case e.Old != nil && e.Old.Key != nil:
				name = e.Old.Key.(model.ResourceKey).Name
			}
			out = append(out, fmt.Sprintf("%v/%s", e.Type, name))
		}
		return out
	}
	skipWarnings := func() []*logrus.Entry {
		var out []*logrus.Entry
		for _, e := range hook.AllEntries() {
			if e.Level == logrus.WarnLevel && strings.Contains(e.Message, "can't be decoded") {
				out = append(out, e)
			}
		}
		return out
	}

	const good = `{"peerIP":"10.0.0.1","asNumber":64512,"ttlSecurity":1}`
	const bad = `{"peerIP":"10.0.0.2","asNumber":64512,"ttlSecurity":256}`

	It("should deliver every event when all of them can be decoded", func() {
		w, err := watchPeers(200, event("ADDED", "a", good)+event("MODIFIED", "b", good)+event("DELETED", "c", good))
		Expect(err).NotTo(HaveOccurred())
		Expect(summary(drain(w))).To(Equal([]string{
			fmt.Sprintf("%v/a", api.WatchAdded),
			fmt.Sprintf("%v/b", api.WatchModified),
			fmt.Sprintf("%v/c", api.WatchDeleted),
		}))
		Expect(skipWarnings()).To(BeEmpty())
		Expect(skippedResourceCount("BGPPeers")).To(BeZero())
	})

	It("should skip an event whose object can't be decoded and keep delivering the rest", func() {
		w, err := watchPeers(200, event("ADDED", "good", good)+event("MODIFIED", "bad", bad)+event("ADDED", "good2", good))
		Expect(err).NotTo(HaveOccurred())
		Expect(summary(drain(w))).To(Equal([]string{
			fmt.Sprintf("%v/good", api.WatchAdded),
			fmt.Sprintf("%v/good2", api.WatchAdded),
		}))

		warnings := skipWarnings()
		Expect(warnings).To(HaveLen(1))
		Expect(warnings[0].Data).To(HaveKeyWithValue("name", "bad"))
		Expect(fmt.Sprint(warnings[0].Data["error"])).To(ContainSubstring("ttlSecurity"))
		Expect(skippedResourceCount("BGPPeers")).To(Equal(1.0))
	})

	It("should stop counting an object once an event shows it fixed", func() {
		w, err := watchPeers(200, event("ADDED", "a", bad)+event("ADDED", "b", bad)+event("MODIFIED", "a", good))
		Expect(err).NotTo(HaveOccurred())
		Expect(summary(drain(w))).To(Equal([]string{fmt.Sprintf("%v/a", api.WatchModified)}))
		Expect(skippedResourceCount("BGPPeers")).To(Equal(1.0))
	})

	It("should stop counting an object once it is deleted", func() {
		w, err := watchPeers(200, event("ADDED", "a", bad)+event("ADDED", "b", bad)+event("DELETED", "a", bad))
		Expect(err).NotTo(HaveOccurred())
		Expect(drain(w)).To(BeEmpty())
		Expect(skippedResourceCount("BGPPeers")).To(Equal(1.0))
	})

	It("should pass bookmarks through", func() {
		bookmark := `{"type":"BOOKMARK","object":{"apiVersion":"projectcalico.org/v3","kind":"BGPPeer","metadata":{"resourceVersion":"99"}}}` + "\n"
		w, err := watchPeers(200, bookmark)
		Expect(err).NotTo(HaveOccurred())
		events := drain(w)
		Expect(events).To(HaveLen(1))
		Expect(events[0].Type).To(Equal(api.WatchBookmark))
		Expect(events[0].New.Revision).To(Equal("99"))
	})

	It("should report an error event from the API server so the caller can resync", func() {
		expired := `{"type":"ERROR","object":{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"Expired","code":410,"message":"too old resource version"}}` + "\n"
		w, err := watchPeers(200, event("ADDED", "good", good)+expired)
		Expect(err).NotTo(HaveOccurred())
		events := drain(w)
		Expect(events).To(HaveLen(2))
		Expect(events[1].Type).To(Equal(api.WatchError))
		Expect(kerrors.IsResourceExpired(events[1].Error)).To(BeTrue())
	})

	It("should still fail to start when the API server returns an error", func() {
		w, err := watchPeers(500, `{"kind":"Status","apiVersion":"v1","status":"Failure","message":"boom","code":500}`)
		Expect(err).To(HaveOccurred())
		Expect(w).To(BeNil())
	})
})
