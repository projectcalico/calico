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

package resources

import (
	"context"
	"testing"
	"time"

	. "github.com/onsi/gomega"
	apiv3 "github.com/projectcalico/api/pkg/apis/projectcalico/v3"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	kwatch "k8s.io/apimachinery/pkg/watch"
	clusternetpol "sigs.k8s.io/network-policy-api/apis/v1alpha2"
	client "sigs.k8s.io/network-policy-api/pkg/client/clientset/versioned/typed/apis/v1alpha2"

	"github.com/projectcalico/calico/libcalico-go/lib/backend/api"
	"github.com/projectcalico/calico/libcalico-go/lib/backend/k8s/conversion"
	"github.com/projectcalico/calico/libcalico-go/lib/backend/model"
)

func TestClusterNetworkPolicyWatchToleratesUnconvertibleRule(t *testing.T) {
	for _, tc := range []struct {
		k8sType    kwatch.EventType
		calicoType api.WatchEventType
	}{
		{kwatch.Added, api.WatchAdded},
		{kwatch.Modified, api.WatchModified},
		{kwatch.Deleted, api.WatchDeleted},
	} {
		t.Run(string(tc.k8sType), func(t *testing.T) {
			RegisterTestingT(t)

			k8sWatch := kwatch.NewFakeWithChanSize(1, false)
			cnpClient := &clusterNetworkPolicyClient{
				Converter: conversion.NewConverter(),
				client:    stubCNPClient{watch: k8sWatch},
			}

			w, err := cnpClient.Watch(
				t.Context(),
				model.ResourceListOptions{Kind: model.KindKubernetesClusterNetworkPolicy},
				api.WatchOptions{},
			)
			Expect(err).NotTo(HaveOccurred())
			defer w.Stop()

			k8sWatch.Action(tc.k8sType, cnpWithUnconvertibleRule())

			var event api.WatchEvent
			Eventually(w.ResultChan(), 5*time.Second).Should(Receive(&event))
			Expect(event.Error).NotTo(HaveOccurred())
			Expect(event.Type).To(Equal(tc.calicoType))

			kvp := event.New
			if tc.calicoType == api.WatchDeleted {
				kvp = event.Old
			}
			Expect(kvp).NotTo(BeNil())
			egress := kvp.Value.(*apiv3.GlobalNetworkPolicy).Spec.Egress
			Expect(egress).To(HaveLen(1), "only the convertible rule should remain")
			Expect(egress[0].Metadata.Annotations).To(ContainElement("good"))
		})
	}
}

type stubCNPClient struct {
	client.ClusterNetworkPolicyInterface
	watch kwatch.Interface
}

func (s stubCNPClient) ClusterNetworkPolicies() client.ClusterNetworkPolicyInterface {
	return s
}

func (s stubCNPClient) Watch(context.Context, metav1.ListOptions) (kwatch.Interface, error) {
	return s.watch, nil
}

func cnpWithUnconvertibleRule() *clusternetpol.ClusterNetworkPolicy {
	allNamespaces := []clusternetpol.ClusterNetworkPolicyEgressPeer{{Namespaces: &metav1.LabelSelector{}}}
	return &clusternetpol.ClusterNetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "test-policy", ResourceVersion: "10"},
		Spec: clusternetpol.ClusterNetworkPolicySpec{
			Tier:    clusternetpol.AdminTier,
			Subject: clusternetpol.ClusterNetworkPolicySubject{Namespaces: &metav1.LabelSelector{}},
			Egress: []clusternetpol.ClusterNetworkPolicyEgressRule{
				{
					Name:      "bad",
					Action:    clusternetpol.ClusterNetworkPolicyRuleActionAccept,
					Protocols: []clusternetpol.ClusterNetworkPolicyProtocol{{}},
					To:        allNamespaces,
				},
				{
					Name:   "good",
					Action: clusternetpol.ClusterNetworkPolicyRuleActionAccept,
					To:     allNamespaces,
				},
			},
		},
	}
}
