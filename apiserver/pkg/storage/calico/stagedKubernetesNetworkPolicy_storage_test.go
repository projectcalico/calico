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

package calico

import (
	"testing"

	v3 "github.com/projectcalico/api/pkg/apis/projectcalico/v3"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apiserver/pkg/storage"
)

func TestStagedKubernetesNetworkPolicyListAppliesSelector(t *testing.T) {
	storedPolicies := &v3.StagedKubernetesNetworkPolicyList{
		ListMeta: metav1.ListMeta{ResourceVersion: "42"},
		Items: []v3.StagedKubernetesNetworkPolicy{
			{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "selected", Labels: map[string]string{"app": "foo"}}},
			{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "other", Labels: map[string]string{"app": "bar"}}},
			{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "unlabeled"}},
		},
	}
	policyAttrs := func(obj runtime.Object) (labels.Set, fields.Set, error) {
		return labels.Set(obj.(*v3.StagedKubernetesNetworkPolicy).Labels), nil, nil
	}

	tests := []struct {
		name          string
		selector      labels.Selector
		expectedNames []string
	}{
		{name: "label selector", selector: labels.SelectorFromSet(labels.Set{"app": "foo"}), expectedNames: []string{"selected"}},
		{name: "no selector", selector: labels.Everything(), expectedNames: []string{"selected", "other", "unlabeled"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			predicate := storage.SelectionPredicate{Label: test.selector, Field: fields.Everything(), GetAttrs: policyAttrs}
			listedPolicies := &v3.StagedKubernetesNetworkPolicyList{}
			StagedKubernetesNetworkPolicyConverter{}.convertToAAPIList(storedPolicies, listedPolicies, predicate)

			listedNames := []string{}
			for _, policy := range listedPolicies.Items {
				listedNames = append(listedNames, policy.Name)
			}
			if len(listedNames) != len(test.expectedNames) {
				t.Fatalf("expected policies %v, got %v", test.expectedNames, listedNames)
			}
			for index, expectedName := range test.expectedNames {
				if listedNames[index] != expectedName {
					t.Fatalf("expected policies %v, got %v", test.expectedNames, listedNames)
				}
			}
			if listedPolicies.ResourceVersion != "42" {
				t.Fatalf("expected the list's resource version 42, got %q", listedPolicies.ResourceVersion)
			}
		})
	}
}
