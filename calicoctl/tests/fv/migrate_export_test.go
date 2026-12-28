// Copyright (c) 2026 Tigera, Inc. All rights reserved.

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

package fv_test

import (
	"context"
	"testing"

	. "github.com/onsi/gomega"
	v3 "github.com/projectcalico/api/pkg/apis/projectcalico/v3"

	. "github.com/projectcalico/calico/calicoctl/tests/fv/utils"
	"github.com/projectcalico/calico/libcalico-go/lib/apiconfig"
	"github.com/projectcalico/calico/libcalico-go/lib/clientv3"
	"github.com/projectcalico/calico/libcalico-go/lib/options"
)

func TestDatastoreMigrationExportStagedPolicies(t *testing.T) {
	RegisterTestingT(t)

	ctx := context.Background()

	// Create a Calico client.
	config := apiconfig.NewCalicoAPIConfig()
	config.Spec.DatastoreType = "etcdv3"
	config.Spec.EtcdEndpoints = "http://127.0.0.1:2379"
	client, err := clientv3.New(*config)
	Expect(err).NotTo(HaveOccurred())

	// Set Calico version in ClusterInformation. This also creates the default tier.
	out, err := SetCalicoVersion(false)
	Expect(err).ToNot(HaveOccurred())
	Expect(out).To(ContainSubstring("Calico version set to"))

	// Create a staged policy of each namespaced kind, in the default namespace and in another one.
	for _, ns := range []string{"default", "firstns"} {
		snp := v3.NewStagedNetworkPolicy()
		snp.Name = "snp-" + ns
		snp.Namespace = ns
		_, err = client.StagedNetworkPolicies().Create(ctx, snp, options.SetOptions{})
		Expect(err).NotTo(HaveOccurred())
		defer func() {
			_, err := client.StagedNetworkPolicies().Delete(ctx, ns, "snp-"+ns, options.DeleteOptions{})
			Expect(err).NotTo(HaveOccurred())
		}()

		sknp := v3.NewStagedKubernetesNetworkPolicy()
		sknp.Name = "sknp-" + ns
		sknp.Namespace = ns
		_, err = client.StagedKubernetesNetworkPolicies().Create(ctx, sknp, options.SetOptions{})
		Expect(err).NotTo(HaveOccurred())
		defer func() {
			_, err := client.StagedKubernetesNetworkPolicies().Delete(ctx, ns, "sknp-"+ns, options.DeleteOptions{})
			Expect(err).NotTo(HaveOccurred())
		}()
	}

	// The datastore must be locked to export it.
	Calicoctl(false, "datastore", "migrate", "lock")
	defer Calicoctl(false, "datastore", "migrate", "unlock")

	out = Calicoctl(false, "datastore", "migrate", "export")
	Expect(out).To(ContainSubstring("name: snp-default\n"))
	Expect(out).To(ContainSubstring("name: snp-firstns\n"))
	Expect(out).To(ContainSubstring("name: sknp-default\n"))
	Expect(out).To(ContainSubstring("name: sknp-firstns\n"))
}
