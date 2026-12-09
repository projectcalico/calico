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

package ipam

import (
	"context"
	"os"
	"path/filepath"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	apiv3 "github.com/projectcalico/api/pkg/apis/projectcalico/v3"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/projectcalico/calico/libcalico-go/lib/apis/internalapi"
)

// checkEmptyClusterTo runs CheckIPAM over a cluster with no pools, blocks or workloads, writing its report to outFile.
func checkEmptyClusterTo(outFile string) error {
	scheme, err := newScheme()
	Expect(err).NotTo(HaveOccurred())
	v3Client := &mockV3Client{
		clusterInfo:       &mockClusterInformation{clusterInfo: &apiv3.ClusterInformation{Spec: apiv3.ClusterInformationSpec{DatastoreReady: ptr.To(true)}}},
		ipPools:           &mockIPPools{ipPools: &apiv3.IPPoolList{}},
		nodes:             &mockNodes{nodes: &internalapi.NodeList{}},
		workloadEndpoints: &mockWorkloadEndpoints{weps: &internalapi.WorkloadEndpointList{}},
		kubeControllers:   &mockKubeControllersConfiguration{config: &apiv3.KubeControllersConfiguration{}},
	}
	k8sClient := fake.NewClientBuilder().WithScheme(scheme).Build()
	checker := NewIPAMChecker(k8sClient, v3Client, &mockBackendClient{}, false, false, outFile, "test")
	return checker.CheckIPAM(context.Background())
}

var _ = Describe("CheckIPAM report output", func() {
	It("writes the report to a writable path", func() {
		path := filepath.Join(GinkgoT().TempDir(), "report.json")
		Expect(checkEmptyClusterTo(path)).To(Succeed())
		Expect(path).To(BeAnExistingFile())
	})

	It("fails when the report cannot be written", func() {
		path := filepath.Join(GinkgoT().TempDir(), "missing", "report.json")
		Expect(checkEmptyClusterTo(path)).To(MatchError(ContainSubstring("failed to write IPAM report")))
		_, err := os.Stat(path)
		Expect(os.IsNotExist(err)).To(BeTrue())
	})
})
