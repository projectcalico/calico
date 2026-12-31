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
	"encoding/json"
	"errors"
	"os"
	"path/filepath"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	apiv3 "github.com/projectcalico/api/pkg/apis/projectcalico/v3"
	v1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"

	"github.com/projectcalico/calico/libcalico-go/lib/apis/internalapi"
	"github.com/projectcalico/calico/libcalico-go/lib/backend/model"
	libipam "github.com/projectcalico/calico/libcalico-go/lib/ipam"
	cnet "github.com/projectcalico/calico/libcalico-go/lib/net"
)

// clientWithIPAM is a mock v3 client whose IPAM client is a recordingIPAM.
type clientWithIPAM struct {
	*mockV3Client
	ipam *recordingIPAM
}

func (c *clientWithIPAM) IPAM() libipam.Interface {
	return c.ipam
}

// recordingIPAM records the addresses it releases, and fails every release when releaseErr is set. GetIPAMConfig
// returns config, and GetAssignmentAttributes fails with attrErr.
type recordingIPAM struct {
	libipam.Interface
	released   []string
	releaseErr error
	config     *libipam.IPAMConfig
	attrErr    error
}

func (r *recordingIPAM) GetAssignmentAttributes(ctx context.Context, addr cnet.IP) (*model.AllocationAttribute, error) {
	return nil, r.attrErr
}

func (r *recordingIPAM) ReleaseIPs(ctx context.Context, opts ...libipam.ReleaseOptions) ([]cnet.IP, []libipam.ReleaseOptions, error) {
	if r.releaseErr != nil {
		return nil, nil, r.releaseErr
	}
	for _, o := range opts {
		r.released = append(r.released, o.Address)
	}
	return nil, nil, nil
}

func (r *recordingIPAM) GetIPAMConfig(ctx context.Context) (*libipam.IPAMConfig, error) {
	return r.config, nil
}

var _ = Describe("ReleaseIP", func() {
	var cluster *clientWithIPAM

	// node-a's VXLAN tunnel holds 192.168.0.1 and pod-a holds 192.168.0.2.
	BeforeEach(func() {
		cluster = &clientWithIPAM{
			mockV3Client: &mockV3Client{
				nodes: &mockNodes{nodes: &internalapi.NodeList{Items: []internalapi.Node{checkNode("node-a", "192.168.0.1")}}},
				workloadEndpoints: &mockWorkloadEndpoints{weps: &internalapi.WorkloadEndpointList{
					Items: []internalapi.WorkloadEndpoint{checkWEP("pod-a", "192.168.0.2")},
				}},
			},
			ipam: &recordingIPAM{},
		}
	})

	It("refuses an address a workload endpoint holds", func() {
		err := ReleaseIP(context.Background(), cluster, "192.168.0.2", false)
		Expect(err).To(MatchError(ContainSubstring("in use by Workload(default/pod-a)")))
		Expect(err).To(MatchError(ContainSubstring("--force")))
		Expect(cluster.ipam.released).To(BeEmpty())
	})

	It("refuses a node's tunnel address", func() {
		err := ReleaseIP(context.Background(), cluster, "192.168.0.1", false)
		Expect(err).To(MatchError(ContainSubstring("in use by Node(node-a)")))
		Expect(cluster.ipam.released).To(BeEmpty())
	})

	It("releases a held address when forced", func() {
		Expect(ReleaseIP(context.Background(), cluster, "192.168.0.2", true)).To(Succeed())
		Expect(cluster.ipam.released).To(ConsistOf("192.168.0.2"))
	})

	It("releases an address nothing holds", func() {
		Expect(ReleaseIP(context.Background(), cluster, "192.168.0.3", false)).To(Succeed())
		Expect(cluster.ipam.released).To(ConsistOf("192.168.0.3"))
	})

	It("rejects an empty address", func() {
		Expect(ReleaseIP(context.Background(), cluster, "", false)).To(MatchError(ContainSubstring("invalid IP address")))
		Expect(cluster.ipam.released).To(BeEmpty())
	})
})

var _ = Describe("ReleaseFromReports", func() {
	// reportPath writes a report, for the cluster that lockedCluster builds, that lists 192.168.0.3 as leaked.
	reportPath := func() string {
		report := CheckReport{
			Version:             "test",
			ClusterGUID:         "test-guid",
			ClusterInfoRevision: "7",
			Allocations: map[string][]*Allocation{
				"192.168.0.3": {{IP: "192.168.0.3", Handle: "gone"}},
			},
		}
		bytes, err := json.Marshal(report)
		Expect(err).NotTo(HaveOccurred())
		path := filepath.Join(GinkgoT().TempDir(), "report.json")
		Expect(os.WriteFile(path, bytes, 0o644)).To(Succeed())
		return path
	}

	// lockedCluster is a cluster whose datastore is locked at the report's revision, with releases failing on releaseErr.
	lockedCluster := func(releaseErr error) *clientWithIPAM {
		return &clientWithIPAM{
			mockV3Client: &mockV3Client{
				clusterInfo: &mockClusterInformation{clusterInfo: &apiv3.ClusterInformation{
					ObjectMeta: v1.ObjectMeta{ResourceVersion: "7"},
					Spec:       apiv3.ClusterInformationSpec{ClusterGUID: "test-guid", DatastoreReady: ptr.To(false)},
				}},
			},
			ipam: &recordingIPAM{releaseErr: releaseErr},
		}
	}

	It("fails when releasing the leaked addresses fails", func() {
		c := lockedCluster(errors.New("update conflict: 192.168.0.3"))
		err := ReleaseFromReports(context.Background(), c, false, []string{reportPath()}, "test")
		Expect(err).To(MatchError(ContainSubstring("update conflict: 192.168.0.3")))
	})

	It("succeeds when every leaked address is released", func() {
		c := lockedCluster(nil)
		Expect(ReleaseFromReports(context.Background(), c, false, []string{reportPath()}, "test")).To(Succeed())
		Expect(c.ipam.released).To(ConsistOf("192.168.0.3"))
	})
})
