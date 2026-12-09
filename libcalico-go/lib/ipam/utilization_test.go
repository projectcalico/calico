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

package ipam

import (
	"context"
	"net/netip"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	v3 "github.com/projectcalico/api/pkg/apis/projectcalico/v3"
	v1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	bapi "github.com/projectcalico/calico/libcalico-go/lib/backend/api"
	"github.com/projectcalico/calico/libcalico-go/lib/backend/model"
	cerrors "github.com/projectcalico/calico/libcalico-go/lib/errors"
	cnet "github.com/projectcalico/calico/libcalico-go/lib/net"
	"github.com/projectcalico/calico/libcalico-go/lib/options"
)

// storedBlocksBackend is a backend holding only IPAM blocks and no IPAM configuration, so every read of the
// configuration falls back to the default, where strict affinity is off.
type storedBlocksBackend struct {
	bapi.Client
	blocks []*model.AllocationBlock
}

// Get reports that nothing is stored, which for the IPAM configuration means the default applies.
func (s *storedBlocksBackend) Get(ctx context.Context, key model.Key, revision string) (*model.KVPair, error) {
	return nil, cerrors.ErrorResourceDoesNotExist{Identifier: key}
}

// List returns the stored blocks.
func (s *storedBlocksBackend) List(ctx context.Context, list model.ListInterface, revision string) (*model.KVPairList, error) {
	kvps := &model.KVPairList{}
	for _, b := range s.blocks {
		kvps.KVPairs = append(kvps.KVPairs, &model.KVPair{Key: model.BlockKey{CIDR: netip.MustParsePrefix(b.CIDR.String())}, Value: b})
	}
	return kvps, nil
}

// fixedPools is a pool accessor that always returns the same pools.
type fixedPools struct {
	pools []v3.IPPool
}

// GetEnabledPools returns every pool, since all of them are enabled.
func (f *fixedPools) GetEnabledPools(ctx context.Context, ipVersion int) ([]v3.IPPool, error) {
	return f.pools, nil
}

// GetAllPools returns every pool.
func (f *fixedPools) GetAllPools(ctx context.Context) ([]v3.IPPool, error) {
	return f.pools, nil
}

// noReservations is a reservation lister with no reservations.
type noReservations struct{}

// List returns an empty reservation list.
func (noReservations) List(ctx context.Context, opts options.ListOptions) (*v3.IPReservationList, error) {
	return &v3.IPReservationList{}, nil
}

var _ = Describe("GetUtilization on a Windows client", func() {
	var (
		ic  Interface
		ctx context.Context
	)

	BeforeEach(func() {
		// One pool, and one of its blocks with a single address in use.
		_, blockNet, err := cnet.ParseCIDR("10.0.0.0/26")
		Expect(err).NotTo(HaveOccurred())
		block := newBlock(*blockNet, nil)
		handle := "pod-a"
		block.Attributes = append(block.Attributes, model.AllocationAttribute{HandleID: &handle})
		block.Allocations[0] = new(0)
		block.Unallocated = block.Unallocated[1:]

		pool := v3.IPPool{ObjectMeta: v1.ObjectMeta{Name: "pool"}, Spec: v3.IPPoolSpec{CIDR: "10.0.0.0/24", BlockSize: 26}}
		ic = NewIPAMClient(&storedBlocksBackend{blocks: []*model.AllocationBlock{block.AllocationBlock}}, &fixedPools{pools: []v3.IPPool{pool}}, noReservations{})
		ctx = context.WithValue(context.Background(), "windowsHost", "windows")
	})

	It("reports utilization although strict affinity is off", func() {
		usage, err := ic.GetUtilization(ctx, GetUtilizationArgs{})
		Expect(err).NotTo(HaveOccurred())
		Expect(usage).To(ContainElement(SatisfyAll(HaveField("Name", "pool"), HaveField("InUse", 1))))
	})

	It("still refuses the IPAM configuration to a Windows client when strict affinity is off", func() {
		_, err := ic.GetIPAMConfig(ctx)
		Expect(err).To(MatchError(ErrStrictAffinity))
	})
})
