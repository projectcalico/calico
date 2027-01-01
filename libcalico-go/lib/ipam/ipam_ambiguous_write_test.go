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
	"errors"
	"maps"
	"strconv"
	"testing"

	"github.com/projectcalico/calico/libcalico-go/lib/backend/api"
	"github.com/projectcalico/calico/libcalico-go/lib/backend/model"
	cerrors "github.com/projectcalico/calico/libcalico-go/lib/errors"
	cnet "github.com/projectcalico/calico/libcalico-go/lib/net"
)

// memClient is a minimal in-memory backend api.Client for IPAM blocks and handles.
type memClient struct {
	api.Client
	store map[string]*model.KVPair
	rev   int

	// blockUpdate, when set, decides how an update of a block is handled.
	blockUpdate func(m *memClient, object *model.KVPair) (*model.KVPair, error)
}

func newMemClient() *memClient {
	return &memClient{store: map[string]*model.KVPair{}}
}

func cloneKVP(kvp *model.KVPair) *model.KVPair {
	cp := *kvp
	switch v := kvp.Value.(type) {
	case *model.AllocationBlock:
		cp.Value = v.DeepCopy()
	case *model.IPAMHandle:
		h := *v
		h.Block = maps.Clone(v.Block)
		cp.Value = &h
	}
	return &cp
}

func (m *memClient) put(object *model.KVPair) *model.KVPair {
	m.rev++
	cp := cloneKVP(object)
	cp.Revision = strconv.Itoa(m.rev)
	m.store[object.Key.String()] = cp
	return cloneKVP(cp)
}

func (m *memClient) Create(ctx context.Context, object *model.KVPair) (*model.KVPair, error) {
	if _, ok := m.store[object.Key.String()]; ok {
		return nil, cerrors.ErrorResourceAlreadyExists{Identifier: object.Key.String()}
	}
	return m.put(object), nil
}

func (m *memClient) Update(ctx context.Context, object *model.KVPair) (*model.KVPair, error) {
	if _, ok := object.Value.(*model.AllocationBlock); ok && m.blockUpdate != nil {
		return m.blockUpdate(m, object)
	}
	cur, ok := m.store[object.Key.String()]
	if !ok {
		return nil, cerrors.ErrorResourceDoesNotExist{Identifier: object.Key.String()}
	}
	if object.Revision != cur.Revision {
		return nil, cerrors.ErrorResourceUpdateConflict{Identifier: object.Key.String()}
	}
	return m.put(object), nil
}

func (m *memClient) Get(ctx context.Context, key model.Key, revision string) (*model.KVPair, error) {
	cur, ok := m.store[key.String()]
	if !ok {
		return nil, cerrors.ErrorResourceDoesNotExist{Identifier: key.String()}
	}
	return cloneKVP(cur), nil
}

func (m *memClient) DeleteKVP(ctx context.Context, kvp *model.KVPair) (*model.KVPair, error) {
	delete(m.store, kvp.Key.String())
	return kvp, nil
}

func (m *memClient) block(t *testing.T, cidr cnet.IPNet) *model.AllocationBlock {
	t.Helper()
	kvp, err := m.Get(context.Background(), model.BlockKey{CIDR: model.PrefixFromIPNet(cidr)}, "")
	if err != nil {
		t.Fatalf("reading block: %v", err)
	}
	return kvp.Value.(*model.AllocationBlock)
}

func (m *memClient) handleCount(handleID string, cidr cnet.IPNet) int {
	kvp, ok := m.store[model.IPAMHandleKey{HandleID: handleID}.String()]
	if !ok {
		return 0
	}
	return kvp.Value.(*model.IPAMHandle).Block[cidr.String()]
}

func allocatedCount(b *model.AllocationBlock) int {
	n := 0
	for _, a := range b.Allocations {
		if a != nil {
			n++
		}
	}
	return n
}

type noReservations struct{}

func (noReservations) MatchesIP(ip cnet.IP) bool            { return false }
func (noReservations) MatchesWholeCIDR(ip *cnet.IPNet) bool { return false }
func (noReservations) MatchesSome(ip *cnet.IPNet) bool      { return false }

var errLostResponse = errors.New("rpc error: code = Unavailable desc = keepalive ping failed to receive ACK within timeout")

func TestAssignFromExistingBlockAmbiguousWrite(t *testing.T) {
	cidr := cnet.MustParseCIDR("172.18.202.0/26")
	handle := "default.test-handle"
	attrs := map[string]string{"pod": "fmtestservice", "namespace": "sop"}

	setup := func() (*memClient, ipamClient, *model.KVPair) {
		m := newMemClient()
		b := newBlock(cidr, nil)
		_, err := m.Create(context.Background(), &model.KVPair{Key: model.BlockKey{CIDR: model.PrefixFromIPNet(cidr)}, Value: b.AllocationBlock})
		if err != nil {
			t.Fatalf("creating block: %v", err)
		}
		kvp, _ := m.Get(context.Background(), model.BlockKey{CIDR: model.PrefixFromIPNet(cidr)}, "")
		c := ipamClient{client: m, blockReaderWriter: blockReaderWriter{client: m}}
		return m, c, kvp
	}

	t.Run("write applied but response lost: returns the persisted IP", func(t *testing.T) {
		m, c, kvp := setup()
		m.blockUpdate = func(m *memClient, object *model.KVPair) (*model.KVPair, error) {
			m.put(object)
			return nil, errLostResponse
		}

		ips, err := c.assignFromExistingBlock(context.Background(), &IPAMConfig{}, kvp, 1, &handle, attrs, AffinityConfig{}, false, noReservations{}, 0)
		if err != nil {
			t.Fatalf("expected the persisted assignment to be returned, got error: %v", err)
		}
		if len(ips) != 1 {
			t.Fatalf("expected 1 IP, got %v", ips)
		}
		if n := allocatedCount(m.block(t, cidr)); n != 1 {
			t.Errorf("expected 1 allocated address in the block, got %d", n)
		}
		if n := m.handleCount(handle, cidr); n != 1 {
			t.Errorf("expected handle count 1, got %d", n)
		}
	})

	t.Run("write not applied: returns the error and rolls back the handle", func(t *testing.T) {
		m, c, kvp := setup()
		m.blockUpdate = func(m *memClient, object *model.KVPair) (*model.KVPair, error) {
			return nil, errLostResponse
		}

		_, err := c.assignFromExistingBlock(context.Background(), &IPAMConfig{}, kvp, 1, &handle, attrs, AffinityConfig{}, false, noReservations{}, 0)
		if !errors.Is(err, errLostResponse) {
			t.Fatalf("expected the write error to be returned, got %v", err)
		}
		if n := allocatedCount(m.block(t, cidr)); n != 0 {
			t.Errorf("expected no allocated address in the block, got %d", n)
		}
		if n := m.handleCount(handle, cidr); n != 0 {
			t.Errorf("expected handle count 0, got %d", n)
		}
	})

	t.Run("CAS conflict: returns the conflict without adopting another writer's allocation", func(t *testing.T) {
		m, c, kvp := setup()
		// A CAS conflict means the write was rejected. Even if the stored block happens to hold
		// an allocation with the same handle and attributes, it is not adopted.
		m.blockUpdate = func(m *memClient, object *model.KVPair) (*model.KVPair, error) {
			return nil, cerrors.ErrorResourceUpdateConflict{Identifier: object.Key.String()}
		}

		_, err := c.assignFromExistingBlock(context.Background(), &IPAMConfig{}, kvp, 1, &handle, attrs, AffinityConfig{}, false, noReservations{}, 0)
		var conflict cerrors.ErrorResourceUpdateConflict
		if !errors.As(err, &conflict) {
			t.Fatalf("expected the CAS conflict to be returned, got %v", err)
		}
		if n := m.handleCount(handle, cidr); n != 0 {
			t.Errorf("expected handle count 0 after rollback, got %d", n)
		}
	})
}
