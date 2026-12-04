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
	"net"
	"testing"

	v3 "github.com/projectcalico/api/pkg/apis/projectcalico/v3"

	"github.com/projectcalico/calico/libcalico-go/lib/backend/model"
	cerrors "github.com/projectcalico/calico/libcalico-go/lib/errors"
	"github.com/projectcalico/calico/libcalico-go/lib/ipam/ipamtestutils"
	cnet "github.com/projectcalico/calico/libcalico-go/lib/net"
	"github.com/projectcalico/calico/libcalico-go/lib/options"
)

type errReservations struct {
	err error
}

func (e errReservations) List(ctx context.Context, opts options.ListOptions) (*v3.IPReservationList, error) {
	return nil, e.err
}

// newInMemoryBackend returns a fakeClient backed by an in-memory KVPair map,
// sufficient for AssignIP unit tests without an external datastore.
func newInMemoryBackend() (*fakeClient, map[string]*model.KVPair) {
	ipamCfgKey := model.IPAMConfigKey{}
	store := map[string]*model.KVPair{
		ipamCfgKey.String(): {
			Key: ipamCfgKey,
			Value: &model.IPAMConfig{
				AutoAllocateBlocks: true,
				StrictAffinity:     true,
			},
		},
	}
	fc := newFakeClient()
	fc.getFuncs["default"] = func(ctx context.Context, key model.Key, revision string) (*model.KVPair, error) {
		if kvp, ok := store[key.String()]; ok {
			return kvp, nil
		}
		return nil, cerrors.ErrorResourceDoesNotExist{Identifier: key}
	}
	fc.createFuncs["default"] = func(ctx context.Context, object *model.KVPair) (*model.KVPair, error) {
		k := object.Key.String()
		if _, exists := store[k]; exists {
			return nil, cerrors.ErrorResourceAlreadyExists{Identifier: object.Key}
		}
		store[k] = object
		return object, nil
	}
	fc.updateFuncs["default"] = func(ctx context.Context, object *model.KVPair) (*model.KVPair, error) {
		store[object.Key.String()] = object
		return object, nil
	}
	return fc, store
}

func TestAssignIPReservationEnforcement(t *testing.T) {
	ctx := context.Background()

	pools := &ipamtestutils.IPPoolAccessor{
		Pools: map[string]ipamtestutils.Pool{
			"10.0.0.0/26": {
				CIDR:           "10.0.0.0/26",
				BlockSize:      26,
				Enabled:        true,
				AssignmentMode: v3.Manual,
				AllowedUses:    []v3.IPPoolAllowedUse{v3.IPPoolAllowedUseLoadBalancer, v3.IPPoolAllowedUseWorkload},
			},
			"10.1.0.0/26": {
				CIDR:           "10.1.0.0/26",
				BlockSize:      26,
				Enabled:        true,
				AssignmentMode: v3.Automatic,
				AllowedUses:    []v3.IPPoolAllowedUse{v3.IPPoolAllowedUseWorkload},
			},
			"fd00:10::/122": {
				CIDR:           "fd00:10::/122",
				BlockSize:      122,
				Enabled:        true,
				AssignmentMode: v3.Manual,
				AllowedUses:    []v3.IPPoolAllowedUse{v3.IPPoolAllowedUseLoadBalancer},
			},
		},
	}

	resv := v3.NewIPReservation()
	resv.Name = "reserved-ips"
	resv.Spec.ReservedCIDRs = []string{
		"10.0.0.1/32",
		"10.0.0.32/30",
		"10.1.0.5/32",
		"fd00:10::1/128",
		"203.0.113.10/32", // outside all configured pools
	}

	t.Run("rejects reserved IP in Manual pool without mutating datastore", func(t *testing.T) {
		fc, store := newInMemoryBackend()
		initialStoreLen := len(store)
		ic := NewIPAMClient(fc, pools, &ipamtestutils.FakeReservations{Reservations: []v3.IPReservation{*resv}})

		for _, tc := range []struct {
			name string
			ip   string
			use  v3.IPPoolAllowedUse
		}{
			{name: "single /32 LoadBalancer IP", ip: "10.0.0.1", use: v3.IPPoolAllowedUseLoadBalancer},
			{name: "CIDR /30 IP", ip: "10.0.0.34", use: v3.IPPoolAllowedUseLoadBalancer},
			{name: "Automatic pool IP", ip: "10.1.0.5", use: v3.IPPoolAllowedUseWorkload},
			{name: "IPv6 Manual pool IP", ip: "fd00:10::1", use: v3.IPPoolAllowedUseLoadBalancer},
		} {
			t.Run(tc.name, func(t *testing.T) {
				err := ic.AssignIP(ctx, AssignIPArgs{
					IP:          cnet.IP{IP: net.ParseIP(tc.ip)},
					Hostname:    "test-host",
					IntendedUse: tc.use,
				})
				if !errors.Is(err, ErrIPReserved) {
					t.Fatalf("expected ErrIPReserved for %s, got: %v", tc.ip, err)
				}
				if len(store) != initialStoreLen {
					t.Fatalf("expected no datastore writes for rejected reserved IP %s, got %d keys (want %d)", tc.ip, len(store), initialStoreLen)
				}
			})
		}
	})

	t.Run("allows non-reserved IP in Manual pool", func(t *testing.T) {
		fc, _ := newInMemoryBackend()
		ic := NewIPAMClient(fc, pools, &ipamtestutils.FakeReservations{Reservations: []v3.IPReservation{*resv}})

		err := ic.AssignIP(ctx, AssignIPArgs{
			IP:          cnet.IP{IP: net.ParseIP("10.0.0.2")},
			Hostname:    "test-host",
			IntendedUse: v3.IPPoolAllowedUseLoadBalancer,
		})
		if err != nil {
			t.Fatalf("expected non-reserved IP in Manual pool to succeed, got: %v", err)
		}
	})

	t.Run("returns ErrNotInPool before ErrIPReserved when IP is outside all pools", func(t *testing.T) {
		fc, _ := newInMemoryBackend()
		ic := NewIPAMClient(fc, pools, &ipamtestutils.FakeReservations{Reservations: []v3.IPReservation{*resv}})

		err := ic.AssignIP(ctx, AssignIPArgs{
			IP:       cnet.IP{IP: net.ParseIP("203.0.113.10")},
			Hostname: "test-host",
		})
		if !errors.Is(err, ErrNotInPool) {
			t.Fatalf("expected ErrNotInPool, got: %v", err)
		}
		if errors.Is(err, ErrIPReserved) {
			t.Fatalf("did not expect ErrIPReserved for IP outside pools")
		}
	})

	t.Run("propagates reservation lookup error", func(t *testing.T) {
		fc, _ := newInMemoryBackend()
		listErr := errors.New("datastore unavailable")
		ic := NewIPAMClient(fc, pools, errReservations{err: listErr})

		err := ic.AssignIP(ctx, AssignIPArgs{
			IP:          cnet.IP{IP: net.ParseIP("10.0.0.2")},
			Hostname:    "test-host",
			IntendedUse: v3.IPPoolAllowedUseLoadBalancer,
		})
		if !errors.Is(err, listErr) {
			t.Fatalf("expected wrapped list error %v, got: %v", listErr, err)
		}
	})

	t.Run("preserves idempotent re-assignment for existing handle allocation when reserved later", func(t *testing.T) {
		fc, _ := newInMemoryBackend()
		fakeResv := &ipamtestutils.FakeReservations{}
		ic := NewIPAMClient(fc, pools, fakeResv)

		handle := "existing-vmi-handle"
		args := AssignIPArgs{
			IP:                           cnet.IP{IP: net.ParseIP("10.0.0.10")},
			HandleID:                     &handle,
			Hostname:                     "test-host",
			IntendedUse:                  v3.IPPoolAllowedUseWorkload,
			MaxAllocToHandlePerIPVersion: 1,
		}
		if err := ic.AssignIP(ctx, args); err != nil {
			t.Fatalf("initial AssignIP failed: %v", err)
		}

		// Reserve the already-allocated IP afterwards.
		laterResv := v3.NewIPReservation()
		laterResv.Name = "later"
		laterResv.Spec.ReservedCIDRs = []string{"10.0.0.10/32"}
		fakeResv.Reservations = []v3.IPReservation{*laterResv}

		// Re-assigning the same IP to the same handle with MaxAllocToHandlePerIPVersion > 0 succeeds idempotently.
		if err := ic.AssignIP(ctx, args); err != nil {
			t.Fatalf("expected idempotent re-assignment to succeed, got: %v", err)
		}

		// Assigning the reserved IP to a different handle must fail with ErrIPReserved.
		otherHandle := "other-handle"
		args.HandleID = &otherHandle
		if err := ic.AssignIP(ctx, args); !errors.Is(err, ErrIPReserved) {
			t.Fatalf("expected ErrIPReserved for different handle, got: %v", err)
		}
	})
}
