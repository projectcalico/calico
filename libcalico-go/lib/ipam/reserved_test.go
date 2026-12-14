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
	"fmt"
	"slices"
	"testing"

	v3 "github.com/projectcalico/api/pkg/apis/projectcalico/v3"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	cnet "github.com/projectcalico/calico/libcalico-go/lib/net"
)

func TestCountPoolSpace(t *testing.T) {
	for _, tc := range []struct {
		name                      string
		pool                      string
		reservations              []string
		blocks                    []string
		wantCapacity              string
		wantReserved              string
		wantAvailableOutsideBlock string
	}{
		{
			name:                      "no reservations and no blocks",
			pool:                      "10.0.0.0/24",
			wantCapacity:              "256",
			wantReserved:              "0",
			wantAvailableOutsideBlock: "256",
		},
		{
			name:                      "one reservation",
			pool:                      "10.0.0.0/24",
			reservations:              []string{"10.0.0.32/30"},
			wantCapacity:              "256",
			wantReserved:              "4",
			wantAvailableOutsideBlock: "252",
		},
		{
			// The nested and duplicated CIDRs must not be counted more than once.
			name:                      "overlapping reservations",
			pool:                      "10.0.0.0/24",
			reservations:              []string{"10.0.0.0/25", "10.0.0.5/32", "10.0.0.64/26", "10.0.0.0/25"},
			wantCapacity:              "256",
			wantReserved:              "128",
			wantAvailableOutsideBlock: "128",
		},
		{
			name:                      "reservation covering the whole pool",
			pool:                      "10.0.0.0/24",
			reservations:              []string{"10.0.0.0/16"},
			wantCapacity:              "256",
			wantReserved:              "256",
			wantAvailableOutsideBlock: "0",
		},
		{
			name:                      "reservation outside the pool",
			pool:                      "10.0.0.0/24",
			reservations:              []string{"192.168.0.0/24", "fd00::/120"},
			wantCapacity:              "256",
			wantReserved:              "0",
			wantAvailableOutsideBlock: "256",
		},
		{
			name:                      "blocks carved from the pool",
			pool:                      "10.0.0.0/24",
			blocks:                    []string{"10.0.0.0/26", "10.0.0.64/26"},
			wantCapacity:              "256",
			wantReserved:              "0",
			wantAvailableOutsideBlock: "128",
		},
		{
			// The reservation is inside a block, so it does not reduce the space
			// outside the blocks; the block's own count covers it.
			name:                      "reservation inside a block",
			pool:                      "10.0.0.0/24",
			reservations:              []string{"10.0.0.32/30"},
			blocks:                    []string{"10.0.0.0/26"},
			wantCapacity:              "256",
			wantReserved:              "4",
			wantAvailableOutsideBlock: "192",
		},
		{
			name:                      "reservation outside every block",
			pool:                      "10.0.0.0/24",
			reservations:              []string{"10.0.0.128/25"},
			blocks:                    []string{"10.0.0.0/26"},
			wantCapacity:              "256",
			wantReserved:              "128",
			wantAvailableOutsideBlock: "64",
		},
		{
			name:                      "IPv6 pool",
			pool:                      "fd00::/120",
			reservations:              []string{"fd00::/126"},
			wantCapacity:              "256",
			wantReserved:              "4",
			wantAvailableOutsideBlock: "252",
		},
		{
			name:                      "IPv6 pool too big for an int",
			pool:                      "fd11:1::/48",
			reservations:              []string{"fd11:1::/64"},
			wantCapacity:              "1208925819614629174706176", // 2^80
			wantReserved:              "18446744073709551616",      // 2^64
			wantAvailableOutsideBlock: "1208907372870555465154560", // 2^80 - 2^64
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var reservations cidrSliceFilter
			for _, r := range tc.reservations {
				reservations = append(reservations, cnet.MustParseNetwork(r))
			}
			var blocks []BlockUtilization
			for _, b := range tc.blocks {
				blocks = append(blocks, BlockUtilization{CIDR: cnet.MustParseNetwork(b).IPNet})
			}

			capacity, reserved, availableOutsideBlocks, err := countPoolSpace(
				cnet.MustParseNetwork(tc.pool).IPNet, reservations, blocks)
			if err != nil {
				t.Fatalf("countPoolSpace returned an error: %v", err)
			}
			if capacity.String() != tc.wantCapacity {
				t.Errorf("capacity = %v, want %v", capacity, tc.wantCapacity)
			}
			if reserved.String() != tc.wantReserved {
				t.Errorf("reserved = %v, want %v", reserved, tc.wantReserved)
			}
			if availableOutsideBlocks.String() != tc.wantAvailableOutsideBlock {
				t.Errorf("availableOutsideBlocks = %v, want %v", availableOutsideBlocks, tc.wantAvailableOutsideBlock)
			}

			// The exported entry point skips the block arithmetic, but its reserved
			// count must agree with the one above; kube-controllers reports that
			// number for the same pools that calicoctl shows.
			numReserved, err := NumReservedIPsInCIDR(cnet.MustParseNetwork(tc.pool), reservationsCovering(tc.reservations))
			if err != nil {
				t.Fatalf("NumReservedIPsInCIDR returned an error: %v", err)
			}
			if numReserved.String() != tc.wantReserved {
				t.Errorf("NumReservedIPsInCIDR = %v, want %v", numReserved, tc.wantReserved)
			}
		})
	}
}

// reservationsCovering returns one IPReservation per CIDR, which is the interesting
// shape: reservations that overlap each other arrive as separate resources.
func reservationsCovering(cidrs []string) []*v3.IPReservation {
	var reservations []*v3.IPReservation
	for i, cidr := range cidrs {
		reservations = append(reservations, &v3.IPReservation{
			ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("reservation-%d", i)},
			Spec:       v3.IPReservationSpec{ReservedCIDRs: []string{cidr}},
		})
	}
	return reservations
}

func TestReservedCIDRs(t *testing.T) {
	for _, tc := range []struct {
		name     string
		reserved []string
		want     []string
	}{
		{
			name:     "CIDRs and bare IPs",
			reserved: []string{"10.0.0.0/24", "10.1.0.1", "fd00::1"},
			want:     []string{"10.0.0.0/24", "10.1.0.1/32", "fd00::1/128"},
		},
		{
			name:     "surrounding whitespace",
			reserved: []string{" 10.0.0.0/24 "},
			want:     []string{"10.0.0.0/24"},
		},
		{
			// Validation should prevent all of these, but a hand-written CRD can
			// still carry them and they must not take the count with them.
			name:     "malformed entries are skipped",
			reserved: []string{"", "   ", "not-a-cidr", "10.0.0.0/33", "10.0.0.0/24"},
			want:     []string{"10.0.0.0/24"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cidrs := reservedCIDRs([]*v3.IPReservation{{
				ObjectMeta: metav1.ObjectMeta{Name: "reservation"},
				Spec:       v3.IPReservationSpec{ReservedCIDRs: tc.reserved},
			}})

			var got []string
			for _, c := range cidrs {
				got = append(got, c.String())
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("reservedCIDRs = %v, want %v", got, tc.want)
			}
		})
	}
}
