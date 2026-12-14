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

package windows

import (
	"context"
	"errors"
	"net"
	"testing"

	. "github.com/onsi/gomega"
	apiv3 "github.com/projectcalico/api/pkg/apis/projectcalico/v3"

	calicoclient "github.com/projectcalico/calico/libcalico-go/lib/clientv3"
	cerrors "github.com/projectcalico/calico/libcalico-go/lib/errors"
	"github.com/projectcalico/calico/libcalico-go/lib/options"
)

type lookupNATOutgoingExclusionsCase struct {
	name    string
	config  *apiv3.FelixConfiguration
	getErr  error
	want    *apiv3.NATOutgoingExclusionsType
	wantErr error
}

type calculateNATExclusionsCase struct {
	name                  string
	natOutgoing           bool
	natOutgoingExclusions *apiv3.NATOutgoingExclusionsType
	lookupErr             error
	want                  []*net.IPNet
	wantManagementLookups int
	wantErr               error
}

func TestLookupNATOutgoingExclusions(t *testing.T) {
	ipPoolsAndHostIPs := apiv3.NATOutgoingExclusionsIPPoolsAndHostIPs
	getErr := errors.New("get FelixConfiguration")

	tests := []lookupNATOutgoingExclusionsCase{
		{
			name: "configured",
			config: &apiv3.FelixConfiguration{
				Spec: apiv3.FelixConfigurationSpec{NATOutgoingExclusions: &ipPoolsAndHostIPs},
			},
			want: &ipPoolsAndHostIPs,
		},
		{
			name:   "default resource not found",
			getErr: cerrors.ErrorResourceDoesNotExist{},
		},
		{
			name:    "get error",
			getErr:  getErr,
			wantErr: getErr,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			g := NewWithT(t)
			felixConfigs := &stubFelixConfigurations{config: tc.config, err: tc.getErr}
			client := stubCalicoClient{felixConfigurations: felixConfigs}

			got, err := lookupNATOutgoingExclusions(context.Background(), client)
			if tc.wantErr != nil {
				g.Expect(err).To(MatchError(tc.wantErr))
			} else {
				g.Expect(err).NotTo(HaveOccurred())
			}
			g.Expect(got).To(Equal(tc.want))
			g.Expect(felixConfigs.getName).To(Equal("default"))
			g.Expect(felixConfigs.getCalls).To(Equal(1))
		})
	}
}

func TestCalculateNATExclusions(t *testing.T) {
	_, pool1, err := net.ParseCIDR("10.0.1.0/24")
	if err != nil {
		t.Fatal(err)
	}
	_, pool2, err := net.ParseCIDR("10.0.2.0/24")
	if err != nil {
		t.Fatal(err)
	}
	_, managementNet, err := net.ParseCIDR("192.168.0.0/24")
	if err != nil {
		t.Fatal(err)
	}
	pools := []*net.IPNet{pool1, pool2}
	poolsAndManagementNet := []*net.IPNet{pool1, pool2, managementNet}

	ipPoolsOnly := apiv3.NATOutgoingExclusionsIPPoolsOnly
	ipPoolsAndHostIPs := apiv3.NATOutgoingExclusionsIPPoolsAndHostIPs
	lookupErr := errors.New("management interface lookup failed")

	tests := []calculateNATExclusionsCase{
		{
			name:        "unset uses IP pools only",
			natOutgoing: true,
			want:        pools,
		},
		{
			name:                  "IP pools only",
			natOutgoing:           true,
			natOutgoingExclusions: &ipPoolsOnly,
			want:                  pools,
		},
		{
			name:                  "IP pools and host IPs",
			natOutgoing:           true,
			natOutgoingExclusions: &ipPoolsAndHostIPs,
			want:                  poolsAndManagementNet,
			wantManagementLookups: 1,
		},
		{
			name:                  "NAT outgoing disabled",
			natOutgoingExclusions: &ipPoolsAndHostIPs,
			want:                  pools,
		},
		{
			name:                  "management lookup error",
			natOutgoing:           true,
			natOutgoingExclusions: &ipPoolsAndHostIPs,
			lookupErr:             lookupErr,
			wantManagementLookups: 1,
			wantErr:               lookupErr,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			g := NewWithT(t)
			managementLookups := 0

			got, err := calculateNATExclusions(pools, tc.natOutgoing, tc.natOutgoingExclusions, func() (*net.IPNet, error) {
				managementLookups++
				return managementNet, tc.lookupErr
			})
			if tc.wantErr != nil {
				g.Expect(err).To(MatchError(tc.wantErr))
			} else {
				g.Expect(err).NotTo(HaveOccurred())
			}
			g.Expect(got).To(Equal(tc.want))
			g.Expect(managementLookups).To(Equal(tc.wantManagementLookups))
			g.Expect(pools).To(Equal([]*net.IPNet{pool1, pool2}))
		})
	}
}

type stubCalicoClient struct {
	calicoclient.Interface
	felixConfigurations calicoclient.FelixConfigurationInterface
}

func (c stubCalicoClient) FelixConfigurations() calicoclient.FelixConfigurationInterface {
	return c.felixConfigurations
}

type stubFelixConfigurations struct {
	calicoclient.FelixConfigurationInterface
	config   *apiv3.FelixConfiguration
	err      error
	getName  string
	getCalls int
}

func (s *stubFelixConfigurations) Get(_ context.Context, name string, _ options.GetOptions) (*apiv3.FelixConfiguration, error) {
	s.getName = name
	s.getCalls++
	return s.config, s.err
}
