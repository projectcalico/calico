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
	"time"

	apiv3 "github.com/projectcalico/api/pkg/apis/projectcalico/v3"

	calicoclient "github.com/projectcalico/calico/libcalico-go/lib/clientv3"
	cerrors "github.com/projectcalico/calico/libcalico-go/lib/errors"
	"github.com/projectcalico/calico/libcalico-go/lib/options"
)

// lookupNATOutgoingExclusions reads only the cluster-wide default. Per-node and
// selector-scoped FelixConfigurations are not reflected in HNS exclusions.
func lookupNATOutgoingExclusions(ctx context.Context, calicoClient calicoclient.Interface) (*apiv3.NATOutgoingExclusionsType, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	felixConfiguration, err := calicoClient.FelixConfigurations().Get(ctx, "default", options.GetOptions{})
	if err != nil {
		// A missing default FelixConfiguration is normal and means no exclusions are configured.
		// Any other error is a real failure to read it, so we pass it up.
		var notFound cerrors.ErrorResourceDoesNotExist
		if !errors.As(err, &notFound) {
			return nil, err
		}
		return nil, nil
	}
	return felixConfiguration.Spec.NATOutgoingExclusions, nil
}

// calculateNATExclusions returns the destinations that skip outgoing NAT: the IP pools, plus the
// management subnet when NAT outgoing is on and exclusions are IPPoolsAndHostIPs. It never modifies
// allIPAMPools, and only calls lookupManagementNet when the management subnet is needed.
func calculateNATExclusions(
	allIPAMPools []*net.IPNet,
	natOutgoing bool,
	natOutgoingExclusions *apiv3.NATOutgoingExclusionsType,
	lookupManagementNet func() (*net.IPNet, error),
) ([]*net.IPNet, error) {
	// Only the IPPoolsAndHostIPs setting adds the management subnet. For NAT outgoing disabled, or
	// any other setting, the IP pools alone are the exclusions.
	if !natOutgoing || natOutgoingExclusions == nil ||
		*natOutgoingExclusions != apiv3.NATOutgoingExclusionsIPPoolsAndHostIPs {
		return allIPAMPools, nil
	}

	// Look up the management subnet and append it to a copy of the pools, so the caller's slice is untouched.
	managementNet, err := lookupManagementNet()
	if err != nil {
		return nil, err
	}
	natExclusions := make([]*net.IPNet, len(allIPAMPools)+1)
	copy(natExclusions, allIPAMPools)
	natExclusions[len(allIPAMPools)] = managementNet
	return natExclusions, nil
}
