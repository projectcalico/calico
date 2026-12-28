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

package proxy

import (
	"net"

	v1 "k8s.io/api/core/v1"
	k8sp "k8s.io/kubernetes/pkg/proxy"

	"github.com/projectcalico/calico/felix/bpf/nat/sockterm"
)

// UDPSocketCleaner is told about the UDP frontends once the syncer has
// applied its first state, and about backends that leave a UDP frontend's
// endpoint set afterwards. Its methods must not block for long.
type UDPSocketCleaner interface {
	FrontendsSynced([]sockterm.Endpoint)
	BackendsDeparted([]sockterm.Departure)
}

// conntrackKeepsEndpoint is the UDP conntrack cleanup's rule for whether an
// endpoint is still part of its service.
func conntrackKeepsEndpoint(svc Service, ep k8sp.Endpoint) bool {
	return !(ep.IsTerminating() && svc.Protocol() == v1.ProtocolUDP && svc.ReapTerminatingUDP())
}

// udpEndpointSets maps each UDP frontend to the backends that the conntrack
// cleanup counts as part of it.
func udpEndpointSets(svcs map[svcKey]svcInfo, eps k8sp.EndpointsMap) map[ipPort]map[ipPort]struct{} {
	sets := make(map[ipPort]map[ipPort]struct{})
	for skey, sinfo := range svcs {
		if sinfo.count == 0 || sinfo.svc.Protocol() != v1.ProtocolUDP {
			continue
		}
		fe := ipPort{sinfo.svc.ClusterIP().String(), sinfo.svc.Port()}
		set := sets[fe]
		if set == nil {
			set = make(map[ipPort]struct{})
			sets[fe] = set
		}
		for _, ep := range eps[skey.sname] {
			if !conntrackKeepsEndpoint(sinfo.svc, ep) {
				continue
			}
			set[ipPort{ep.IP(), ep.Port()}] = struct{}{}
		}
	}
	return sets
}

func udpFrontends(svcs map[svcKey]svcInfo) []sockterm.Endpoint {
	var out []sockterm.Endpoint
	for _, sinfo := range svcs {
		if sinfo.svc.Protocol() == v1.ProtocolUDP {
			out = append(out, sockterm.Endpoint{IP: sinfo.svc.ClusterIP(), Port: uint16(sinfo.svc.Port())})
		}
	}
	return out
}

func toEndpoint(p ipPort) sockterm.Endpoint {
	return sockterm.Endpoint{IP: net.ParseIP(p.ip), Port: uint16(p.port)}
}

func udpDepartures(prev, cur map[ipPort]map[ipPort]struct{}) []sockterm.Departure {
	var out []sockterm.Departure
	for fe, backends := range prev {
		for be := range backends {
			if _, ok := cur[fe][be]; ok {
				continue
			}
			out = append(out, sockterm.Departure{Frontend: toEndpoint(fe), Backend: toEndpoint(be)})
		}
	}
	return out
}

// SetUDPSocketCleaner must be called before the first Apply.
func (s *Syncer) SetUDPSocketCleaner(c UDPSocketCleaner) {
	s.mapsLck.Lock()
	defer s.mapsLck.Unlock()
	s.udpSocketCleaner = c
}

func (s *Syncer) reportUDPChanges(firstApply bool) {
	if s.udpSocketCleaner == nil {
		return
	}
	cur := udpEndpointSets(s.newSvcMap, s.newEpsMap)
	prev := s.udpEndpoints
	s.udpEndpoints = cur
	if firstApply {
		s.udpSocketCleaner.FrontendsSynced(udpFrontends(s.newSvcMap))
		return
	}
	if deps := udpDepartures(prev, cur); len(deps) > 0 {
		s.udpSocketCleaner.BackendsDeparted(deps)
	}
}
