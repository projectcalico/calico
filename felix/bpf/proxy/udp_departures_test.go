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

package proxy_test

import (
	"net"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	v1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	k8sp "k8s.io/kubernetes/pkg/proxy"

	"github.com/projectcalico/calico/felix/bpf/nat/sockterm"
	"github.com/projectcalico/calico/felix/bpf/proxy"
)

type recordingCleaner struct {
	synced     [][]sockterm.Endpoint
	departures [][]sockterm.Departure
}

func (r *recordingCleaner) FrontendsSynced(fes []sockterm.Endpoint) {
	r.synced = append(r.synced, fes)
}

func (r *recordingCleaner) BackendsDeparted(deps []sockterm.Departure) {
	r.departures = append(r.departures, deps)
}

var _ = Describe("UDP departures", func() {
	var (
		s    *proxy.Syncer
		rec  *recordingCleaner
		svc  k8sp.ServicePort
		name = k8sp.ServicePortName{NamespacedName: types.NamespacedName{Namespace: "default", Name: "dns"}}
	)

	ready := func(ip string) k8sp.Endpoint {
		return proxy.NewEndpointInfo(ip, 5353, proxy.EndpointInfoOptIsReady(true))
	}
	terminating := func(ip string) k8sp.Endpoint {
		return proxy.NewEndpointInfo(ip, 5353, proxy.EndpointInfoOptIsTerminating(true))
	}
	notReady := func(ip string) k8sp.Endpoint {
		return proxy.NewEndpointInfo(ip, 5353)
	}

	apply := func(svc k8sp.ServicePort, eps ...k8sp.Endpoint) {
		state := proxy.DPSyncerState{
			SvcMap: k8sp.ServicePortMap{name: svc},
			EpsMap: k8sp.EndpointsMap{name: eps},
		}
		Expect(s.Apply(state)).To(Succeed())
	}

	departure := func(be string) sockterm.Departure {
		return sockterm.Departure{
			Frontend: sockterm.Endpoint{IP: net.IPv4(10, 96, 0, 10), Port: 53},
			Backend:  sockterm.Endpoint{IP: net.ParseIP(be), Port: 5353},
		}
	}

	BeforeEach(func() {
		rec = &recordingCleaner{}
		s, _ = proxy.NewSyncer(4, []net.IP{net.IPv4(192, 168, 0, 1)}, newMockNATMap(), newMockNATBackendMap(),
			newMockMaglevMap(), newMockAffinityMap(), proxy.NewRTCache(), nil, maglevLUTSize, 0)
		s.SetUDPSocketCleaner(rec)
		svc = proxy.NewK8sServicePort(net.IPv4(10, 96, 0, 10), 53, v1.ProtocolUDP)
	})

	It("reports the frontends on the first apply and a removed backend after", func() {
		apply(svc, ready("10.1.0.1"), ready("10.1.0.2"))
		Expect(rec.departures).To(BeEmpty())
		Expect(rec.synced).To(Equal([][]sockterm.Endpoint{{{IP: net.IPv4(10, 96, 0, 10), Port: 53}}}))

		apply(svc, ready("10.1.0.1"))
		Expect(rec.departures).To(HaveLen(1))
		Expect(rec.departures[0]).To(ConsistOf(departure("10.1.0.2")))
	})

	It("does not report a readiness flap or a graceful termination", func() {
		apply(svc, ready("10.1.0.1"), ready("10.1.0.2"))
		apply(svc, ready("10.1.0.1"), notReady("10.1.0.2"))
		apply(svc, ready("10.1.0.1"), terminating("10.1.0.2"))
		Expect(rec.departures).To(BeEmpty())
	})

	It("reports a terminating backend when the service reaps terminating UDP", func() {
		svc = proxy.NewK8sServicePort(net.IPv4(10, 96, 0, 10), 53, v1.ProtocolUDP, proxy.K8sSvcWithReapTerminatingUDP())
		apply(svc, ready("10.1.0.1"), ready("10.1.0.2"))
		apply(svc, ready("10.1.0.1"), terminating("10.1.0.2"))
		Expect(rec.departures).To(HaveLen(1))
		Expect(rec.departures[0]).To(ConsistOf(departure("10.1.0.2")))
	})

	It("reports every backend when the service goes", func() {
		apply(svc, ready("10.1.0.1"), ready("10.1.0.2"))
		Expect(s.Apply(proxy.DPSyncerState{SvcMap: k8sp.ServicePortMap{}, EpsMap: k8sp.EndpointsMap{}})).To(Succeed())
		Expect(rec.departures).To(HaveLen(1))
		Expect(rec.departures[0]).To(ConsistOf(departure("10.1.0.1"), departure("10.1.0.2")))
	})

	It("ignores TCP services", func() {
		tcp := proxy.NewK8sServicePort(net.IPv4(10, 96, 0, 10), 53, v1.ProtocolTCP)
		apply(tcp, ready("10.1.0.1"), ready("10.1.0.2"))
		apply(tcp, ready("10.1.0.1"))
		Expect(rec.departures).To(BeEmpty())
	})
})
