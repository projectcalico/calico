// Copyright (c) 2017-2025 Tigera, Inc. All rights reserved.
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
	"fmt"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/projectcalico/calico/felix/ip"
)

// Option defines Proxy options
type Option func(Proxy) error

func makeOption(f func(*proxy) error) Option {
	return func(P Proxy) error {
		p, ok := P.(*proxy)
		if !ok {
			return nil
		}

		return f(p)
	}
}

func makeKubeProxyOption(f func(*KubeProxy) error) Option {
	return func(P Proxy) error {
		p, ok := P.(*KubeProxy)
		if !ok {
			return nil
		}
		return f(p)
	}

}

// WithMinSyncPeriod sets the minimum duration between two attempts to sync with
// the dataplane
func WithMinSyncPeriod(min time.Duration) Option {
	return makeOption(func(p *proxy) error {
		p.minDPSyncPeriod = min
		log.Infof("proxy.WithMinSyncPeriod(%s)", min)
		return nil
	})
}

func WithMaxSyncPeriod(max time.Duration) Option {
	return makeOption(func(p *proxy) error {
		p.maxDPSyncPeriod = max
		log.Infof("proxy.WithMaxSyncPeriod(%s)", max)
		return nil
	})
}

// WithImmediateSync triggers sync with dataplane on immediately on every update
func WithImmediateSync() Option {
	return WithMinSyncPeriod(0)
}

// WithDSREnabled sets the DSR mode
func WithDSREnabled() Option {
	return makeKubeProxyOption(func(kp *KubeProxy) error {
		kp.dsrEnabled = true
		return nil
	})
}

// WithTopologyNodeZone sets the topology node zone
func WithTopologyNodeZone(nodeZone string) Option {
	return makeOption(func(p *proxy) error {
		p.nodeZone = nodeZone
		return nil
	})
}

func WithIPFamily(ipFamily int) Option {
	return func(p Proxy) error {
		p.setIpFamily(ipFamily)
		return nil
	}
}

func WithMaglevLUTSize(size int) Option {
	return func(P Proxy) error {
		p, ok := P.(*KubeProxy)
		if !ok {
			return nil
		}

		p.maglevLUTSize = size
		return nil
	}
}

var excludeCIDRsMatch = 1

func WithExcludedCIDRs(cidrs []string) Option {
	return makeKubeProxyOption(func(kp *KubeProxy) error {
		if kp.ipFamily == 0 {
			return fmt.Errorf("ip family is not set")
		}

		kp.excludedCIDRs = ip.NewCIDRTrie()

		for _, c := range cidrs {
			cidr, err := ip.CIDRFromString(c)
			if err != nil {
				return fmt.Errorf("bad CIDR %s: %w", c, err)
			}

			if int(cidr.Version()) != kp.ipFamily {
				continue
			}

			kp.excludedCIDRs.Update(cidr, &excludeCIDRsMatch)
		}

		return nil
	})
}

// WithCTLBUDPAffinityTimeout tells the syncer how long the connect-time load
// balancer keeps its affinity entries for unconnected UDP sockets alive, so that
// the syncer's affinity map cleanup does not delete entries that the CTLB still
// considers valid. Pass 0 when the CTLB does not handle UDP.
func WithCTLBUDPAffinityTimeout(timeo time.Duration) Option {
	return makeKubeProxyOption(func(kp *KubeProxy) error {
		kp.ctlbUDPAffinityTimeo = timeo
		return nil
	})
}

// WithUDPSocketCleaner makes the syncer report the UDP frontends and the
// backends that leave them to c.
func WithUDPSocketCleaner(c UDPSocketCleaner) Option {
	return makeKubeProxyOption(func(kp *KubeProxy) error {
		kp.udpSocketCleaner = c
		return nil
	})
}

func WithHealthCheck(hc Healthcheck) Option {
	return makeOption(func(p *proxy) error {
		if hc != nil {
			p.healthzServer = hc
		}
		return nil
	})
}
