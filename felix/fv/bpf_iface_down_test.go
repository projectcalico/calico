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

package fv_test

import (
	"fmt"
	"regexp"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	api "github.com/projectcalico/api/pkg/apis/projectcalico/v3"

	"github.com/projectcalico/calico/felix/fv/connectivity"
	"github.com/projectcalico/calico/felix/fv/infrastructure"
	"github.com/projectcalico/calico/felix/fv/utils"
	"github.com/projectcalico/calico/felix/fv/workload"
	"github.com/projectcalico/calico/libcalico-go/lib/apiconfig"
	clientv3 "github.com/projectcalico/calico/libcalico-go/lib/clientv3"
)

// A host interface must pass traffic when its link returns, even with Felix not running.
var _ = infrastructure.DatastoreDescribe("_BPF_ _BPF-SAFE_ BPF host interface carrier loss",
	[]apiconfig.DatastoreType{apiconfig.Kubernetes}, func(getInfra infrastructure.InfraFactory) {
		var (
			infra infrastructure.DatastoreInfra
			tc    infrastructure.TopologyContainers
			w     [2]*workload.Workload
			cc    *connectivity.Checker
		)

		BeforeEach(func() {
			if !BPFMode() {
				Skip("BPF dataplane only.")
			}
			infra = getInfra()

			opts := infrastructure.DefaultTopologyOptions()
			opts.IPIPMode = api.IPIPModeNever
			opts.VXLANMode = api.VXLANModeAlways
			opts.VXLANStrategy = infrastructure.NewDefaultTunnelStrategy(opts.IPPoolCIDR, opts.IPv6PoolCIDR)
			// Host MTU detection must not see eth0 go down, or Felix restarts at a random point.
			opts.ExtraEnvVars["FELIX_MTUIFACEPATTERN"] = "^no-such-iface$"
			var client clientv3.Interface
			tc, client = infrastructure.StartNNodeTopology(2, opts, infra)

			for i := range w {
				wIP := fmt.Sprintf("10.65.%d.2", i)
				wName := fmt.Sprintf("w%d", i)
				infrastructure.AssignIP(wName, wIP, tc.Felixes[i].Hostname, client)
				w[i] = workload.Run(tc.Felixes[i], wName, "default", wIP, "8055", "tcp")
				w[i].ConfigureInInfra(infra)
			}
			infra.AddDefaultAllow()
			ensureAllNodesBPFProgramsAttached(tc.Felixes)

			cc = &connectivity.Checker{}
		})

		It("should pass traffic when the link returns while Felix is down", func() {
			cc.ExpectSome(w[0], w[1])
			cc.CheckConnectivity()

			felix := tc.Felixes[0]
			hostVeth := hostSideVeth(felix)
			ifaceDown := felix.WatchStdoutFor(regexp.MustCompile(`ifaceStateUpdate\{Name:"eth0", State:"down"`))

			By("dropping the carrier of the node's eth0")
			hostIP("link", "set", hostVeth, "down")
			linkDown := true
			defer func() {
				if linkDown {
					hostIP("link", "set", hostVeth, "up")
				}
			}()
			Eventually(ifaceDown, "10s").Should(BeClosed())

			By("stopping Felix and bringing the link back while it is down")
			startFelix := felix.RestartWithDelayedStartup()
			Eventually(func() []int { return felix.GetPIDs("calico-felix") }, "10s", "100ms").Should(BeEmpty())
			hostIP("link", "set", hostVeth, "up")
			linkDown = false

			cc.ResetExpectations()
			cc.ExpectSome(w[0], w[1])
			cc.CheckConnectivityWithTimeout(30 * time.Second)

			startFelix()
		})
	})

// hostSideVeth returns the host end of the veth that is eth0 in the Felix container.
func hostSideVeth(felix *infrastructure.Felix) string {
	idx, err := felix.ExecOutput("cat", "/sys/class/net/eth0/iflink")
	Expect(err).NotTo(HaveOccurred())
	idx = strings.TrimSpace(idx)
	out := hostIP("-o", "link", "show")
	for line := range strings.SplitSeq(out, "\n") {
		fields := strings.SplitN(line, ": ", 3)
		if len(fields) >= 2 && fields[0] == idx {
			return strings.SplitN(fields[1], "@", 2)[0]
		}
	}
	Fail("no host interface with ifindex " + idx)
	return ""
}

// hostIP runs ip(8) in the host network namespace, which the test process cannot change itself.
func hostIP(args ...string) string {
	cmd := append([]string{"run", "--rm", "--privileged", "--net=host", utils.Config.FelixImage, "ip"}, args...)
	out, err := utils.Command("docker", cmd...).CombinedOutput()
	ExpectWithOffset(1, err).NotTo(HaveOccurred(), string(out))
	return string(out)
}
