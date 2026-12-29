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

package linux

import (
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"syscall"
	"testing"

	cniv1 "github.com/containernetworking/cni/pkg/types/100"
	"github.com/containernetworking/plugins/pkg/ns"
	"github.com/sirupsen/logrus"
	"github.com/vishvananda/netlink"

	"github.com/projectcalico/calico/cni-plugin/pkg/types"
)

func TestIsNetkitUnsupported(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want bool
	}{
		{"nil", nil, false},
		{"plain string", errors.New("boom"), false},
		{"eopnotsupp", syscall.EOPNOTSUPP, true},
		{"enotsup alias", syscall.ENOTSUP, true}, // == EOPNOTSUPP on Linux
		{"wrapped eopnotsupp", fmt.Errorf("netlink: %w", syscall.EOPNOTSUPP), true},
		{"einval is real error", syscall.EINVAL, false},
		{"eexist", syscall.EEXIST, false},
		{"eperm", syscall.EPERM, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := isNetkitUnsupported(tc.err); got != tc.want {
				t.Errorf("isNetkitUnsupported(%v) = %v, want %v", tc.err, got, tc.want)
			}
		})
	}
}

// TestAddWorkloadLinkIntegration exercises addWorkloadLink against real
// temporary netnses. Both the "host" and "container" sides live in fresh
// unshared netnses so the test is fully isolated from the environment it
// runs in (avoiding collisions with leftover/real interfaces in CI which may
// run with --net=host). Requires root (CAP_SYS_ADMIN to unshare netns) and,
// for the netkit subtest, kernel 6.7+.
func TestAddWorkloadLinkIntegration(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Fatal("integration test requires root (unshare netns); run as root or skip the package explicitly")
	}

	subtests := []struct {
		name     string
		request  string
		wantType string
		needs67  bool
	}{
		{"default-is-veth", "", types.DeviceTypeVeth, false},
		{"explicit-veth", types.DeviceTypeVeth, types.DeviceTypeVeth, false},
		{"netkit-on-67", types.DeviceTypeNetkit, types.DeviceTypeNetkit, true},
	}

	for _, tc := range subtests {
		t.Run(tc.name, func(t *testing.T) {
			if tc.needs67 && !kernelAtLeast(t, 6, 7) {
				t.Fatal("netkit subtest requires kernel 6.7+; the test environment must provide this")
			}

			hostNS, err := ns.TempNetNS()
			if err != nil {
				t.Fatalf("TempNetNS (host): %v", err)
			}
			defer func() {
				if err := hostNS.Close(); err != nil {
					t.Logf("hostNS.Close: %v", err)
				}
			}()

			contNS, err := ns.TempNetNS()
			if err != nil {
				t.Fatalf("TempNetNS (cont): %v", err)
			}
			defer func() {
				if err := contNS.Close(); err != nil {
					t.Logf("contNS.Close: %v", err)
				}
			}()

			// Use a non-default MTU so we catch regressions where it
			// isn't propagated to the peer; netkit, unlike veth, needs
			// the MTU set explicitly on the peer attrs.
			const wantMTU = 1450
			d := &LinuxDataplane{
				mtu:        wantMTU,
				queues:     1,
				deviceType: tc.request,
				logger:     logrus.NewEntry(logrus.New()),
			}
			const hostName = "host0"
			const contName = "eth0"

			var gotType string
			// Use Do (which switches via fd) rather than WithNetNSPath:
			// ns.TempNetNS path strings re-resolve through /proc/<pid>/task/<tid>
			// which may no longer point at the captured netns once the
			// creating goroutine has been recycled.
			err = contNS.Do(func(_ ns.NetNS) error {
				la := netlink.NewLinkAttrs()
				la.Name = contName
				la.MTU = wantMTU
				la.NumTxQueues = 1
				la.NumRxQueues = 1
				var innerErr error
				gotType, innerErr = d.addWorkloadLink(la, hostName, hostNS)
				return innerErr
			})
			if err != nil {
				t.Fatalf("addWorkloadLink: %v", err)
			}
			if gotType != tc.wantType {
				t.Errorf("created type = %q, want %q", gotType, tc.wantType)
			}

			err = hostNS.Do(func(_ ns.NetNS) error {
				link, err := netlink.LinkByName(hostName)
				if err != nil {
					return fmt.Errorf("host-side link lookup: %w", err)
				}
				if link.Type() != tc.wantType {
					t.Errorf("host link kernel type = %q, want %q", link.Type(), tc.wantType)
				}
				if got := link.Attrs().MTU; got != wantMTU {
					t.Errorf("host-side MTU = %d, want %d", got, wantMTU)
				}
				if tc.wantType == types.DeviceTypeNetkit {
					nk, ok := link.(*netlink.Netkit)
					if !ok {
						return fmt.Errorf("host link is %T, want *netlink.Netkit", link)
					}
					if !nk.IsPrimary() {
						t.Errorf("host-side netkit must be primary (Felix attaches BPF_NETKIT_PRIMARY here)")
					}
				}
				return nil
			})
			if err != nil {
				t.Fatalf("inspecting host-side link: %v", err)
			}

			err = contNS.Do(func(_ ns.NetNS) error {
				link, err := netlink.LinkByName(contName)
				if err != nil {
					return fmt.Errorf("container-side link lookup: %w", err)
				}
				if got := link.Attrs().MTU; got != wantMTU {
					t.Errorf("container-side MTU = %d, want %d", got, wantMTU)
				}
				return nil
			})
			if err != nil {
				t.Fatalf("inspecting container-side link: %v", err)
			}
		})
	}
}

func kernelAtLeast(t *testing.T, wantMajor, wantMinor int) bool {
	t.Helper()
	b, err := os.ReadFile("/proc/sys/kernel/osrelease")
	if err != nil {
		t.Fatalf("read osrelease: %v", err)
	}
	parts := strings.SplitN(strings.TrimSpace(string(b)), ".", 3)
	if len(parts) < 2 {
		t.Fatalf("unexpected osrelease %q", string(b))
	}
	major, err := strconv.Atoi(parts[0])
	if err != nil {
		t.Fatalf("parse major: %v", err)
	}
	minor, err := strconv.Atoi(parts[1])
	if err != nil {
		t.Fatalf("parse minor: %v", err)
	}
	if major != wantMajor {
		return major > wantMajor
	}
	return minor >= wantMinor
}

func TestRoutePriorityFromFile(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		path := dir + "/" + name
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatalf("write %s: %v", path, err)
		}
		return path
	}
	cases := []struct {
		name string
		path string
		want int
	}{
		{"valid", write("valid", "2048"), 2048},
		{"trailing newline", write("newline", "100\n"), 100},
		{"missing", dir + "/missing", defaultRoutePriority},
		{"not a number", write("garbage", "abc"), defaultRoutePriority},
		{"zero", write("zero", "0"), defaultRoutePriority},
		{"negative", write("negative", "-5"), defaultRoutePriority},
	}
	logger := logrus.NewEntry(logrus.New())
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := routePriorityFromFile(tc.path, logger); got != tc.want {
				t.Errorf("routePriorityFromFile(%s) = %d, want %d", tc.path, got, tc.want)
			}
		})
	}
}

// TestSetupRoutesIntegration checks that host-side routes get the priority that Felix will
// use, and that a route Felix has already programmed, for either IP family, doesn't stop the
// plugin from adding routes for the pod's other IPs.  Requires root.
func TestSetupRoutesIntegration(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Fatal("integration test requires root (unshare netns); run as root or skip the package explicitly")
	}

	priorities := RoutePriorities{IPv4: 1500, IPv6: 1600}
	v4 := net.IPNet{IP: net.ParseIP("10.65.0.2").To4(), Mask: net.CIDRMask(32, 32)}
	v6 := net.IPNet{IP: net.ParseIP("fd00::2"), Mask: net.CIDRMask(128, 128)}
	result := &cniv1.Result{IPs: []*cniv1.IPConfig{{Address: v4}, {Address: v6}}}

	for _, tc := range []struct {
		name        string
		preExisting *net.IPNet
		priority    int
	}{
		{"no-pre-existing-route", nil, 0},
		{"v4-route-pre-existing", &v4, priorities.IPv4},
		{"v6-route-pre-existing", &v6, priorities.IPv6},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hostNS, err := ns.TempNetNS()
			if err != nil {
				t.Fatalf("TempNetNS: %v", err)
			}
			defer func() {
				if err := hostNS.Close(); err != nil {
					t.Logf("hostNS.Close: %v", err)
				}
			}()

			err = hostNS.Do(func(_ ns.NetNS) error {
				la := netlink.NewLinkAttrs()
				la.Name = "cali0"
				if err := netlink.LinkAdd(&netlink.Dummy{LinkAttrs: la}); err != nil {
					return fmt.Errorf("add dummy link: %w", err)
				}
				link, err := netlink.LinkByName(la.Name)
				if err != nil {
					return fmt.Errorf("lookup link: %w", err)
				}
				if err := netlink.LinkSetUp(link); err != nil {
					return fmt.Errorf("set link up: %w", err)
				}
				if tc.preExisting != nil {
					// As if Felix had already programmed the route.
					if err := netlink.RouteAdd(&netlink.Route{
						LinkIndex: link.Attrs().Index,
						Scope:     netlink.SCOPE_LINK,
						Dst:       tc.preExisting,
						Priority:  tc.priority,
					}); err != nil {
						return fmt.Errorf("pre-add route: %w", err)
					}
				}

				nlHandle, err := netlink.NewHandle()
				if err != nil {
					return fmt.Errorf("netlink handle: %w", err)
				}
				defer func() {
					if err := nlHandle.Close(); err != nil {
						t.Logf("nlHandle.Close: %v", err)
					}
				}()
				if err := SetupRoutes(nlHandle, link, result, priorities); err != nil {
					return fmt.Errorf("SetupRoutes: %w", err)
				}

				routes, err := netlink.RouteList(link, netlink.FAMILY_ALL)
				if err != nil {
					return fmt.Errorf("list routes: %w", err)
				}
				got := map[string]int{}
				for _, r := range routes {
					if r.Dst != nil && (r.Dst.IP.Equal(v4.IP) || r.Dst.IP.Equal(v6.IP)) {
						got[r.Dst.String()] = r.Priority
					}
				}
				want := map[string]int{v4.String(): priorities.IPv4, v6.String(): priorities.IPv6}
				if fmt.Sprint(got) != fmt.Sprint(want) {
					t.Errorf("route priorities = %v, want %v", got, want)
				}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
		})
	}
}
