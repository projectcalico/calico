// Copyright (c) 2020 Tigera, Inc. All rights reserved.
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
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/containernetworking/cni/pkg/skel"
	cniv1 "github.com/containernetworking/cni/pkg/types/100"
	"github.com/containernetworking/plugins/pkg/ip"
	"github.com/containernetworking/plugins/pkg/ns"
	"github.com/sirupsen/logrus"
	"github.com/vishvananda/netlink"

	"github.com/projectcalico/calico/cni-plugin/pkg/types"
	"github.com/projectcalico/calico/libcalico-go/lib/apis/internalapi"
	calicoclient "github.com/projectcalico/calico/libcalico-go/lib/clientv3"
	cnet "github.com/projectcalico/calico/libcalico-go/lib/net"
	"github.com/projectcalico/calico/libcalico-go/lib/netlinkutils"
)

var (
	hostSideMAC         = net.HardwareAddr{0xee, 0xee, 0xee, 0xee, 0xee, 0xee}
	hostSideMACAsIPv6LL = cnet.MustMACToIPv6LinkLocal(hostSideMAC)
)

const (
	// Felix writes these at start of day.
	ipv4RoutePriorityFile = "/var/lib/calico/ipv4-normal-route-priority"
	ipv6RoutePriorityFile = "/var/lib/calico/ipv6-normal-route-priority"

	// defaultRoutePriority matches Felix's default IPv4/IPv6NormalRoutePriority.
	defaultRoutePriority = 1024
)

// RoutePriorities holds the metrics for host-side workload routes.  They must match the
// priority that Felix uses for the same routes, so that Felix adopts the CNI plugin's route
// as-is instead of adding its own alongside and then deleting the CNI's.  Otherwise BIRD can
// briefly see and export the CNI's route.
type RoutePriorities struct {
	IPv4 int
	IPv6 int
}

// ReadRoutePriorities returns the normal route priorities that Felix wrote to disk, falling
// back to Felix's default for a missing or unreadable file (for example, if Felix has not yet
// started).
func ReadRoutePriorities(logger *logrus.Entry) RoutePriorities {
	return RoutePriorities{
		IPv4: routePriorityFromFile(ipv4RoutePriorityFile, logger),
		IPv6: routePriorityFromFile(ipv6RoutePriorityFile, logger),
	}
}

func routePriorityFromFile(filename string, logger *logrus.Entry) int {
	logCxt := logger.WithField("filename", filename)
	data, err := os.ReadFile(filename)
	if err != nil {
		logCxt.WithError(err).Warn("Failed to read route priority file, using default")
		return defaultRoutePriority
	}
	priority, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil || priority <= 0 {
		logCxt.WithError(err).WithField("data", string(data)).Warn("Invalid route priority file, using default")
		return defaultRoutePriority
	}
	return priority
}

type LinuxDataplane struct {
	allowIPForwarding bool
	mtu               int
	queues            int
	deviceType        string
	routePriorities   RoutePriorities
	logger            *logrus.Entry
}

func NewLinuxDataplane(conf types.NetConf, logger *logrus.Entry) *LinuxDataplane {
	return &LinuxDataplane{
		allowIPForwarding: conf.ContainerSettings.AllowIPForwarding,
		mtu:               conf.MTU,
		queues:            conf.NumQueues,
		deviceType:        conf.DeviceType,
		routePriorities:   ReadRoutePriorities(logger),
		logger:            logger,
	}
}

// DoNetworking sets up the network for the container's netns.  It creates the
// pod interface pair (veth or netkit) with one end in the host network
// namespace and the other in the container's network namespace.  It also sets
// up addresses and routes.
func (d *LinuxDataplane) DoNetworking(
	ctx context.Context,
	calicoClient calicoclient.Interface,
	args *skel.CmdArgs,
	result *cniv1.Result,
	desiredVethName string,
	routes []*net.IPNet,
	endpoint *internalapi.WorkloadEndpoint,
	annotations map[string]string,
	skipHostSideRoutes bool,
) (hostVethName, contVethMAC string, err error) {
	hostVethName = desiredVethName
	d.logger.Infof("Setting the host side interface name to %s", hostVethName)

	hostNlHandle, err := netlink.NewHandle(syscall.NETLINK_ROUTE)
	if err != nil {
		return "", "", fmt.Errorf("failed to create host netlink handle: %v", err)
	}
	defer func() {
		if err := hostNlHandle.Close(); err != nil {
			d.logger.WithError(err).Warn("Failed to close netlink handle")
		}
	}()

	contVethMAC, err = d.DoWorkloadNetnsSetUp(
		hostNlHandle,
		args.Netns,
		result.IPs, // Note: DoWorkloadNetnsSetUp updates CIDR masks.
		args.IfName,
		hostVethName,
		routes,
		annotations,
	)
	if err != nil {
		return "", "", err
	}

	hostVeth, err := hostNlHandle.LinkByName(hostVethName)
	if err != nil {
		return "", "", fmt.Errorf("failed to lookup %q: %v", hostVethName, err)
	}

	// Add the routes to the host-side interface in the host namespace unless explicitly skipped
	// (e.g., for KubeVirt migration target pods where Felix will program the route)
	if !skipHostSideRoutes {
		err = SetupRoutes(hostNlHandle, hostVeth, result, d.routePriorities)
		if err != nil {
			return "", "", fmt.Errorf("error adding host side routes for interface: %s, error: %s", hostVeth.Attrs().Name, err)
		}
	} else {
		d.logger.Info("Skipping host-side route setup (skipHostSideRoutes=true)")
	}

	return hostVethName, contVethMAC, err
}

// DoWorkloadNetnsSetUp only sets up the pod interface (veth or netkit) and
// the in-netns routes.
//
// Note: this method is also used by the Felix FV test-workload to create
// a simulated workload.
func (d *LinuxDataplane) DoWorkloadNetnsSetUp(
	hostNlHandle *netlink.Handle,
	netnsPath string,
	ipAddrs []*cniv1.IPConfig,
	contVethName string,
	hostVethName string,
	routes []*net.IPNet,
	annotations map[string]string,
) (contVethMAC string, err error) {
	// Clean up if hostVeth exists.
	if oldHostVeth, err := hostNlHandle.LinkByName(hostVethName); err == nil {
		if err = hostNlHandle.LinkDel(oldHostVeth); err != nil {
			return "", fmt.Errorf("failed to delete old hostVeth %v: %v", hostVethName, err)
		}
		d.logger.Infof("Cleaning old hostVeth: %v", hostVethName)
	}

	err = ns.WithNetNSPath(netnsPath, func(hostNS ns.NetNS) error {
		la := netlink.NewLinkAttrs()
		la.Name = contVethName
		la.MTU = d.mtu
		la.NumTxQueues = d.queues
		la.NumRxQueues = d.queues

		var expectedHostSideIPv6Addr net.IP
		createdType, err := d.addWorkloadLink(la, hostVethName, hostNS)
		if err != nil {
			return err
		}
		d.logger.WithFields(logrus.Fields{
			"type":      createdType,
			"requested": d.deviceType,
		}).Debug("Created pod interface")

		hostVeth, err := hostNlHandle.LinkByName(hostVethName)
		if err != nil {
			err = fmt.Errorf("failed to lookup %q: %v", hostVethName, err)
			return err
		}

		macUpdateTimeout := time.After(5 * time.Second)
		for {
			// We create the link with a random MAC address because the kernel sometimes
			// fails to honor a MAC that we set on the LinkAdd request.  In addition,
			// LinkSetHardwareAddr sometimes fails silently so we retry.
			if err = hostNlHandle.LinkSetHardwareAddr(hostVeth, hostSideMAC); err != nil {
				d.logger.Warnf("failed to Set MAC of %q: %v. Using kernel generated MAC.", hostVethName, err)
				break
			}

			// Read back the MAC to check that the set actually worked.
			hostVeth, err = hostNlHandle.LinkByName(hostVethName)
			if err != nil {
				err = fmt.Errorf("failed to lookup %q: %v", hostVethName, err)
				return err
			}
			if slices.Equal(hostVeth.Attrs().HardwareAddr, hostSideMAC) {
				d.logger.Info("Read back correct host-side MAC.")
				expectedHostSideIPv6Addr = hostSideMACAsIPv6LL
				break
			}
			d.logger.Warnf("Host-side interface MAC %s does not match expected %s. Retrying...", hostVeth.Attrs().HardwareAddr, hostSideMAC)
			select {
			case <-macUpdateTimeout:
				return fmt.Errorf("timed out waiting for host-side interface %q to accept MAC %s", hostVethName, hostSideMAC.String())
			case <-time.After(100 * time.Millisecond):
			}
		}

		// Figure out whether we have IPv4 and/or IPv6 addresses.
		var hasIPv4, hasIPv6 bool
		for _, addr := range ipAddrs {
			if addr.Address.IP.To4() != nil {
				hasIPv4 = true
				addr.Address.Mask = net.CIDRMask(32, 32)
			} else if addr.Address.IP.To16() != nil {
				hasIPv6 = true
				addr.Address.Mask = net.CIDRMask(128, 128)
			}
		}

		if hasIPv6 {
			// By default, the kernel does duplicate address detection for the IPv6 address. DAD delays use of the
			// IP for up to a second and we don't need it because it's a point-to-point link.
			//
			// This must be done before we set the links UP.
			logrus.Debug("Interface has IPv6 address, disabling DAD.")
			err = disableDAD(contVethName)
			if err != nil {
				return err
			}
		}

		err = hostNS.Do(func(_ ns.NetNS) error {
			err := d.configureSysctls(hostVethName, hasIPv4, hasIPv6)
			if err != nil {
				return fmt.Errorf("error configuring sysctls for interface: %s, error: %w", hostVethName, err)
			}

			return nil
		})

		if err != nil {
			return err
		}

		// Explicitly set the interface to UP state; it won't get a link local address unless it's set to UP state.
		if err = hostNlHandle.LinkSetUp(hostVeth); err != nil {
			return fmt.Errorf("failed to set %q up: %w", hostVethName, err)
		}

		contVeth, err := netlink.LinkByName(contVethName)
		if err != nil {
			err = fmt.Errorf("failed to lookup %q: %v", contVethName, err)
			return err
		}

		// Explicitly set the interface to UP state; it won't get a link local address unless it's set to UP state.
		if err = netlink.LinkSetUp(contVeth); err != nil {
			return fmt.Errorf("failed to set %q up: %w", contVethName, err)
		}

		// Check if there is an annotation requesting a specific fixed MAC address for the container Veth, otherwise
		// use kernel-assigned MAC.
		if requestedContVethMac, found := annotations["cni.projectcalico.org/hwAddr"]; found {
			tmpContVethMAC, err := net.ParseMAC(requestedContVethMac)
			if err != nil {
				return fmt.Errorf("failed to parse MAC address %v provided via cni.projectcalico.org/hwAddr: %v",
					requestedContVethMac, err)
			}

			err = netlink.LinkSetHardwareAddr(contVeth, tmpContVethMAC)
			if err != nil {
				return fmt.Errorf("failed to set container-side interface MAC to %v as requested via cni.projectcalico.org/hwAddr: %v",
					requestedContVethMac, err)
			}

			contVethMAC = tmpContVethMAC.String()
			d.logger.Infof("successfully configured container-side interface MAC to %v as requested via cni.projectcalico.org/hwAddr",
				contVethMAC)
		} else {
			contVethMAC = contVeth.Attrs().HardwareAddr.String()
		}

		d.logger.WithField("MAC", contVethMAC).Debug("Found MAC for container-side interface")

		// At this point, the pod interface pair has been created, and both ends have the right names.

		// Do the per-IP version set-up.  Add gateway routes etc.
		if hasIPv4 {
			// Add a connected route to a dummy next hop so that a default route can be set
			gw := net.IPv4(169, 254, 1, 1)
			gwNet := &net.IPNet{IP: gw, Mask: net.CIDRMask(32, 32)}
			err := netlink.RouteAdd(
				&netlink.Route{
					LinkIndex: contVeth.Attrs().Index,
					Scope:     netlink.SCOPE_LINK,
					Dst:       gwNet,
				},
			)

			if err != nil {
				return fmt.Errorf("failed to add route inside the container: %v", err)
			}

			for _, r := range routes {
				if r.IP.To4() == nil {
					d.logger.WithField("route", r).Debug("Skipping non-IPv4 route")
					continue
				}
				d.logger.WithField("route", r).Info("Adding IPv4 route (inside container)")
				if err = ip.AddRoute(r, gw, contVeth); err != nil {
					return fmt.Errorf("failed to add IPv4 route for %v via %v: %v", r, gw, err)
				}
			}
		}

		if hasIPv6 {
			// Make sure ipv6 is enabled in the container/pod network namespace.
			// Without these sysctls enabled, interfaces will come up but they won't get a link local IPv6 address
			// which is required to add the default IPv6 route.
			if err = writeProcSys("/proc/sys/net/ipv6/conf/all/disable_ipv6", "0"); err != nil {
				return fmt.Errorf("failed to set net.ipv6.conf.all.disable_ipv6=0: %s", err)
			}

			if err = writeProcSys("/proc/sys/net/ipv6/conf/default/disable_ipv6", "0"); err != nil {
				return fmt.Errorf("failed to set net.ipv6.conf.default.disable_ipv6=0: %s", err)
			}

			if err = writeProcSys("/proc/sys/net/ipv6/conf/lo/disable_ipv6", "0"); err != nil {
				return fmt.Errorf("failed to set net.ipv6.conf.lo.disable_ipv6=0: %s", err)
			}

			// Retry several times as the LL can take a several micro/milliseconds to initialize and we may be too fast
			// after these sysctls
			var err error
			var addresses []netlink.Addr
			for i := range 10 {
				if i > 0 {
					time.Sleep(50 * time.Millisecond)
					d.logger.Info("Retry lookup of host-side IPv6 link local address...")
				}
				// No need to add a dummy next hop route as the host-side interface will already have an IPv6
				// link local address that can be used as a next hop.
				// Just fetch the address of the host end of the pod interface and use it as the next hop.
				addresses, err = hostNlHandle.AddrList(hostVeth, netlink.FAMILY_V6)
				if err != nil {
					d.logger.Errorf("Error listing IPv6 addresses for the host side of the pod interface: %s", err)
				}

				if len(addresses) < 1 {
					// If the host side doesn't have an IPv6 address then this host probably doesn't
					// support IPv6. Since a IPv6 address has been allocated that can't be used,
					// return an error.
					err = fmt.Errorf("failed to get IPv6 addresses for host side of the pod interface")
				} else {
					if expectedHostSideIPv6Addr != nil && !expectedHostSideIPv6Addr.Equal(addresses[0].IP) {
						// [Shaun] I think we hit this case if the kernel hasn't finished processing
						// the MAC update above when we bring the device up.  It uses the original
						// random MAC to generate the IPv6 link local address.  To work around that,
						// toggle the device down/up, which refreshes the calculation of the address.
						d.logger.Warnf("Host-side interface received unexpected link-local IP; toggling it down/up to reset the IP.")
						if err = hostNlHandle.LinkSetDown(hostVeth); err != nil {
							return fmt.Errorf("failed to set %q down: %w", hostVethName, err)
						}
						// Defensive: try to set the MAC again in case it silently failed/got reverted somehow.
						if err = hostNlHandle.LinkSetHardwareAddr(hostVeth, hostSideMAC); err != nil {
							// Surprising to hit this because we must have succeeded above.
							d.logger.Warnf("Failed to set the host-side MAC (while trying to reset the link local IP).")
						}
						// Let's give the kernel time to settle this time.
						time.Sleep(50 * time.Millisecond)
						if err = hostNlHandle.LinkSetUp(hostVeth); err != nil {
							return fmt.Errorf("failed to set %q down: %w", hostVethName, err)
						}
						// Leave an error behind so that we retry the loop.
						err = fmt.Errorf("host-side interface got wrong link-local IP address: %s", addresses[0].IP)
					}
				}

				if err != nil {
					continue
				}

				d.logger.Infof("Host-side interface link-local IP found: %s", addresses[0].IP.String())
				break
			}

			if err != nil {
				d.logger.Errorf("Gave up waiting for host-side link local address: %s.", err)
				return err
			}

			hostIPv6Addr := addresses[0].IP

			for _, r := range routes {
				if r.IP.To4() != nil {
					d.logger.WithField("route", r).Debug("Skipping non-IPv6 route")
					continue
				}
				d.logger.WithField("route", r).Info("Adding IPv6 route (inside container)")
				if err = ip.AddRoute(r, hostIPv6Addr, contVeth); err != nil {
					return fmt.Errorf("failed to add IPv6 route for %v via %v: %v", r, hostIPv6Addr, err)
				}
			}
		}

		// Now add the IPs to the container side of the pod interface.
		for _, addr := range ipAddrs {
			if err = netlink.AddrAdd(contVeth, &netlink.Addr{IPNet: &addr.Address}); err != nil {
				return fmt.Errorf("failed to add IP addr to %q: %v", contVeth, err)
			}
		}

		if err = d.configureContainerSysctls(hasIPv4, hasIPv6); err != nil {
			return fmt.Errorf("error configuring sysctls for the container netns, error: %s", err)
		}

		return nil
	})

	if err != nil {
		d.logger.Errorf("Error creating pod interface: %s", err)
		return "", err
	}

	return
}

func disableDAD(contVethName string) error {
	logrus.WithField("interface", contVethName).Info("Disabling DAD on interface.")
	dadSysctl := fmt.Sprintf("/proc/sys/net/ipv6/conf/%s/accept_dad", contVethName)
	if err := writeProcSys(dadSysctl, "0"); err != nil {
		return fmt.Errorf("failed to disable DAD for %s: %w", contVethName, err)
	}
	return nil
}

// SetupRoutes sets up the routes for the host side of the pod interface.
func SetupRoutes(hostNlHandle *netlink.Handle, hostVeth netlink.Link, result *cniv1.Result, priorities RoutePriorities) error {

	// Go through all the IPs and add routes for each IP in the result.
nextIP:
	for _, ipAddr := range result.IPs {
		priority := priorities.IPv4
		if ipAddr.Address.IP.To4() == nil {
			priority = priorities.IPv6
		}
		route := netlink.Route{
			LinkIndex: hostVeth.Attrs().Index,
			Scope:     netlink.SCOPE_LINK,
			Dst:       &ipAddr.Address,
			Priority:  priority,
		}
		err := hostNlHandle.RouteAdd(&route)

		if err != nil {
			switch err {

			// Route already exists, but not necessarily pointing to the same interface.
			case syscall.EEXIST:
				// List all the routes for the interface.
				routes, err := netlinkutils.RouteListRetryEINTR(hostNlHandle, hostVeth, netlink.FAMILY_ALL)
				if err != nil {
					return fmt.Errorf("error listing routes: %v", err)
				}

				// Go through all the routes pointing to the interface, and see if any of them is
				// exactly what we are intending to program.
				// If the route we want is already there then most likely it's programmed by Felix, so we ignore it,
				// and we return an error if none of the routes match the route we're trying to program.
				logrus.WithFields(logrus.Fields{"route": route, "scope": route.Scope}).Debug("Constructed route")
				isIPv6 := route.Dst.IP.To4() == nil
				for _, r := range routes {
					logrus.WithFields(logrus.Fields{"interface": hostVeth.Attrs().Name, "route": r, "scope": r.Scope}).Debug("Routes for the interface")

					// The kernel ignores the scope of IPv6 routes and always reports them as
					// global, so the scope only distinguishes IPv4 routes.
					scopeMatches := isIPv6 || r.Scope == route.Scope
					if r.LinkIndex == route.LinkIndex && r.Dst.IP.Equal(route.Dst.IP) && scopeMatches {
						// Route was already present on the host.
						logrus.WithFields(logrus.Fields{"interface": hostVeth.Attrs().Name}).Infof("CNI skipping add route. Route already exists")
						continue nextIP
					}
				}

				// Search all routes and report the conflict, search the name of the iface
				routes, err = netlinkutils.RouteListRetryEINTR(hostNlHandle, nil, netlink.FAMILY_ALL)
				if err != nil {
					return fmt.Errorf("error listing routes: %v", err)
				}

				var conflict string

				for _, r := range routes {
					if r.Dst != nil && r.Dst.IP.Equal(route.Dst.IP) {
						linkName := "unknown"
						if link, err := hostNlHandle.LinkByIndex(r.LinkIndex); err == nil {
							linkName = link.Attrs().Name
						}

						conflict = fmt.Sprintf("route (Ifindex: %d, Dst: %s, Scope: %v, Iface: %s)",
							r.LinkIndex, r.Dst.String(), r.Scope, linkName)
						break
					}
				}

				return fmt.Errorf("route (Ifindex: %d, Dst: %s, Scope: %v) already exists for an interface other than '%s': %s",
					route.LinkIndex, route.Dst.String(), route.Scope, hostVeth.Attrs().Name, conflict)
			default:
				return fmt.Errorf("failed to add route (Ifindex: %d, Dst: %s, Scope: %v, Iface: %s): %v",
					route.LinkIndex, route.Dst.String(), route.Scope, hostVeth.Attrs().Name, err)
			}
		}

		logrus.WithFields(logrus.Fields{"interface": hostVeth, "IP": ipAddr.Address}).Debugf("CNI adding route")
	}
	return nil
}

// configureSysctls configures necessary sysctls required for the host side of the pod interface for IPv4 and/or IPv6.
func (d *LinuxDataplane) configureSysctls(hostVethName string, hasIPv4, hasIPv6 bool) error {
	var err error

	if hasIPv4 {
		// Enable routing to localhost.  This is required to allow for NAT to the local
		// host.
		err := writeProcSys(fmt.Sprintf("/proc/sys/net/ipv4/conf/%s/route_localnet", hostVethName), "1")
		if err != nil {
			return fmt.Errorf("failed to set net.ipv4.conf.%s.route_localnet=1: %s", hostVethName, err)
		}

		// Normally, the kernel has a delay before responding to proxy ARP but we know
		// that's not needed in a Calico network so we disable it.
		if err = writeProcSys(fmt.Sprintf("/proc/sys/net/ipv4/neigh/%s/proxy_delay", hostVethName), "0"); err != nil {
			d.logger.Warnf("failed to set net.ipv4.neigh.%s.proxy_delay=0: %s", hostVethName, err)
		}

		// Enable proxy ARP, this makes the host respond to all ARP requests with its own
		// MAC. We install explicit routes into the containers network
		// namespace and we use a link-local address for the gateway.  Turing on proxy ARP
		// means that we don't need to assign the link local address explicitly to each
		// host side of the pod interface, which is one fewer thing to maintain and one
		// fewer thing we may clash over.
		if err = writeProcSys(fmt.Sprintf("/proc/sys/net/ipv4/conf/%s/proxy_arp", hostVethName), "1"); err != nil {
			return fmt.Errorf("failed to set net.ipv4.conf.%s.proxy_arp=1: %s", hostVethName, err)
		}

		// Enable IP forwarding of packets coming _from_ this interface.  For packets to
		// be forwarded in both directions we need this flag to be set on the fabric-facing
		// interface too (or for the global default to be set).
		if err = writeProcSys(fmt.Sprintf("/proc/sys/net/ipv4/conf/%s/forwarding", hostVethName), "1"); err != nil {
			return fmt.Errorf("failed to set net.ipv4.conf.%s.forwarding=1: %s", hostVethName, err)
		}
	}

	if hasIPv6 {
		// By default, the kernel does duplicate address detection for the IPv6 address. DAD delays use of the
		// IP for up to a second and we don't need it because it's a point-to-point link.
		if err := writeProcSys(fmt.Sprintf("/proc/sys/net/ipv6/conf/%s/accept_dad", hostVethName), "0"); err != nil {
			return fmt.Errorf("failed to set net.ipv6.conf.%s.accept_dad=0: %s", hostVethName, err)
		}

		// Make sure ipv6 is enabled on the hostVeth interface in the host network namespace.
		// Interfaces won't get a link local address without this sysctl set to 0.
		if err = writeProcSys(fmt.Sprintf("/proc/sys/net/ipv6/conf/%s/disable_ipv6", hostVethName), "0"); err != nil {
			return fmt.Errorf("failed to set net.ipv6.conf.%s.disable_ipv6=0: %s", hostVethName, err)
		}

		// Note: deliberately no proxy_ndp counterpart to the proxy_arp set in the
		// IPv4 section above.  IPv6 needs no proxying because we use
		// the IPv6 link-local address as the workload's gateway.
		// See felix/design/neighbour-discovery.md.

		// Enable IP forwarding of packets coming _from_ this interface.  For packets to
		// be forwarded in both directions we need this flag to be set on the fabric-facing
		// interface too (or for the global default to be set).
		if err = writeProcSys(fmt.Sprintf("/proc/sys/net/ipv6/conf/%s/forwarding", hostVethName), "1"); err != nil {
			return fmt.Errorf("failed to set net.ipv6.conf.%s.forwarding=1: %s", hostVethName, err)
		}
	}

	if err = writeProcSys(fmt.Sprintf("/proc/sys/net/ipv6/conf/%s/accept_ra", hostVethName), "0"); err != nil {
		d.logger.Warnf("failed to set net.ipv6.conf.%s.accept_ra=0: %s", hostVethName, err)
	}

	return nil
}

// configureContainerSysctls configures necessary sysctls required inside the container netns.
func (d *LinuxDataplane) configureContainerSysctls(hasIPv4, hasIPv6 bool) error {
	// If an IPv4 address is assigned, then configure IPv4 sysctls.
	if hasIPv4 {
		if d.allowIPForwarding {
			d.logger.Info("Enabling IPv4 forwarding")
			if err := writeProcSys("/proc/sys/net/ipv4/ip_forward", "1"); err != nil {
				return err
			}
		} else {
			d.logger.Info("Disabling IPv4 forwarding")
			if err := writeProcSys("/proc/sys/net/ipv4/ip_forward", "0"); err != nil {
				return err
			}
		}
	}

	// If an IPv6 address is assigned, then configure IPv6 sysctls.
	if hasIPv6 {
		if d.allowIPForwarding {
			d.logger.Info("Enabling IPv6 forwarding")
			if err := writeProcSys("/proc/sys/net/ipv6/conf/all/forwarding", "1"); err != nil {
				return err
			}
		} else {
			d.logger.Info("Disabling IPv6 forwarding")
			if err := writeProcSys("/proc/sys/net/ipv6/conf/all/forwarding", "0"); err != nil {
				return err
			}
		}
	}
	return nil
}

// addWorkloadLink creates the virtual device pair (veth or netkit L2) with the
// container end in the current (container) netns and the host end atomically
// placed in hostNS. When d.deviceType requests netkit but the kernel does not
// support it, it silently falls back to veth. Returns the actual type created.
//
// Note: la.Name is the container-side interface name; hostName is the
// host-side. For veth either side can be primary, but for netkit the primary
// must live in the host netns so Felix can attach BPF_NETKIT_PRIMARY there
// (and the pod-side BPF_NETKIT_PEER is attached from the host netns too).
// We therefore call LinkAdd from inside hostNS for netkit, with the peer
// targeted at the current (container) netns.
func (d *LinuxDataplane) addWorkloadLink(la netlink.LinkAttrs, hostName string, hostNS ns.NetNS) (string, error) {
	if d.deviceType == types.DeviceTypeNetkit {
		primaryAttrs := la
		primaryAttrs.Name = hostName

		var addErr error
		err := hostNS.Do(func(contNS ns.NetNS) error {
			// Mirror la onto the peer (just retargeting the namespace) so
			// the container iface inherits the requested MTU. Unlike veth,
			// netkit does not infer the peer MTU from the primary side, so
			// without this the container iface would default to 1500 and
			// break overlay/VXLAN/Wireguard MTUs <1500. Note that netkit
			// is single-TX-queue by design (kernel caps NETKIT_NUM_TX_QUEUES
			// at 1), so any NumTxQueues>1 in la is ignored or rejected by
			// the kernel.
			peerAttrs := la
			peerAttrs.Namespace = netlink.NsFd(int(contNS.Fd()))
			nk := &netlink.Netkit{
				LinkAttrs:  primaryAttrs,
				Mode:       netlink.NETKIT_MODE_L2,
				Policy:     netlink.NETKIT_POLICY_FORWARD,
				PeerPolicy: netlink.NETKIT_POLICY_FORWARD,
			}
			nk.SetPeerAttrs(&peerAttrs)
			addErr = netlink.LinkAdd(nk)
			return nil
		})
		if err != nil {
			return "", fmt.Errorf("entering host netns to create netkit: %w", err)
		}
		if addErr == nil {
			return types.DeviceTypeNetkit, nil
		}
		if !isNetkitUnsupported(addErr) {
			d.logger.WithError(addErr).Error("Error adding netkit link")
			return "", addErr
		}
		d.logger.WithError(addErr).Info("netkit not supported on this kernel; falling back to veth")
	}

	veth := &netlink.Veth{
		LinkAttrs:     la,
		PeerName:      hostName,
		PeerNamespace: netlink.NsFd(int(hostNS.Fd())),
	}
	if err := netlink.LinkAdd(veth); err != nil {
		d.logger.Errorf("Error adding veth %+v: %s", veth, err)
		return "", err
	}
	return types.DeviceTypeVeth, nil
}

// isNetkitUnsupported reports whether the error returned by netlink.LinkAdd on a
// netkit device indicates that the kernel does not know about the netkit link
// kind. Narrowed to errnos the kernel is known to emit for an unrecognised link
// type; anything broader risks masking real failures (EEXIST, EPERM, etc.).
func isNetkitUnsupported(err error) bool {
	var errno syscall.Errno
	if !errors.As(err, &errno) {
		return false
	}
	// On Linux, syscall.EOPNOTSUPP and syscall.ENOTSUP alias the same
	// value (95), so one case covers both.
	return errno == syscall.EOPNOTSUPP
}

// writeProcSys takes the sysctl path and a string value to set i.e. "0" or "1" and sets the sysctl.
func writeProcSys(path, value string) error {
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	n, err := f.Write([]byte(value))
	if err == nil && n < len(value) {
		err = io.ErrShortWrite
	}
	if err1 := f.Close(); err == nil {
		err = err1
	}
	return err
}

func (d *LinuxDataplane) CleanUpNamespace(args *skel.CmdArgs) error {
	// Only try to delete the device if a namespace was passed in.
	logCtx := d.logger.WithFields(logrus.Fields{
		"netns": args.Netns,
		"iface": args.IfName,
	})
	if args.Netns == "" {
		logCtx.Info("CleanUpNamespace called with no netns name, ignoring.")
		return nil
	}

	logCtx.Info("Deleting workload's device in netns.")

	// We've seen interface deletion hang on some very old kernels so we do it from a background goroutine.
	startTime := time.Now()
	done := make(chan struct{})

	var nsErr, linkErr error

	go func() {
		defer close(done)
		nsErr = ns.WithNetNSPath(args.Netns, func(_ ns.NetNS) error {
			logCtx.Info("Entered netns, deleting pod interface.")
			ifName := args.IfName
			var iface netlink.Link
			iface, linkErr = netlink.LinkByName(ifName)
			if linkErr == nil {
				linkErr = netlink.LinkDel(iface)
			}

			// Always return nil so that we can tell the difference between an error from WithNetNSPath itself
			// and an error deleting the link.
			return nil
		})
	}()

	select {
	case <-done:
		if nsErr != nil {
			if _, ok := nsErr.(ns.NSPathNotExistErr); ok {
				logCtx.Info("Workload's netns already gone.  Nothing to do.")
				return nil
			}
			logCtx.WithError(nsErr).Error("Failed to enter workloads netns.")
			return fmt.Errorf("failed to enter netns: %w", nsErr)
		}

		if linkErr != nil {
			if _, ok := linkErr.(netlink.LinkNotFoundError); ok {
				logCtx.Info("Workload's pod interface was already gone.  Nothing to do.")
				return nil
			}
			logCtx.WithError(linkErr).Error("Failed to clean up workload's pod interface.")
			return fmt.Errorf("failed to clean up workload's pod interface inside netns: %w", linkErr)
		}

		logCtx.WithField("after", time.Since(startTime)).Infof("Deleted device in netns.")
	case <-time.After(20 * time.Second):
		return fmt.Errorf("timed out deleting device in netns %s", args.Netns)
	}

	return nil
}
