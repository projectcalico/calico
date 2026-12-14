// Copyright (c) 2016-2026 Tigera, Inc. All rights reserved.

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
	"fmt"
	"math/big"
	"net"
	"os"
	"reflect"
	"sort"
	"strings"

	"github.com/jedib0t/go-pretty/v6/table"
	"github.com/jedib0t/go-pretty/v6/text"

	"github.com/projectcalico/calico/calicoctl/calicoctl/commands/argutils"
	bapi "github.com/projectcalico/calico/libcalico-go/lib/backend/api"
	"github.com/projectcalico/calico/libcalico-go/lib/backend/model"
	"github.com/projectcalico/calico/libcalico-go/lib/clientv3"
	cerrors "github.com/projectcalico/calico/libcalico-go/lib/errors"
	"github.com/projectcalico/calico/libcalico-go/lib/ipam"
)

type borrowedIP struct {
	addr           string
	borrowingNode  string
	block          string
	blockOwner     string
	allocationType string
	allocatedTo    string
}

func getBorrowedIPs(ctx context.Context, ippoolClient clientv3.IPPoolInterface, bc bapi.Client) ([]*borrowedIP, int, error) {
	var details []*borrowedIP

	// Read details for all blocks.
	blocks, err := bc.List(ctx, model.BlockListOptions{}, "")
	if err != nil {
		return nil, 0, err
	}

	// For really old IP allocations, ActiveOwnerAttrs[model.IPAMBlockAttributeNode] used to be not set.
	// Count such IP addresses, and, if any, warn customer as we are unable to classify those as
	// borrowed or not.
	unclassifiedIPs := 0

	for _, kvp := range blocks.KVPairs {
		b := kvp.Value.(*model.AllocationBlock)

		for i := range b.Allocations {
			if b.Allocations[i] != nil {
				// Allocations[i] if not nil:
				// - b.OrdinalToIP(i) is the allocated IP address
				// - *b.Allocations[i] is the index of the corresponding b.Attributes

				attributes := b.Attributes[*b.Allocations[i]]

				// Include both following cases:
				// - Affinity defined and IP assigned by a different node
				// - IP allocated from a block with no Affinity

				blockOwner := ""
				if b.Affinity != nil {
					// Affinity is in the form host:mgianluc-bz-09s4-kadm-node-2
					// Remove "host:"
					parts := strings.Split(*b.Affinity, ":")
					if len(parts) == 2 {
						blockOwner = parts[1]
					} else {
						blockOwner = parts[0]
					}
				}

				if borrowingNode, ok := attributes.ActiveOwnerAttrs[model.IPAMBlockAttributeNode]; ok {
					if blockOwner != borrowingNode {
						bIP := borrowedIP{block: b.CIDR.IPNet.String(), blockOwner: blockOwner, borrowingNode: borrowingNode}
						bIP.addr = b.OrdinalToIP(i).String()

						// Determine allocation type and human-readable allocatedTo.
						ns := attributes.ActiveOwnerAttrs[model.IPAMBlockAttributeNamespace]
						if vmiName, ok := attributes.ActiveOwnerAttrs[model.IPAMBlockAttributeVMIName]; ok {
							bIP.allocationType = "vmi"
							bIP.allocatedTo = fmt.Sprintf("%s/%s", ns, vmiName)
						} else if podName, ok := attributes.ActiveOwnerAttrs[model.IPAMBlockAttributePod]; ok {
							bIP.allocationType = model.IPAMBlockAttributePod
							bIP.allocatedTo = fmt.Sprintf("%s/%s", ns, podName)
						} else if t, ok := attributes.ActiveOwnerAttrs[model.IPAMBlockAttributeType]; ok {
							bIP.allocationType = t
						}
						details = append(details, &bIP)
					}
				} else {
					unclassifiedIPs++
				}
			}
		}
	}
	return details, unclassifiedIPs, nil
}

func ShowBorrowedDetails(ctx context.Context, ippoolClient clientv3.IPPoolInterface, bc bapi.Client) error {
	details, unclassifiedIPs, err := getBorrowedIPs(ctx, ippoolClient, bc)
	if err != nil {
		return err
	}
	t := table.NewWriter()
	t.SetOutputMirror(os.Stdout)
	t.AppendHeader(table.Row{"IP", "BORROWING-NODE", "BLOCK", "BLOCK OWNER", "TYPE", "ALLOCATED-TO"})
	for _, detail := range details {
		t.AppendRow(table.Row{
			detail.addr,
			detail.borrowingNode,
			detail.block,
			detail.blockOwner,
			detail.allocationType,
			detail.allocatedTo,
		})
	}
	t.Render()

	if unclassifiedIPs != 0 {
		fmt.Printf("\nNote: found %d IP allocations without an explicit node association. Unable to determine if they are borrowed.\n",
			unclassifiedIPs)
	}

	return nil
}

// ShowIP prints whether one address is assigned and, if so, its handle and owner attributes. An address in cooldown
// has no owner in IPAM, so it names whatever WorkloadEndpoint or Node still uses it instead.
func ShowIP(ctx context.Context, c clientv3.Interface, passedIP string) error {
	ip := argutils.ValidateIP(passedIP)
	allocAttr, err := c.IPAM().GetAssignmentAttributes(ctx, ip)
	if err != nil {
		if _, ok := err.(cerrors.ErrorResourceDoesNotExist); ok {
			// IP address is not assigned.  The detailed error message here is either
			// "resource does not exist: BlockKey...", if the whole block doesn't exist,
			// or "resource does not exist: <IP>...", if the IP is not assigned within
			// the block, but we don't want to expose that detail here.
			fmt.Printf("%v is not assigned\n", ip)
			return nil
		}
		if cooling := (cerrors.ErrorIPInCooldown{}); errors.As(err, &cooling) {
			// A released address keeps its slot until its cooldown ends, so say so rather than failing.
			return showCoolingIP(ctx, c, ip.IP)
		}
		return err
	}

	// IP address is assigned.
	fmt.Printf("IP %s is in use\n", ip)

	// Print HandleID
	if allocAttr.HandleID != nil {
		fmt.Printf("Handle ID: %s\n", *allocAttr.HandleID)
	} else {
		fmt.Println("Handle ID: <none>")
	}

	// Active Owner Attributes
	active := formatOwnerAttrs("Active Owner Attributes", allocAttr.ActiveOwnerAttrs)
	if active != "" {
		fmt.Print(active)
	} else {
		fmt.Println("No Active Owner attributes defined")
	}

	// Alternate Owner Attributes
	alternate := formatOwnerAttrs("Alternate Owner Attributes", allocAttr.AlternateOwnerAttrs)
	if alternate != "" {
		fmt.Print(alternate)
	}

	return nil
}

// showCoolingIP reports an address in cooldown and anything still using it. Something using a released address is a
// problem, because IPAM can hand the address to a second workload once the cooldown ends.
func showCoolingIP(ctx context.Context, c clientv3.Interface, ip net.IP) error {
	fmt.Printf("IP %s is in cooldown\n", ip)
	users, err := addressUsers(ctx, c, ip)
	if err != nil {
		return err
	}

	// If something still uses the address, name it so the operator can see who will clash once the address is reused.
	if len(users) > 0 {
		fmt.Printf("Still in use by: %s\n", strings.Join(users, ", "))
	} else {
		fmt.Println("No workload endpoint or node is using it")
	}
	return nil
}

// formatOwnerAttrs formats owner attributes into a printable string.
// If attrs is empty, it returns an empty string.
func formatOwnerAttrs(title string, attrs map[string]string) string {
	if len(attrs) == 0 {
		return ""
	}

	keys := make([]string, 0, len(attrs))
	for k := range attrs {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var b strings.Builder
	fmt.Fprintf(&b, "%s:\n", title)
	for _, k := range keys {
		fmt.Fprintf(&b, "  %v: %v\n", k, attrs[k])
	}
	return b.String()
}

func ShowBlockUtilization(ctx context.Context, ipamClient ipam.Interface, showBlocks bool) error {
	usage, err := ipamClient.GetUtilization(ctx, ipam.GetUtilizationArgs{})
	if err != nil {
		return err
	}
	t := table.NewWriter()
	t.SetOutputMirror(os.Stdout)
	t.AppendHeader(table.Row{"GROUPING", "CIDR", "IPS TOTAL", "IPS IN USE", "IPS RESERVED", "IPS FREE", "IPS COOLING"})
	t.SetColumnConfigs([]table.ColumnConfig{
		{Name: "IPS TOTAL", Align: text.AlignRight},
		{Name: "IPS IN USE", Align: text.AlignRight},
		{Name: "IPS RESERVED", Align: text.AlignRight},
		{Name: "IPS FREE", Align: text.AlignRight},
		{Name: "IPS COOLING", Align: text.AlignRight},
	})

	// An IP allocated before it was reserved counts in both IN USE and RESERVED, so the percentages need not sum to 100.
	// COOLING is the part of IN USE released and not yet reusable.
	genRow := func(kind, cidr string, capacity, inUse, reserved, free, cooling float64) table.Row {
		withPercentage := func(n float64) string {
			return fmt.Sprintf("%.5g (%.f%%)", n, 100*n/capacity)
		}
		return table.Row{
			kind,
			cidr,
			fmt.Sprintf("%.5g", capacity),
			withPercentage(inUse),
			withPercentage(reserved),
			withPercentage(free),
			withPercentage(cooling),
		}
	}
	for _, poolUse := range usage {
		var blockRows []table.Row
		for _, blockUse := range poolUse.Blocks {
			blockRows = append(blockRows, genRow("Block", blockUse.CIDR.String(),
				float64(blockUse.Capacity), float64(blockUse.InUse), float64(blockUse.Reserved), float64(blockUse.Free), float64(blockUse.Cooling)))
		}
		if ones, _ := poolUse.CIDR.Mask.Size(); ones > 0 {
			// Only show the IP Pool row for a real IP Pool and not for the orphaned
			// block case.
			t.AppendRow(genRow("IP Pool", poolUse.CIDR.String(),
				bigToFloat(poolUse.Capacity), float64(poolUse.InUse), bigToFloat(poolUse.Reserved), bigToFloat(poolUse.Free), float64(poolUse.Cooling)))
		}
		if showBlocks {
			t.AppendRows(blockRows)
		}
	}
	t.Render()

	return nil
}

func bigToFloat(n *big.Int) float64 {
	f, _ := new(big.Float).SetInt(n).Float64()
	return f
}

// ShowConfiguration prints each IPAM configuration field and its value. A pointer field prints the value it points
// to, or <unset> when nil, rather than an address.
func ShowConfiguration(ctx context.Context, ipamClient ipam.Interface) error {
	ipamConfig, err := ipamClient.GetIPAMConfig(ctx)
	if err != nil {
		return fmt.Errorf("error: %v", err)
	}

	t := table.NewWriter()
	t.SetOutputMirror(os.Stdout)
	t.AppendHeader(table.Row{"PROPERTY", "VALUE"})
	e := reflect.ValueOf(ipamConfig).Elem()
	for i := 0; i < e.NumField(); i++ {
		t.AppendRow(table.Row{
			e.Type().Field(i).Name,
			configValue(e.Field(i)),
		})
	}
	t.Render()
	return nil
}

// configValue formats one configuration field, following a pointer to its value.
func configValue(v reflect.Value) string {
	if v.Kind() == reflect.Pointer {
		// A nil field was never set, so the API's documented default applies.
		if v.IsNil() {
			return "<unset>"
		}
		return fmt.Sprintf("%v", v.Elem().Interface())
	}
	return fmt.Sprintf("%#v", v.Interface())
}
