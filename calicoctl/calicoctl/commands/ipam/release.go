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
	"net"
	"os"
	"runtime"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/json"

	bapi "github.com/projectcalico/calico/libcalico-go/lib/backend/api"
	"github.com/projectcalico/calico/libcalico-go/lib/backend/model"
	"github.com/projectcalico/calico/libcalico-go/lib/clientv3"
	cerrors "github.com/projectcalico/calico/libcalico-go/lib/errors"
	libipam "github.com/projectcalico/calico/libcalico-go/lib/ipam"
	"github.com/projectcalico/calico/libcalico-go/lib/ipam/accounting"
	"github.com/projectcalico/calico/libcalico-go/lib/options"
)

// ReleaseIP releases one address by hand. Releasing an address something still uses lets IPAM hand it to a second
// workload, so unless force is set it refuses an address that a WorkloadEndpoint or Node references. It does not
// check Services or KubeVirt VMs.
func ReleaseIP(ctx context.Context, c clientv3.Interface, ip string, force bool) error {
	// Check that the argument is an IP address at all, before touching the datastore.
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return fmt.Errorf("invalid IP address specified: %q", ip)
	}

	// Only look for users of the address when the caller has not overridden the check.
	if !force {
		users, err := addressUsers(ctx, c, parsed)
		if err != nil {
			return err
		}

		// If any endpoint or node still holds the address, we refuse and name them so the caller can decide.
		if len(users) > 0 {
			return fmt.Errorf("IP address %s is in use by %s; releasing it would let IPAM assign it again. Use --force to release it anyway", ip, strings.Join(users, ", "))
		}
	}

	unallocated, _, err := c.IPAM().ReleaseIPs(ctx, libipam.ReleaseOptions{Address: parsed.String()})
	if err != nil {
		return err
	}

	// IPAM hands back any address it had no allocation for, so a non-empty result means there was nothing to release.
	if len(unallocated) != 0 {
		return fmt.Errorf("IP address %s is not assigned", parsed)
	}
	fmt.Printf("Successfully released IP address %s\n", parsed)
	return nil
}

// addressUsers names each WorkloadEndpoint and Node whose spec holds ip, such as a pod's address or a node's tunnel
// address. The tracker matches IPv4 in either form and names each one once.
func addressUsers(ctx context.Context, c clientv3.Interface, ip net.IP) ([]string, error) {
	tracker := accounting.NewTracker()

	// Every workload endpoint's addresses.
	weps, err := c.WorkloadEndpoints().List(ctx, options.ListOptions{})
	if err != nil {
		return nil, fmt.Errorf("failed to list workload endpoints: %w", err)
	}
	for i := range weps.Items {
		refs, err := accounting.WorkloadEndpointAddressRefs(&weps.Items[i])
		if err != nil {
			return nil, err
		}
		tracker.AddRefs(refs...)
	}

	// Every node's tunnel addresses.
	nodes, err := c.Nodes().List(ctx, options.ListOptions{})
	if err != nil {
		return nil, fmt.Errorf("failed to list nodes: %w", err)
	}
	for i := range nodes.Items {
		refs, err := accounting.NodeAddressRefs(&nodes.Items[i])
		if err != nil {
			return nil, err
		}
		tracker.AddRefs(refs...)
	}

	// The tracker holds every address reference, so ask it only for those that hold this one.
	var users []string
	for _, r := range tracker.Refs(ip) {
		users = append(users, r.Referrer.String())
	}
	return users, nil
}

// ReleaseFromReports releases the addresses and handles that every report lists as leaked. It refuses a report from
// another cluster, and a stale or unlocked one unless force is set, and fails when any release or handle deletion fails.
func ReleaseFromReports(ctx context.Context, c clientv3.Interface, force bool, reportFiles []string, version string) error {
	// Grab the cluster info for checking against the report metadata.
	clusterInfo, err := c.ClusterInformation().Get(ctx, "default", options.GetOptions{})
	if err != nil {
		return err
	}

	// Load the reports.
	var foundCurrent bool
	var reports []CheckReport
	for _, reportFile := range reportFiles {
		r := CheckReport{}
		bytes, err := os.ReadFile(reportFile)
		if err != nil {
			return err
		}
		err = json.Unmarshal(bytes, &r)
		if err != nil {
			return err
		}

		// Make sure the metadata from the report matches the cluster.
		if clusterInfo.Spec.ClusterGUID != r.ClusterGUID {
			// This check cannot be overridden using the --force option, because it is critical.
			return fmt.Errorf("cluster does not match the provided report (%s): mismatched cluster GUID. Refusing to release", reportFile)
		}
		if version != r.Version {
			if !force {
				return fmt.Errorf("the provided report (%s) was produced using a different version (%s) of calicoctl. Refusing to release", reportFile, r.Version)
			} else {
				fmt.Println("WARNING: Report was produced using a different version of calicoctl. Ignoring due to --force option")
			}
		}

		// At least one of the reports should have the current cluster info resource version.
		if clusterInfo.ResourceVersion == r.ClusterInfoRevision {
			foundCurrent = true
		}

		reports = append(reports, r)
	}

	// At least one of the reports should match the current cluster info revision.
	if !foundCurrent {
		return fmt.Errorf("the provided reports are all stale - at least one should be up-to-date. Please generate a new report while the data store is locked and try again")
	}

	// Datastore should be locked unless forcing.
	if clusterInfo.Spec.DatastoreReady == nil || *clusterInfo.Spec.DatastoreReady {
		if !force {
			return fmt.Errorf("data store is not locked. Either lock the data store, or re-run with --force")
		} else {
			fmt.Println("WARNING: Data store is not locked. Ignoring due to --force option")
		}
	}

	// Take the intersection of the reports, we only want to release the "leaked" values that show in all the reports.
	notInUseIPs, notInUseHandles := mergeReports(reports)

	// Release any leaked IPs. A failure here still lets the handles below be cleaned up, and both errors are returned.
	var ipErr, handleErr error
	if len(notInUseIPs) > 0 {
		ipErr = releaseIPs(ctx, c, notInUseIPs)
	} else {
		fmt.Println("Report didn't contain any leaked IPs to clean up.")
	}

	// Release any leaked handles.
	if len(notInUseHandles) > 0 {
		handleErr = releaseHandles(notInUseHandles, c)
	} else {
		fmt.Println("Report didn't contain any handles to clean up.")
	}

	return errors.Join(ipErr, handleErr)
}

// releaseIPs releases the leaked addresses in one batch. It returns the release error, which most often means the
// report is out of date.
func releaseIPs(ctx context.Context, c clientv3.Interface, notInUseIPs map[string]libipam.ReleaseOptions) error {
	var ipsToRelease []libipam.ReleaseOptions
	for _, opts := range notInUseIPs {
		ipsToRelease = append(ipsToRelease, opts)
	}
	fmt.Printf("Releasing %d old IPs...\n", len(ipsToRelease))

	unallocated, _, err := c.IPAM().ReleaseIPs(ctx, ipsToRelease...)
	if len(unallocated) != 0 {
		fmt.Printf("%d addresses marked as leaked in the report had already been cleaned up.\n", len(unallocated))
	}
	if err != nil {
		return fmt.Errorf("an error occurred while releasing some IPs: %w. "+
			"Problems are often caused by an out-of-date IPAM report. "+
			"Try regenerating the IPAM report and retry", err)
	}
	fmt.Printf("Released %d IPs successfully\n", len(ipsToRelease)-len(unallocated))
	return nil
}

func mergeReports(reports []CheckReport) (notInUseIPs map[string]libipam.ReleaseOptions, notInUseHandles map[string]HandleInfo) {
	for _, report := range reports {
		mergedIPs := make(map[string]libipam.ReleaseOptions)
		for _, allocations := range report.Allocations {
			for _, a := range allocations {
				if a.InUse || a.CoolingDown {
					continue
				}
				if _, ok := notInUseIPs[a.IP]; notInUseIPs != nil && !ok {
					continue
				}
				mergedIPs[a.IP] = libipam.ReleaseOptions{
					Handle:         a.Handle,
					Address:        a.IP,
					SequenceNumber: a.SequenceNumber,
				}
			}
		}
		notInUseIPs = mergedIPs

		mergedHandles := map[string]HandleInfo{}
		for _, h := range report.LeakedHandles {
			if notInUseHandles == nil {
				// First pass, collect everything.
				mergedHandles[h.ID] = h
			} else if oldH, ok := notInUseHandles[h.ID]; ok && oldH.Revision == h.Revision {
				// Subsequent pass, only collect things that haven't changed between reports.
				mergedHandles[h.ID] = h
			}
		}
		notInUseHandles = mergedHandles
	}
	return notInUseIPs, notInUseHandles
}

// releaseHandles deletes the leaked handles in parallel. A handle that changed or vanished since the report is
// skipped, and any other failure makes it return an error.
func releaseHandles(notInUseHandles map[string]HandleInfo, c clientv3.Interface) error {
	fmt.Printf("Deleting %d handles...\n", len(notInUseHandles))
	fmt.Println("Key: '.' = Deleted OK; 'x' = skip, handle missing/changed.")
	// Get the backend client.
	var numReleased, numConflict, numErrors int
	bc := c.(bapi.BackendAccessor).Backend()

	type result struct {
		Handle HandleInfo
		Err    error
	}
	handlesC := make(chan HandleInfo)
	resultsC := make(chan result)
	for i := 0; i < runtime.NumCPU(); i++ {
		go func() {
			for handleInfo := range handlesC {
				err := deleteHandle(bc, handleInfo)
				resultsC <- result{
					Handle: handleInfo,
					Err:    err,
				}
			}
		}()
	}

	go func() {
		for _, handleInfo := range notInUseHandles {
			handlesC <- handleInfo
		}
		close(handlesC)
	}()

	for i := 0; i < len(notInUseHandles); i++ {
		result := <-resultsC
		err := result.Err
		if err != nil {
			if _, ok := err.(cerrors.ErrorResourceDoesNotExist); ok {
				numConflict++
				fmt.Print("x")
			} else if _, ok := err.(cerrors.ErrorResourceUpdateConflict); ok {
				numConflict++
				fmt.Print("x")
			} else {
				numErrors++
				fmt.Printf("\nDeleting handle %s failed: %s.\n", result.Handle.ID, err.Error())
			}
		} else {
			numReleased++
			fmt.Print(".")
		}
	}
	fmt.Println()
	fmt.Printf("Released %d handles; %d skipped; %d errors.\n",
		numReleased, numConflict, numErrors)
	if numErrors > 0 {
		return fmt.Errorf("failed to delete %d of %d handles", numErrors, len(notInUseHandles))
	}
	return nil
}

func deleteHandle(bc bapi.Client, handleInfo HandleInfo) error {
	handleKey := model.IPAMHandleKey{HandleID: handleInfo.ID}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// Note: getting the latest cached revision here and then checking it locally so that we can't get a
	// "revision compacted" error.  It should be safe to read from the cache since the handles we're deleting
	// should have been stale for a long time.
	kvp, err := bc.Get(ctx, handleKey, "0")
	if err != nil {
		return err
	}
	if kvp.Revision != handleInfo.Revision || !uidsEqual(handleInfo.UID, kvp.UID) {
		return cerrors.ErrorResourceUpdateConflict{
			Err:        fmt.Errorf("IPAM handle revision or UID didn't match"),
			Identifier: handleKey,
		}
	}

	// Must use DeleteKVP for IPAM handles (not Delete) since KDD requires the UID information from the KVP struct.
	_, err = bc.DeleteKVP(ctx, kvp)

	return err
}

func uidsEqual(a, b *types.UID) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}
