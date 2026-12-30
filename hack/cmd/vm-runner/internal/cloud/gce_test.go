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

package cloud

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/api/compute/v1"
	"google.golang.org/api/googleapi"
	"google.golang.org/api/option"
)

// fakeGCE serves the parts of the Compute REST API the client uses. Its state
// is a set of instances; each hook below overrides one call's answer.
type fakeGCE struct {
	mu    sync.Mutex
	insts map[string]*compute.Instance // zone/name
	// bulk answers a bulk insert; nil creates every name in zone -a with an IP.
	bulk func(region string, body *compute.BulkInsertInstanceResource) (op *compute.Operation, status int, errBody string)
	// waitOp is what waiting on an operation returns; nil means DONE, no errors.
	waitOp func(n int) *compute.Operation
	// listErrs are statuses the next aggregated lists fail with, in order.
	listErrs     []int
	unreachables []string
	// pageSize, if set, splits a list into pages of this many VMs.
	pageSize  int
	listCalls int
	// deleteErrs maps a VM name to the statuses its next deletes fail with.
	deleteErrs map[string][]int
	deleted    []string
	// ipAfterGets hands a VM its IP only after this many Gets.
	ipAfterGets map[string]int
	preemptOps  []*compute.Operation
	waits       int
	bulkBodies  []*compute.BulkInsertInstanceResource
}

func newFakeGCE(t *testing.T) (*fakeGCE, *GCE) {
	t.Helper()
	oldRetry, oldPoll := gceRetryDelay, gcePollInterval
	gceRetryDelay, gcePollInterval = time.Millisecond, time.Millisecond
	t.Cleanup(func() { gceRetryDelay, gcePollInterval = oldRetry, oldPoll })

	f := &fakeGCE{insts: map[string]*compute.Instance{}, deleteErrs: map[string][]int{}, ipAfterGets: map[string]int{}}
	srv := httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(srv.Close)
	svc, err := compute.NewService(context.Background(), option.WithEndpoint(srv.URL+"/compute/v1/"),
		option.WithoutAuthentication(), option.WithHTTPClient(srv.Client()))
	if err != nil {
		t.Fatal(err)
	}
	spec := GCESpec{
		Profile:        Profile{ImageProject: "ubuntu-os-cloud", ImageFamily: "ubuntu-2404-lts-amd64"},
		ServiceAccount: "sa@p.iam.gserviceaccount.com", DiskSizeGB: 20, MaxRunDuration: 3 * time.Hour,
		Labels: map[string]string{"lane": "x"}, SSHPublicKey: "ssh-ed25519 AAAA k\n", StartupScript: "#!/bin/bash",
	}
	return f, &GCE{svc: svc, project: "p", spec: spec}
}

func (f *fakeGCE) addInstance(zone, name string, id uint64, status, ip string) {
	inst := &compute.Instance{
		Name: name, Id: id, Status: status, Zone: "projects/p/zones/" + zone,
		MachineType:       "zones/" + zone + "/machineTypes/n2-standard-2",
		Scheduling:        &compute.Scheduling{ProvisioningModel: "SPOT"},
		CreationTimestamp: "2026-11-30T10:00:00.000-08:00",
		NetworkInterfaces: []*compute.NetworkInterface{{AccessConfigs: []*compute.AccessConfig{{NatIP: ip}}}},
	}
	f.insts[zone+"/"+name] = inst
}

func (f *fakeGCE) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	p := strings.Split(strings.TrimPrefix(r.URL.Path, "/compute/v1/projects/p/"), "/")
	switch {
	case r.Method == http.MethodPost && len(p) == 4 && p[0] == "regions" && p[3] == "bulkInsert":
		var body compute.BulkInsertInstanceResource
		_ = json.NewDecoder(r.Body).Decode(&body)
		f.bulkBodies = append(f.bulkBodies, &body)
		if f.bulk != nil {
			op, status, errBody := f.bulk(p[1], &body)
			if status != 0 {
				http.Error(w, errBody, status)
				return
			}
			serveJSON(w, op)
			return
		}
		for n := range body.PerInstanceProperties {
			f.addInstance(p[1]+"-a", n, uint64(len(f.insts)+1), "RUNNING", "10.0.0.1")
		}
		serveJSON(w, &compute.Operation{Name: "op-1", Status: "RUNNING"})
	case r.Method == http.MethodPost && len(p) == 5 && p[0] == "regions" && p[4] == "wait":
		f.waits++
		op := &compute.Operation{Name: p[3], Status: "DONE"}
		if f.waitOp != nil {
			op = f.waitOp(f.waits)
		}
		serveJSON(w, op)
	case r.Method == http.MethodGet && len(p) == 2 && p[0] == "regions":
		serveJSON(w, &compute.Region{Name: p[1], Zones: []string{"projects/p/zones/" + p[1] + "-a", "projects/p/zones/" + p[1] + "-b"}})
	case r.Method == http.MethodGet && len(p) == 2 && p[0] == "aggregated" && p[1] == "instances":
		if len(f.listErrs) > 0 {
			status := f.listErrs[0]
			f.listErrs = f.listErrs[1:]
			http.Error(w, `{"error":{"code":`+fmt.Sprint(status)+`,"message":"list failed"}}`, status)
			return
		}
		// Without partial success, GCE fails the whole list for one unreachable zone.
		if len(f.unreachables) > 0 && r.URL.Query().Get("returnPartialSuccess") != "true" {
			http.Error(w, `{"error":{"code":503,"message":"zone unavailable"}}`, http.StatusServiceUnavailable)
			return
		}
		f.listCalls++
		re := filterRegexp(r.URL.Query().Get("filter"))
		var matched []*compute.Instance
		for _, inst := range f.insts {
			if re.MatchString(inst.Name) {
				matched = append(matched, inst)
			}
		}
		slices.SortFunc(matched, func(a, b *compute.Instance) int { return strings.Compare(a.Name, b.Name) })
		next := ""
		if f.pageSize > 0 {
			start, _ := strconv.Atoi(r.URL.Query().Get("pageToken"))
			matched = matched[start:]
			if len(matched) > f.pageSize {
				matched = matched[:f.pageSize]
				next = strconv.Itoa(start + f.pageSize)
			}
		}
		items := map[string]compute.InstancesScopedList{}
		for _, inst := range matched {
			z := "zones/" + inst.Zone[strings.LastIndex(inst.Zone, "/")+1:]
			l := items[z]
			l.Instances = append(l.Instances, inst)
			items[z] = l
		}
		serveJSON(w, &compute.InstanceAggregatedList{Items: items, Unreachables: f.unreachables, NextPageToken: next})
	case len(p) >= 4 && p[0] == "zones" && p[2] == "instances":
		f.serveInstance(w, r, p[1], p[3], p[4:])
	case r.Method == http.MethodGet && len(p) == 3 && p[0] == "zones" && p[2] == "operations":
		serveJSON(w, &compute.OperationList{Items: f.preemptOps})
	default:
		http.Error(w, "unexpected "+r.Method+" "+r.URL.Path, http.StatusNotImplemented)
	}
}

func (f *fakeGCE) serveInstance(w http.ResponseWriter, r *http.Request, zone, name string, rest []string) {
	inst := f.insts[zone+"/"+name]
	switch {
	case r.Method == http.MethodDelete:
		if errs := f.deleteErrs[name]; len(errs) > 0 {
			f.deleteErrs[name] = errs[1:]
			http.Error(w, `{"error":{"code":`+fmt.Sprint(errs[0])+`,"message":"delete failed"}}`, errs[0])
			return
		}
		if inst == nil {
			http.Error(w, `{"error":{"code":404,"message":"not found"}}`, http.StatusNotFound)
			return
		}
		f.deleted = append(f.deleted, name)
		delete(f.insts, zone+"/"+name)
		serveJSON(w, &compute.Operation{Name: "del", Status: "RUNNING"})
	case inst == nil:
		http.Error(w, `{"error":{"code":404,"message":"not found"}}`, http.StatusNotFound)
	case r.Method == http.MethodGet && len(rest) == 0:
		if n, ok := f.ipAfterGets[name]; ok {
			if n <= 1 {
				inst.NetworkInterfaces[0].AccessConfigs[0].NatIP = "10.0.0.9"
				delete(f.ipAfterGets, name)
			} else {
				f.ipAfterGets[name] = n - 1
			}
		}
		serveJSON(w, inst)
	case r.Method == http.MethodGet && len(rest) == 1 && rest[0] == "serialPort":
		serveJSON(w, &compute.SerialPortOutput{Contents: "boot log of " + name})
	case r.Method == http.MethodPost && len(rest) == 1 && rest[0] == "simulateMaintenanceEvent":
		serveJSON(w, &compute.Operation{Name: "sim", Status: "RUNNING"})
	default:
		http.Error(w, "unexpected "+r.Method+" "+r.URL.Path, http.StatusNotImplemented)
	}
}

// filterRegexp reads GCE's `name eq "<re2>"` filter, which matches the whole name.
func filterRegexp(filter string) *regexp.Regexp {
	m := regexp.MustCompile(`^name eq "(.*)"$`).FindStringSubmatch(filter)
	if m == nil {
		return regexp.MustCompile(".*")
	}
	return regexp.MustCompile("^(?:" + m[1] + ")$")
}

func serveJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func spotReq(names ...string) CreateReq {
	return CreateReq{Region: "us-central1", Type: "n2-standard-2", Model: Spot, Names: names, MinCount: 1}
}

func TestBulkCreateSendsTheLaneSpec(t *testing.T) {
	f, g := newFakeGCE(t)
	vms, err := g.BulkCreate(context.Background(), spotReq("fv-1-1", "fv-1-2"))
	if err != nil || len(vms) != 2 {
		t.Fatalf("got %v, %v", vms, err)
	}
	for _, vm := range vms {
		if vm.IP == "" || vm.Model != Spot || vm.Region != "us-central1" || vm.ID == 0 {
			t.Errorf("vm %+v", vm)
		}
	}
	body := f.bulkBodies[0]
	props := body.InstanceProperties
	disk := props.Disks[0].InitializeParams
	switch {
	case body.Count != 2 || body.MinCount != 1 || body.LocationPolicy.TargetShape != "ANY":
		t.Errorf("count %d min %d shape %v", body.Count, body.MinCount, body.LocationPolicy)
	case props.Scheduling.ProvisioningModel != "SPOT" || props.Scheduling.InstanceTerminationAction != "DELETE" ||
		props.Scheduling.MaxRunDuration.Seconds != 3*3600 || props.Scheduling.OnHostMaintenance != "TERMINATE":
		t.Errorf("scheduling %+v", props.Scheduling)
	case props.Labels["ci-provisioning"] != "spot" || props.Labels["ci-region"] != "us-central1" || props.Labels["lane"] != "x":
		t.Errorf("labels %v", props.Labels)
	case disk.Labels["ci-provisioning"] != "spot" || disk.SourceImage != "projects/ubuntu-os-cloud/global/images/family/ubuntu-2404-lts-amd64":
		t.Errorf("disk %+v", disk)
	case len(props.ServiceAccounts) != 1 || props.ServiceAccounts[0].Email != "sa@p.iam.gserviceaccount.com":
		t.Errorf("service accounts %+v", props.ServiceAccounts)
	case props.AdvancedMachineFeatures != nil:
		t.Errorf("machine features %+v", props.AdvancedMachineFeatures)
	}
	meta := map[string]string{}
	for _, it := range props.Metadata.Items {
		meta[it.Key] = *it.Value
	}
	if meta["ssh-keys"] != "ubuntu:ssh-ed25519 AAAA k" || meta["block-project-ssh-keys"] != "TRUE" || meta["startup-script"] == "" {
		t.Errorf("metadata %v", meta)
	}
}

func TestNestedVirtHostWithNoCredentials(t *testing.T) {
	f, g := newFakeGCE(t)
	g.spec.ServiceAccount = ""
	g.spec.NestedVirtualization = true
	if _, err := g.BulkCreate(context.Background(), spotReq("fv-1-1")); err != nil {
		t.Fatal(err)
	}
	props := f.bulkBodies[0].InstanceProperties
	if props.AdvancedMachineFeatures == nil || !props.AdvancedMachineFeatures.EnableNestedVirtualization {
		t.Errorf("machine features %+v", props.AdvancedMachineFeatures)
	}
	if props.ServiceAccounts != nil {
		t.Errorf("service accounts %+v", props.ServiceAccounts)
	}
}

func TestAnExactImageWinsOverTheFamily(t *testing.T) {
	f, g := newFakeGCE(t)
	g.spec.Profile = Profile{ImageProject: "p2", ImageFamily: "ci-base", Image: "ci-base-1-2-3"}
	if _, err := g.BulkCreate(context.Background(), spotReq("fv-1-1")); err != nil {
		t.Fatal(err)
	}
	if got := f.bulkBodies[0].InstanceProperties.Disks[0].InitializeParams.SourceImage; got != "projects/p2/global/images/ci-base-1-2-3" {
		t.Errorf("source image %q", got)
	}
}

func TestStandardVMsHaveNoSpotScheduling(t *testing.T) {
	f, g := newFakeGCE(t)
	req := spotReq("fv-1-1")
	req.Model = Standard
	if _, err := g.BulkCreate(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	s := f.bulkBodies[0].InstanceProperties.Scheduling
	if s.ProvisioningModel != "STANDARD" || s.OnHostMaintenance != "" || s.AutomaticRestart != nil {
		t.Errorf("scheduling %+v", s)
	}
}

func TestInsertRejectionsAreClassified(t *testing.T) {
	for _, tc := range []struct {
		status   int
		body     string
		code     string
		capacity bool
	}{
		{503, `{"error":{"code":503,"message":"The zone does not have enough resources"}}`, "REGION_INSUFFICIENT_CAPACITY", true},
		{403, `{"error":{"code":403,"message":"Quota 'N2_CPUS' exceeded. Limit: 24.0","errors":[{"reason":"quotaExceeded"}]}}`, "QUOTA_EXCEEDED", true},
		{429, `{"error":{"code":429,"message":"Rate Limit Exceeded","errors":[{"reason":"rateLimitExceeded"}]}}`, "API_TRANSIENT", true},
		{500, `{"error":{"code":500,"message":"Internal error"}}`, "API_TRANSIENT", true},
		{400, `{"error":{"code":400,"message":"Invalid value for field 'machineType'","errors":[{"reason":"invalid"}]}}`, "REQUEST_REJECTED", false},
	} {
		f, g := newFakeGCE(t)
		f.bulk = func(string, *compute.BulkInsertInstanceResource) (*compute.Operation, int, string) {
			return nil, tc.status, tc.body
		}
		_, err := g.BulkCreate(context.Background(), spotReq("fv-1-1"))
		var ce *CreateError
		if !errors.As(err, &ce) || ce.Codes[0] != tc.code || ce.Capacity != tc.capacity {
			t.Errorf("HTTP %d: got %v, want %s capacity=%v", tc.status, err, tc.code, tc.capacity)
		}
	}
}

func TestOperationErrorsAreClassified(t *testing.T) {
	for _, tc := range []struct {
		code     string
		capacity bool
	}{
		{"ZONE_RESOURCE_POOL_EXHAUSTED", true},
		{"QUOTA_EXCEEDED", true},
		{"UNSUPPORTED_OPERATION", false},
	} {
		f, g := newFakeGCE(t)
		f.bulk = func(string, *compute.BulkInsertInstanceResource) (*compute.Operation, int, string) {
			return &compute.Operation{Name: "op-1", Status: "RUNNING"}, 0, ""
		}
		f.waitOp = func(int) *compute.Operation {
			return &compute.Operation{Name: "op-1", Status: "DONE", Error: &compute.OperationError{
				Errors: []*compute.OperationErrorErrors{{Code: tc.code, Message: "no"}}}}
		}
		_, err := g.BulkCreate(context.Background(), spotReq("fv-1-1"))
		var ce *CreateError
		if !errors.As(err, &ce) || !slices.Contains(ce.Codes, tc.code) || ce.Capacity != tc.capacity {
			t.Errorf("%s: got %v", tc.code, err)
		}
	}
}

func TestPartialInsertReturnsWhatWasMade(t *testing.T) {
	f, g := newFakeGCE(t)
	f.bulk = func(region string, _ *compute.BulkInsertInstanceResource) (*compute.Operation, int, string) {
		f.addInstance(region+"-b", "fv-1-1", 7, "RUNNING", "10.0.0.7")
		return &compute.Operation{Name: "op-1", Status: "RUNNING"}, 0, ""
	}
	waits := 0
	f.waitOp = func(n int) *compute.Operation {
		waits = n
		if n == 1 {
			return &compute.Operation{Name: "op-1", Status: "RUNNING"}
		}
		return &compute.Operation{Name: "op-1", Status: "DONE", Error: &compute.OperationError{
			Errors: []*compute.OperationErrorErrors{{Code: "ZONE_RESOURCE_POOL_EXHAUSTED"}}}}
	}
	vms, err := g.BulkCreate(context.Background(), spotReq("fv-1-1", "fv-1-2"))
	if err != nil || len(vms) != 1 || vms[0].Name != "fv-1-1" || vms[0].Zone != "us-central1-b" {
		t.Errorf("got %v, %v", vms, err)
	}
	if waits != 2 {
		t.Errorf("waited %d times; a RUNNING op must be waited on again", waits)
	}
}

func TestVMWithoutAnAddressIsWaitedForOrDeleted(t *testing.T) {
	f, g := newFakeGCE(t)
	f.bulk = func(region string, _ *compute.BulkInsertInstanceResource) (*compute.Operation, int, string) {
		f.addInstance(region+"-a", "fv-1-1", 1, "RUNNING", "")
		f.ipAfterGets["fv-1-1"] = 2
		f.addInstance(region+"-a", "fv-1-2", 2, "TERMINATED", "")
		return &compute.Operation{Name: "op-1", Status: "DONE"}, 0, ""
	}
	vms, err := g.BulkCreate(context.Background(), spotReq("fv-1-1", "fv-1-2"))
	if err != nil || len(vms) != 1 || vms[0].Name != "fv-1-1" || vms[0].IP != "10.0.0.9" {
		t.Errorf("got %v, %v", vms, err)
	}
	if !slices.Equal(f.deleted, []string{"fv-1-2"}) {
		t.Errorf("deleted %v, want the VM that never got an address", f.deleted)
	}
}

func TestUnlistableInsertIsDeletedByName(t *testing.T) {
	f, g := newFakeGCE(t)
	f.listErrs = []int{500, 500, 500, 500, 500}
	_, err := g.BulkCreate(context.Background(), spotReq("fv-1-1"))
	var ce *CreateError
	if !errors.As(err, &ce) || ce.Codes[0] != "LIST_FAILED" || !ce.Capacity {
		t.Fatalf("got %v", err)
	}
	if len(f.insts) != 0 || !slices.Equal(f.deleted, []string{"fv-1-1"}) {
		t.Errorf("left %v, deleted %v", f.insts, f.deleted)
	}
}

func TestListRetriesTransientErrors(t *testing.T) {
	f, g := newFakeGCE(t)
	f.listErrs = []int{503, 429}
	vms, err := g.BulkCreate(context.Background(), spotReq("fv-1-1"))
	if err != nil || len(vms) != 1 {
		t.Errorf("got %v, %v", vms, err)
	}
}

func TestUnreachableZones(t *testing.T) {
	f, g := newFakeGCE(t)
	f.unreachables = []string{"zones/europe-west3-c"}
	if vms, err := g.BulkCreate(context.Background(), spotReq("fv-1-1")); err != nil || len(vms) != 1 {
		t.Errorf("zone elsewhere: got %v, %v", vms, err)
	}

	f, g = newFakeGCE(t)
	f.unreachables = []string{"zones/us-central1-b"}
	_, err := g.BulkCreate(context.Background(), spotReq("fv-1-1"))
	var ce *CreateError
	if !errors.As(err, &ce) || ce.Codes[0] != "LIST_FAILED" || len(f.insts) != 0 {
		t.Errorf("zone in the region: got %v, left %v", err, f.insts)
	}

	f, g = newFakeGCE(t)
	f.addInstance("us-central1-a", "fv-1-1", 1, "RUNNING", "10.0.0.1")
	f.unreachables = []string{"zones/us-east1-b"}
	vms, err := g.ListPool(context.Background(), "fv-1")
	if !errors.Is(err, ErrPartialList) || len(vms) != 1 {
		t.Errorf("pool listing: got %v, %v; want the reachable VMs and the error", vms, err)
	}
}

func TestInsertCancelledInFlightIsDeleted(t *testing.T) {
	f, g := newFakeGCE(t)
	ctx, cancel := context.WithCancel(context.Background())
	f.bulk = func(string, *compute.BulkInsertInstanceResource) (*compute.Operation, int, string) {
		return &compute.Operation{Name: "op-1", Status: "RUNNING"}, 0, ""
	}
	f.waitOp = func(n int) *compute.Operation {
		if n == 1 {
			cancel()
			return &compute.Operation{Name: "op-1", Status: "RUNNING"}
		}
		f.addInstance("us-central1-a", "fv-1-1", 1, "RUNNING", "10.0.0.1")
		return &compute.Operation{Name: "op-1", Status: "DONE"}
	}
	start := time.Now()
	if _, err := g.BulkCreate(ctx, spotReq("fv-1-1")); err == nil {
		t.Fatal("a cancelled create returned no error")
	}
	if len(f.insts) != 0 || !slices.Contains(f.deleted, "fv-1-1") {
		t.Errorf("left %v, deleted %v", f.insts, f.deleted)
	}
	if time.Since(start) > 2*time.Second {
		t.Errorf("took %v; the insert finished at once", time.Since(start))
	}
}

func TestDelete(t *testing.T) {
	f, g := newFakeGCE(t)
	f.addInstance("us-central1-a", "gone-soon", 1, "RUNNING", "")
	f.addInstance("us-central1-a", "stopping", 2, "STOPPING", "")
	f.addInstance("us-central1-a", "refused", 3, "RUNNING", "")
	f.addInstance("us-central1-a", "terminated", 4, "TERMINATED", "")
	f.deleteErrs["gone-soon"] = []int{503}
	f.deleteErrs["terminated"] = []int{400}
	f.deleteErrs["stopping"] = []int{400}
	f.deleteErrs["refused"] = []int{400}
	err := g.Delete(context.Background(),
		VM{Name: "gone-soon", Zone: "us-central1-a"}, VM{Name: "stopping", Zone: "us-central1-a"},
		VM{Name: "refused", Zone: "us-central1-a"}, VM{Name: "never-was", Zone: "us-central1-a"},
		VM{Name: "terminated", Zone: "us-central1-a"})
	if err == nil || !strings.Contains(err.Error(), "refused") || !strings.Contains(err.Error(), "terminated") ||
		strings.Contains(err.Error(), "stopping") {
		t.Errorf("got %v; want the refused and terminated VMs' errors only", err)
	}
	if !slices.Contains(f.deleted, "gone-soon") {
		t.Errorf("deleted %v; a 503 must be retried", f.deleted)
	}
}

func TestGet(t *testing.T) {
	f, g := newFakeGCE(t)
	f.addInstance("us-central1-a", "up", 1, "RUNNING", "")
	f.addInstance("us-central1-a", "down", 2, "STOPPING", "")
	f.addInstance("us-central1-a", "reused", 9, "RUNNING", "")
	for _, tc := range []struct {
		vm   VM
		want State
	}{
		{VM{Name: "up", Zone: "us-central1-a", ID: 1}, StateRunning},
		{VM{Name: "down", Zone: "us-central1-a", ID: 2}, StateStopped},
		{VM{Name: "missing", Zone: "us-central1-a", ID: 3}, StateNotFound},
		{VM{Name: "reused", Zone: "us-central1-a", ID: 4}, StateNotFound},
	} {
		if got, err := g.Get(context.Background(), tc.vm); err != nil || got != tc.want {
			t.Errorf("%s: got %v, %v; want %v", tc.vm.Name, got, err, tc.want)
		}
	}
}

func TestListReadsEveryPage(t *testing.T) {
	f, g := newFakeGCE(t)
	f.pageSize = 1
	f.unreachables = []string{"zones/us-east1-b"}
	for i, n := range []string{"fv-1-1", "fv-1-2", "fv-1-3"} {
		f.addInstance("us-central1-a", n, uint64(i+1), "RUNNING", "")
	}
	vms, err := g.ListPool(context.Background(), "fv-1")
	if !errors.Is(err, ErrPartialList) || len(vms) != 3 || f.listCalls != 3 {
		t.Errorf("got %d VMs in %d calls, %v", len(vms), f.listCalls, err)
	}
}

// Start and the final sweep list the pool; one rate limit mustn't fail them.
func TestListPoolRetriesTransientErrors(t *testing.T) {
	f, g := newFakeGCE(t)
	f.addInstance("us-central1-a", "fv-1-1", 1, "RUNNING", "")
	f.listErrs = []int{503, 429}
	if vms, err := g.ListPool(context.Background(), "fv-1"); err != nil || len(vms) != 1 {
		t.Errorf("got %v, %v", vms, err)
	}
}

func TestListPoolMatchesOnlyThePrefix(t *testing.T) {
	f, g := newFakeGCE(t)
	for i, n := range []string{"fv-1-1", "fv-1-12", "fv-10-1", "fv-1-bpf-1", "xfv-1-1"} {
		f.addInstance("us-central1-a", n, uint64(i+1), "RUNNING", "")
	}
	vms, err := g.ListPool(context.Background(), "fv-1")
	var names []string
	for _, vm := range vms {
		names = append(names, vm.Name)
	}
	slices.Sort(names)
	if err != nil || !slices.Equal(names, []string{"fv-1-1", "fv-1-12"}) {
		t.Errorf("got %v, %v", names, err)
	}
}

func TestPreemptedFindsTheEarliestOpForThisVM(t *testing.T) {
	f, g := newFakeGCE(t)
	f.preemptOps = []*compute.Operation{
		{TargetId: 5, InsertTime: "2026-11-30T09:00:00.000-08:00"}, // before this VM existed
		{TargetId: 6, InsertTime: "2026-11-30T10:30:00.000-08:00"}, // another VM
		{TargetId: 5, InsertTime: "2026-11-30T10:45:00.000-08:00"},
		{TargetId: 5, InsertTime: "2026-11-30T10:40:00.000-08:00"},
	}
	since := time.Date(2026, 11, 30, 18, 0, 0, 0, time.UTC)
	at, ok, err := g.Preempted(context.Background(), VM{Name: "v", Zone: "us-central1-a", ID: 5}, since)
	if err != nil || !ok || !at.Equal(time.Date(2026, 11, 30, 18, 40, 0, 0, time.UTC)) {
		t.Errorf("got %v %v %v", at, ok, err)
	}
	if _, ok, _ := g.Preempted(context.Background(), VM{Name: "w", Zone: "us-central1-a", ID: 7}, since); ok {
		t.Error("found a preemption for a VM with none")
	}
}

func TestSerialOutputAndSimulatedPreemption(t *testing.T) {
	f, g := newFakeGCE(t)
	f.addInstance("us-central1-a", "v", 1, "RUNNING", "")
	vm := VM{Name: "v", Zone: "us-central1-a"}
	if out, err := g.SerialOutput(context.Background(), vm); err != nil || string(out) != "boot log of v" {
		t.Errorf("serial: %q, %v", out, err)
	}
	if err := g.SimulatePreemption(context.Background(), vm); err != nil {
		t.Error(err)
	}
}

func TestRetryGCEStopsOnClientErrors(t *testing.T) {
	calls := 0
	_ = retryGCE(context.Background(), func() error {
		calls++
		return &googleapi.Error{Code: http.StatusBadRequest}
	})
	if calls != 1 {
		t.Errorf("a 400 was tried %d times", calls)
	}
}

func TestCancelDuringIPWaitDeletesVM(t *testing.T) {
	f, g := newFakeGCE(t)
	defer func(d time.Duration) { gcePollInterval = d }(gcePollInterval)
	gcePollInterval = 10 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	f.bulk = func(region string, body *compute.BulkInsertInstanceResource) (*compute.Operation, int, string) {
		f.addInstance(region+"-a", "fv-1-1", 1, "RUNNING", "")
		time.AfterFunc(30*time.Millisecond, cancel)
		return &compute.Operation{Name: "op-1", Status: "RUNNING"}, 0, ""
	}
	if vms, err := g.BulkCreate(ctx, spotReq("fv-1-1")); err == nil {
		t.Fatalf("got %v; a VM with no IP was used", vms)
	}
	if len(f.insts) != 0 {
		t.Errorf("left %v", f.insts)
	}
}

func TestCancelDuringInsertCallDeletesVM(t *testing.T) {
	f, g := newFakeGCE(t)
	ctx, cancel := context.WithCancel(context.Background())
	f.bulk = func(region string, body *compute.BulkInsertInstanceResource) (*compute.Operation, int, string) {
		f.addInstance(region+"-a", "fv-1-1", 1, "RUNNING", "10.0.0.1")
		cancel()
		time.Sleep(50 * time.Millisecond)
		return &compute.Operation{Name: "op-1", Status: "RUNNING"}, 0, ""
	}
	if vms, err := g.BulkCreate(ctx, spotReq("fv-1-1")); err == nil {
		t.Fatalf("got %v from a cancelled create", vms)
	}
	if len(f.insts) != 0 {
		t.Errorf("left %v", f.insts)
	}
}
