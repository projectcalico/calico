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

package gce

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/api/compute/v1"
	"google.golang.org/api/option"
)

// fakeCompute is the slice of the compute API Create uses. Each zone's insert
// either succeeds, conflicts, runs out of capacity, or never finishes; a slow one
// can leave a machine behind, as GCE did when it took longer than the per-zone
// deadline.
type fakeCompute struct {
	mu sync.Mutex
	// "<type>/<zone>" or just "<zone>" -> "ok" | "conflict" | "exhausted" | "slow" |
	// "late" | "late-failed"; the type-qualified key wins. A spot insert looks for
	// the same keys prefixed "spot/" first.
	insert    map[string]string
	instances map[string]string // zone -> status
	inserts   []string          // "<type> in <zone>[ (spot)]", in order
	deletes   []string
	labels    []map[string]string // each insert's instance labels, in order
	// zone -> target IDs of compute.instances.preempted operations
	preempted map[string][]uint64
	// lateDone is when a late insert's operation finishes: past the per-zone
	// deadline, inside the second one a landed machine gets.
	lateDone map[string]time.Time
}

func (f *fakeCompute) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	// .../projects/p/zones/<zone>/<kind>[/<name>[/wait]]
	zoneAt := -1
	for i, p := range parts {
		if p == "zones" && i+1 < len(parts) {
			zoneAt = i + 1
			break
		}
	}
	reply := func(v any) { _ = json.NewEncoder(w).Encode(v) }
	switch {
	case strings.Contains(r.URL.Path, "/aggregated/instances"):
		items := map[string]compute.InstancesScopedList{}
		for z, st := range f.instances {
			items["zones/"+z] = compute.InstancesScopedList{Instances: []*compute.Instance{{Name: "vm", Status: st}}}
		}
		reply(compute.InstanceAggregatedList{Items: items})
	case zoneAt > 0 && parts[zoneAt+1] == "operations" && len(parts) == zoneAt+2:
		var ops []*compute.Operation
		if strings.Contains(r.URL.Query().Get("filter"), "compute.instances.preempted") {
			for _, id := range f.preempted[parts[zoneAt]] {
				ops = append(ops, &compute.Operation{OperationType: "compute.instances.preempted", TargetId: id})
			}
		}
		reply(compute.OperationList{Items: ops})
	case zoneAt > 0 && parts[zoneAt+1] == "operations":
		op := parts[zoneAt+2]
		if done, ok := f.lateDone[op]; ok {
			if time.Now().Before(done) {
				f.mu.Unlock()
				time.Sleep(10 * time.Millisecond)
				f.mu.Lock()
				reply(compute.Operation{Name: op, Status: "RUNNING"})
				return
			}
			if strings.HasPrefix(op, "late-failed") {
				// GCE takes back a machine whose insert failed.
				delete(f.instances, parts[zoneAt])
				reply(compute.Operation{Name: op, Status: "DONE", Error: &compute.OperationError{
					Errors: []*compute.OperationErrorErrors{{Code: "ZONE_RESOURCE_POOL_EXHAUSTED", Message: "no capacity"}}}})
				return
			}
			reply(compute.Operation{Name: op, Status: "DONE"})
			return
		}
		if strings.HasPrefix(op, "exhausted") {
			reply(compute.Operation{Name: op, Status: "DONE", Error: &compute.OperationError{
				Errors: []*compute.OperationErrorErrors{{Code: "ZONE_RESOURCE_POOL_EXHAUSTED", Message: "no capacity"}}}})
			return
		}
		if strings.HasPrefix(op, "slow") {
			// Never DONE: the caller's deadline is what ends the wait.
			f.mu.Unlock()
			time.Sleep(10 * time.Millisecond)
			f.mu.Lock()
			reply(compute.Operation{Name: op, Status: "RUNNING"})
			return
		}
		reply(compute.Operation{Name: op, Status: "DONE"})
	case zoneAt > 0 && r.Method == http.MethodPost:
		z := parts[zoneAt]
		var body compute.Instance
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		machineType := body.MachineType[strings.LastIndex(body.MachineType, "/")+1:]
		spot := body.Scheduling != nil && body.Scheduling.ProvisioningModel == "SPOT"
		attempt := machineType + " in " + z
		prefix := ""
		if spot {
			attempt += " (spot)"
			prefix = "spot/"
		}
		f.inserts = append(f.inserts, attempt)
		f.labels = append(f.labels, body.Labels)
		behaviour := ""
		for _, key := range []string{prefix + machineType + "/" + z, prefix + z, machineType + "/" + z, z} {
			if found, ok := f.insert[key]; ok {
				behaviour = found
				break
			}
		}
		switch behaviour {
		case "conflict":
			w.WriteHeader(http.StatusConflict)
			reply(map[string]any{"error": map[string]any{"code": 409, "message": "already exists"}})
		case "exhausted":
			reply(compute.Operation{Name: "exhausted-" + z, Status: "RUNNING"})
		case "slow":
			reply(compute.Operation{Name: "slow-" + z, Status: "RUNNING"})
		case "late", "late-failed":
			f.instances[z] = "PROVISIONING"
			op := behaviour + "-" + z
			if f.lateDone == nil {
				f.lateDone = map[string]time.Time{}
			}
			f.lateDone[op] = time.Now().Add(600 * time.Millisecond)
			reply(compute.Operation{Name: op, Status: "RUNNING"})
		default:
			f.instances[z] = "PROVISIONING"
			reply(compute.Operation{Name: "op-" + z, Status: "RUNNING"})
		}
	case zoneAt > 0 && r.Method == http.MethodDelete:
		z := parts[zoneAt]
		f.deletes = append(f.deletes, z)
		delete(f.instances, z)
		reply(compute.Operation{Name: "del-" + z, Status: "RUNNING"})
	case zoneAt > 0 && r.Method == http.MethodGet:
		st, ok := f.instances[parts[zoneAt]]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			reply(map[string]any{"error": map[string]any{"code": 404, "message": "not found"}})
			return
		}
		reply(compute.Instance{Name: "vm", Id: fakeInstanceID, Status: st})
	default:
		http.Error(w, "unexpected "+r.Method+" "+r.URL.Path, http.StatusTeapot)
	}
}

// fakeInstanceID is the ID every fake instance reports.
const fakeInstanceID = 42

func newFakeClient(t *testing.T, f *fakeCompute) *Client {
	t.Helper()
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	svc, err := compute.NewService(context.Background(), option.WithEndpoint(srv.URL+"/"), option.WithoutAuthentication(), option.WithHTTPClient(srv.Client()))
	if err != nil {
		t.Fatal(err)
	}
	return &Client{svc: svc, project: "p", zoneTimeout: 400 * time.Millisecond}
}

func createIn(c *Client, zones ...string) (string, error) {
	return c.Create(context.Background(), Config{Name: "vm", MachineType: "t", Zones: zones})
}

// An insert slower than the per-zone deadline whose machine already exists holds
// the name against every other zone, so it is waited out rather than abandoned.
func TestCreateWaitsOutASlowInsertThatLanded(t *testing.T) {
	f := &fakeCompute{insert: map[string]string{"z-a": "late", "z-b": "ok"}, instances: map[string]string{}}
	zone, err := createIn(newFakeClient(t, f), "z-a", "z-b")
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if zone != "z-a" {
		t.Errorf("zone = %q, want the slow zone's machine", zone)
	}
	if len(f.deletes) != 0 || len(f.inserts) != 1 {
		t.Errorf("inserts %v, deletes %v; want one insert and no delete", f.inserts, f.deletes)
	}
}

// A slow insert can still fail after its machine appeared; that is not a machine
// to run on, so it is cleaned up and the next zone tried.
func TestCreateMovesOnFromASlowInsertThatFailedLate(t *testing.T) {
	f := &fakeCompute{insert: map[string]string{"z-a": "late-failed", "z-b": "ok"}, instances: map[string]string{}}
	zone, err := createIn(newFakeClient(t, f), "z-a", "z-b")
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if zone != "z-b" {
		t.Errorf("zone = %q, want the next zone", zone)
	}
	if len(f.deletes) != 1 || f.deletes[0] != "z-a" {
		t.Errorf("deletes = %v, want the failed z-a cleaned up", f.deletes)
	}
}

// A slow insert that left nothing behind is cleaned up and the next zone tried.
func TestCreateMovesOnFromASlowInsertThatMadeNothing(t *testing.T) {
	f := &fakeCompute{insert: map[string]string{"z-a": "slow", "z-b": "ok"}, instances: map[string]string{}}
	zone, err := createIn(newFakeClient(t, f), "z-a", "z-b")
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if zone != "z-b" {
		t.Errorf("zone = %q, want the next zone", zone)
	}
	if len(f.deletes) != 1 || f.deletes[0] != "z-a" {
		t.Errorf("deletes = %v, want the abandoned z-a cleaned up", f.deletes)
	}
}

// An insert that never finishes, with its machine already there, gets one more
// per-zone deadline and no more: waiting it out on the overall deadline would
// leave every remaining fallback unattempted.
func TestCreateGivesUpOnAWedgedInsertAndFallsBack(t *testing.T) {
	f := &fakeCompute{insert: map[string]string{"z-a": "slow", "z-b": "ok"}, instances: map[string]string{"z-a": "PROVISIONING"}}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	zone, err := newFakeClient(t, f).Create(ctx, Config{Name: "vm", MachineTypes: []string{"t1", "t2"}, Zones: []string{"z-a", "z-b"}})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if zone != "z-b" {
		t.Errorf("zone = %q, want the next zone", zone)
	}
	if want := []string{"t1 in z-a", "t1 in z-b"}; !slices.Equal(f.inserts, want) {
		t.Errorf("inserts = %v, want %v", f.inserts, want)
	}
	if len(f.deletes) != 1 || f.deletes[0] != "z-a" {
		t.Errorf("deletes = %v, want the wedged z-a cleaned up", f.deletes)
	}
}

// Capacity runs out by machine type as well as by zone: the first type is tried in
// every zone before the next, and the first success ends the search.
func TestCreateFallsBackToTheNextMachineType(t *testing.T) {
	f := &fakeCompute{insert: map[string]string{
		"t1/z-a": "exhausted", "t1/z-b": "exhausted",
		"t2/z-a": "exhausted", "t2/z-b": "ok",
	}, instances: map[string]string{}}
	zone, err := newFakeClient(t, f).Create(context.Background(), Config{Name: "vm", MachineTypes: []string{"t1", "t2", "t3"}, Zones: []string{"z-a", "z-b"}})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if zone != "z-b" {
		t.Errorf("zone = %q, want z-b", zone)
	}
	if want := []string{"t1 in z-a", "t1 in z-b", "t2 in z-a", "t2 in z-b"}; !slices.Equal(f.inserts, want) {
		t.Errorf("inserts = %v, want %v and nothing after the success", f.inserts, want)
	}
}

// A live machine with this name that this create did not make, such as one a
// rerun's earlier pod left behind, is never taken as this job's.
func TestCreateDoesNotAdoptAMachineItDidNotMake(t *testing.T) {
	f := &fakeCompute{insert: map[string]string{"z-b": "conflict", "z-c": "conflict"}, instances: map[string]string{"z-a": "RUNNING"}}
	if zone, err := createIn(newFakeClient(t, f), "z-b", "z-c"); err == nil {
		t.Errorf("Create = %q, want a failure rather than someone else's machine", zone)
	}
	if len(f.deletes) != 0 {
		t.Errorf("deletes = %v, want the other machine left alone", f.deletes)
	}
}

// Billing reports a disk under its own labels, so an unlabelled boot disk is
// cost no run is charged for.
func TestBootDiskCarriesTheInstanceLabels(t *testing.T) {
	labels := map[string]string{"ci-provider": "argoci", "ci-workflow-id": "wf"}
	inst := (&Client{project: "p"}).instanceSpec("z-a", "t", false, Config{Name: "vm", DiskType: "pd-ssd", Labels: labels})
	got := inst.Disks[0].InitializeParams.Labels
	if len(got) != len(labels) || got["ci-workflow-id"] != "wf" {
		t.Errorf("boot disk labels = %v, want %v", got, labels)
	}
}

// A spot create that finds capacity never makes an on-demand attempt.
func TestCreateSpotTakesTheFirstSpotMachine(t *testing.T) {
	f := &fakeCompute{insert: map[string]string{"spot/z-a": "exhausted"}, instances: map[string]string{}}
	zone, err := newFakeClient(t, f).Create(context.Background(), Config{Name: "vm", MachineType: "t", Zones: []string{"z-a", "z-b"}, Spot: true})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if zone != "z-b" {
		t.Errorf("zone = %q, want z-b", zone)
	}
	if want := []string{"t in z-a (spot)", "t in z-b (spot)"}; !slices.Equal(f.inserts, want) {
		t.Errorf("inserts = %v, want %v", f.inserts, want)
	}
	if got := f.labels[len(f.labels)-1]["ci-provisioning"]; got != "spot" {
		t.Errorf("ci-provisioning label = %q, want spot", got)
	}
}

// With no spot capacity anywhere, one spot pass is made over every type and zone,
// then the on-demand pass, labelled as such.
func TestCreateSpotFallsBackToOnDemandAfterOnePass(t *testing.T) {
	f := &fakeCompute{insert: map[string]string{"spot/z-a": "exhausted", "spot/z-b": "exhausted"}, instances: map[string]string{}}
	zone, err := newFakeClient(t, f).Create(context.Background(), Config{Name: "vm", MachineTypes: []string{"t1", "t2"}, Zones: []string{"z-a", "z-b"}, Spot: true})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if zone != "z-a" {
		t.Errorf("zone = %q, want the first on-demand zone", zone)
	}
	want := []string{"t1 in z-a (spot)", "t1 in z-b (spot)", "t2 in z-a (spot)", "t2 in z-b (spot)", "t1 in z-a"}
	if !slices.Equal(f.inserts, want) {
		t.Errorf("inserts = %v, want %v", f.inserts, want)
	}
	if got := f.labels[len(f.labels)-1]["ci-provisioning"]; got != "standard" {
		t.Errorf("ci-provisioning label = %q, want standard", got)
	}
}

// A failure on both passes reports every attempt, the spot ones included.
func TestCreateSpotReportsBothPasses(t *testing.T) {
	f := &fakeCompute{insert: map[string]string{"z-a": "exhausted"}, instances: map[string]string{}}
	_, err := newFakeClient(t, f).Create(context.Background(), Config{Name: "vm", MachineType: "t", Zones: []string{"z-a"}, Spot: true})
	if err == nil {
		t.Fatal("Create succeeded with no capacity")
	}
	if !strings.Contains(err.Error(), "z-a (spot)") || strings.Count(err.Error(), "ZONE_RESOURCE_POOL_EXHAUSTED") != 2 {
		t.Errorf("error %q, want both the spot and the on-demand attempt", err)
	}
}

// A spot machine is deleted, not stopped, when preempted, keeps its deadline, and
// an on-demand one is unchanged.
func TestInstanceSpecScheduling(t *testing.T) {
	client := &Client{project: "p"}
	cfg := Config{Name: "vm", DiskType: "pd-ssd", MaxRun: time.Hour, Spot: true}
	spot := client.instanceSpec("z-a", "t", true, cfg).Scheduling
	if spot.ProvisioningModel != "SPOT" || spot.InstanceTerminationAction != "DELETE" || spot.MaxRunDuration.Seconds != 3600 {
		t.Errorf("spot scheduling = %+v, want SPOT, DELETE, 3600s", spot)
	}
	standard := client.instanceSpec("z-a", "t", false, cfg).Scheduling
	if standard.ProvisioningModel != "STANDARD" || standard.MaxRunDuration.Seconds != 3600 {
		t.Errorf("fallback scheduling = %+v, want STANDARD with the deadline", standard)
	}
	if got := client.instanceSpec("z-a", "t", false, Config{Name: "vm", DiskType: "pd-ssd"}); got.Scheduling != nil || got.Labels["ci-provisioning"] != "" {
		t.Errorf("non-spot create without a deadline got scheduling %+v, labels %v", got.Scheduling, got.Labels)
	}
}

// Only a preemption of this instance counts: another machine's in the same zone
// does not, nor one of an earlier machine that had the same name.
func TestPreempted(t *testing.T) {
	f := &fakeCompute{instances: map[string]string{}, preempted: map[string][]uint64{
		"z-a": {7},
		"z-b": {fakeInstanceID},
	}}
	client := newFakeClient(t, f)
	for zone, want := range map[string]bool{"z-a": false, "z-b": true, "z-c": false} {
		got, err := client.Preempted(context.Background(), zone, fakeInstanceID)
		if err != nil {
			t.Fatalf("Preempted(%s): %v", zone, err)
		}
		if got != want {
			t.Errorf("Preempted(%s) = %v, want %v", zone, got, want)
		}
	}
}

func TestInstanceID(t *testing.T) {
	client := newFakeClient(t, &fakeCompute{instances: map[string]string{"z-a": "RUNNING"}})
	if id, err := client.InstanceID(context.Background(), "z-a", "vm"); err != nil || id != fakeInstanceID {
		t.Errorf("InstanceID = %d, %v; want %d", id, err, fakeInstanceID)
	}
	if _, err := client.InstanceID(context.Background(), "z-b", "vm"); err == nil {
		t.Error("InstanceID found a machine that does not exist")
	}
}
