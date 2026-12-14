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
	"errors"
	"net/http"
	"reflect"
	"testing"
	"time"

	"google.golang.org/api/compute/v1"
	"google.golang.org/api/googleapi"
)

func TestProvisioningOrder(t *testing.T) {
	p := Profile{SpotTypes: []string{"c3d-standard-4"}, OnDemandTypes: []string{"n2-standard-4", "n2d-standard-4"}, Model: Spot}
	regions := []string{"us-central1", "us-east1"}
	got := ProvisioningOrder(p, regions, nil, false)
	want := []Step{
		{"us-central1", Spot, p.SpotTypes}, {"us-east1", Spot, p.SpotTypes},
		{"us-central1", Standard, p.OnDemandTypes}, {"us-east1", Standard, p.OnDemandTypes},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("order %v, want %v", got, want)
	}
	if got := ProvisioningOrder(p, regions, nil, true); len(got) != 2 || got[0].Model != Standard {
		t.Errorf("on-demand-only order %v", got)
	}
	only := []string{"c4d-standard-4"}
	if got := ProvisioningOrder(p, regions[:1], only, false); len(got) != 2 || !reflect.DeepEqual(got[0].Types, only) || !reflect.DeepEqual(got[1].Types, only) {
		t.Errorf("machine-types order %v", got)
	}
	p.Model = Standard
	if got := ProvisioningOrder(p, regions[:1], nil, false); len(got) != 1 || got[0].Model != Standard {
		t.Errorf("STANDARD order %v", got)
	}
	p.Model, p.SpotTypes = Spot, nil
	if got := ProvisioningOrder(p, regions[:1], nil, false); len(got) != 1 || got[0].Model != Standard {
		t.Errorf("empty spot list order %v", got)
	}
}

func TestCheckTypes(t *testing.T) {
	if err := CheckTypes("amd64", "c4d-standard-4", "n2-standard-8"); err != nil {
		t.Error(err)
	}
	if err := CheckTypes("amd64", "t2a-standard-4"); err == nil {
		t.Error("arm type accepted for amd64")
	}
	if err := CheckTypes("amd64", "z9-standard-4"); err == nil {
		t.Error("unknown family accepted")
	}
	if bootDiskType("n2-standard-4") != "pd-balanced" || bootDiskType("c4d-standard-4") != "hyperdisk-balanced" {
		t.Error("wrong boot disk type")
	}
}

func TestOperationErrorClassification(t *testing.T) {
	op := &compute.Operation{Error: &compute.OperationError{Errors: []*compute.OperationErrorErrors{
		{Code: "ZONE_RESOURCE_POOL_EXHAUSTED_WITH_DETAILS"}, {Code: "VM_MIN_COUNT_NOT_REACHED"},
	}}}
	if err := operationError(op); !IsCapacityError(err) {
		t.Errorf("stockout not capacity: %v", err)
	}
	op.Error.Errors = append(op.Error.Errors, &compute.OperationErrorErrors{Code: "INVALID_FIELD_VALUE"})
	if err := operationError(op); err == nil || IsCapacityError(err) {
		t.Errorf("invalid field treated as capacity: %v", err)
	}
	if operationError(&compute.Operation{}) != nil {
		t.Error("clean operation is an error")
	}

	for _, tc := range []struct {
		err  *googleapi.Error
		code string
	}{
		{&googleapi.Error{Code: 403, Message: "Quota 'C4D_CPUS' exceeded.  Limit: 600.0 in region us-central1."}, "QUOTA_EXCEEDED"},
		{&googleapi.Error{Code: http.StatusServiceUnavailable}, "REGION_INSUFFICIENT_CAPACITY"},
		{&googleapi.Error{Code: 400, Errors: []googleapi.ErrorItem{{Reason: "insufficientCapacity"}}}, "REGION_INSUFFICIENT_CAPACITY"},
		{&googleapi.Error{Code: 400, Message: "Invalid value for field"}, "REQUEST_REJECTED"},
	} {
		var ce *CreateError
		if !errors.As(classifyRejection(tc.err), &ce) || ce.Codes[0] != tc.code || ce.Capacity != (tc.code != "REQUEST_REJECTED") {
			t.Errorf("%v: got %+v, want %s", tc.err, ce, tc.code)
		}
	}
}

func TestVMFromInstance(t *testing.T) {
	vm := vmFromInstance(&compute.Instance{
		Name: "fv-1-3", Id: 42, Zone: "https://www.googleapis.com/compute/v1/projects/p/zones/us-central1-b",
		MachineType:       "https://www.googleapis.com/compute/v1/projects/p/zones/us-central1-b/machineTypes/c4d-standard-4",
		Scheduling:        &compute.Scheduling{ProvisioningModel: "SPOT"},
		CreationTimestamp: "2026-11-27T04:05:06.123-08:00",
		NetworkInterfaces: []*compute.NetworkInterface{{AccessConfigs: []*compute.AccessConfig{{NatIP: "1.2.3.4"}}}},
	})
	want := VM{Name: "fv-1-3", Region: "us-central1", Zone: "us-central1-b", Model: Spot, Type: "c4d-standard-4", ID: 42, IP: "1.2.3.4"}
	created := vm.Created
	vm.Created = time.Time{}
	if vm != want || created.IsZero() {
		t.Errorf("got %+v (created %v), want %+v", vm, created, want)
	}
}

func TestTransientInsertErrorsAreRetryable(t *testing.T) {
	for _, code := range []int{429, 500, 502} {
		if err := classifyRejection(&googleapi.Error{Code: code}); !IsCapacityError(err) {
			t.Errorf("HTTP %d treated as a permanent rejection", code)
		}
	}
}
