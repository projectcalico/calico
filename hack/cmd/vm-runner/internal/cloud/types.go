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
	"errors"
	"time"
)

// SSHUser is the account a VM's ssh key is installed for.
const SSHUser = "ubuntu"

// Model is a VM's provisioning model.
type Model string

const (
	Spot     Model = "SPOT"
	Standard Model = "STANDARD"
)

// VM is a created GCE instance.
type VM struct {
	Name   string
	Region string
	Zone   string
	Model  Model
	Type   string
	// ID is GCE's numeric id; it tells a VM from an earlier one of the same name.
	ID      uint64
	IP      string
	Created time.Time
}

// State is what GCE says about a VM.
type State string

const (
	StateRunning  State = "RUNNING"
	StateStopped  State = "STOPPED"
	StateNotFound State = "NOT_FOUND"
)

// CreateReq asks for up to len(Names) VMs of one type in one region.
type CreateReq struct {
	Names    []string
	Region   string
	Model    Model
	Type     string
	MinCount int
}

// Cloud is the GCE control plane.
type Cloud interface {
	// BulkCreate returns the VMs it created, which may be fewer than asked
	// for, and an error when it created none.  A *CreateError says whether
	// another type or region is worth trying.
	BulkCreate(ctx context.Context, req CreateReq) ([]VM, error)
	Delete(ctx context.Context, vms ...VM) error
	Get(ctx context.Context, vm VM) (State, error)
	// ListPool lists the VMs named <prefix>-<n>.
	ListPool(ctx context.Context, prefix string) ([]VM, error)
	SerialOutput(ctx context.Context, vm VM) ([]byte, error)
	// Preempted reports the first preemption of this VM at or after since.
	Preempted(ctx context.Context, vm VM, since time.Time) (at time.Time, ok bool, err error)
	SimulatePreemption(ctx context.Context, vm VM) error
}

// CreateError is a failed create.  Capacity is true for a stockout, a quota
// error or a transient API error: worth trying the next step of the order.
type CreateError struct {
	Codes    []string
	Capacity bool
	Err      error
}

func (e *CreateError) Error() string {
	if e.Err != nil {
		return e.Err.Error()
	}
	return "create failed"
}

func (e *CreateError) Unwrap() error { return e.Err }

func IsCapacityError(err error) bool {
	var ce *CreateError
	return errors.As(err, &ce) && ce.Capacity
}
