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

package main

import (
	"context"
	"io"

	"github.com/projectcalico/calico/hack/cmd/vm-runner/internal/cloud"
	"github.com/projectcalico/calico/hack/cmd/vm-runner/internal/job"
)

// ResultSource starts a job attempt and reads its progress and results.
type ResultSource interface {
	Start(ctx context.Context, vm cloud.VM, run job.Run) error
	Status(ctx context.Context, vm cloud.VM, run job.Run) (job.Status, error)
	// Log returns the log from byte offset from onwards.
	Log(ctx context.Context, vm cloud.VM, run job.Run, from int64) ([]byte, error)
	// Follow writes the log from offset from to w as it grows, until ctx ends
	// or the connection drops. An open connection still delivers what a VM
	// wrote just before wedging, which no new connection can reach.
	Follow(ctx context.Context, vm cloud.VM, run job.Run, from int64, w io.Writer) error
	// Fetch copies the job's outputs into dir.
	Fetch(ctx context.Context, vm cloud.VM, run job.Run, dir string) error
	Kill(ctx context.Context, vm cloud.VM, run job.Run) error
	// Forget removes the attempt's files from the VM.
	Forget(ctx context.Context, vm cloud.VM, run job.Run) error
}

// Hooks are the profile's setup, clean and snapshot scripts.
type Hooks interface {
	Setup(ctx context.Context, vm cloud.VM, logPath string) error
	Clean(ctx context.Context, vm cloud.VM, logPath string) error
	// Snapshot records a VM's state after its job failed or timed out.
	Snapshot(ctx context.Context, vm cloud.VM, logPath string) error
}

// Memo stores a passed job's files so a later run can skip it.
type Memo interface {
	// Store saves paths, relative to dir, under key.
	Store(ctx context.Context, key, dir string, paths []string) error
}
