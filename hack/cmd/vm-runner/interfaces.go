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

	"github.com/projectcalico/calico/hack/cmd/vm-runner/internal/cloud"
)

// Hooks are the profile's setup, clean and snapshot scripts.
type Hooks interface {
	Setup(ctx context.Context, vm cloud.VM, logPath string) error
	Clean(ctx context.Context, vm cloud.VM, logPath string) error
	// Snapshot records a VM's state after its job failed or timed out.
	Snapshot(ctx context.Context, vm cloud.VM, logPath string) error
}
