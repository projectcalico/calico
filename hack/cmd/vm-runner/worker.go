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
	"path/filepath"

	"github.com/projectcalico/calico/hack/cmd/vm-runner/internal/cloud"
	"github.com/projectcalico/calico/hack/cmd/vm-runner/internal/job"
	"github.com/projectcalico/calico/hack/cmd/vm-runner/internal/worker"
)

// vmLoop is one VM's goroutine: setup once, then run jobs until retired.
func (r *Runner) vmLoop(ctx context.Context, vm cloud.VM) {
	defer r.loop.Post(func() { r.onWorkerExit(vm.Name) })

	setupLog := r.layout.SetupLogPath(vm.Name)
	err := r.hooks.Setup(ctx, vm, setupLog)
	if ctx.Err() != nil {
		return
	}
	if err != nil {
		r.logf("VM %s (%s %s in %s): setup FAILED: %v; log in %s", vm.Name, vm.Model, vm.Type, vm.Zone, err, filepath.Base(setupLog))
	} else {
		r.logf("VM %s (%s %s in %s): ready.", vm.Name, vm.Model, vm.Type, vm.Zone)
	}
	ok := err == nil
	r.loop.Post(func() { r.onSetup(vm, ok) })
	if err != nil {
		return
	}

	for {
		reply := make(chan *worker.Assignment, 1)
		r.loop.Post(func() { r.onReady(vm.Name, reply) })
		var a *worker.Assignment
		select {
		case a = <-reply:
		case <-ctx.Done():
			// The scheduler may have assigned a job as the context ended; it
			// waits for that job's result, so report it unrun.
			select {
			case a = <-reply:
			default:
			}
			if a != nil {
				id := a.Job.ID
				r.loop.Post(func() { r.onJobDone(vm.Name, id, job.Attempt{}, true, false) })
			}
			return
		}
		if a == nil {
			return
		}
		var res worker.Result
		r.worker.Run(ctx, vm, *a, func(got worker.Result) {
			res = got
			id := a.Job.ID
			r.loop.Post(func() { r.onJobDone(vm.Name, id, got.Attempt, got.Unrun, got.Retire) })
		})
		if res.Retire || ctx.Err() != nil {
			return
		}
		if err := r.hooks.Clean(ctx, vm, r.layout.CleanLogPath(vm.Name)); err != nil && ctx.Err() == nil {
			r.logf("VM %s: clean FAILED, retiring it: %v", vm.Name, err)
			return
		}
	}
}
