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

package worker

import (
	"context"
	"io"
	"log"
	"testing"
	"time"

	"github.com/projectcalico/calico/hack/cmd/vm-runner/internal/cloud"
	"github.com/projectcalico/calico/hack/cmd/vm-runner/internal/job"
	"github.com/projectcalico/calico/hack/cmd/vm-runner/internal/testfakes"
)

func TestJobThatFinishedAsTheRunnerStoppedKeepsItsResult(t *testing.T) {
	fc := testfakes.NewCloud()
	results := testfakes.NewResults(fc, nil)
	layout := job.Layout{Dir: t.TempDir()}
	w := New(Config{PollInterval: time.Millisecond, PollRetryWindow: 2 * time.Minute, FetchTimeout: time.Second},
		fc, results, &testfakes.Hooks{}, &testfakes.Memo{}, layout, log.New(io.Discard, "", 0))
	vm := cloud.VM{Name: "fv-1-1", ID: 1, Model: cloud.Spot}
	fc.VMs[vm.Name] = vm
	j := job.Job{ID: "1", Command: []string{"make", "fv"}, TimeoutMinutes: 25, Outputs: []string{"calico/artifacts"}}
	run := job.Run{Job: j, Attempt: 1}
	if err := results.Start(context.Background(), vm, run); err != nil {
		t.Fatal(err)
	}
	results.Runs[testfakes.RunKey(run)].Polls = 5
	ar := &attemptRun{vm: vm, a: Assignment{Job: j, Attempt: 1}, run: run,
		att: job.Attempt{Start: w.now()}, logPath: layout.LogPath(j.ID), prefix: "[1]"}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if o, why, _ := w.stopped(ctx, ar); o != job.OutcomePass {
		t.Errorf("%s (%s), want the finished job's pass", o, why)
	}
}
