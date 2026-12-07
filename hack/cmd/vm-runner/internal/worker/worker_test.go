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
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/projectcalico/calico/hack/cmd/vm-runner/internal/cloud"
	"github.com/projectcalico/calico/hack/cmd/vm-runner/internal/job"
	"github.com/projectcalico/calico/hack/cmd/vm-runner/internal/testfakes"
)

type stallingMemo struct{}

func (stallingMemo) Store(ctx context.Context, _, _ string, _ []string) error {
	<-ctx.Done()
	return ctx.Err()
}

// passedRun is an attempt whose job passed with a report to memoise.
func passedRun(t *testing.T, layout job.Layout) *attemptRun {
	j := job.Job{ID: "1", MemoKey: "k"}
	if err := os.MkdirAll(layout.ReportDir(j.ID), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(layout.ReportDir(j.ID), "r.xml"), []byte("<testsuite/>"), 0o644); err != nil {
		t.Fatal(err)
	}
	return &attemptRun{a: Assignment{Job: j, Attempt: 1}, run: job.Run{Job: j, Attempt: 1}, prefix: "[1]"}
}

// A stalled cache store mustn't keep a passed job's VM out of the pool.
func TestStalledMemoStoreIsBounded(t *testing.T) {
	layout := job.Layout{Dir: t.TempDir()}
	w := New(Config{MemoTimeout: 100 * time.Millisecond}, testfakes.NewCloud(), nil, &testfakes.Hooks{},
		stallingMemo{}, layout, log.New(io.Discard, "", 0))
	done := make(chan struct{})
	go func() {
		w.remember(context.Background(), passedRun(t, layout), false)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("remember was still waiting on the cache store after 5s")
	}
}

// Log mining parses the source as workflow@sha, both always present.
func TestMemoSourceOutsideCINamesNeither(t *testing.T) {
	t.Setenv("CI_WORKFLOW_NAME", "")
	t.Setenv("CI_GIT_SHA", "")
	layout := job.Layout{Dir: t.TempDir()}
	w := New(Config{}, testfakes.NewCloud(), nil, &testfakes.Hooks{}, &testfakes.Memo{}, layout, log.New(io.Discard, "", 0))
	w.remember(context.Background(), passedRun(t, layout), false)
	got, _ := os.ReadFile(filepath.Join(layout.JobDir("1"), "batch-memo-source"))
	if want := "unknown@unknown\n"; string(got) != want {
		t.Errorf("memo source %q, want %q", got, want)
	}
}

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
	if o, why, _ := w.windDownAfterStop(ctx, ar); o != job.OutcomePass {
		t.Errorf("%s (%s), want the finished job's pass", o, why)
	}
}
