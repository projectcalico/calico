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
	"fmt"
	"io"
	"os"
	"testing"
	"time"

	"github.com/projectcalico/calico/hack/cmd/vm-runner/internal/cloud"
	"github.com/projectcalico/calico/hack/cmd/vm-runner/internal/job"
	"github.com/projectcalico/calico/hack/cmd/vm-runner/internal/orchestrator"
	"github.com/projectcalico/calico/hack/cmd/vm-runner/internal/testfakes"
)

type harness struct {
	t       *testing.T
	cfg     Config
	cloud   *testfakes.Cloud
	results *testfakes.Results
	hooks   *testfakes.Hooks
	memo    *testfakes.Memo
	start   time.Time
}

func newHarness(t *testing.T, vms int) *harness {
	t.Helper()
	fc := testfakes.NewCloud()
	return &harness{
		t: t,
		cfg: Config{
			Config: orchestrator.Config{
				PoolConfig: orchestrator.PoolConfig{
					Profile: cloud.Profile{Name: "test", Arch: "amd64", SpotTypes: []string{"c3d-standard-4"},
						OnDemandTypes: []string{"n2-standard-4"}, Model: cloud.Spot},
					Regions: []string{"us-central1"},
					Prefix:  "fv-1",
					VMs:     vms,
				},
				// Real-time intervals; the rest are virtual and scaled.
				WorkerConfig: orchestrator.WorkerConfig{
					PollInterval:         time.Millisecond,
					PreemptCheckInterval: time.Millisecond,
					FetchTimeout:         time.Second,
				},
				Artifacts: t.TempDir(),
				Out:       io.Discard,
			},
			RunID: "run", LaneID: "lane",
		},
		cloud:   fc,
		results: testfakes.NewResults(fc, nil),
		hooks:   &testfakes.Hooks{},
		memo:    &testfakes.Memo{},
	}
}

func (h *harness) run(jobs []job.Job) []job.Record {
	h.t.Helper()
	return h.runCtx(context.Background(), jobs)
}

func (h *harness) runCtx(ctx context.Context, jobs []job.Job) []job.Record {
	h.t.Helper()
	h.start = time.Now()
	start := h.start
	cfg := h.cfg.Config
	cfg.Now = func() time.Time { return start.Add(time.Since(start) * testfakes.TimeScale) }
	o := orchestrator.New(cfg, h.cloud, h.results, h.hooks, h.memo)
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	recs, err := o.Run(ctx, jobs)
	if err != nil {
		h.t.Fatalf("Run: %v", err)
	}
	if ctx.Err() != nil && ctx.Err() == context.DeadlineExceeded {
		h.t.Fatal("Run did not finish")
	}
	if left, _ := h.cloud.ListPool(context.Background(), h.cfg.Prefix); len(left) != 0 {
		h.t.Errorf("VMs left behind: %v", left)
	}
	return recs
}

func fvJobs(n int) []job.Job {
	var jobs []job.Job
	for i := 1; i <= n; i++ {
		jobs = append(jobs, job.Job{ID: fmt.Sprint(i), Command: []string{"make", "fv"}, TimeoutMinutes: 25,
			Outputs: []string{"calico/artifacts"}, MemoKey: fmt.Sprintf("memo/batch-%d", i)})
	}
	return jobs
}

func byID(recs []job.Record) map[string]job.Record {
	m := map[string]job.Record{}
	for _, r := range recs {
		m[r.ID] = r
	}
	return m
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}
