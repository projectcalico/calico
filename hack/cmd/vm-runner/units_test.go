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
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/projectcalico/calico/hack/cmd/vm-runner/internal/cloud"
	"github.com/projectcalico/calico/hack/cmd/vm-runner/internal/job"
	"github.com/projectcalico/calico/hack/cmd/vm-runner/internal/remote"
	"github.com/projectcalico/calico/hack/cmd/vm-runner/jobfile"
)

func TestPreemptLines(t *testing.T) {
	at := time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)
	recs := []job.Record{
		{ID: "1", Outcome: job.OutcomeFail, Attempts: []job.Attempt{{VM: "v1", Outcome: job.OutcomePreempted, PreemptedAt: &at}, {Outcome: job.OutcomeFail}}},
		{ID: "2", Outcome: job.OutcomeLost, Attempts: []job.Attempt{{Outcome: job.OutcomeVMLost}, {Outcome: job.OutcomeVMLost}, {Outcome: job.OutcomeVMLost}}},
		{ID: "3", Outcome: job.OutcomeNotRun, Reason: "lane deadline", Attempts: []job.Attempt{{Outcome: job.OutcomePreempted}}},
		{ID: "4", Outcome: job.OutcomeNotRun, Reason: job.ReasonNoCapacity, Attempts: []job.Attempt{{Outcome: job.OutcomeVMLost}}},
	}
	lines := preemptLines("r", "l", recs)
	if len(lines) != 6 {
		t.Fatalf("%d lines, want 6: %q", len(lines), lines)
	}
	if !strings.HasSuffix(lines[4], "outcome=no-time") || !strings.HasSuffix(lines[5], "outcome=no-capacity") {
		t.Errorf("not-run lines %q", lines[4:])
	}
	if !strings.Contains(lines[0], "at=2026-11-01T12:00:00Z") || !strings.HasSuffix(lines[0], "outcome=retried-fail") {
		t.Errorf("line %q", lines[0])
	}
	if !strings.HasSuffix(lines[3], "outcome=lost") || !strings.Contains(lines[3], "at=unknown") {
		t.Errorf("line %q", lines[3])
	}
}

func TestFelixJobs(t *testing.T) {
	s := felixSettings{CalicoDir: "calico", FVFocus: "BPF", FVSkip: "_BPF_", NFTables: "true", NoPrereqTarget: "fv-no-prereqs", BatchTimeout: 33}
	jobs := felixJobs(s, 3, true, []string{"c4d-standard-4"}, "pr/123/lane")
	if len(jobs) != 4 || jobs[0].ID != "ut" {
		t.Fatalf("jobs %v, want ut first then 3 batches", jobs)
	}
	ut, fv := jobs[0], jobs[2]
	if ut.TimeoutMinutes != 55 || !ut.MemoLogVerdict || !ut.DirtiesVM || ut.ReportPrefix != "felix_ut_" || !reflect.DeepEqual(ut.MachineTypes, []string{"c4d-standard-4"}) {
		t.Errorf("ut job %+v", ut)
	}
	if fv.ID != "2" || fv.TimeoutMinutes != 33 || fv.MemoLogVerdict || fv.DirtiesVM || fv.ReportPrefix != "felix_fv_" || fv.MemoKey != "pr/123/lane/batch-2" {
		t.Errorf("fv job %+v", fv)
	}
	script := fv.Command[2]
	for _, want := range []string{"'FV_BATCHES_TO_RUN=2'", "'FV_NUM_BATCHES=3'", "'GINKGO_FOCUS=BPF'", "'GINKGO_SKIP=_BPF_'", "'FELIX_FV_NFTABLES=true'",
		"rm -rf 'calico/felix/report'", "trap 'collect; exit 143' TERM", "rc=$?; trap - TERM; collect; exit $rc"} {
		if !strings.Contains(script, want) {
			t.Errorf("command %q lacks %q", script, want)
		}
	}
	if !reflect.DeepEqual(fv.Outputs, []string{"calico/artifacts"}) {
		t.Errorf("outputs %v", fv.Outputs)
	}
	if err := jobfile.Validate(jobs); err != nil {
		t.Error(err)
	}
	if strings.Contains(script, "strip-bpf-gpl") {
		t.Error("strip step without FV_STRIP_BPF_GPL")
	}
	s.StripBPFGPLObjects = true
	if !strings.Contains(felixJobs(s, 1, false, nil, "")[0].Command[2], "strip-bpf-gpl-objects' || exit 1") {
		t.Error("no strip step with FV_STRIP_BPF_GPL")
	}
}

type fakeCache struct{ have map[string]bool }

func (f fakeCache) HasKey(key string) bool { return f.have[key] }

func (f fakeCache) Restore(key, dir string) error {
	id := key[strings.LastIndex(key, "batch-")+len("batch-"):]
	if err := os.MkdirAll(filepath.Join(dir, id, "report"), 0o755); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, id, "report", "x.xml"), nil, 0o644)
}

// The slowest batches take about 19 minutes on c4d, 30 on c3 and 33 on c3d,
// so a lane that falls back to them must not time them out.
func TestFelixEnvBatchTimeout(t *testing.T) {
	t.Setenv("FV_BATCH_TIMEOUT_MINUTES", "")
	s, err := felixEnv()
	if err != nil || s.BatchTimeout < 40 {
		t.Errorf("default batch timeout %d (err %v), want room for a 33-minute batch", s.BatchTimeout, err)
	}
	t.Setenv("FV_BATCH_TIMEOUT_MINUTES", "70")
	if s, err := felixEnv(); err != nil || s.BatchTimeout != 70 {
		t.Errorf("FV_BATCH_TIMEOUT_MINUTES=70 gave %d (err %v)", s.BatchTimeout, err)
	}
	for _, bad := range []string{"0", "-5", "forty"} {
		t.Setenv("FV_BATCH_TIMEOUT_MINUTES", bad)
		if _, err := felixEnv(); err == nil {
			t.Errorf("FV_BATCH_TIMEOUT_MINUTES=%q accepted", bad)
		}
	}
}

func TestSkipCached(t *testing.T) {
	jobs := felixJobs(felixSettings{CalicoDir: "calico"}, 3, false, nil, "p")
	left, cached := skipCached(jobs, t.TempDir(), fakeCache{have: map[string]bool{"p/batch-2": true}})
	if len(left) != 2 || !reflect.DeepEqual(cached, []string{"2"}) {
		t.Errorf("left %d jobs, cached %v", len(left), cached)
	}
}

func TestBuildConfig(t *testing.T) {
	key := filepath.Join(t.TempDir(), "id.pub")
	_ = os.WriteFile(key, []byte("ssh-rsa AAAA test\n"), 0o644)
	startup := filepath.Join(t.TempDir(), "startup.sh")
	_ = os.WriteFile(startup, []byte("#!/bin/bash\n"), 0o755)
	ok := runFlags{startupScript: startup, prefix: "fv", vms: 4, arch: "amd64", imageFamily: "ubuntu-2404-lts-amd64", setup: startup,
		regions: "us-central1 us-east1", deadline: "2026-11-27T12:00:00Z", odTypes: "n2-standard-4",
		spotTypes: "c4d-standard-4", sshKey: key, model: cloud.Spot, labels: "a=b,c=d", profile: "Ubuntu 24.04"}
	cfg, spec, err := buildConfig(ok)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(cfg.Regions, []string{"us-central1", "us-east1"}) || spec.Labels["c"] != "d" || spec.Labels["ci-profile"] != "ubuntu-24-04" {
		t.Errorf("cfg %+v spec %+v", cfg, spec)
	}
	if spec.NestedVirtualization {
		t.Error("nested virtualization on by default")
	}
	if spec.ServiceAccount != "" {
		t.Errorf("--service-account= became %q", spec.ServiceAccount)
	}
	withSA := ok
	withSA.serviceAccount = "sa@p.iam.gserviceaccount.com"
	if _, spec, err := buildConfig(withSA); err != nil || spec.ServiceAccount != withSA.serviceAccount {
		t.Errorf("--service-account: spec %+v, %v", spec, err)
	}
	exact := ok
	exact.imageFamily, exact.image = "", "ci-base-1-2-3"
	if _, spec, err := buildConfig(exact); err != nil || spec.Profile.Image != "ci-base-1-2-3" {
		t.Errorf("--image: spec %+v, %v", spec, err)
	}
	nested := ok
	nested.nestedVirt = true
	if _, spec, err := buildConfig(nested); err != nil || !spec.NestedVirtualization {
		t.Errorf("--nested-virtualization: spec %+v, %v", spec, err)
	}
	for name, mod := range map[string]func(*runFlags){
		"arm type on amd64": func(f *runFlags) { f.spotTypes = "t2a-standard-4" },
		"no deadline":       func(f *runFlags) { f.deadline = "" },
		"bad model":         func(f *runFlags) { f.model = "PREEMPTIBLE" },
		"cap below pool":    func(f *runFlags) { f.totalCap = 2 },
		"no regions":        func(f *runFlags) { f.regions = " " },
		"no startup script": func(f *runFlags) { f.startupScript = "" },
		"no image":          func(f *runFlags) { f.imageFamily = "" },
		"setup not a file":  func(f *runFlags) { f.setup = "./typo" },
	} {
		f := ok
		mod(&f)
		if _, _, err := buildConfig(f); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// isolatedCache fails a restore whose directory already holds another job.
type isolatedCache struct{ fakeCache }

func (c isolatedCache) Restore(key, dir string) error {
	if ents, _ := os.ReadDir(dir); len(ents) > 0 {
		return fmt.Errorf("restore into shared %s", dir)
	}
	return c.fakeCache.Restore(key, dir)
}

func TestSkipCachedRestoresAlone(t *testing.T) {
	jobs := felixJobs(felixSettings{CalicoDir: "calico"}, 4, false, nil, "p")
	dir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(dir, "1", "stale"), 0o755)
	have := map[string]bool{"p/batch-1": true, "p/batch-2": true, "p/batch-3": true, "p/batch-4": true}
	left, cached := skipCached(jobs, dir, isolatedCache{fakeCache{have: have}})
	if len(left) != 0 || len(cached) != 4 {
		t.Errorf("left %d jobs, cached %v", len(left), cached)
	}
	ents, _ := os.ReadDir(dir)
	if len(ents) != 4 {
		t.Errorf("dir holds %d entries; want the 4 jobs and no temp dirs", len(ents))
	}
	if _, err := os.Stat(filepath.Join(dir, "1", "stale")); err == nil {
		t.Error("an earlier copy of a job survived its restore")
	}
}

// CI can provide the artifact CLI as an exported shell function that adds
// the credentials, with no binary of that name to exec; elsewhere it is a
// plain binary. Every memo call must work with either.
func TestArtifactCLIAsFunctionOrBinary(t *testing.T) {
	const script = `echo "$@" >> "$MEMO_MARK"; [ "$2" != has_key ] || [ "$3" = hit ]`
	for _, asFunction := range []bool{true, false} {
		t.Run(map[bool]string{true: "function", false: "binary"}[asFunction], func(t *testing.T) {
			dir := t.TempDir()
			mark := filepath.Join(dir, "calls")
			t.Setenv("MEMO_MARK", mark)
			if asFunction {
				t.Setenv("PATH", "/usr/bin:/bin")
				t.Setenv("BASH_FUNC_artifact%%", "() {  "+script+"; }")
			} else {
				bin := t.TempDir()
				if err := os.WriteFile(filepath.Join(bin, "artifact"), []byte("#!/bin/bash\n"+script+"\n"), 0o755); err != nil {
					t.Fatal(err)
				}
				t.Setenv("PATH", bin+":/usr/bin:/bin")
				t.Setenv("BASH_FUNC_artifact%%", "")
			}
			if err := (remote.ArtifactMemo{}).Store(context.Background(), "k/batch-1", dir, []string{"1", "2"}); err != nil {
				t.Fatalf("Store: %v", err)
			}
			if !(artifactCache{}).HasKey("hit") {
				t.Error("HasKey missed a stored key")
			}
			if (artifactCache{}).HasKey("miss") {
				t.Error("HasKey found a key never stored")
			}
			if err := (artifactCache{}).Restore("k/batch-1", filepath.Join(dir, "r")); err != nil {
				t.Fatalf("Restore: %v", err)
			}
			want := "cache store k/batch-1 1 2\ncache has_key hit\ncache has_key miss\ncache restore k/batch-1\n"
			if got, _ := os.ReadFile(mark); string(got) != want {
				t.Errorf("artifact calls:\n%s\nwant:\n%s", got, want)
			}
		})
	}
}

// A hung cache CLI would stall the lane before any deadline applies.
func TestArtifactCacheCallsShareADeadline(t *testing.T) {
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "artifact"), []byte("#!/bin/bash\nsleep 60\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+":/usr/bin:/bin")
	t.Setenv("BASH_FUNC_artifact%%", "")
	c := artifactCache{deadline: time.Now().Add(time.Second)}
	if c.HasKey("k") {
		t.Error("a hung has_key counted as a hit")
	}
	// The first call spent the deadline, so this one must give up at once.
	start := time.Now()
	if err := c.Restore("k", t.TempDir()); err == nil {
		t.Error("a hung restore succeeded")
	}
	if d := time.Since(start); d > 500*time.Millisecond {
		t.Errorf("restore took %v after the shared deadline passed", d)
	}
}
