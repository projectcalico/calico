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
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/projectcalico/calico/hack/cmd/vm-runner/internal/cloud"
	"github.com/projectcalico/calico/hack/cmd/vm-runner/internal/job"
)

func TestPublicKeyFromPrivate(t *testing.T) {
	priv := filepath.Join(t.TempDir(), "id")
	if err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", priv).Run(); err != nil {
		t.Skip("no ssh-keygen:", err)
	}
	want, _ := os.ReadFile(priv + ".pub")
	got, err := publicKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Fields(string(got))[1] != strings.Fields(string(want))[1] {
		t.Errorf("derived %q, want %q", got, want)
	}
}

func TestMaxRunCoversTheDeadline(t *testing.T) {
	key := filepath.Join(t.TempDir(), "id.pub")
	_ = os.WriteFile(key, []byte("ssh-rsa AAAA test\n"), 0o644)
	startup := filepath.Join(t.TempDir(), "startup.sh")
	_ = os.WriteFile(startup, []byte("#!/bin/bash\n"), 0o755)
	f := runFlags{startupScript: startup, prefix: "fv", vms: 1, arch: "amd64", imageFamily: "i", setup: startup,
		regions: "us-central1", deadline: time.Now().Add(6 * time.Hour).UTC().Format(time.RFC3339),
		odTypes: "n2-standard-4", spotTypes: "n2-standard-4", sshKey: key, model: cloud.Spot, maxRun: 4 * time.Hour}
	_, spec, err := buildConfig(f)
	if err != nil {
		t.Fatal(err)
	}
	if spec.MaxRunDuration < 6*time.Hour {
		t.Errorf("max run %v ends before the deadline", spec.MaxRunDuration)
	}
}

func TestUTOnlyLaneHasJobs(t *testing.T) {
	out := filepath.Join(t.TempDir(), "jobs.json")
	if err := felixJobsCmd([]string{"--batches", "0", "--ut", "--out", out}); err != nil {
		t.Fatal(err)
	}
	jobs, err := job.Load(out)
	if err != nil || len(jobs) != 1 || jobs[0].ID != "ut" {
		t.Errorf("jobs %+v, %v; want only ut", jobs, err)
	}
	if err := felixJobsCmd([]string{"--batches", "0", "--out", out}); err == nil {
		t.Error("a lane with no jobs was accepted")
	}
}
