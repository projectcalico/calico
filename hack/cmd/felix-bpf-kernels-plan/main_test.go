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
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/projectcalico/calico/hack/cmd/vm-runner/jobfile"
)

const kernelsList = "../../../felix/hack/bpf-kernels/kernels.list"

func realKernels(t *testing.T) []kernel {
	t.Helper()
	kernels, err := readKernels(kernelsList)
	if err != nil {
		t.Fatal(err)
	}
	return kernels
}

func ids(specs []spec) []string {
	var out []string
	for _, s := range specs {
		out = append(out, s.id)
	}
	return out
}

func isMatrix(specs []spec) bool {
	return len(specs) == len(ranges)+1 && slices.Contains(ids(specs), "load") &&
		!slices.ContainsFunc(specs, func(s spec) bool { return slices.ContainsFunc(s.vars, isKernels) })
}

func is612(specs []spec) bool {
	return len(specs) == len(ranges) && !slices.ContainsFunc(specs, func(s spec) bool {
		return !slices.Contains(s.vars, "KERNELS=6.12") || !slices.Contains(s.vars, "DEADLINE=8m")
	})
}

func isKernels(v string) bool { return strings.HasPrefix(v, "KERNELS=") }

func diffOf(paths ...string) func(string) ([]string, error) {
	return func(string) ([]string, error) { return paths, nil }
}

func TestPlanByChangedPaths(t *testing.T) {
	kernels := realKernels(t)
	for _, p := range []string{
		"felix/bpf-gpl/tc.c", "felix/bpf/polprog/pol_prog_builder.go", "felix/bpf/asm/asm.go",
		"felix/bpf/hook/load.go", "felix/bpf/libbpf/libbpf.go", "felix/bpf/tc/attach.go", "felix/bpf/xdp/attach.go",
		"felix/bpf/attach.go", "felix/bpf/bpf.go", "felix/bpf/bpf_syscall.go", "felix/bpf/bpf_syscall.h",
		"felix/bpf/filter/filter.go", "felix/bpf/nat/connecttime.go", "felix/bpf/conntrack/bpf_scanner.go",
		"felix/bpf/maps/maps.go", "felix/bpf/maps/syscall.go", "felix/bpf/ringbuf/ringbuf.go",
		"felix/bpf/ut/nat_test.go", "felix/bpf/bpf_test.go", "felix/bpf/bpf_defs.go", "felix/bpf/newpkg/new.go",
		"felix/hack/bpf-kernels/kernels.list", "felix/hack/run-ut-bpf", "metadata.mk",
	} {
		if reason, specs := plan("PR", "", "a...b", diffOf(p), kernels); !isMatrix(specs) {
			t.Errorf("%s: %s, %v; want the matrix", p, reason, ids(specs))
		}
	}
	for _, p := range []string{
		"felix/bpf/ipsets/map.go", "felix/bpf/proxy/syncer.go", "felix/bpf/routes/map.go", "felix/bpf/state/map.go",
		".semaphore/vms/run-vm-runner", "felix/.semaphore/clean-fv-vm", "hack/cmd/vm-runner/main.go",
		"hack/cmd/felix-bpf-kernels-plan/main.go", ".argoci/modules/20-felix-bpf-kernels.yaml", "felix/Makefile", "lib.Makefile",
	} {
		if reason, specs := plan("PR", "", "a...b", diffOf(p), kernels); !is612(specs) {
			t.Errorf("%s: %s, %v; want 6.12 alone", p, reason, ids(specs))
		}
	}
}

func TestPlanForMixedChanges(t *testing.T) {
	kernels := realKernels(t)
	reason, specs := plan("PR", "", "a...b", diffOf("felix/bpf/ipsets/map.go", "felix/bpf/polprog/pol_prog_builder.go"), kernels)
	if !isMatrix(specs) || !strings.Contains(reason, "felix/bpf/polprog/pol_prog_builder.go") {
		t.Errorf("%s, %v; want the matrix, naming polprog", reason, ids(specs))
	}
	if _, specs := plan("PR", "", "a...b", diffOf("felix/bpf/ipsets/map.go", "felix/bpf/proxy/syncer.go", "felix/Makefile"), kernels); !is612(specs) {
		t.Errorf("userspace paths together: %v; want 6.12 alone", ids(specs))
	}
}

func TestPlanWithoutAUsableRange(t *testing.T) {
	kernels := realKernels(t)
	for name, tc := range map[string]struct {
		rng  string
		diff func(string) ([]string, error)
	}{
		"no range":        {"", diffOf("felix/bpf/ipsets/map.go")},
		"diff fails":      {"a...b", func(string) ([]string, error) { return nil, errors.New("no base") }},
		"nothing changed": {"a...b", diffOf()},
	} {
		if reason, specs := plan("PR", "", tc.rng, tc.diff, kernels); !isMatrix(specs) {
			t.Errorf("%s: %s, %v; want the matrix", name, reason, ids(specs))
		}
	}
}

func TestScheduledRunAddsTheNightlyKernels(t *testing.T) {
	kernels := realKernels(t)
	reason, specs := plan("NIGHTLY", "", "a...b", diffOf("felix/bpf/ipsets/map.go"), kernels)
	if len(specs) != len(ranges)+1 {
		t.Fatalf("%s, %v; want the matrix's jobs", reason, ids(specs))
	}
	var want []string
	for _, k := range kernels {
		if slices.Contains(k.suites, "full") || slices.Contains(k.suites, "nightly") {
			want = append(want, k.name)
		}
	}
	if !slices.Contains(want, "bpf-next") {
		t.Fatalf("kernels.list has no nightly bpf-next: %v", want)
	}
	for _, s := range specs {
		if s.id == "load" {
			if slices.ContainsFunc(s.vars, isKernels) {
				t.Errorf("load job pins kernels: %v", s.vars)
			}
			continue
		}
		if !slices.Contains(s.vars, "KERNELS="+strings.Join(want, ",")) || !slices.Contains(s.vars, "PARALLEL="+strconv.Itoa(len(want))) {
			t.Errorf("%s: %v; want KERNELS=%v", s.id, s.vars, want)
		}
	}
}

func TestPRMatrixLeavesOutTheNightlyKernels(t *testing.T) {
	_, specs := plan("PR", "", "", nil, realKernels(t))
	for _, s := range specs {
		if slices.Contains(s.vars, "KERNELS=bpf-next") || slices.ContainsFunc(s.vars, isKernels) {
			t.Errorf("%s pins kernels on a PR: %v", s.id, s.vars)
		}
	}
}

func TestScheduledRunsWaitLongerForFullJobs(t *testing.T) {
	kernels := realKernels(t)
	for refType, want := range map[string][2]string{"PR": {"DEADLINE=10m", "16"}, "NIGHTLY": {"DEADLINE=45m", "51"}} {
		_, specs := plan(refType, "", "", nil, kernels)
		for _, j := range toJobs(specs, "calico") {
			if j.ID == "load" {
				if j.TimeoutMinutes != 16 {
					t.Errorf("%s load: timeout %d, want 16", refType, j.TimeoutMinutes)
				}
				continue
			}
			if !slices.Contains(j.Command, want[0]) || strconv.Itoa(j.TimeoutMinutes) != want[1] {
				t.Errorf("%s %s: %v, timeout %d; want %s, %s", refType, j.ID, j.Command, j.TimeoutMinutes, want[0], want[1])
			}
		}
	}
}

func TestCronRunMatchesTheScheduledRun(t *testing.T) {
	kernels := realKernels(t)
	reason, specs := plan("PR", "calico-nightly", "a...b", diffOf("felix/bpf/ipsets/map.go"), kernels)
	_, want := plan("NIGHTLY", "", "a...b", diffOf("felix/bpf/ipsets/map.go"), kernels)
	if !slices.EqualFunc(specs, want, func(a, b spec) bool { return a.id == b.id && slices.Equal(a.vars, b.vars) }) ||
		!strings.Contains(reason, "calico-nightly") {
		t.Errorf("%s, %v; want the scheduled run's jobs, naming the cron", reason, ids(specs))
	}
}

func TestMatrixSizesFromKernelsList(t *testing.T) {
	kernels := []kernel{{name: "a", suites: []string{"load", "full"}}, {name: "b", suites: []string{"load"}}, {name: "c", suites: []string{"survey"}}}
	for _, s := range matrix(kernels) {
		want := "PARALLEL=1"
		if s.id == "load" {
			want = "PARALLEL=2"
		}
		if !slices.Contains(s.vars, want) {
			t.Errorf("%s: %v, want %s", s.id, s.vars, want)
		}
	}
	if got := ids(matrix(kernels))[3]; got != "load" {
		t.Errorf("fourth job %s, want load behind the longest ranges", got)
	}
}

// Every BPF test runs in exactly one job of a split, and so does any name a
// new test could take.
func TestRangesPartitionTheTests(t *testing.T) {
	names := map[string]bool{}
	testFunc := regexp.MustCompile(`(?m)^func (Test\w*)\(`)
	err := filepath.WalkDir("../../../felix/bpf", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, "_test.go") {
			return err
		}
		src, err := os.ReadFile(p)
		for _, m := range testFunc.FindAllStringSubmatch(string(src), -1) {
			names[m[1]] = true
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(names) < 100 {
		t.Fatalf("found %d BPF tests; is the path right?", len(names))
	}
	for c := ' '; c <= '~'; c++ {
		names["Test"+string(c)+"x"] = true
	}
	for _, n := range []string{"Test", "Testx", "Tx", "BenchmarkX", "ExampleX"} {
		names[n] = true
	}
	for n := range names {
		var in []string
		for _, r := range ranges {
			if regexp.MustCompile(r.focus).MatchString(n) {
				in = append(in, r.name)
			}
		}
		if len(in) != 1 {
			t.Errorf("%s is in ranges %v, want exactly one", n, in)
		}
	}
}

func TestJobsAreValidMakeRuns(t *testing.T) {
	kernels := realKernels(t)
	_, specs := plan("NIGHTLY", "", "", nil, kernels)
	jobs := toJobs(specs, "calico")
	if err := jobfile.Validate(jobs); err != nil {
		t.Fatal(err)
	}
	want := []string{"make", "-C", "calico/felix", "-o", "ut-bpf-prereqs", "ut-bpf-kernels", "REPO_ROOT=$(HOME)/calico"}
	for _, j := range jobs {
		if !slices.Equal(j.Command[:len(want)], want) || !slices.Equal(j.Outputs, []string{"calico/felix/report/kernels"}) {
			t.Errorf("job %s: %v -> %v", j.ID, j.Command, j.Outputs)
		}
	}
	if got := toJobs([]spec{{"x", []string{"FOCUS=a$"}}}, "calico")[0].Command; got[len(got)-1] != "FOCUS=a$$" {
		t.Errorf("a $ reaches make as %q, want it escaped", got[len(got)-1])
	}
}

func TestMatrixAnd612SplitByTheSameRanges(t *testing.T) {
	focus := func(specs []spec) []string {
		var out []string
		for _, s := range specs {
			for _, v := range s.vars {
				if strings.HasPrefix(v, "FOCUS=") {
					out = append(out, v)
				}
			}
		}
		slices.Sort(out)
		return out
	}
	kernels := realKernels(t)
	if m, s := focus(matrix(kernels)), focus(fullOn("6.12", "8m")); !slices.Equal(m, s) {
		t.Errorf("matrix %v, 6.12 %v", m, s)
	}
}

func TestGitDiff(t *testing.T) {
	repo := t.TempDir()
	git := func(args ...string) string {
		cmd := exec.Command("git", append([]string{"-C", repo, "-c", "user.name=t", "-c", "user.email=t@t"}, args...)...)
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("git %v: %v", args, err)
		}
		return strings.TrimSpace(string(out))
	}
	git("init", "-q")
	git("commit", "-q", "--allow-empty", "-m", "base")
	base := git("rev-parse", "HEAD")
	if err := os.MkdirAll(filepath.Join(repo, "felix/bpf/maps"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "felix/bpf/maps/maps.go"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	git("add", ".")
	git("commit", "-q", "-m", "change")
	t.Chdir(repo)
	if got, err := gitDiff(base + "...HEAD"); err != nil || !slices.Equal(got, []string{"felix/bpf/maps/maps.go"}) {
		t.Errorf("got %v, %v", got, err)
	}
	if _, err := gitDiff("0123456789abcdef0123456789abcdef01234567...HEAD"); err == nil {
		t.Error("a range with a missing base diffed")
	}
}

func TestRunWritesTheJobsFile(t *testing.T) {
	out := filepath.Join(t.TempDir(), "jobs.json")
	if err := run(out, "NIGHTLY", "", "", kernelsList, "calico-private"); err != nil {
		t.Fatal(err)
	}
	jobs, err := jobfile.Load(out)
	if err != nil {
		t.Fatal(err)
	}
	if len(jobs) != len(ranges)+1 {
		t.Errorf("%d jobs, want the matrix's %d", len(jobs), len(ranges)+1)
	}
	for _, j := range jobs {
		if !slices.Contains(j.Command, "calico-private/felix") || !slices.Contains(j.Command, "REPO_ROOT=$(HOME)/calico-private") {
			t.Errorf("job %s does not run in calico-private: %v", j.ID, j.Command)
		}
	}
}

func TestBadKernelsListFails(t *testing.T) {
	p := filepath.Join(t.TempDir(), "kernels.list")
	if err := os.WriteFile(p, []byte("# comment\n6.12 image load,full yes\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := readKernels(p); err == nil || !strings.Contains(err.Error(), ":2:") {
		t.Errorf("got %v, want an error naming line 2", err)
	}
}
