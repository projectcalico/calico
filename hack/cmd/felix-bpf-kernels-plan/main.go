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

// felix-bpf-kernels-plan writes felix-bpf-kernels' vm-runner jobs file: the
// full kernel matrix, or the full suite on 6.12 alone when no kernel-sensitive
// path changed.  Scheduled runs, and any cron run, always run the matrix, with
// the nightly kernels.
//
// Usage:
//
//	felix-bpf-kernels-plan -out <jobs.json> [-ref-type <type>] [-cron <name>]
//	    [-commit-range <range>] [-kernels <kernels.list>] [-calico-dir <dir>]
//
// CI passes its CI_GIT_REF_TYPE, CI_CRON_NAME and CI_GIT_COMMIT_RANGE; the range
// is diffed in the current directory's git repo.
package main

import (
	"bufio"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"

	"github.com/projectcalico/calico/hack/cmd/vm-runner/jobfile"
)

// jobOverheadMinutes covers a cold host's first job before its DEADLINE starts:
// VM boot, rootfs and kernels.
const jobOverheadMinutes = 6

// Scheduled runs wait for a slow kernel: rhel9.7-jit's hardened JIT alone
// needs about 30m for the largest policy programs.
const scheduledFullDeadline = 45

// The BPF programs, their Go, tests and runner; every kernel runs for these
// unless userspacePackages names the package.
var (
	kernelPrefixes = []string{"felix/bpf-gpl/", "felix/bpf/", "felix/hack/"}
	kernelFiles    = []string{"metadata.mk"}
)

// Map layouts and userspace only, no kernel calls of their own: 6.12 checks them against the programs.
var userspacePackages = []string{
	"allowsources", "arp", "cmd", "consistenthash", "counters", "events", "failsafes", "ifstate",
	"ipfrags", "ipsets", "jump", "mock", "profiling", "proxy", "qos", "routes", "state",
}

type testRange struct{ name, focus string }

// ranges split the suite by test name, longest first.  The last is the others'
// complement, so no new test falls between them.
var ranges = []testRange{
	{"epq", "^Test[EPQ]"},
	{"c", "^TestC"},
	{"n", "^TestN"},
	{"fi", "^Test[F-I]"},
	{"jm", "^Test[J-M]"},
	{"abd", "^Test[ABD]"},
	{"rs", "^Test[RS]"},
	{"tv", "^Test[T-V]"},
	{"rest", "^([^T]|T[^e]|Te[^s]|Tes[^t]|Test[^A-NP-V]|Test$)"},
}

// kernel is a kernels.list line.
type kernel struct {
	name   string
	suites []string
}

// spec is a job before it becomes a command: an id and ut-bpf-kernels' make
// variables.
type spec struct {
	id   string
	vars []string
}

func main() {
	out := flag.String("out", "", "jobs file to write")
	kernelsList := flag.String("kernels", "felix/hack/bpf-kernels/kernels.list", "the kernel matrix")
	calicoDir := flag.String("calico-dir", "calico", "the working copy's directory under the VM's home")
	refType := flag.String("ref-type", "", "the run's ref type; NIGHTLY runs the matrix")
	cron := flag.String("cron", "", "the CronWorkflow that started the run; any runs the matrix")
	commitRange := flag.String("commit-range", "", "the git range whose changes pick the jobs; empty runs the matrix")
	flag.Parse()
	if *out == "" || flag.NArg() != 0 {
		flag.Usage()
		os.Exit(2)
	}
	if err := run(*out, *refType, *cron, *commitRange, *kernelsList, *calicoDir); err != nil {
		fmt.Fprintln(os.Stderr, "felix-bpf-kernels-plan:", err)
		os.Exit(1)
	}
}

func run(out, refType, cron, commitRange, kernelsList, calicoDir string) error {
	kernels, err := readKernels(kernelsList)
	if err != nil {
		return err
	}
	reason, specs := plan(refType, cron, commitRange, gitDiff, kernels)
	fmt.Fprintln(os.Stderr, "felix-bpf-kernels-plan:", reason)
	for _, s := range specs {
		fmt.Fprintln(os.Stderr, " ", s.id, strings.Join(s.vars, " "))
	}
	return jobfile.Write(out, toJobs(specs, calicoDir))
}

// plan picks the jobs and says why.
func plan(refType, cron, commitRange string, diff func(string) ([]string, error), kernels []kernel) (string, []spec) {
	// ArgoCI marks a scheduled CronWorkflow run NIGHTLY; a cron started from a PR keeps PR.
	if refType == "NIGHTLY" {
		return "full matrix with the nightly kernels: scheduled run", scheduledMatrix(kernels)
	}
	if cron != "" {
		return "full matrix with the nightly kernels: cron " + cron, scheduledMatrix(kernels)
	}
	if commitRange == "" {
		return "full matrix: no commit range", matrix(kernels)
	}
	changed, err := diff(commitRange)
	if err != nil {
		return fmt.Sprintf("full matrix: can't diff %s: %v", commitRange, err), matrix(kernels)
	}
	if len(changed) == 0 {
		return "full matrix: no changed paths in " + commitRange, matrix(kernels)
	}
	for _, p := range changed {
		if kernelSensitive(p) {
			return "full matrix: " + p, matrix(kernels)
		}
	}
	return "full suite on 6.12: no kernel-sensitive change in " + commitRange, fullOn("6.12", "8m")
}

func kernelSensitive(path string) bool {
	if !slices.Contains(kernelFiles, path) &&
		!slices.ContainsFunc(kernelPrefixes, func(p string) bool { return strings.HasPrefix(path, p) }) {
		return false
	}
	return !slices.ContainsFunc(userspacePackages, func(p string) bool {
		return strings.HasPrefix(path, "felix/bpf/"+p+"/")
	})
}

// matrix runs every full-suite kernel at once, one job per test range, and the
// load suite in one wave: a second would not fit the job timeout if a kernel
// hangs.  The load job goes fourth, behind the longest ranges.
func matrix(kernels []kernel) []spec {
	// Every full-suite kernel's 3G VM runs at once on the 8-CPU, 32G host.
	return matrixOf(kernels, 10, "PARALLEL="+strconv.Itoa(countSuite(kernels, "full")))
}

// scheduledMatrix adds the nightly kernels to every full job.
func scheduledMatrix(kernels []kernel) []spec {
	var names []string
	for _, k := range kernels {
		if slices.Contains(k.suites, "full") || slices.Contains(k.suites, "nightly") {
			names = append(names, k.name)
		}
	}
	return matrixOf(kernels, scheduledFullDeadline, "PARALLEL="+strconv.Itoa(len(names)), "KERNELS="+strings.Join(names, ","))
}

func matrixOf(kernels []kernel, fullDeadline int, fullVars ...string) []spec {
	var specs []spec
	for i, r := range ranges {
		if i == 3 {
			specs = append(specs, spec{"load", []string{"SUITE=load", "PARALLEL=" + strconv.Itoa(countSuite(kernels, "load")), "DEADLINE=8m"}})
		}
		vars := append([]string{"SUITE=full"}, fullVars...)
		specs = append(specs, spec{"full-" + r.name, append(vars, "DEADLINE="+strconv.Itoa(fullDeadline)+"m", "FOCUS="+r.focus)})
	}
	return specs
}

func fullOn(kernel, deadline string) []spec {
	var specs []spec
	for _, r := range ranges {
		specs = append(specs, spec{"full-" + kernel + "-" + r.name,
			[]string{"SUITE=full", "KERNELS=" + kernel, "DEADLINE=" + deadline, "FOCUS=" + r.focus}})
	}
	return specs
}

func countSuite(kernels []kernel, suite string) int {
	n := 0
	for _, k := range kernels {
		if slices.Contains(k.suites, suite) {
			n++
		}
	}
	return n
}

// toJobs makes each spec a make run in the working copy.  -o: the
// prerequisites come built, and make would otherwise recompile the phony test
// binaries on every VM.  REPO_ROOT: the working copy has no .git to find it from.
func toJobs(specs []spec, calicoDir string) []jobfile.Job {
	var jobs []jobfile.Job
	for _, s := range specs {
		cmd := []string{"make", "-C", calicoDir + "/felix", "-o", "ut-bpf-prereqs", "ut-bpf-kernels",
			"REPO_ROOT=$(HOME)/" + calicoDir}
		for _, v := range s.vars {
			// make expands a command-line variable's value.
			cmd = append(cmd, strings.ReplaceAll(v, "$", "$$"))
		}
		jobs = append(jobs, jobfile.Job{
			ID:             s.id,
			Command:        cmd,
			TimeoutMinutes: timeoutOf(s),
			Outputs:        []string{calicoDir + "/felix/report/kernels"},
		})
	}
	return jobs
}

// timeoutOf gives a job its DEADLINE plus the cold-host overhead, and no less
// than a 10m DEADLINE gets.
func timeoutOf(s spec) int {
	minutes := 10
	for _, v := range s.vars {
		if d, ok := strings.CutPrefix(v, "DEADLINE="); ok {
			if n, err := strconv.Atoi(strings.TrimSuffix(d, "m")); err == nil && n > minutes {
				minutes = n
			}
		}
	}
	return minutes + jobOverheadMinutes
}

func gitDiff(commitRange string) ([]string, error) {
	out, err := exec.Command("git", "diff", "--name-only", commitRange).Output()
	if err != nil {
		return nil, err
	}
	return strings.Fields(string(out)), nil
}

// readKernels parses kernels.list: name, image, suites, netkit, jitharden,
// exclude.
func readKernels(path string) ([]kernel, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	var kernels []kernel
	sc := bufio.NewScanner(f)
	for n := 1; sc.Scan(); n++ {
		fields := strings.Fields(sc.Text())
		if len(fields) == 0 || strings.HasPrefix(fields[0], "#") {
			continue
		}
		if len(fields) != 6 {
			return nil, fmt.Errorf("%s:%d: want 6 fields, got %d", path, n, len(fields))
		}
		kernels = append(kernels, kernel{
			name:   fields[0],
			suites: strings.Split(fields[2], ","),
		})
	}
	return kernels, sc.Err()
}
