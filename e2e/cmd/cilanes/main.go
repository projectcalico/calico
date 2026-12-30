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

// cilanes inspects the e2e lanes CI declares, without writing anything.
// `cilanes explain` says why a lane runs or drops each spec, and `cilanes
// check` runs the PR-time lane checks.
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/projectcalico/calico/e2e/pkg/cilanes"
)

const (
	explainUsage = "usage: cilanes explain [-repo-root dir] [-binary path] <lane> [spec]"
	checkUsage   = "usage: cilanes check [-repo-root dir] [-binary path] [-sets dir]"

	quarantineReportUsage = "usage: cilanes quarantine-report [-repo-root dir] [-fail-on-stale]"
)

func main() {
	// With no subcommand, print both usages.
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, explainUsage)
		fmt.Fprintln(os.Stderr, checkUsage)
		fmt.Fprintln(os.Stderr, quarantineReportUsage)
		os.Exit(2)
	}

	var err error
	switch os.Args[1] {
	case "explain":
		err = runExplain(os.Args[2:])
	case "check":
		err = runCheck(os.Args[2:])
	case "quarantine-report":
		err = runQuarantineReport(os.Args[2:])
	default:
		// An unknown subcommand gets the same usage as none.
		fmt.Fprintln(os.Stderr, explainUsage)
		fmt.Fprintln(os.Stderr, checkUsage)
		fmt.Fprintln(os.Stderr, quarantineReportUsage)
		os.Exit(2)
	}

	// Report a failed subcommand and exit non-zero so CI fails.
	if err != nil {
		fmt.Fprintln(os.Stderr, "cilanes:", err)
		os.Exit(1)
	}
}

// runExplain parses the explain flags, then audits the lane the query names
// and prints the result.
func runExplain(args []string) error {
	flags := flag.NewFlagSet("explain", flag.ExitOnError)
	repoRoot := flags.String("repo-root", ".", "path to the repository root")
	binary := flags.String("binary", "e2e/bin/k8s/e2e.test", "e2e test binary, relative to the repo root")
	flags.Usage = func() {
		fmt.Fprintln(os.Stderr, explainUsage)
		flags.PrintDefaults()
	}
	if err := flags.Parse(args); err != nil {
		os.Exit(2)
	}

	// The lane is required, and a spec filter is optional.
	if flags.NArg() < 1 || flags.NArg() > 2 {
		flags.Usage()
		os.Exit(2)
	}

	spec := ""
	if flags.NArg() == 2 {
		spec = flags.Arg(1)
	}

	lanes, err := cilanes.Load(*repoRoot)
	if err != nil {
		return err
	}
	name, lane, err := cilanes.FindLane(lanes, flags.Arg(0))
	if err != nil {
		return err
	}
	bin, err := filepath.Abs(filepath.Join(*repoRoot, *binary))
	if err != nil {
		return err
	}
	audit, err := cilanes.AuditLane(bin, *repoRoot, lane)
	if err != nil {
		return err
	}
	fmt.Print(cilanes.Explain(name, lane, audit, spec))
	return nil
}

// runCheck parses the check flags, runs every lane check against the committed
// test sets, and prints each problem found. It fails when there are any.
func runCheck(args []string) error {
	flags := flag.NewFlagSet("check", flag.ExitOnError)
	repoRoot := flags.String("repo-root", ".", "path to the repository root")
	binary := flags.String("binary", "e2e/bin/k8s/e2e.test", "e2e test binary, relative to the repo root")
	setsDir := flags.String("sets", "e2e/testsets", "committed test sets, relative to the repo root")
	flags.Usage = func() {
		fmt.Fprintln(os.Stderr, checkUsage)
		flags.PrintDefaults()
	}
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		flags.Usage()
		os.Exit(2)
	}

	// Gather what the checks compare: the lanes, the sets committed for them,
	// and every spec the binary defines.
	lanes, err := cilanes.Load(*repoRoot)
	if err != nil {
		return err
	}
	sets, err := cilanes.ResolveSets(lanes)
	if err != nil {
		return err
	}
	audits, err := cilanes.ReadAudits(filepath.Join(*repoRoot, *setsDir), sets)
	if err != nil {
		return err
	}
	floors, err := cilanes.ReadFloors(filepath.Join(*repoRoot, *setsDir))
	if err != nil {
		return err
	}
	bin, err := filepath.Abs(filepath.Join(*repoRoot, *binary))
	if err != nil {
		return err
	}
	specs, err := cilanes.ListSpecs(bin, *repoRoot)
	if err != nil {
		return err
	}

	problems, err := cilanes.CheckLanes(cilanes.CheckInputs{RepoRoot: *repoRoot, Audits: audits, Floors: floors, Specs: specs})
	if err != nil {
		return err
	}

	// Print every problem, then fail if there were any.
	for _, p := range problems {
		fmt.Println(p)
	}
	if len(problems) > 0 {
		return fmt.Errorf("%d lane check problems", len(problems))
	}
	fmt.Printf("%d lanes and %d specs pass every lane check\n", len(sets), len(specs))
	return nil
}

// runQuarantineReport prints the quarantine entries older than the age
// threshold. By default it fails only when it can't read the configs. With
// -fail-on-stale it also fails when an entry is old or undated, which is how
// the scheduled job gets a failure notice into Slack.
func runQuarantineReport(args []string) error {
	flags := flag.NewFlagSet("quarantine-report", flag.ExitOnError)
	repoRoot := flags.String("repo-root", ".", "path to the repository root")
	failOnStale := flags.Bool("fail-on-stale", false, "exit non-zero when any entry is old or undated")
	flags.Usage = func() {
		fmt.Fprintln(os.Stderr, quarantineReportUsage)
		flags.PrintDefaults()
	}
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		flags.Usage()
		os.Exit(2)
	}

	report, err := cilanes.BuildQuarantineReport(*repoRoot, time.Now())
	if err != nil {
		return err
	}
	fmt.Print(report)

	// Old or undated entries fail the run only when asked, so a local run stays
	// a plain listing.
	if *failOnStale && report.NeedsAttention() {
		return fmt.Errorf("%d quarantine entries are old and %d are undated", len(report.Old), len(report.Undated))
	}
	return nil
}
