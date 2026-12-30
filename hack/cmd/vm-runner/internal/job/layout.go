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

package job

import (
	"encoding/xml"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/projectcalico/calico/hack/cmd/vm-runner/jobfile"
)

// Layout's names and layout are a contract with the consumers of
// the artifacts directory; don't rename them.
type Layout struct {
	Dir string
}

func (a Layout) LogPath(id string) string {
	return filepath.Join(a.Dir, "test-"+jobfile.LogID(id)+".log")
}

func (a Layout) FailedLogPath(id string) string {
	return filepath.Join(a.Dir, "test-"+jobfile.LogID(id)+"-FAILED.log")
}

// LostLogPath is the k-th lost attempt's log: -PREEMPTED, then -PREEMPTED-2...
func (a Layout) LostLogPath(id string, k int) string {
	suffix := "-PREEMPTED"
	if k > 1 {
		suffix += fmt.Sprintf("-%d", k)
	}
	return filepath.Join(a.Dir, "test-"+jobfile.LogID(id)+suffix+".log")
}

func (a Layout) JobDir(id string) string {
	return filepath.Join(a.Dir, id)
}

func (a Layout) ReportDir(id string) string {
	return filepath.Join(a.Dir, id, "report")
}

func (a Layout) SetupLogPath(vmName string) string {
	return filepath.Join(a.Dir, "configure-vm-"+vmSuffix(vmName)+".log")
}

func (a Layout) CleanLogPath(vmName string) string {
	return filepath.Join(a.Dir, "clean-vm-"+vmSuffix(vmName)+".log")
}

func (a Layout) SerialLogPath(id string, attempt int) string {
	return filepath.Join(a.Dir, fmt.Sprintf("vm-serial-%s-%d.log", jobfile.LogID(id), attempt))
}

func (a Layout) SnapshotLogPath(id string, attempt int) string {
	return filepath.Join(a.Dir, fmt.Sprintf("vm-snapshot-%s-%d.log", jobfile.LogID(id), attempt))
}

func (a Layout) LateSerialLogPath(id string, attempt int) string {
	return filepath.Join(a.Dir, fmt.Sprintf("vm-serial-%s-%d-late.log", jobfile.LogID(id), attempt))
}

func vmSuffix(name string) string {
	return name[strings.LastIndex(name, "-")+1:]
}

// WriteOutcome leaves a finished job's files as their consumers expect: a
// failed job's log under its FAILED name, and a failing JUnit report when the
// job left none.
func (a Layout) WriteOutcome(j Job, outcome Outcome, reason string, elapsed time.Duration) error {
	if outcome == OutcomePass {
		return nil
	}
	id := j.ID
	if _, err := os.Stat(a.LogPath(id)); err == nil {
		_ = os.Rename(a.LogPath(id), a.FailedLogPath(id))
	}
	if HasFailingReport(a.ReportDir(id)) {
		return nil
	}
	msg := fmt.Sprintf("Job %s ended %s", id, outcome)
	if reason != "" {
		msg += ": " + reason
	}
	return WriteSyntheticJUnit(a.ReportDir(id), j, string(outcome), msg, true, elapsed)
}

// WriteSyntheticJUnit reports a job's final outcome when it has no real report.
func WriteSyntheticJUnit(dir string, job Job, outcome, message string, failed bool, elapsed time.Duration) error {
	id := job.ID
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	type failure struct {
		Message string `xml:"message,attr"`
		Text    string `xml:",chardata"`
	}
	type testcase struct {
		Name      string   `xml:"name,attr"`
		Classname string   `xml:"classname,attr"`
		Time      string   `xml:"time,attr"`
		Failure   *failure `xml:"failure,omitempty"`
	}
	type testsuite struct {
		Name      string     `xml:"name,attr"`
		Tests     int        `xml:"tests,attr"`
		Failures  int        `xml:"failures,attr"`
		Errors    int        `xml:"errors,attr"`
		Time      string     `xml:"time,attr"`
		Testcases []testcase `xml:"testcase"`
	}
	type testsuites struct {
		XMLName xml.Name    `xml:"testsuites"`
		Suites  []testsuite `xml:"testsuite"`
	}
	secs := fmt.Sprintf("%.0f", elapsed.Seconds())
	tc := testcase{Name: fmt.Sprintf("batch %s %s", id, outcome), Classname: "ci.vm-runner", Time: secs}
	failures := 0
	if failed {
		tc.Failure = &failure{Message: message, Text: message}
		failures = 1
	}
	doc := testsuites{Suites: []testsuite{{
		Name: "batch-" + id, Tests: 1, Failures: failures, Time: secs, Testcases: []testcase{tc},
	}}}
	out, err := xml.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	name := fmt.Sprintf("%svm-runner_%s_%s.xml", job.ReportPrefix, outcome, jobfile.LogID(id))
	return os.WriteFile(filepath.Join(dir, name), append([]byte(xml.Header), append(out, '\n')...), 0o644)
}

// HasFailingReport says whether a JUnit report in dir already records a
// failure; partial reports from a hung or killed job may show only passes.
func HasFailingReport(dir string) bool {
	matches, _ := filepath.Glob(filepath.Join(dir, "*.xml"))
	for _, m := range matches {
		data, err := os.ReadFile(m)
		if err == nil && (strings.Contains(string(data), "<failure") || strings.Contains(string(data), "<error")) {
			return true
		}
	}
	return false
}

func HasReports(dir string) bool {
	matches, _ := filepath.Glob(filepath.Join(dir, "*.xml"))
	return len(matches) > 0
}

func AppendFile(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}
