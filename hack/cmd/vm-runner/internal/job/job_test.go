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
	"strings"
	"testing"
)

func TestLogVerdict(t *testing.T) {
	for _, tc := range []struct {
		name, log string
		want      Outcome
	}{
		{"ginkgo pass", "Ran 10 of 12 Specs\nSUCCESS! -- 10 Passed | 0 Failed\nPASS\n", OutcomePass},
		{"ginkgo fail", "FAIL! -- 9 Passed | 1 Failed\n", OutcomeFail},
		{"coloured", "\x1b[1m\x1b[32mSUCCESS!\x1b[0m -- 3 Passed\n", OutcomePass},
		{"gotestsum pass", "DONE 812 tests, 3 skipped in 1020.4s\n", OutcomePass},
		{"gotestsum fail", "DONE 812 tests, 2 failures in 1020.4s\n", OutcomeFail},
		{"gotestsum one failure", "DONE 812 tests, 1 failure in 1020.4s\n", OutcomeFail},
		{"gotestsum one error", "DONE 812 tests, 1 error in 1020.4s\n", OutcomeFail},
		{"last summary wins", "SUCCESS! -- 1 Passed\nFAIL! -- 0 Passed | 1 Failed\n", OutcomeFail},
		{"mid-run PASS is not a verdict", "--- PASS: TestFoo (0.1s)\nPASS\nok  felix/calc\n", ""},
		{"nothing", "building...\n", ""},
	} {
		if got := LogVerdict([]byte(tc.log), 1); got != tc.want {
			t.Errorf("%s: got %q, want %q", tc.name, got, tc.want)
		}
	}

	// A command running two suites is finished only after both summaries,
	// however far apart they are.
	first := "DONE 40 tests in 12.0s\n" + strings.Repeat("PASS bpf/ut.TestX\n", 5000)
	for _, tc := range []struct {
		name, log string
		want      Outcome
	}{
		{"first suite only", first, ""},
		{"both passed", first + "DONE 2000 tests in 900.0s\n", OutcomePass},
		{"second failed", first + "DONE 2000 tests, 1 failure in 900.0s\n", OutcomeFail},
		{"first failed", "DONE 40 tests, 2 failures in 12.0s\nDONE 2000 tests in 900.0s\n", OutcomeFail},
	} {
		if got := LogVerdict([]byte(tc.log), 2); got != tc.want {
			t.Errorf("%s: got %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestIsMonitored(t *testing.T) {
	if !IsMonitored("FV-TEST-START: foo") || !IsMonitored("FAIL! -- 1 Failed") {
		t.Error("summary lines not echoed")
	}
	if IsMonitored("DecodeFailure: blah") || IsMonitored("just a line") {
		t.Error("noise echoed")
	}
}

func TestOutputNames(t *testing.T) {
	a := Layout{Dir: "a"}
	for got, want := range map[string]string{
		a.LogPath("3"):           "a/test-003.log",
		a.FailedLogPath("ut"):    "a/test-ut-FAILED.log",
		a.LostLogPath("12", 1):   "a/test-012-PREEMPTED.log",
		a.LostLogPath("12", 2):   "a/test-012-PREEMPTED-2.log",
		a.SetupLogPath("fv-1-7"): "a/configure-vm-7.log",
		a.ReportDir("3"):         "a/3/report",
	} {
		if got != want {
			t.Errorf("got %s, want %s", got, want)
		}
	}
}

func TestFirstSuiteFailureSettlesAMultiSuiteJob(t *testing.T) {
	// make stops after the failing first suite, so the second never prints.
	if got := LogVerdict([]byte("DONE 40 tests, 1 failure in 12.0s\n"), 2); got != OutcomeFail {
		t.Errorf("got %q, want fail", got)
	}
}

func TestUnsafeJobIDsAreRefused(t *testing.T) {
	for _, id := range []string{"bpf ut", "a/../x", ".hidden", "x;rm"} {
		if err := Validate([]Job{{ID: id, Command: []string{"x"}, TimeoutMinutes: 1}}); err == nil {
			t.Errorf("id %q accepted", id)
		}
	}
	if err := Validate([]Job{{ID: "ut-1.b_2", Command: []string{"x"}, TimeoutMinutes: 1}}); err != nil {
		t.Error(err)
	}
}

func TestJobIDsSharingALogNameAreRefused(t *testing.T) {
	jobs := []Job{{ID: "7", Command: []string{"x"}, TimeoutMinutes: 1}, {ID: "007", Command: []string{"x"}, TimeoutMinutes: 1}}
	if err := Validate(jobs); err == nil {
		t.Error("ids 7 and 007 accepted")
	}
}
