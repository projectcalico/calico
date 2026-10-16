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

package runonvm

import (
	"context"
	"errors"
	"testing"
)

func TestSplitPair(t *testing.T) {
	for _, tc := range []struct {
		in   string
		a, b string
		ok   bool
	}{
		{"local:remote", "local", "remote", true},
		{"/a/b:/c/d", "/a/b", "/c/d", true},
		// Splits on the FIRST colon, so a remote path may contain one.
		{"VAR:/tmp/x:y", "VAR", "/tmp/x:y", true},
		{"", "", "", false},
		{"nocolon", "", "", false},
	} {
		a, b, ok := splitPair(tc.in)
		if a != tc.a || b != tc.b || ok != tc.ok {
			t.Errorf("splitPair(%q) = (%q, %q, %v), want (%q, %q, %v)",
				tc.in, a, b, ok, tc.a, tc.b, tc.ok)
		}
	}
}

// fakeChecker answers Preempted from a script of replies, one per call.
type fakeChecker struct {
	replies []bool
	calls   int
	deletes int
	// onDelete runs during Delete, for a stop that arrives meanwhile.
	onDelete func()
}

func (checker *fakeChecker) Delete(ctx context.Context, zone, name string) error {
	checker.deletes++
	if checker.onDelete != nil {
		checker.onDelete()
	}
	return nil
}

func (checker *fakeChecker) Preempted(ctx context.Context, zone string, id uint64) (bool, error) {
	reply := false
	if checker.calls < len(checker.replies) {
		reply = checker.replies[checker.calls]
	}
	checker.calls++
	return reply, nil
}

func TestExitStatus(t *testing.T) {
	preemptionWait = 0
	lost := errors.New("session lost")
	for _, tc := range []struct {
		name      string
		code      int
		runErr    error
		replies   []bool
		want      int
		wantCalls int
	}{
		{"a pass is not looked into", 0, nil, nil, 0, 0},
		{"a failing script keeps its status", 3, nil, []bool{false}, 3, 1},
		{"a script's own 75 is no preemption", PreemptedExitCode, nil, []bool{false}, 1, 1},
		{"a script killed by a preemption", 143, nil, []bool{true}, PreemptedExitCode, 1},
		{"a script killed before its preemption is logged", 143, nil, []bool{false, true}, PreemptedExitCode, 2},
		{"a script killed on a live machine", 137, nil, nil, 137, preemptionChecks},
		{"a lost session on a live machine", 0, lost, nil, 1, preemptionChecks},
		{"a lost session whose preemption is logged late", 0, lost, []bool{false, true}, PreemptedExitCode, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checker := &fakeChecker{replies: tc.replies}
			got, preempted := exitStatus(context.Background(), checker, "z", "vm", 1, tc.code, tc.runErr)
			if got != tc.want {
				t.Errorf("exitStatus = %d, want %d", got, tc.want)
			}
			if preempted != (tc.want == PreemptedExitCode) {
				t.Errorf("preempted = %v, want %v", preempted, !preempted)
			}
			if checker.calls != tc.wantCalls {
				t.Errorf("Preempted called %d times, want %d", checker.calls, tc.wantCalls)
			}
			// Only a preempted machine is deleted, so a rerun can take its name.
			if wantDeletes := map[bool]int{true: 1, false: 0}[tc.want == PreemptedExitCode]; checker.deletes != wantDeletes {
				t.Errorf("Delete called %d times, want %d", checker.deletes, wantDeletes)
			}
		})
	}
}

// A stopped step always fails, and is never taken for a preemption to rerun.
func TestExitStatusOfAStoppedStep(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for _, tc := range []struct {
		name   string
		code   int
		runErr error
		want   int
	}{
		{"a trap that exits 0", 0, nil, 143},
		{"a trap that exits 75", PreemptedExitCode, nil, 143},
		{"a script's own failure", 3, nil, 3},
		{"a lost session", 0, errors.New("session lost"), 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checker := &fakeChecker{replies: []bool{true}}
			if got, _ := exitStatus(ctx, checker, "z", "vm", 1, tc.code, tc.runErr); got != tc.want {
				t.Errorf("exitStatus = %d, want %d", got, tc.want)
			}
			if checker.calls != 0 {
				t.Errorf("Preempted called %d times, want 0", checker.calls)
			}
		})
	}
}

// A step stopped while its preempted machine is being deleted is not rerun, though
// the machine is still gone.
func TestExitStatusStoppedDuringTheDelete(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	checker := &fakeChecker{replies: []bool{true}, onDelete: cancel}
	got, preempted := exitStatus(ctx, checker, "z", "vm", 1, 0, errors.New("session lost"))
	if got == PreemptedExitCode {
		t.Errorf("exitStatus = %d, a rerun for a stopped step", got)
	}
	if !preempted {
		t.Error("the preempted machine was not reported gone")
	}
}
