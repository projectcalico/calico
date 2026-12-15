// Copyright (c) 2026 Tigera, Inc. All rights reserved.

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

package plan

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	logtest "github.com/sirupsen/logrus/hooks/test"
)

func noop() error { return nil }

func TestNew(t *testing.T) {
	tests := []struct {
		name    string
		nodes   []Node
		wantErr string
	}{
		{
			name:    "a duplicate name fails",
			nodes:   []Node{{Name: "a", Do: noop}, {Name: "a", Do: noop}},
			wantErr: `node "a" appears more than once`,
		},
		{
			name:    "a node with no name fails",
			nodes:   []Node{{Do: noop}},
			wantErr: "node 0 has no name",
		},
		{
			name:  "a node that only checks is accepted",
			nodes: []Node{{Name: "a", Preflight: noop}},
		},
		{
			name:    "a node with nothing to do fails",
			nodes:   []Node{{Name: "a"}},
			wantErr: `node "a" has nothing to do`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := New(Options{}, tt.nodes...)
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("New() unexpected error: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("New() error = %v, want it to contain %q", err, tt.wantErr)
			}
		})
	}
}

func TestRun(t *testing.T) {
	t.Run("requirements", func(t *testing.T) {
		for _, tt := range []struct {
			name    string
			opts    Options
			nodes   []Node
			wantErr string
		}{
			{
				name:  "a requirement earlier in the list is met",
				nodes: []Node{{Name: "a", Do: noop}, {Name: "b", Requires: []string{"a"}, Do: noop}},
			},
			{
				name:    "a requirement not in the run fails",
				nodes:   []Node{{Name: "b", Requires: []string{"a"}, Do: noop}},
				wantErr: `node "b" requires "a", which does not exist`,
			},
			{
				name:    "a requirement turned off fails",
				nodes:   []Node{{Name: "a", When: func() bool { return false }, Do: noop}, {Name: "b", Requires: []string{"a"}, Do: noop}},
				wantErr: `node "b" requires "a", which is off in this run`,
			},
			{
				name:    "a skipped requirement fails",
				opts:    Options{Skip: map[string]bool{"a": true}},
				nodes:   []Node{{Name: "a", Do: noop}, {Name: "b", Requires: []string{"a"}, Do: noop}},
				wantErr: `node "b" requires "a", which is off in this run`,
			},
			{
				name:  "a skipped requirement that is done is met",
				opts:  Options{Skip: map[string]bool{"a": true}},
				nodes: []Node{{Name: "a", Do: noop, Verify: noop}, {Name: "b", Requires: []string{"a"}, Do: noop}},
			},
			{
				name:  "a requirement turned off that is done is met, wherever it sits",
				nodes: []Node{{Name: "b", Requires: []string{"a"}, Do: noop}, {Name: "a", When: func() bool { return false }, Do: noop, Verify: noop}},
			},
			{
				name:    "a skipped requirement that is not done fails",
				opts:    Options{Skip: map[string]bool{"a": true}},
				nodes:   []Node{{Name: "a", Do: noop, Verify: func() error { return errors.New("no output") }}, {Name: "b", Requires: []string{"a"}, Do: noop}},
				wantErr: `node "b" requires "a", which is off and not done: no output`,
			},
			{
				name:    "a requirement that is on must still run first, even when done",
				nodes:   []Node{{Name: "b", Requires: []string{"a"}, Do: noop}, {Name: "a", Do: noop, Verify: noop}},
				wantErr: `node "b" requires "a", which runs after it`,
			},
			{
				name:  "an off node's requirements are not checked",
				nodes: []Node{{Name: "b", When: func() bool { return false }, Requires: []string{"a"}, Do: noop}},
			},
			{
				name:    "a skipped requirement whose own requirement runs fails as stale",
				opts:    Options{Skip: map[string]bool{"b": true}},
				nodes:   []Node{{Name: "a", Do: noop}, {Name: "b", Requires: []string{"a"}, Do: noop, Verify: noop}, {Name: "c", Requires: []string{"b"}, Do: noop}},
				wantErr: `node "c" requires "b", which is off but would be stale: it requires "a", which runs in this run`,
			},
			{
				name:  "a dry run does not check a skipped requirement",
				opts:  Options{Skip: map[string]bool{"a": true}, Local: true},
				nodes: []Node{{Name: "a", Do: noop, Verify: func() error { return errors.New("not on the remote") }}, {Name: "b", Requires: []string{"a"}, Do: noop}},
			},
			{
				name:    "a dry run still fails a skipped requirement that cannot tell",
				opts:    Options{Skip: map[string]bool{"a": true}, Local: true},
				nodes:   []Node{{Name: "a", Do: noop}, {Name: "b", Requires: []string{"a"}, Do: noop}},
				wantErr: `node "b" requires "a", which is off in this run`,
			},
			{
				name:    "a requirement later in the list fails",
				nodes:   []Node{{Name: "b", Requires: []string{"a"}, Do: noop}, {Name: "a", Do: noop}},
				wantErr: `node "b" requires "a", which runs after it`,
			},
		} {
			t.Run(tt.name, func(t *testing.T) {
				ran := false
				for i := range tt.nodes {
					tt.nodes[i].Do = func() error { ran = true; return nil }
				}
				p, err := New(tt.opts, tt.nodes...)
				if err != nil {
					t.Fatalf("New: %v", err)
				}
				err = p.Run()
				if tt.wantErr == "" {
					if err != nil {
						t.Fatalf("Run() unexpected error: %v", err)
					}
					return
				}
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("Run() error = %v, want it to contain %q", err, tt.wantErr)
				}
				if ran {
					t.Error("a node ran despite an unmet requirement")
				}
			})
		}
	})

	t.Run("each node's Verify runs once per plan, however many nodes require it", func(t *testing.T) {
		checks := map[string]int{}
		done := func(name string) func() error {
			return func() error { checks[name]++; return nil }
		}
		p, err := New(Options{Skip: map[string]bool{"a": true}},
			Node{Name: "a", Do: noop, Verify: done("a")},
			Node{Name: "b", Do: noop, Verify: done("b")},
			Node{Name: "c", Requires: []string{"a", "b"}, Do: noop},
			Node{Name: "d", Requires: []string{"a", "b"}, Do: noop},
		)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		if err := p.Run(); err != nil {
			t.Fatalf("Run: %v", err)
		}
		if diff := cmp.Diff(map[string]int{"a": 1, "b": 1}, checks); diff != "" {
			t.Errorf("Verify calls (-want +got):\n%s", diff)
		}
	})

	t.Run("a plan-only run warns on an unmet requirement", func(t *testing.T) {
		p, err := New(Options{Preview: true}, Node{Name: "b", Requires: []string{"a"}, Do: noop})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		if err := p.Run(); err != nil {
			t.Fatalf("Run: %v", err)
		}
	})

	// node records each call it receives, so a case can assert the order.
	node := func(calls *[]string, name string, fail string) Node {
		call := func(verb string) func() error {
			return func() error {
				*calls = append(*calls, verb+" "+name)
				if verb == fail {
					return errors.New("boom")
				}
				return nil
			}
		}
		return Node{Name: name, Preflight: call("preflight"), Do: call("do"), Verify: call("done"), Rollback: call("rollback")}
	}

	tests := []struct {
		name      string
		fail      map[string]string // node name to the verb that fails
		wantCalls []string
		wantErr   bool
	}{
		{
			name: "every node runs its preflight before any node runs",
			wantCalls: []string{
				"preflight a", "preflight b",
				"do a", "done a", "do b", "done b",
			},
		},
		{
			name:      "preflight failures stop the run before any node runs",
			fail:      map[string]string{"a": "preflight", "b": "preflight"},
			wantCalls: []string{"preflight a", "preflight b"},
			wantErr:   true,
		},
		{
			name: "a failed node rolls back the nodes before it",
			fail: map[string]string{"b": "do"},
			wantCalls: []string{
				"preflight a", "preflight b",
				"do a", "done a", "do b",
				"rollback a",
			},
			wantErr: true,
		},
		{
			name: "a failed done check rolls back its own node too, newest first",
			fail: map[string]string{"b": "done"},
			wantCalls: []string{
				"preflight a", "preflight b",
				"do a", "done a", "do b", "done b",
				"rollback b", "rollback a",
			},
			wantErr: true,
		},
		{
			name: "a failed rollback is reported and the rest still roll back",
			fail: map[string]string{"a": "rollback", "b": "rollback", "c": "do"},
			wantCalls: []string{
				"preflight a", "preflight b", "preflight c",
				"do a", "done a", "do b", "done b", "do c",
				"rollback b", "rollback a",
			},
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var calls []string
			names := []string{"a", "b"}
			if _, ok := tt.fail["c"]; ok {
				names = append(names, "c")
			}
			var nodes []Node
			for _, n := range names {
				nodes = append(nodes, node(&calls, n, tt.fail[n]))
			}
			p, err := New(Options{}, nodes...)
			if err != nil {
				t.Fatalf("New: %v", err)
			}

			err = p.Run()
			if (err != nil) != tt.wantErr {
				t.Fatalf("Run() error = %v, wantErr %v", err, tt.wantErr)
			}
			if diff := cmp.Diff(tt.wantCalls, calls); diff != "" {
				t.Errorf("calls (-want +got):\n%s", diff)
			}
		})
	}

	t.Run("off and skipped nodes neither preflight nor run", func(t *testing.T) {
		var calls []string
		off := node(&calls, "off", "")
		off.When = func() bool { return false }
		p, err := New(Options{Skip: map[string]bool{"skipped": true}}, node(&calls, "a", ""), off, node(&calls, "skipped", ""))
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		if err := p.Run(); err != nil {
			t.Fatalf("Run: %v", err)
		}
		if diff := cmp.Diff([]string{"preflight a", "do a", "done a"}, calls); diff != "" {
			t.Errorf("calls (-want +got):\n%s", diff)
		}
	})

	t.Run("a real run logs the duration of each step that finishes", func(t *testing.T) {
		hook := logtest.NewGlobal()
		t.Cleanup(hook.Reset)
		var calls []string
		p, err := New(Options{}, node(&calls, "a", ""), Node{Name: "b", Do: func() error { return errors.New("boom") }})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		if err := p.Run(); err == nil {
			t.Fatal("Run succeeded, want b's failure")
		}
		var got []string
		for _, e := range hook.AllEntries() {
			if e.Message != "Done" {
				continue
			}
			if _, ok := e.Data["duration"]; !ok {
				t.Errorf("Done for %v has no duration", e.Data["step"])
			}
			got = append(got, fmt.Sprint(e.Data["step"]))
		}
		if diff := cmp.Diff([]string{"a"}, got); diff != "" {
			t.Errorf("Done logged for (-want +got):\n%s", diff)
		}
	})

	t.Run("a plan-only run logs each step's result in plan order", func(t *testing.T) {
		hook := logtest.NewGlobal()
		t.Cleanup(hook.Reset)
		var calls []string
		off := node(&calls, "off", "")
		off.When = func() bool { return false }
		needs := node(&calls, "c", "")
		needs.Requires = []string{"missing"}
		p, err := New(Options{Preview: true}, node(&calls, "a", "preflight"), node(&calls, "b", ""), off, needs)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		if err := p.Run(); err != nil {
			t.Fatalf("Run: %v", err)
		}
		var got []string
		for _, e := range hook.AllEntries() {
			line := e.Level.String() + " " + e.Message
			if step, ok := e.Data["step"]; ok {
				line += fmt.Sprintf(" %v", step)
			}
			if steps, ok := e.Data["steps"]; ok {
				line += fmt.Sprintf(" %v", steps)
			}
			got = append(got, line)
		}
		want := []string{
			"info Will run a",
			"warning Will fail a",
			"info Will run b",
			"info Will skip off",
			"info Will run c",
			"warning Will fail c",
			"warning A real run would fail these steps [a c]",
		}
		if diff := cmp.Diff(want, got); diff != "" {
			t.Errorf("log (-want +got):\n%s", diff)
		}
	})

	t.Run("a plan-only run runs every preflight, and nothing else even when one fails", func(t *testing.T) {
		var calls []string
		p, err := New(Options{Preview: true}, node(&calls, "a", "preflight"), node(&calls, "b", ""))
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		if err := p.Run(); err != nil {
			t.Fatalf("Run: %v", err)
		}
		if diff := cmp.Diff([]string{"preflight a", "preflight b"}, calls); diff != "" {
			t.Errorf("calls (-want +got):\n%s", diff)
		}
	})

	t.Run("a node that only checks runs its preflight and nothing else", func(t *testing.T) {
		var calls []string
		check := node(&calls, "check", "")
		check.Do, check.Verify, check.Rollback = nil, nil, nil
		p, err := New(Options{}, check, node(&calls, "a", ""))
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		if err := p.Run(); err != nil {
			t.Fatalf("Run: %v", err)
		}
		if diff := cmp.Diff([]string{"preflight check", "preflight a", "do a", "done a"}, calls); diff != "" {
			t.Errorf("calls (-want +got):\n%s", diff)
		}
	})

	t.Run("a local run does not run Verify after Do", func(t *testing.T) {
		var calls []string
		p, err := New(Options{Local: true}, node(&calls, "a", ""), node(&calls, "b", ""))
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		if err := p.Run(); err != nil {
			t.Fatalf("Run: %v", err)
		}
		if diff := cmp.Diff([]string{"preflight a", "preflight b", "do a", "do b"}, calls); diff != "" {
			t.Errorf("calls (-want +got):\n%s", diff)
		}
	})

	t.Run("a node without optional verbs runs and is skipped on rollback", func(t *testing.T) {
		p, err := New(Options{}, Node{Name: "a", Do: noop}, Node{Name: "b", Do: func() error { return errors.New("boom") }})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		if err := p.Run(); err == nil || !strings.Contains(err.Error(), "b: boom") {
			t.Fatalf("Run() error = %v, want b: boom", err)
		}
	})
	t.Run("a panicking node rolls back the nodes before it and still panics", func(t *testing.T) {
		var calls []string
		p, err := New(Options{}, node(&calls, "a", ""), Node{Name: "b", Do: func() error { panic("boom") }})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		func() {
			defer func() {
				if r := recover(); r != "boom" {
					t.Errorf("recovered %v, want boom", r)
				}
			}()
			_ = p.Run()
		}()
		want := []string{"preflight a", "do a", "done a", "rollback a"}
		if diff := cmp.Diff(want, calls); diff != "" {
			t.Errorf("calls (-want +got):\n%s", diff)
		}
	})
}

func TestReplace(t *testing.T) {
	nodes := []Node{{Name: "a", Do: noop}, {Name: "b", Do: noop}}

	t.Run("swaps the named node in place", func(t *testing.T) {
		got, err := Replace(nodes, Node{Name: "a", Requires: []string{"x"}, Do: noop})
		if err != nil {
			t.Fatalf("Replace: %v", err)
		}
		if diff := cmp.Diff([]string{"a", "b"}, names(got)); diff != "" {
			t.Errorf("names (-want +got):\n%s", diff)
		}
		if diff := cmp.Diff([]string{"x"}, got[0].Requires); diff != "" {
			t.Errorf("replaced node's requires (-want +got):\n%s", diff)
		}
		if nodes[0].Requires != nil {
			t.Error("Replace modified its input")
		}
	})

	t.Run("an absent name fails", func(t *testing.T) {
		if _, err := Replace(nodes, Node{Name: "c", Do: noop}); err == nil {
			t.Fatal("Replace() = nil, want error")
		}
	})
}

func TestRemove(t *testing.T) {
	nodes := []Node{{Name: "a", Do: noop}, {Name: "b", Do: noop}}

	t.Run("drops the named node", func(t *testing.T) {
		got, err := Remove(nodes, "a")
		if err != nil {
			t.Fatalf("Remove: %v", err)
		}
		if diff := cmp.Diff([]string{"b"}, names(got)); diff != "" {
			t.Errorf("names (-want +got):\n%s", diff)
		}
		if diff := cmp.Diff([]string{"a", "b"}, names(nodes)); diff != "" {
			t.Errorf("Remove modified its input (-want +got):\n%s", diff)
		}
	})

	t.Run("an absent name fails", func(t *testing.T) {
		if _, err := Remove(nodes, "c"); err == nil {
			t.Fatal("Remove() = nil, want error")
		}
	})
}

func names(nodes []Node) []string {
	var out []string
	for _, n := range nodes {
		out = append(out, n.Name)
	}
	return out
}
