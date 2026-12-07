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

package remote

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/projectcalico/calico/hack/cmd/vm-runner/internal/cloud"
	"github.com/projectcalico/calico/hack/cmd/vm-runner/internal/job"
	"github.com/projectcalico/calico/hack/cmd/vm-runner/internal/testfakes"
)

func TestParseStatus(t *testing.T) {
	for in, want := range map[string]job.Status{
		"running\n": {State: job.Running}, "gone\n": {State: job.Gone}, "done 0\n": {State: job.Done}, "done 2\n": {State: job.Done, RC: 2},
	} {
		if got, err := parseStatus(in); err != nil || got != want {
			t.Errorf("%q: %+v %v", in, got, err)
		}
	}
	if _, err := parseStatus("bash: line 1: oops"); err == nil {
		t.Error("garbage parsed")
	}
}

// localRemote runs the remote side in a temp directory standing in for the
// VM's home directory, to exercise the job protocol's shell.
type localRemote struct{ home string }

func (l localRemote) Run(ctx context.Context, _ cloud.VM, cmd string) ([]byte, error) {
	c := exec.CommandContext(ctx, "bash", "-c", cmd)
	c.Dir = l.home
	return c.Output()
}

func (l localRemote) Stream(ctx context.Context, _ cloud.VM, cmd string, w io.Writer) error {
	c := exec.CommandContext(ctx, "bash", "-c", cmd)
	c.Dir, c.Stdout = l.home, w
	c.WaitDelay = time.Second
	return c.Run()
}

func (l localRemote) CopyFrom(_ context.Context, _ cloud.VM, remote, local string) error {
	return exec.Command("cp", "-r", filepath.Join(l.home, remote), local).Run()
}

func TestSSHResultsProtocol(t *testing.T) {
	home := t.TempDir()
	s := Results{Remote: localRemote{home: home}}
	ctx := context.Background()
	vm := cloud.VM{Name: "v"}
	// An output left by a previous job on the VM must not come back.
	if err := os.MkdirAll(filepath.Join(home, "out", "stale"), 0o755); err != nil {
		t.Fatal(err)
	}
	j := job.Job{ID: "1", Command: []string{"bash", "-c", `echo "it's $1"; mkdir -p out/report; echo x > out/report/r.xml; exit 3`, "_", "a b"},
		Outputs: []string{"out"}}
	run := job.Run{Job: j, Attempt: 1}
	if err := s.Start(ctx, vm, run); err != nil {
		t.Fatal(err)
	}
	st := waitDone(t, s, vm, run)
	if st.RC != 3 {
		t.Errorf("status %+v, want rc 3", st)
	}
	log, _ := s.Log(ctx, vm, run, 0)
	if string(log) != "it's a b\n" {
		t.Errorf("log %q", log)
	}
	if tail, _ := s.Log(ctx, vm, run, 5); string(tail) != "a b\n" {
		t.Errorf("log from offset %q", tail)
	}
	dir := filepath.Join(t.TempDir(), "1")
	if err := s.Fetch(ctx, vm, run, dir); err != nil {
		t.Fatal(err)
	}
	if !exists(filepath.Join(dir, "report", "r.xml")) || exists(filepath.Join(dir, "stale")) {
		t.Error("fetch did not return exactly this job's outputs")
	}
	if err := s.Forget(ctx, vm, run); err != nil || exists(filepath.Join(home, "vm-runner", "1-1")) {
		t.Errorf("forget left the attempt dir: %v", err)
	}
}

// The VMs that wedge lose SSH as their job ends, so the job's wrapper is the
// only thing left to say what the network looked like.
func TestSSHResultsDumpStateUntilForgotten(t *testing.T) {
	home := t.TempDir()
	s := Results{Remote: localRemote{home: home},
		Diag: &DiagLoop{every: 50 * time.Millisecond, times: 3, sink: "cat >> diag.out"}}
	ctx := context.Background()
	vm := cloud.VM{Name: "v"}
	run := job.Run{Job: job.Job{ID: "1", Command: []string{"true"}}, Attempt: 1}
	if err := s.Start(ctx, vm, run); err != nil {
		t.Fatal(err)
	}
	waitDone(t, s, vm, run)
	out := waitForFile(t, filepath.Join(home, "diag.out"), "dump 3 of 3")
	for _, want := range []string{"vm-runner-diag: == job 1 attempt 1 ended; dump 1 of 3, every 50ms", "vm-runner-diag: ssh:", "vm-runner-diag: routes:"} {
		if !strings.Contains(out, want) {
			t.Errorf("dump lacks %q:\n%s", want, out)
		}
	}

	run.Attempt = 2
	if err := os.Remove(filepath.Join(home, "diag.out")); err != nil {
		t.Fatal(err)
	}
	s.Diag.every = 300 * time.Millisecond
	if err := s.Start(ctx, vm, run); err != nil {
		t.Fatal(err)
	}
	waitDone(t, s, vm, run)
	if err := s.Forget(ctx, vm, run); err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Second)
	if exists(filepath.Join(home, "diag.out")) {
		t.Error("a forgotten attempt still dumped state")
	}
}

func waitForFile(t *testing.T, path, want string) string {
	t.Helper()
	var b []byte
	for range 100 {
		b, _ = os.ReadFile(path)
		if strings.Contains(string(b), want) {
			return string(b)
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("%s never contained %q:\n%s", path, want, b)
	return ""
}

func TestSSHResultsFollow(t *testing.T) {
	home := t.TempDir()
	s := Results{Remote: localRemote{home: home}}
	vm := cloud.VM{Name: "v"}
	run := job.Run{Job: job.Job{ID: "1", Command: []string{"bash", "-c", "echo one; sleep 0.3; echo two"}}, Attempt: 1}
	if err := s.Start(context.Background(), vm, run); err != nil {
		t.Fatal(err)
	}
	var buf testfakes.Buffer
	done := make(chan error, 1)
	// Killing ssh never reaches the remote end without a tty, so the stream
	// must end with the job by itself, or every attempt leaks a tail on a
	// reused VM.
	go func() { done <- s.Follow(testCtx(t), vm, run, 2, &buf) }()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("Follow: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("stream still open 10s after the job ended; got %q", buf.String())
	}
	if got := buf.String(); got != "e\ntwo\n" {
		t.Errorf("followed %q from offset 2, want the rest of the log as it grew", got)
	}
	if st, err := s.Status(context.Background(), vm, run); err != nil || st.State != job.Done {
		t.Errorf("status %+v, %v after the stream ended, want done", st, err)
	}
}

func TestSSHResultsFollowGivesUpOnUnstartedJob(t *testing.T) {
	home := t.TempDir()
	s := Results{Remote: localRemote{home: home}}
	run := job.Run{Job: job.Job{ID: "3"}, Attempt: 1}
	// Start claimed the attempt, but the wrapper never ran.
	d := filepath.Join(home, "vm-runner", "3-1")
	if err := os.MkdirAll(d, 0o755); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-2 * time.Minute)
	if err := os.Chtimes(d, old, old); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- s.Follow(testCtx(t), cloud.VM{Name: "v"}, run, 0, io.Discard) }()
	select {
	case err := <-done:
		// The status poll reports the job unstarted; a stream error would
		// only blame SSH.
		if err != nil {
			t.Errorf("Follow of an unstarted job: %v, want a quiet end", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("stream still waiting for a log the job will never write")
	}
}

// A finished job's wrapper pid may since belong to a long-lived process,
// which a tail tied to it would wait on for the VM's life.
func TestSSHResultsFollowOfFinishedJobEnds(t *testing.T) {
	home := t.TempDir()
	s := Results{Remote: localRemote{home: home}}
	run := job.Run{Job: job.Job{ID: "4"}, Attempt: 1}
	d := filepath.Join(home, "vm-runner", "4-1")
	if err := os.MkdirAll(d, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string]string{"pid": strconv.Itoa(os.Getpid()), "log": "done", "rc": "0"} {
		if err := os.WriteFile(filepath.Join(d, name), []byte(data+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	var buf testfakes.Buffer
	done := make(chan error, 1)
	go func() { done <- s.Follow(testCtx(t), cloud.VM{Name: "v"}, run, 0, &buf) }()
	select {
	case err := <-done:
		if err != nil || buf.String() != "done\n" {
			t.Errorf("Follow: %v, %q; want the whole log", err, buf.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("stream of a finished job still open, tied to a reused pid")
	}
}

// With no log yet, the stream waits only while the wrapper may still write
// one; otherwise it ends quietly and leaves the status poll to report why.
func TestSSHResultsFollowWaitsOnlyForALiveWrapper(t *testing.T) {
	dead := exec.Command("true")
	if err := dead.Run(); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name string
		pid  int
		old  bool
		wait bool
	}{
		{"live wrapper", os.Getpid(), false, true},
		{"dead wrapper", dead.Process.Pid, false, false},
		// The pid may be reused by now; the age still ends the wait.
		{"live pid, long without a log", os.Getpid(), true, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			home := t.TempDir()
			s := Results{Remote: localRemote{home: home}}
			run := job.Run{Job: job.Job{ID: "5"}, Attempt: 1}
			d := filepath.Join(home, "vm-runner", "5-1")
			if err := os.MkdirAll(d, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(d, "pid"), []byte(strconv.Itoa(c.pid)+"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			if c.old {
				old := time.Now().Add(-2 * time.Minute)
				if err := os.Chtimes(d, old, old); err != nil {
					t.Fatal(err)
				}
			}
			done := make(chan error, 1)
			go func() { done <- s.Follow(testCtx(t), cloud.VM{Name: "v"}, run, 0, io.Discard) }()
			select {
			case err := <-done:
				if c.wait {
					t.Errorf("stream ended (%v) while the wrapper may still write its log", err)
				} else if err != nil {
					t.Errorf("Follow: %v, want a quiet end", err)
				}
			case <-time.After(map[bool]time.Duration{true: 2 * time.Second, false: 10 * time.Second}[c.wait]):
				if !c.wait {
					t.Error("stream still waiting for a log that will never come")
				}
			}
		})
	}
}

// testCtx kills whatever a failed test left streaming.
func testCtx(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func TestSSHResultsKillAndRestart(t *testing.T) {
	home := t.TempDir()
	s := Results{Remote: localRemote{home: home}}
	ctx := context.Background()
	vm := cloud.VM{Name: "v"}
	run := job.Run{Job: job.Job{ID: "2", Command: []string{"sleep", "300"}}, Attempt: 1}
	if err := s.Start(ctx, vm, run); err != nil {
		t.Fatal(err)
	}
	// A retried Start must not launch a second copy.
	time.Sleep(200 * time.Millisecond)
	pid, _ := os.ReadFile(filepath.Join(home, "vm-runner", "2-1", "pid"))
	if err := s.Start(ctx, vm, run); err != nil {
		t.Fatal(err)
	}
	if again, _ := os.ReadFile(filepath.Join(home, "vm-runner", "2-1", "pid")); string(again) != string(pid) {
		t.Errorf("second Start replaced pid %s with %s", pid, again)
	}
	if st, _ := s.Status(ctx, vm, run); st.State != job.Running {
		t.Fatalf("state %s, want running", st.State)
	}
	if err := s.Kill(ctx, vm, run); err != nil {
		t.Fatal(err)
	}
	// The wrapper survives the TERM to the group and records the job's death.
	if st := waitDone(t, s, vm, run); st.State != job.Done || st.RC != 143 {
		t.Errorf("killed job %+v, want done 143", st)
	}
}

func TestSSHResultsKilledJobsTrapWritesOutputs(t *testing.T) {
	home := t.TempDir()
	s := Results{Remote: localRemote{home: home}}
	ctx := context.Background()
	run := job.Run{Job: job.Job{ID: "4", Outputs: []string{"out"}, Command: []string{"bash", "-c",
		"trap 'sleep 1; mkdir -p out; echo partial > out/r.xml; exit 143' TERM; sleep 300 & wait"}}, Attempt: 1}
	if err := s.Start(ctx, cloud.VM{}, run); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	if err := s.Kill(ctx, cloud.VM{}, run); err != nil {
		t.Fatal(err)
	}
	waitDone(t, s, cloud.VM{}, run)
	dir := filepath.Join(t.TempDir(), "4")
	if err := s.Fetch(ctx, cloud.VM{}, run, dir); err != nil {
		t.Fatal(err)
	}
	if !exists(filepath.Join(dir, "r.xml")) {
		t.Error("the killed job's trap output was not fetched")
	}
}

func waitDone(t *testing.T, s Results, vm cloud.VM, run job.Run) job.Status {
	t.Helper()
	for i := 0; i < 100; i++ {
		st, err := s.Status(context.Background(), vm, run)
		if err != nil {
			t.Fatal(err)
		}
		if st.State != job.Running {
			return st
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("job never finished")
	return job.Status{}
}

// The VMs run PR code, so no ssh config of the caller's may hand them its agent.
func TestSSHNeverForwardsTheAgent(t *testing.T) {
	opts := strings.Join(SSH{Identity: "/k"}.options(), " ")
	if !strings.Contains(opts, "-o ForwardAgent=no") {
		t.Errorf("ssh options %q let a ForwardAgent in the caller's config through", opts)
	}
}

func TestChildrenAreOutOfTheRunnersProcessGroup(t *testing.T) {
	c := command(context.Background(), "sleep", "5")
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Process.Kill(); _ = c.Wait() }()
	pgid, err := syscall.Getpgid(c.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	if pgid == syscall.Getpgrp() {
		t.Error("a child shares vm-runner's process group, so a stop's signals reach it")
	}
}

func TestCancellingACommandEndsItsChildrenToo(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	// The forked sleep holds the output pipe open after bash is killed.
	_, _ = command(ctx, "bash", "-c", "sleep 30 & wait").CombinedOutput()
	// Under the WaitDelay backstop, so only killing the group passes.
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("a cancelled command took %v to return", d)
	}
}

func TestCancellingAFinishedCommandIsNotAnError(t *testing.T) {
	c := command(context.Background(), "true")
	if err := c.Run(); err != nil {
		t.Fatal(err)
	}
	// Wait treats ErrProcessDone from Cancel as no error; a raw ESRCH fails
	// a command that succeeded just before its context ended.
	if err := c.Cancel(); !errors.Is(err, os.ErrProcessDone) {
		t.Errorf("cancelling a finished command returned %v, want os.ErrProcessDone", err)
	}
}

func TestSSHResultsStartDoesNotRerunAFinishedJob(t *testing.T) {
	home := t.TempDir()
	s := Results{Remote: localRemote{home: home}}
	ctx := context.Background()
	run := job.Run{Job: job.Job{ID: "3", Command: []string{"bash", "-c", "echo ran >> runs"}}, Attempt: 1}
	if err := s.Start(ctx, cloud.VM{}, run); err != nil {
		t.Fatal(err)
	}
	waitDone(t, s, cloud.VM{}, run)
	if err := s.Start(ctx, cloud.VM{}, run); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	if runs, _ := os.ReadFile(filepath.Join(home, "runs")); string(runs) != "ran\n" {
		t.Errorf("job ran %q", runs)
	}
}

// The snapshot hook runs in the pod, so it learns which attempt to inspect on
// the VM from its environment.
func TestSnapshotScriptGetsTheAttemptDir(t *testing.T) {
	dir := t.TempDir()
	script := filepath.Join(dir, "snap")
	if err := os.WriteFile(script, []byte("#!/bin/sh\necho \"dir=$VM_RUNNER_ATTEMPT_DIR\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(dir, "snap.log")
	h := Scripts{SnapshotScript: script, SnapshotTimeout: 10 * time.Second}
	run := job.Run{Job: job.Job{ID: "7"}, Attempt: 2}
	if err := h.Snapshot(context.Background(), cloud.VM{Name: "v"}, run, logPath); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(logPath)
	if want := "dir=vm-runner/7-2\n"; string(got) != want {
		t.Errorf("snapshot script saw %q, want %q", got, want)
	}
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func TestClaimedAttemptThatNeverForkedIsUnstarted(t *testing.T) {
	home := t.TempDir()
	s := Results{Remote: localRemote{home: home}}
	run := job.Run{Job: job.Job{ID: "4", Command: []string{"true"}}, Attempt: 1}
	dir := filepath.Join(home, attemptDir(run))
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	st, err := s.Status(context.Background(), cloud.VM{}, run)
	if err != nil || st.State != job.Running {
		t.Fatalf("fresh claim: %+v %v, want running", st, err)
	}
	old := time.Now().Add(-2 * time.Minute)
	_ = os.Chtimes(dir, old, old)
	if st, err := s.Status(context.Background(), cloud.VM{}, run); err != nil || st.State != job.Unstarted {
		t.Errorf("stale claim: %+v %v, want unstarted", st, err)
	}
}
