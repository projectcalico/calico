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

// Package runonvm runs a script on a GCE VM over SSH: the generic "runOn: vm"
// primitive. It ships files and secrets, runs a script (a FILE, never a command
// string, so nothing must survive three levels of shell quoting), pulls artifacts
// back on ANY exit, and exits with the script's own status -- or PreemptedExitCode
// when GCE preempted the machine under it.
//
// Meant to be the `command` of an Argo `script` template: Argo writes `source:` to
// a temp file and appends its path as the last argument, so that block just runs on
// the VM. Everything job-specific is a flag, so this stays generic.
//
//	command: [scratch-utils, runonvm,          # subcommand is an ARGUMENT: the
//	          --put-env, ENV_VAR:remote/path,  # ENTRYPOINT is the binary, so a bare
//	          --env,     ENV_VAR,              # command: [runonvm] fails to exec
//	          --get,     remote/dir:local/dir]
//	source: |
//	  ...
package runonvm

import (
	"context"
	"crypto/rand"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path"
	"strings"
	"syscall"
	"time"

	"github.com/projectcalico/calico/toolchain/internal/scratchutils/gce"
	"github.com/projectcalico/calico/toolchain/internal/scratchutils/util"
)

type stringList []string

func (s *stringList) String() string { return strings.Join(*s, ",") }
func (s *stringList) Set(v string) error {
	*s = append(*s, v)
	return nil
}

// PreemptedExitCode is the exit status when GCE preempted the spot machine the
// script was running on: EX_TEMPFAIL, since the same script may well pass on
// another machine. It is reported only once the preemption is confirmed.
const PreemptedExitCode = 75

// preemptionChecks and preemptionWait space out the lookups after a dropped
// session, since the session can end before GCE has logged the preemption.
var (
	preemptionChecks = 3
	preemptionWait   = 10 * time.Second
)

// setupTimeout bounds the compute-API phase (find zone, inject key, dial SSH). It
// deliberately excludes running the script: that is the CI job, and it takes as
// long as it takes.
const setupTimeout = 10 * time.Minute

// stopWait is how long a stopped script gets to run its own cleanup (reports,
// diagnostics). A pod's deadline or cancel arrives as SIGTERM with ArgoCI's
// default 240s grace period, and the --gets still need time after it.
const stopWait = 2 * time.Minute

// Run executes the runonvm subcommand and returns its exit code.
func Run() int {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	return run(ctx)
}

func run(ctx context.Context) int {
	var puts, putEnvs, envs, gets stringList
	scriptFlag := flag.String("script", "", "script to run on the VM (Argo appends the source file as a trailing arg; --script is the CLI equivalent)")
	user := flag.String("user", util.EnvOr("VM_SSH_USER", "ubuntu"), "SSH user")
	flag.Var(&puts, "put", "LOCAL:REMOTE file or dir to upload before running (repeatable)")
	flag.Var(&putEnvs, "put-env", "ENVVAR:REMOTE -- write an env var's value to a 0600 remote file (repeatable)")
	flag.Var(&envs, "env", "ENVVAR to forward into an env file the script sources before running (repeatable)")
	flag.Var(&gets, "get", "REMOTE:LOCAL dir to pull back on exit, best-effort (repeatable)")
	flag.Parse()

	// Argo passes the staged source file as the trailing arg.
	script := *scriptFlag
	if flag.NArg() > 0 {
		script = flag.Arg(0)
	}
	if script == "" {
		fmt.Fprintln(os.Stderr, "runonvm: need a script (trailing arg or --script)")
		return 2
	}

	name := os.Getenv("VM_NAME")
	if name == "" {
		fmt.Fprintln(os.Stderr, "runonvm: VM_NAME must be set")
		return 2
	}
	project := util.EnvOr("GCP_VM_PROJECT", "unique-caldron-775")

	if err := util.SetupComputeADC(); err != nil {
		fmt.Fprintf(os.Stderr, "runonvm: %v\n", err)
		return 1
	}
	client, err := gce.New(ctx, project)
	if err != nil {
		fmt.Fprintf(os.Stderr, "runonvm: %v\n", err)
		return 1
	}

	// Bounds setup only; the script run below is unbounded.
	setupCtx, cancelSetup := context.WithTimeout(ctx, setupTimeout)
	defer cancelSetup()

	zone := os.Getenv("ZONE")
	if zone == "" {
		zone, err = client.FindLiveZone(setupCtx, name)
		if err != nil || zone == "" {
			fmt.Fprintf(os.Stderr, "runonvm: could not find zone for %s (set ZONE): %v\n", name, err)
			return 1
		}
	}

	instanceID, err := client.InstanceID(setupCtx, zone, name)
	if err != nil {
		fmt.Fprintf(os.Stderr, "runonvm: %v\n", err)
		return 1
	}

	// machineGone is set once the machine is known to have been preempted.
	machineGone := false
	// remoteFailure is the status of a failure talking to the machine, which a
	// preemption mid-setup causes as readily as one mid-run.
	remoteFailure := func(err error) int {
		status, preempted := exitStatus(ctx, client, zone, name, instanceID, 1, err)
		machineGone = preempted
		return status
	}

	fmt.Printf("[runonvm] connecting to %s in %s\n", name, zone)
	conn, err := client.DialSSH(setupCtx, zone, name, *user)
	if err != nil {
		return remoteFailure(err)
	}
	defer conn.Close()
	cancelSetup()
	if err := conn.RequireZstd(); err != nil {
		return remoteFailure(err)
	}

	// On ANY exit, so a mid-run failure still returns logs -- unless the machine is
	// already gone, when each get would only wait on a dead connection.
	defer func() {
		if machineGone {
			fmt.Fprintln(os.Stderr, "[runonvm] the machine is gone; skipping the gets")
			return
		}
		for _, g := range gets {
			remote, local, ok := splitPair(g)
			if !ok {
				continue
			}
			if err := conn.GetDir(remote, local); err != nil {
				fmt.Fprintf(os.Stderr, "[runonvm] get %s: %v (continuing)\n", remote, err)
			} else {
				fmt.Printf("[runonvm] pulled %s -> %s\n", remote, local)
			}
		}
	}()

	// Ship files and secrets before running.
	for _, p := range puts {
		local, remote, ok := splitPair(p)
		if !ok {
			fmt.Fprintf(os.Stderr, "runonvm: bad --put %q (want LOCAL:REMOTE)\n", p)
			return 2
		}
		info, err := os.Stat(local)
		if err != nil {
			fmt.Fprintf(os.Stderr, "runonvm: --put %s: %v\n", local, err)
			return 1
		}
		if info.IsDir() {
			err = conn.PutDir(local, remote)
		} else {
			// The local mode, not a fixed 0644: a helper script or binary uploaded
			// this way arrived unexecutable. PutDir already preserves modes.
			err = conn.PutFile(local, remote, info.Mode().Perm())
		}
		if err != nil {
			return remoteFailure(err)
		}
		fmt.Printf("[runonvm] put %s -> %s\n", local, remote)
	}
	for _, pe := range putEnvs {
		envVar, remote, ok := splitPair(pe)
		if !ok {
			fmt.Fprintf(os.Stderr, "runonvm: bad --put-env %q (want ENVVAR:REMOTE)\n", pe)
			return 2
		}
		val, present := os.LookupEnv(envVar)
		if !present {
			fmt.Fprintf(os.Stderr, "runonvm: --put-env %s: env var not set\n", envVar)
			return 1
		}
		if err := conn.PutData([]byte(val), remote, 0o600); err != nil {
			return remoteFailure(err)
		}
		fmt.Printf("[runonvm] put-env %s -> %s (0600)\n", envVar, remote)
	}

	// Forward env vars through a file the script sources -- the generic path for a
	// commit SHA, tokens, etc. Values are shell-quoted, so any content is safe. An
	// unset var is skipped; the script decides whether that is fatal.
	remoteEnv := "/tmp/runonvm.env"
	haveEnv := false
	if len(envs) > 0 {
		var b strings.Builder
		for _, name := range envs {
			// The value is quoted, but the NAME is interpolated bare, so a name like
			// "FOO; rm -rf /" would run when the script sources this file.
			if err := util.CheckShellName(name); err != nil {
				fmt.Fprintf(os.Stderr, "runonvm: --env %v\n", err)
				return 2
			}
			val, present := os.LookupEnv(name)
			if !present {
				fmt.Fprintf(os.Stderr, "[runonvm] --env %s not set, skipping\n", name)
				continue
			}
			fmt.Fprintf(&b, "export %s=%s\n", name, util.ShellQuote(val))
			haveEnv = true
		}
		if haveEnv {
			if err := conn.PutData([]byte(b.String()), remoteEnv, 0o600); err != nil {
				return remoteFailure(fmt.Errorf("write env file: %w", err))
			}
		}
	}

	// A file, not a command string.
	remoteScript := path.Join("/tmp", path.Base(script))
	if err := conn.PutFile(script, remoteScript, 0o755); err != nil {
		return remoteFailure(fmt.Errorf("upload script: %w", err))
	}

	qScript := util.ShellQuote(remoteScript)
	runCmd := "bash " + qScript
	if haveEnv {
		runCmd = fmt.Sprintf(". %s && bash %s", util.ShellQuote(remoteEnv), qScript)
	}
	fmt.Printf("[runonvm] running %s on %s\n", remoteScript, name)
	// Records the script's session, for a stop to signal it. Unique to this run, since
	// runs can share a machine.
	remotePidFile := "/tmp/runonvm-" + rand.Text() + ".pid"
	code, err := conn.RunStoppable(ctx, runCmd, remotePidFile, os.Stdout, os.Stderr, stopWait)
	status, preempted := exitStatus(ctx, client, zone, name, instanceID, code, err)
	machineGone = preempted
	return status
}

// preemptionChecker is the slice of the compute client exitStatus needs.
type preemptionChecker interface {
	Preempted(ctx context.Context, zone string, id uint64) (bool, error)
	Delete(ctx context.Context, zone, name string) error
}

// exitStatus is the script's own status, unless the run failed because the machine
// was preempted: a lost session, or a script killed as the machine went down. It
// also reports whether a preemption was confirmed, which means the machine is gone.
func exitStatus(ctx context.Context, checker preemptionChecker, zone, name string, id uint64, code int, runErr error) (int, bool) {
	if ctx.Err() != nil {
		return stoppedStatus(code, runErr), false
	}
	if runErr == nil && code == 0 {
		fmt.Printf("[runonvm] script finished (rc=0)\n")
		return 0, false
	}
	// A lost session or a signal's status can come before GCE logs the preemption
	// behind it, so those are looked up again; a script's own failure once.
	checks := 1
	if runErr != nil || code > 128 {
		checks = preemptionChecks
	}
	for attempt := 1; attempt <= checks; attempt++ {
		checkCtx, cancel := context.WithTimeout(ctx, time.Minute)
		preempted, err := checker.Preempted(checkCtx, zone, id)
		cancel()
		if err != nil {
			fmt.Fprintf(os.Stderr, "[runonvm] could not check %s for a preemption: %v\n", name, err)
		} else if preempted {
			fmt.Fprintf(os.Stderr, "[runonvm] %s was preempted\n", name)
			// GCE deletes it anyway; waiting for that frees the name for a rerun's
			// machine, whose create would otherwise meet a 409.
			deleteCtx, cancelDelete := context.WithTimeout(ctx, gce.CleanupTimeout)
			if err := checker.Delete(deleteCtx, zone, name); err != nil {
				fmt.Fprintf(os.Stderr, "[runonvm] delete preempted %s: %v\n", name, err)
			}
			cancelDelete()
			// A step stopped meanwhile is not rerun.
			if ctx.Err() != nil {
				return stoppedStatus(code, runErr), true
			}
			fmt.Fprintf(os.Stderr, "[runonvm] exiting %d for a rerun\n", PreemptedExitCode)
			return PreemptedExitCode, true
		}
		if attempt < checks {
			time.Sleep(preemptionWait)
		}
	}
	if runErr != nil {
		fmt.Fprintf(os.Stderr, "runonvm: run: %v\n", runErr)
		return 1, false
	}
	fmt.Printf("[runonvm] script finished (rc=%d)\n", code)
	return notPreempted(code), false
}

// stoppedStatus is a stopped step's status. It always fails, even when the script
// exits 0 from its trap, and is never a preemption: the step was stopped, not lost.
func stoppedStatus(code int, runErr error) int {
	if runErr != nil {
		fmt.Fprintf(os.Stderr, "runonvm: run: %v\n", runErr)
		return 1
	}
	fmt.Printf("[runonvm] script stopped (rc=%d)\n", code)
	if code == 0 || code == PreemptedExitCode {
		return 128 + int(syscall.SIGTERM)
	}
	return code
}

// notPreempted keeps a script's own status from reading as a preemption, which the
// caller would rerun.
func notPreempted(code int) int {
	if code == PreemptedExitCode {
		fmt.Fprintf(os.Stderr, "[runonvm] the script exited %d, which is kept for a preemption; exiting 1\n", code)
		return 1
	}
	return code
}

// splitPair splits "A:B" on the first colon.
func splitPair(s string) (a, b string, ok bool) {
	before, after, ok := strings.Cut(s, ":")
	if !ok {
		return "", "", false
	}
	return before, after, true
}
