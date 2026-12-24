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

package branch

import (
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/sirupsen/logrus"

	"github.com/projectcalico/calico/release/internal/command"
	"github.com/projectcalico/calico/release/internal/defaults"
	"github.com/projectcalico/calico/release/internal/version"
)

// ReleaseBranchTrailer is the commit trailer that names the release branch a
// prep branch was cut from.
const ReleaseBranchTrailer = "Release-branch"

// RecordedReleaseBranch returns "" when no commit in HEAD's history has the
// trailer.
func RecordedReleaseBranch(g command.GitRunner) (string, error) {
	out, err := g.Run("log", "-1", "-i", "--grep=^"+ReleaseBranchTrailer+": ",
		"--format=%(trailers:key="+ReleaseBranchTrailer+",valueonly)")
	if err != nil {
		return "", fmt.Errorf("read %s trailer: %w", ReleaseBranchTrailer, err)
	}
	branch, _, _ := strings.Cut(strings.TrimSpace(out), "\n")
	return branch, nil
}

var (
	streamRe      = regexp.MustCompile(`^v\d+\.\d+([.-].*)?$`)
	buildBranchRe = regexp.MustCompile(`^build-v\d+\.\d+\.\d+$`)
)

func ReleaseBranch(prefix string, v version.Version) string {
	return prefix + "-" + v.Stream()
}

// ParseReleaseBranch returns the stream of a "<prefix>-vX.Y..." branch, and
// false for the default branch and any other branch.
func ParseReleaseBranch(prefix, branch string) (string, bool) {
	stream, ok := strings.CutPrefix(branch, prefix+"-")
	if !ok || !streamRe.MatchString(stream) {
		return "", false
	}
	return stream, true
}

// IsBuildBranch reports whether branch is a "build-vX.Y.Z" branch, which a
// release may be cut from.
func IsBuildBranch(branch string) bool {
	return buildBranchRe.MatchString(branch)
}

// branchStream returns the stream a branch publishes to when the branch, not
// the version, decides it.
var branchStream = ownBranchStream

// ownBranchStream gives every branch but master and the release branches its own
// stream, so a PR or hotfix hashrelease never moves a release stream's latest.
func ownBranchStream(branch string) (string, bool) {
	if branch == defaults.Branch {
		return "", false
	}
	// Any "<prefix>-vX.Y..." branch is a release branch, as PublishStream reads it.
	if i := strings.LastIndex(branch, "-v"); i > 0 {
		if _, ok := ParseReleaseBranch(branch[:i], branch); ok {
			return "", false
		}
	}
	// A name that would read as master's or a release stream gets no stream of its own.
	stream := branchStreamName(branch)
	if stream == "" || stream == defaults.Branch || streamRe.MatchString(stream) {
		return "", false
	}
	return stream, true
}

// HasOwnStream reports whether branch publishes to a stream of its own rather
// than to a release stream it could move the latest of.
func HasOwnStream(branch string) bool {
	_, ok := branchStream(branch)
	return ok
}

// IsLongLivedStream reports whether stream is master's or a release stream.
func IsLongLivedStream(stream string) bool {
	return stream == defaults.Branch || streamRe.MatchString(stream)
}

var streamUnsafeRe = regexp.MustCompile(`[^a-z0-9.-]+`)

// branchStreamName makes branch safe to use in file paths and URLs.
func branchStreamName(branch string) string {
	return strings.Trim(streamUnsafeRe.ReplaceAllString(strings.ToLower(branch), "-"), "-.")
}

// PublishStream returns the stream a build of v on branch publishes to.
func PublishStream(branch string, v version.Version) string {
	if branch == defaults.Branch {
		return branch
	}
	if stream, ok := branchStream(branch); ok {
		return stream
	}
	return v.Stream()
}

func localBranchExists(g command.GitRunner, name string) (bool, error) {
	_, err := g.Resolve("refs/heads/" + name)
	if err != nil {
		return false, ignoreMissingRef(err)
	}
	return true, nil
}

func requireLocalBranch(g command.GitRunner, name string) error {
	exists, err := localBranchExists(g, name)
	if err == nil && !exists {
		err = fmt.Errorf("no local branch %s", name)
	}
	return err
}

// remoteBranchExists asks the remote, since a tracking ref can be stale.
func remoteBranchExists(g command.GitRunner, remote, name string) (bool, error) {
	ref := "refs/heads/" + name
	out, err := g.Run("ls-remote", remote, ref)
	if err != nil {
		return false, fmt.Errorf("checking %s on %s: %w", ref, remote, err)
	}
	return strings.TrimSpace(out) != "", nil
}

func requireRemoteBranch(g command.GitRunner, remote, name string) error {
	exists, err := remoteBranchExists(g, remote, name)
	if err == nil && !exists {
		err = fmt.Errorf("branch %s is not on %s", name, remote)
	}
	return err
}

// resetBranch checks out name at base's head, creating it if absent.
func resetBranch(g command.GitRunner, name, base string) error {
	old, err := g.Resolve("refs/heads/" + name)
	if err := ignoreMissingRef(err); err != nil {
		return err
	}
	if old != "" {
		logrus.WithFields(logrus.Fields{"branch": name, "was": old, "base": base}).Warn("Replacing the local branch, which was never pushed")
	}
	if _, err := g.Run("checkout", "--no-track", "-B", name, base); err != nil {
		return fmt.Errorf("reset branch %s to %s: %w", name, base, err)
	}
	return nil
}

// requireAhead fails unless branch has a commit that base does not.
func requireAhead(g command.GitRunner, branch, base string) error {
	behind, err := g.IsAncestor(branch, base)
	if err == nil && behind {
		err = fmt.Errorf("branch %s has no commit of its own over %s", branch, base)
	}
	return err
}

// checkoutBranch switches HEAD to name. It is idempotent: checking out the
// branch already at HEAD is a no-op.
func checkoutBranch(g command.GitRunner, name string) error {
	if _, err := g.Run("checkout", name); err != nil {
		return fmt.Errorf("checkout %s: %w", name, err)
	}
	return nil
}

// stageAndCommit commits paths with msg, returning whether it committed.
// Scoped to paths so a dirty-tree resume cannot sweep in unrelated staged changes.
func stageAndCommit(g command.GitRunner, msg string, paths []string) (bool, error) {
	if len(paths) == 0 {
		return false, nil
	}
	if _, err := g.Run(append([]string{"add"}, paths...)...); err != nil {
		return false, fmt.Errorf("git add: %w", err)
	}
	diff := append([]string{"diff", "--cached", "--quiet", "--"}, paths...)
	_, err := g.Run(diff...)
	if err == nil {
		// exit 0 = our paths are unchanged; skip the commit so re-runs don't fail.
		return false, nil
	}
	if cerr, ok := errors.AsType[*command.Error](err); !ok || cerr.ExitCode != 1 {
		return false, fmt.Errorf("git diff: %w", err)
	}
	commit := append([]string{"commit", "-m", msg, "--"}, paths...)
	if _, err := g.Run(commit...); err != nil {
		return false, fmt.Errorf("git commit: %w", err)
	}
	return true, nil
}

func ignoreMissingRef(err error) error {
	if errors.Is(err, command.ErrGitRefNotFound) {
		return nil
	}
	return err
}

// pushRefs pushes every ref or none, so a branch never lands without its tag.
func pushRefs(g command.GitRunner, remote string, dryRun bool, refs ...string) error {
	args := []string{"push", "--atomic", remote}
	if dryRun {
		args = append(args, "--dry-run")
	}
	args = append(args, refs...)
	_, err := g.Run(args...)
	return err
}

// checkBranchCurrent verifies branch's local tip equals its remote counterpart,
// never moving it. recovery is the fix hint shown when it is not current.
func checkBranchCurrent(g command.GitRunner, branch, remote, recovery string) error {
	// An empty remote reads the branch's upstream from .git/config. A missing or
	// broken upstream is an error: without it the cut cannot verify the branch is
	// current, so the operator must set a valid tracking branch first.
	upstream := remote + "/" + branch
	if remote == "" {
		out, err := g.Run("rev-parse", "--abbrev-ref", "--symbolic-full-name", branch+"@{upstream}")
		if err != nil {
			return fmt.Errorf("%s has no valid upstream; set one with `git branch --set-upstream-to=<remote>/%s %s`", branch, branch, branch)
		}
		upstream = strings.TrimSpace(out)
		remote, _, _ = strings.Cut(upstream, "/")
	}

	if _, err := g.Run("fetch", remote); err != nil {
		return fmt.Errorf("fetching %s to check %s is current: %w", remote, branch, err)
	}
	local, err := g.Resolve(branch)
	if err := ignoreMissingRef(err); err != nil {
		return err
	}
	up, err := g.Resolve(upstream)
	if err := ignoreMissingRef(err); err != nil {
		return err
	}
	if up != "" && local == up {
		return nil // current
	}

	return fmt.Errorf("%s is not in sync with %s; %s", branch, upstream, recovery)
}
