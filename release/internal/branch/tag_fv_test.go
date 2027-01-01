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

//go:build fv

package branch

import (
	"testing"

	"github.com/projectcalico/calico/release/internal/version"
)

// tagReleased tags HEAD as a release, then commits past it so the tag is not main's head.
func tagReleased(t *testing.T, root, tagName string, push bool) string {
	t.Helper()
	run := func(args ...string) string { return runGit(t, root, args...) }
	run("tag", "-a", tagName, "-m", "Release "+tagName)
	if push {
		run("push", "-q", "origin", tagName)
	}
	sha := run("rev-parse", tagName+"^{commit}")
	run("commit", "-q", "--allow-empty", "-m", "after the release")
	return sha
}

func TestCheckTagPushed(t *testing.T) {
	root := initGitRepo(t)
	initGitRemote(t, root)
	g := realGit(root)
	tagReleased(t, root, "v3.23.1", true)
	tagReleased(t, root, "v3.23.2", false)

	if err := CheckTagPushed(g, "v3.23.1", "origin"); err != nil {
		t.Errorf("a released tag: %v", err)
	}
	wantErr(t, CheckTagPushed(g, "v3.23.9", "origin"), "does not exist locally")
	wantErr(t, CheckTagPushed(g, "v3.23.2", "origin"), "is not on origin")
	wantErr(t, CheckTagPushed(g, "v3.23.1", "no-such-remote"), "checking refs/tags/v3.23.1 on no-such-remote")

	runGit(t, root, "tag", "-f", "-a", "v3.23.1", "-m", "moved")
	wantErr(t, CheckTagPushed(g, "v3.23.1", "origin"), "does not match")
}

func TestNextDevTag(t *testing.T) {
	root := initGitRepo(t)
	initGitRemote(t, root)
	ver, err := version.New("v3.34.0")
	if err != nil {
		t.Fatal(err)
	}
	next := func(suffix string) string {
		t.Helper()
		got, err := nextDevTag(realGit(root), "origin", ver, suffix)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	if got := next("0.dev"); got != "v3.34.0-0.dev" {
		t.Errorf("first dev tag = %s, want v3.34.0-0.dev", got)
	}
	runGit(t, root, "tag", "v3.34.0-0.dev")
	if got := next("0.dev"); got != "v3.34.0-0.dev" {
		t.Errorf("dev tag = %s, want the one that was never pushed", got)
	}
	runGit(t, root, "tag", "v3.34.0-1.dev")
	runGit(t, root, "push", "-q", "origin", "v3.34.0-0.dev", "v3.34.0-1.dev")
	if got := next("-0.dev"); got != "v3.34.0-2.dev" {
		t.Errorf("dev tag = %s, want v3.34.0-2.dev", got)
	}
	if got := next("rc-0.dev"); got != "v3.34.0-rc-0.dev" {
		t.Errorf("dev tag = %s, want v3.34.0-rc-0.dev", got)
	}
	_, err = nextDevTag(realGit(root), "origin", ver, "dev")
	wantErr(t, err, "has no number")
	_, err = nextDevTag(realGit(root), "no-such-remote", ver, "0.dev")
	wantErr(t, err, "no-such-remote")
}
