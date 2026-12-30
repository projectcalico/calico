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

package github

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/projectcalico/calico/release/internal/command"
)

var testCheckoutRepo = Repo{Owner: "tigera", Name: "operator", Branch: "release-v1.44", Remote: "origin"}

func TestLocalRepoDir(t *testing.T) {
	t.Run("joins the tmp dir and repository name", func(t *testing.T) {
		if got := Checkout("/tmp/release", WithRepo(testCheckoutRepo)).Dir(); got != "/tmp/release/operator" {
			t.Errorf("Dir() = %q, want /tmp/release/operator", got)
		}
	})
	t.Run("empty without a tmp dir", func(t *testing.T) {
		if got := Checkout("", WithRepo(testCheckoutRepo)).Dir(); got != "" {
			t.Errorf("Dir() = %q, want empty", got)
		}
	})
}

func TestLocalRepoValidate(t *testing.T) {
	t.Run("not cloned until the dir exists", func(t *testing.T) {
		tmp := t.TempDir()
		c := Checkout(tmp, WithRepo(testCheckoutRepo))
		if err := c.Validate(); !errors.Is(err, ErrNotCloned) {
			t.Fatalf("Validate() = %v, want ErrNotCloned", err)
		}
		if err := os.Mkdir(c.Dir(), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := c.Validate(); err != nil {
			t.Errorf("Validate() = %v, want nil", err)
		}
	})
	for _, tc := range []struct {
		name string
		repo Repo
	}{
		{"needs a branch", Repo{Owner: "tigera", Name: "operator", Remote: "origin"}},
		{"needs a remote", Repo{Owner: "tigera", Name: "operator", Branch: "release-v1.44"}},
		{"needs a name that is one path element", Repo{Owner: "tigera", Name: "a/b", Branch: "release-v1.44", Remote: "origin"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := Checkout(t.TempDir(), WithRepo(tc.repo)).Validate()
			if err == nil || errors.Is(err, ErrNotCloned) {
				t.Errorf("Validate() = %v, want a settings error", err)
			}
		})
	}
}

func TestLocalRepoClone(t *testing.T) {
	t.Run("clones the branch into Dir", func(t *testing.T) {
		tmp := t.TempDir()
		rec := &command.Recorder{}
		if err := Checkout(tmp, WithRepo(testCheckoutRepo), WithRunner(rec)).Clone(); err != nil {
			t.Fatal(err)
		}
		want := []command.Call{{
			Name: "git",
			Args: []string{"clone", "--filter=blob:none", "--origin", "origin", "--branch", "release-v1.44", "git@github.com:tigera/operator.git", "operator"},
			Dir:  tmp,
		}}
		if diff := cmp.Diff(want, rec.Calls()); diff != "" {
			t.Errorf("calls (-want +got):\n%s", diff)
		}
	})
	t.Run("replaces an earlier clone", func(t *testing.T) {
		tmp := t.TempDir()
		stale := filepath.Join(tmp, "operator", "stale")
		if err := os.MkdirAll(stale, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := Checkout(tmp, WithRepo(testCheckoutRepo), WithRunner(&command.Recorder{})).Clone(); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(stale); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("stale file still present: %v", err)
		}
	})
	t.Run("reuses an earlier clone when asked", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			head string
			want [][]string
		}{
			{
				name: "on the branch",
				head: "release-v1.44\n",
				want: [][]string{{"rev-parse", "--abbrev-ref", "HEAD"}},
			},
			{
				name: "on another branch, switched to the remote's",
				head: "release-v1.42",
				want: [][]string{
					{"rev-parse", "--abbrev-ref", "HEAD"},
					{"fetch", "origin", "release-v1.44"},
					{"switch", "--force-create", "release-v1.44", "FETCH_HEAD"},
				},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				tmp := t.TempDir()
				kept := filepath.Join(tmp, "operator", "kept")
				if err := os.MkdirAll(kept, 0o755); err != nil {
					t.Fatal(err)
				}
				rec := &command.Recorder{Reply: func(c command.Call) (string, error) {
					if c.Args[0] == "rev-parse" {
						return tc.head, nil
					}
					return "", nil
				}}
				if err := Checkout(tmp, WithRepo(testCheckoutRepo), WithRunner(rec), ReuseClone).Clone(); err != nil {
					t.Fatal(err)
				}
				var got [][]string
				for _, c := range rec.Calls() {
					if c.Dir != filepath.Join(tmp, "operator") {
						t.Errorf("%v ran in %q, want the clone", c.Args, c.Dir)
					}
					got = append(got, c.Args)
				}
				if diff := cmp.Diff(tc.want, got); diff != "" {
					t.Errorf("git calls (-want +got):\n%s", diff)
				}
				if _, err := os.Stat(kept); err != nil {
					t.Errorf("earlier clone not kept: %v", err)
				}
			})
		}
	})
	t.Run("fails a reuse it cannot switch", func(t *testing.T) {
		tmp := t.TempDir()
		if err := os.MkdirAll(filepath.Join(tmp, "operator"), 0o755); err != nil {
			t.Fatal(err)
		}
		want := errors.New("no such ref")
		rec := &command.Recorder{Reply: func(c command.Call) (string, error) {
			if c.Args[0] == "fetch" {
				return "", want
			}
			return "release-v1.42", nil
		}}
		if err := Checkout(tmp, WithRepo(testCheckoutRepo), WithRunner(rec), ReuseClone).Clone(); !errors.Is(err, want) {
			t.Errorf("Clone() = %v, want %v", err, want)
		}
	})
	t.Run("clones when there is nothing to reuse", func(t *testing.T) {
		rec := &command.Recorder{}
		if err := Checkout(t.TempDir(), WithRepo(testCheckoutRepo), WithRunner(rec), ReuseClone).Clone(); err != nil {
			t.Fatal(err)
		}
		if n := len(rec.Calls()); n != 1 {
			t.Errorf("got %d git calls, want 1", n)
		}
	})
	t.Run("clones once", func(t *testing.T) {
		rec := &command.Recorder{}
		c := Checkout(t.TempDir(), WithRepo(testCheckoutRepo), WithRunner(rec))
		for range 2 {
			if err := c.Clone(); err != nil {
				t.Fatal(err)
			}
		}
		if n := len(rec.Calls()); n != 1 {
			t.Errorf("got %d git calls, want 1", n)
		}
	})
	t.Run("returns an option's error", func(t *testing.T) {
		want := errors.New("bad option")
		c := Checkout(t.TempDir(), WithRepo(testCheckoutRepo), func(*LocalRepo) error { return want })
		if err := c.Clone(); !errors.Is(err, want) {
			t.Errorf("Clone() = %v, want %v", err, want)
		}
	})
	t.Run("rejects invalid settings without running git", func(t *testing.T) {
		rec := &command.Recorder{}
		err := Checkout(t.TempDir(), WithRepo(Repo{Owner: "tigera", Name: "operator"}), WithRunner(rec)).Clone()
		if err == nil {
			t.Fatal("Clone() = nil, want an error")
		}
		if n := len(rec.Calls()); n != 0 {
			t.Errorf("got %d git calls, want 0", n)
		}
	})
	t.Run("nil has nothing to clone", func(t *testing.T) {
		var c *LocalRepo
		if err := c.Clone(); err != nil {
			t.Errorf("Clone() = %v, want nil", err)
		}
	})
}
