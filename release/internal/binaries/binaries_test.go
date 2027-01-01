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

package binaries

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/projectcalico/calico/release/internal/archives"
	"github.com/projectcalico/calico/release/internal/command"
	"github.com/projectcalico/calico/release/internal/env"
	"github.com/projectcalico/calico/release/internal/fsutil"
	"github.com/projectcalico/calico/release/internal/outputs"
)

// failingRunner fails a component's build a set number of times before it
// succeeds, to exercise the retry.
func failingRunner(failures map[string]int) *command.Recorder {
	var mu sync.Mutex
	return &command.Recorder{Reply: func(c command.Call) (string, error) {
		mu.Lock()
		defer mu.Unlock()
		component := componentOf(c)
		if n := failures[component]; n > 0 {
			failures[component] = n - 1
			return "boom", fmt.Errorf("command failed")
		}
		return "ok", nil
	}}
}

func componentOf(c command.Call) string {
	return filepath.Base(c.Dir)
}

func invocations(f *command.Recorder) []string {
	var out []string
	for _, c := range f.Calls() {
		if c.Name != "make" {
			continue
		}
		out = append(out, componentOf(c)+" "+strings.Join(c.Args, " "))
	}
	slices.Sort(out)
	return out
}

// Neutral fixtures: the package takes its builders as data, so no product's
// real component names belong here.
func testBuilders(outputDir string) []Builder {
	return []Builder{
		releaseBinaries{name: "alpha", target: "build-all", outputDir: outputDir},
		releaseBinaries{name: "beta", target: "release-build"},
	}
}

func writeBinary(t *testing.T, repoRoot, component, name string) {
	t.Helper()
	dir := sourceDir(repoRoot, component)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, name), []byte(name), 0o755); err != nil {
		t.Fatalf("write: %v", err)
	}
}

func TestBuildRunsEveryBuildersTarget(t *testing.T) {
	f := &command.Recorder{}
	if err := Build("/repo", "v1.2.3", testBuilders(""), WithRunner(f)); err != nil {
		t.Fatalf("Build: %v", err)
	}
	want := []string{"alpha build-all", "beta release-build"}
	if got := invocations(f); !slices.Equal(got, want) {
		t.Errorf("ran %v, want %v", got, want)
	}
}

func TestBuildRunsEachTargetInItsComponentDirectory(t *testing.T) {
	f := &command.Recorder{}
	if err := Build("/repo", "v1.2.3", testBuilders(""), WithRunner(f)); err != nil {
		t.Fatalf("Build: %v", err)
	}
	want := map[string]string{"build-all": "/repo/alpha", "release-build": "/repo/beta"}
	for _, c := range f.Calls() {
		if dir := want[strings.Join(c.Args, " ")]; c.Dir != dir {
			t.Errorf("ran make %v in %q, want %q", c.Args, c.Dir, dir)
		}
	}
}

func TestBuildPassesTheVersion(t *testing.T) {
	f := &command.Recorder{}
	if err := Build("/repo", "v1.2.3", testBuilders(""), WithRunner(f)); err != nil {
		t.Fatalf("Build: %v", err)
	}
	want := env.Var(env.Version, "v1.2.3")
	for _, c := range f.Calls() {
		if !slices.Contains(c.Env, want) {
			t.Errorf("call %v missing %q", c.Args, want)
		}
	}
}

// A builder's own environment reaches only its target.
func TestBuildPassesABuildersEnv(t *testing.T) {
	f := &command.Recorder{}
	builders := []Builder{
		e2eBinaries{arches: []string{"amd64"}},
		releaseBinaries{name: "alpha", target: "build-all"},
	}
	if err := Build("/repo", "v1.2.3", builders, WithRunner(f)); err != nil {
		t.Fatalf("Build: %v", err)
	}
	want := env.Var(env.Arches, "amd64")
	for _, c := range f.Calls() {
		if got := slices.Contains(c.Env, want); got != (componentOf(c) == E2EComponent) {
			t.Errorf("%s built with %q = %v", componentOf(c), want, got)
		}
	}
}

func TestRelease(t *testing.T) {
	t.Run("every builder takes the requested arches", func(t *testing.T) {
		want := []string{"amd64", "arm64"}
		for _, b := range Release("", "amd64", "arm64") {
			if diff := cmp.Diff(want, b.Arches()); diff != "" {
				t.Errorf("%s arches (-want +got):\n%s", b.Component(), diff)
			}
		}
	})

	t.Run("no arches leaves the make default", func(t *testing.T) {
		f := &command.Recorder{}
		if err := Build("/repo", "v1.2.3", Release(""), WithRunner(f)); err != nil {
			t.Fatalf("Build: %v", err)
		}
		for _, c := range f.Calls() {
			for _, e := range c.Env {
				if strings.HasPrefix(e, env.Arches+"=") {
					t.Errorf("%s built with %q, want the make default", componentOf(c), e)
				}
			}
		}
	})
}

func TestBuildPrereqs(t *testing.T) {
	stubPrereqs := func(t *testing.T, m map[string]prereq) {
		t.Helper()
		orig := sharedPrereqs
		sharedPrereqs = func() map[string]prereq { return m }
		t.Cleanup(func() { sharedPrereqs = orig })
	}

	t.Run("a shared prereq runs once, before any builder", func(t *testing.T) {
		shared := prereq{component: "gamma", target: "shared"}
		stubPrereqs(t, map[string]prereq{"alpha": shared, "beta": shared})
		f := &command.Recorder{}
		if err := Build("/repo", "v1.2.3", testBuilders(""), WithRunner(f)); err != nil {
			t.Fatalf("Build: %v", err)
		}
		calls := f.Calls()
		if len(calls) == 0 || componentOf(calls[0]) != "gamma" {
			t.Fatalf("first call %v, want the gamma prereq", calls)
		}
		var n int
		for _, c := range calls {
			if componentOf(c) == "gamma" {
				n++
			}
		}
		if n != 1 {
			t.Errorf("prereq ran %d times, want 1", n)
		}
	})

	t.Run("a failed prereq stops the builders", func(t *testing.T) {
		stubPrereqs(t, map[string]prereq{"alpha": {component: "gamma", target: "shared"}})
		f := failingRunner(map[string]int{"gamma": 99})
		if err := Build("/repo", "v1.2.3", testBuilders(""), WithRunner(f)); err == nil {
			t.Fatal("Build succeeded, want the prereq failure")
		}
		for _, c := range f.Calls() {
			if componentOf(c) != "gamma" {
				t.Errorf("ran %s after the prereq failed", componentOf(c))
			}
		}
	})

	t.Run("release and e2e builders share one libbpf build", func(t *testing.T) {
		f := &command.Recorder{}
		builders := append(Release(""), E2E([]string{"amd64"}, ""))
		if err := Build("/repo", "v1.2.3", builders, WithRunner(f)); err != nil {
			t.Fatalf("Build: %v", err)
		}
		if got := invocations(f); !slices.Contains(got, FelixComponent+" libbpf") {
			t.Errorf("ran %v, want felix libbpf", got)
		}
	})
}

// One builder failing must not hide the rest.
func TestBuildReportsEveryFailingBuilder(t *testing.T) {
	f := failingRunner(map[string]int{"alpha": 99, "beta": 99})
	err := Build("/repo", "v1.2.3", testBuilders(""), WithRunner(f))
	if err == nil {
		t.Fatal("Build succeeded, want an error")
	}
	for _, component := range []string{"alpha", "beta"} {
		if !strings.Contains(err.Error(), component) {
			t.Errorf("error %q does not name %s", err, component)
		}
	}
}

func TestBuildRetriesAFailedBuilder(t *testing.T) {
	f := failingRunner(map[string]int{"alpha": 1})
	if err := Build("/repo", "v1.2.3", testBuilders(""), WithRunner(f)); err != nil {
		t.Fatalf("Build: %v", err)
	}
	var alpha int
	for _, c := range f.Calls() {
		if componentOf(c) == "alpha" {
			alpha++
		}
	}
	if alpha != 2 {
		t.Errorf("ran alpha %d times, want 2 (one failure plus the retry)", alpha)
	}
}

// Concurrent builds interleave, so each needs a log of its own.
func TestBuildLogsPerComponent(t *testing.T) {
	f := &command.Recorder{}
	if err := Build("/repo", "v1.2.3", testBuilders(""), WithRunner(f), WithLogsDir("/logs")); err != nil {
		t.Fatalf("Build: %v", err)
	}
	seen := map[string]bool{}
	for _, c := range f.Calls() {
		want := filepath.Join("/logs", buildStep, componentOf(c)+".log")
		if c.LogFile != want {
			t.Errorf("logged to %q, want %q", c.LogFile, want)
		}
		if seen[c.LogFile] {
			t.Errorf("two builders share the log %q", c.LogFile)
		}
		seen[c.LogFile] = true
	}
}

// A Builder cannot carry an empty component or target, so the repo root is all
// that is left to check.
func TestBuildNeedsARepoRoot(t *testing.T) {
	f := &command.Recorder{}
	if err := Build("", "v1.2.3", testBuilders(""), WithRunner(f)); err == nil {
		t.Error("Build succeeded, want an error")
	}
	if len(f.Calls()) != 0 {
		t.Errorf("ran %v despite failing validation", f.Calls())
	}
}

// A constructor returns nil when a product ships none of that kind, so a caller
// can append it without checking.
func TestBuildSkipsNilBuilders(t *testing.T) {
	f := &command.Recorder{}
	builders := []Builder{E2E([]string{"ppc64le"}, t.TempDir())}
	if err := Build("/repo", "v1.2.3", builders, WithRunner(f)); err != nil {
		t.Fatalf("Build: %v", err)
	}
	if len(f.Calls()) != 0 {
		t.Errorf("ran %v, want nothing", f.Calls())
	}
}

func TestBuildWithNoBuildersDoesNothing(t *testing.T) {
	f := &command.Recorder{}
	if err := Build("/repo", "v1.2.3", nil, WithRunner(f)); err != nil {
		t.Fatalf("Build: %v", err)
	}
	if len(f.Calls()) != 0 {
		t.Errorf("ran %v, want nothing", f.Calls())
	}
}

// A builder collects only when it names an output directory.
func TestBuildCollectsWhereTheBuilderSays(t *testing.T) {
	repoRoot, outputDir := t.TempDir(), t.TempDir()
	writeBinary(t, repoRoot, "alpha", "alpha-amd64")
	writeBinary(t, repoRoot, "beta", "beta-amd64")

	if err := Build(repoRoot, "v1.2.3", testBuilders(outputDir), WithRunner(&command.Recorder{})); err != nil {
		t.Fatalf("Build: %v", err)
	}
	if _, err := os.Stat(filepath.Join(outputDir, "alpha-amd64")); err != nil {
		t.Errorf("the collecting builder's binary is missing: %v", err)
	}
	if _, err := os.Stat(filepath.Join(outputDir, "beta-amd64")); err == nil {
		t.Error("collected for a builder that named no output directory")
	}
}

// A copy would double the disk a release's binaries take, and the source has to
// survive for the archive to read.
func TestBuildCollectsByHardLink(t *testing.T) {
	repoRoot, outputDir := t.TempDir(), t.TempDir()
	writeBinary(t, repoRoot, "alpha", "alpha-amd64")
	writeBinary(t, repoRoot, "beta", "beta-amd64")

	if err := Build(repoRoot, "v1.2.3", testBuilders(outputDir), WithRunner(&command.Recorder{})); err != nil {
		t.Fatalf("Build: %v", err)
	}
	src, err := os.Stat(filepath.Join(sourceDir(repoRoot, "alpha"), "alpha-amd64"))
	if err != nil {
		t.Fatalf("collect removed the built binary: %v", err)
	}
	dst, err := os.Stat(filepath.Join(outputDir, "alpha-amd64"))
	if err != nil {
		t.Fatalf("stat collected: %v", err)
	}
	if !os.SameFile(src, dst) {
		t.Error("collected binary is a separate file, want a hard link")
	}
}

// The copy skips anything that is not a regular file, so a build that produced
// nothing would otherwise collect nothing and report success.
func TestBuildFailsWhenThereIsNothingToCollect(t *testing.T) {
	repoRoot, outputDir := t.TempDir(), t.TempDir()
	if err := os.MkdirAll(sourceDir(repoRoot, "alpha"), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	err := Build(repoRoot, "v1.2.3", testBuilders(outputDir), WithRunner(&command.Recorder{}))
	if err == nil {
		t.Fatal("Build succeeded, want an error")
	}
	if !strings.Contains(err.Error(), "alpha") {
		t.Errorf("error %q does not name the component", err)
	}
}

func writeE2EBinary(t *testing.T, repoRoot, name string) {
	t.Helper()
	dir := e2eSourceDir(repoRoot)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, name), []byte(name), 0o755); err != nil {
		t.Fatalf("write: %v", err)
	}
}

func TestE2EBuildsAndCollectsTheShippedBinaries(t *testing.T) {
	repoRoot, outputDir := t.TempDir(), t.TempDir()
	f := &command.Recorder{}
	for _, name := range []string{"e2e-linux-amd64.test", "e2e-linux-arm64.test", "e2e.test"} {
		writeE2EBinary(t, repoRoot, name)
	}

	builders := []Builder{E2E([]string{"amd64", "arm64"}, outputDir)}
	if err := Build(repoRoot, "v1.2.3", builders, WithRunner(f)); err != nil {
		t.Fatalf("Build: %v", err)
	}
	if got := invocations(f); !slices.Contains(got, E2EComponent+" "+e2eTarget) {
		t.Errorf("ran %v, want the e2e build target", got)
	}
	for _, want := range []string{"e2e-linux-amd64.test", "e2e-linux-arm64.test"} {
		if _, err := os.Stat(filepath.Join(outputDir, want)); err != nil {
			t.Errorf("%s was not collected: %v", want, err)
		}
	}
	// The target leaves other suites beside the ones a hashrelease ships.
	if _, err := os.Stat(filepath.Join(outputDir, "e2e.test")); err == nil {
		t.Error("collected a binary the release does not ship")
	}
}

func TestE2ENarrowsToSupportedArches(t *testing.T) {
	repoRoot, outputDir := t.TempDir(), t.TempDir()
	f := &command.Recorder{}
	writeE2EBinary(t, repoRoot, "e2e-linux-amd64.test")

	builders := []Builder{E2E([]string{"amd64", "ppc64le"}, outputDir)}
	if err := Build(repoRoot, "v1.2.3", builders, WithRunner(f)); err != nil {
		t.Fatalf("Build: %v", err)
	}
	want := env.Var(env.Arches, "amd64")
	for _, c := range f.Calls() {
		if componentOf(c) != E2EComponent {
			continue
		}
		if !slices.Contains(c.Env, want) {
			t.Errorf("built without %q, env: %v", want, c.Env)
		}
		// lib.Makefile assigns VALIDARCHES with `=`, so setting it would be
		// ignored and the build would cover every arch.
		for _, e := range c.Env {
			if strings.HasPrefix(e, "VALIDARCHES=") {
				t.Errorf("built with %q, want the arches restricted through ARCHES", e)
			}
		}
	}
}

// Nothing to build rather than a failed release.
func TestE2EIsNilWhenNoArchIsSupported(t *testing.T) {
	if got := E2E([]string{"ppc64le"}, "/out"); got != nil {
		t.Errorf("E2E = %v, want nil", got)
	}
}

func TestE2EFailsWhenTheBuildProducedNothing(t *testing.T) {
	repoRoot := t.TempDir()
	if err := os.MkdirAll(e2eSourceDir(repoRoot), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	builders := []Builder{E2E(nil, t.TempDir())}
	if err := Build(repoRoot, "v1.2.3", builders, WithRunner(&command.Recorder{})); err == nil {
		t.Error("Build succeeded, want an error when nothing was built")
	}
}

func TestE2EArchitecturesNarrowsToSupported(t *testing.T) {
	if got := e2eArchitectures(nil); !slices.Equal(got, e2eArches()) {
		t.Errorf("E2EArchitectures(nil) = %v, want every supported arch", got)
	}
	if got := e2eArchitectures([]string{"amd64", "ppc64le", "s390x"}); !slices.Equal(got, []string{"amd64"}) {
		t.Errorf("E2EArchitectures = %v, want just amd64", got)
	}
}

// Neutral fixture: Dir nests a whole directory, Files takes named ones.
func testArchived(repoRoot string) []archives.DirSource {
	return []archives.DirSource{
		{
			Label: "alpha binary",
			To:    filepath.Join(binDirName, "alpha"),
			From:  sourceDir(repoRoot, "alpha"),
		},
		{
			Label:  "beta tool binary",
			To:     binDirName,
			From:   sourceDir(repoRoot, "beta"),
			Filter: []fsutil.FileFilter{fsutil.DirFiles, fsutil.Include("tool")},
		},
	}
}

func TestBuilt(t *testing.T) {
	prev, prevBuilt, prevArch := archived, builtSources, archBinaries
	archived = testArchived
	builtSources = testArchived
	archBinaries = func(repoRoot string, arches []string) []string {
		out := make([]string, 0, len(arches))
		for _, arch := range arches {
			out = append(out, filepath.Join(sourceDir(repoRoot, "alpha"), "alpha-linux-"+arch))
		}
		return out
	}
	t.Cleanup(func() { archived, builtSources, archBinaries = prev, prevBuilt, prevArch })

	t.Run("every archived binary on disk passes", func(t *testing.T) {
		repoRoot := t.TempDir()
		writeBinary(t, repoRoot, "alpha", "alpha-linux-amd64")
		writeBinary(t, repoRoot, "beta", "tool")
		if err := Built(repoRoot, []string{"amd64"}); err != nil {
			t.Fatalf("Built() = %v, want nil", err)
		}
	})

	t.Run("a missing binary fails and names its component", func(t *testing.T) {
		repoRoot := t.TempDir()
		writeBinary(t, repoRoot, "alpha", "alpha-linux-amd64")
		writeBinary(t, repoRoot, "beta", "some-other-tool")
		err := Built(repoRoot, nil)
		if err == nil || !strings.Contains(err.Error(), "beta tool binary") {
			t.Fatalf("Built() = %v, want an error naming beta tool binary", err)
		}
	})

	t.Run("a leftover for another arch fails and names the missing one", func(t *testing.T) {
		repoRoot := t.TempDir()
		writeBinary(t, repoRoot, "alpha", "alpha-linux-amd64")
		writeBinary(t, repoRoot, "beta", "tool")
		err := Built(repoRoot, []string{"amd64", "arm64"})
		if err == nil || !strings.Contains(err.Error(), "alpha-linux-arm64") {
			t.Fatalf("Built() = %v, want an error naming alpha-linux-arm64", err)
		}
	})
}

func TestE2EBuilt(t *testing.T) {
	t.Run("an e2e binary in the output dir passes", func(t *testing.T) {
		out := t.TempDir()
		if err := os.MkdirAll(E2EDir(out), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(E2EDir(out), E2EComponent+"-linux-amd64"), []byte("x"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := E2EBuilt([]string{"amd64"}, out); err != nil {
			t.Fatalf("E2EBuilt() = %v, want nil", err)
		}
	})

	t.Run("an empty output dir fails", func(t *testing.T) {
		if err := E2EBuilt([]string{"amd64"}, t.TempDir()); err == nil {
			t.Fatal("E2EBuilt() = nil, want an error")
		}
	})

	t.Run("no e2e-supported arch passes, since nothing is built", func(t *testing.T) {
		if err := E2EBuilt([]string{"s390x"}, t.TempDir()); err != nil {
			t.Fatalf("E2EBuilt() = %v, want nil", err)
		}
	})
}

func TestArchiveLaysOutTheBinDir(t *testing.T) {
	repoRoot, dest := t.TempDir(), t.TempDir()
	prev := archived
	archived = testArchived
	t.Cleanup(func() { archived = prev })

	writeBinary(t, repoRoot, "alpha", "alpha-linux-amd64")
	writeBinary(t, repoRoot, "alpha", "alpha-darwin-amd64")
	writeBinary(t, repoRoot, "beta", "tool")
	writeBinary(t, repoRoot, "beta", "some-other-tool")

	for _, c := range Archive(repoRoot) {
		if err := c.Contribute(dest); err != nil {
			t.Fatalf("Contribute(%s): %v", c.Name(), err)
		}
	}
	for _, want := range []string{
		filepath.Join("bin", "alpha", "alpha-linux-amd64"),
		filepath.Join("bin", "alpha", "alpha-darwin-amd64"),
		filepath.Join("bin", "tool"),
	} {
		if _, err := os.Stat(filepath.Join(dest, want)); err != nil {
			t.Errorf("%s is not in the archive: %v", want, err)
		}
	}
	// A component naming its files ships only those.
	if _, err := os.Stat(filepath.Join(dest, "bin", "some-other-tool")); err == nil {
		t.Error("archived a file the component does not ship")
	}
}

func TestArchiveHardLinksRatherThanCopying(t *testing.T) {
	repoRoot, dest := t.TempDir(), t.TempDir()
	prev := archived
	archived = testArchived
	t.Cleanup(func() { archived = prev })

	writeBinary(t, repoRoot, "alpha", "alpha-linux-amd64")
	writeBinary(t, repoRoot, "beta", "tool")
	for _, c := range Archive(repoRoot) {
		if err := c.Contribute(dest); err != nil {
			t.Fatalf("Contribute(%s): %v", c.Name(), err)
		}
	}
	src, err := os.Stat(filepath.Join(sourceDir(repoRoot, "beta"), "tool"))
	if err != nil {
		t.Fatalf("stat source: %v", err)
	}
	dst, err := os.Stat(filepath.Join(dest, "bin", "tool"))
	if err != nil {
		t.Fatalf("stat archived: %v", err)
	}
	if !os.SameFile(src, dst) {
		t.Error("archived binary is a separate file, want a hard link")
	}
}

// Contributing into an empty dir is archives' own error, so this asserts only
// that it is rejected rather than the message.
func TestArchiveRejectsAnEmptyDir(t *testing.T) {
	for _, c := range Archive(t.TempDir()) {
		if err := c.Contribute(""); err == nil {
			t.Errorf("%s: Contribute succeeded, want an error", c.Name())
		}
	}
}

// The copy skips anything that is not a regular file, so a bin/ holding only
// symlinks would otherwise produce an empty archive and no error.
func TestArchiveFailsWhenNothingIsLinkable(t *testing.T) {
	repoRoot, dest := t.TempDir(), t.TempDir()
	prev := archived
	archived = func(root string) []archives.DirSource {
		return []archives.DirSource{{Label: "beta binary", To: binDirName, From: sourceDir(root, "beta")}}
	}
	t.Cleanup(func() { archived = prev })

	betaDir := sourceDir(repoRoot, "beta")
	if err := os.MkdirAll(betaDir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	target := filepath.Join(t.TempDir(), "tool")
	if err := os.WriteFile(target, []byte("tool"), 0o755); err != nil {
		t.Fatalf("write: %v", err)
	}
	if err := os.Symlink(target, filepath.Join(betaDir, "tool")); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	for _, c := range Archive(repoRoot) {
		if err := c.Contribute(dest); err == nil {
			t.Errorf("%s: Contribute succeeded, want an error", c.Name())
		}
	}
}

// Archiving a component nothing builds would ship a release missing binaries.
// Archiving a component nothing builds would ship a release missing binaries.
func TestArchivedSourcesAreBuiltComponents(t *testing.T) {
	for _, a := range archived("/repo") {
		var built bool
		for component := range all() {
			if a.From == sourceDir("/repo", component) {
				built = true
			}
		}
		if !built {
			t.Errorf("%s reads %s, which no component builds", a.Label, a.From)
		}
	}
}

func TestSourceDirIsUnderTheComponent(t *testing.T) {
	if got, want := sourceDir("/repo", "alpha"), filepath.Join("/repo", "alpha", "bin"); got != want {
		t.Errorf("SourceDir = %q, want %q", got, want)
	}
}

// The e2e binaries share files/ with the other loose files a release serves,
// so the directory is named once rather than per tenant.
func TestE2EDirIsUnderTheHashreleaseFilesDir(t *testing.T) {
	want := filepath.Join("/out", outputs.FilesDirName, E2EComponent)
	if got := E2EDir("/out"); got != want {
		t.Errorf("E2EDir = %q, want %q", got, want)
	}
}

// Every calicoctl and CNI binary ships under its own directory, and only
// felix's BPF tool. Product data, so it lives outside the shared package test.
func TestArchivedIsTheOSSArchiveLayout(t *testing.T) {
	const root = "/repo"
	want := map[string]struct {
		to      string
		ships   []string
		links   []string
		rejects []string
	}{
		sourceDir(root, CalicoctlComponent): {
			to:    filepath.Join("bin", CalicoctlComponent),
			ships: []string{"calicoctl-linux-amd64", "calicoctl-darwin-arm64"},
		},
		sourceDir(root, FelixComponent): {
			to:      "bin",
			ships:   []string{FelixBinary},
			rejects: []string{"calico-felix", filepath.Join("bpf", FelixBinary)},
		},
		sourceDir(root, CNIComponent): {
			to:    filepath.Join("bin", "cni"),
			ships: []string{"LICENSE", "amd64/calico", "amd64-fips/calico", "windows/calico.exe"},
			links: []string{"amd64/calico-ipam"},
		},
	}
	archived := archived(root)
	if len(archived) != len(want) {
		t.Fatalf("archived() has %d entries, want %d: %+v", len(archived), len(want), archived)
	}
	for _, got := range archived {
		w, ok := want[got.From]
		if !ok {
			t.Errorf("%s is archived but not part of the OSS archive", got.From)
			continue
		}
		if got.To != w.to {
			t.Errorf("%s lands at %q, want %q", got.Label, got.To, w.to)
		}
		dir := t.TempDir()
		for _, name := range append(slices.Clone(w.ships), w.rejects...) {
			path := filepath.Join(dir, name)
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, nil, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		for _, name := range w.links {
			if err := os.Symlink("./calico", filepath.Join(dir, name)); err != nil {
				t.Fatal(err)
			}
		}
		filters := got.Filter
		if filters == nil {
			filters = []fsutil.FileFilter{fsutil.Recursive}
		}
		listed, err := fsutil.ListFiles(dir, filters...)
		if err != nil {
			t.Errorf("%s: %v", got.Label, err)
			continue
		}
		for _, name := range slices.Concat(w.ships, w.links) {
			if !slices.Contains(listed, filepath.Join(dir, name)) {
				t.Errorf("%s does not ship %s", got.Label, name)
			}
		}
		for _, name := range w.rejects {
			if slices.Contains(listed, filepath.Join(dir, name)) {
				t.Errorf("%s ships %s, want it excluded", got.Label, name)
			}
		}
	}
}
