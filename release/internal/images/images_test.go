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

package images

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/projectcalico/calico/release/internal/command"
	"github.com/projectcalico/calico/release/internal/env"
	"github.com/projectcalico/calico/release/internal/imagescanner"
	"github.com/projectcalico/calico/release/internal/outputs"
	"github.com/projectcalico/calico/release/internal/registry"
	"github.com/projectcalico/calico/release/internal/steps"
)

// ReplyArches answers a valid-arches call as lib.Makefile does for a Makefile
// that keeps the ARCHES it is given, for a command.Recorder standing in for
// make. ok is false for any other call.
func ReplyArches(c command.Call) (arches string, ok bool) {
	if c.Name != "make" || !slices.Contains(c.Args, "valid-arches") {
		return "", false
	}
	for _, kv := range c.Env {
		if v, found := strings.CutPrefix(kv, env.Arches+"="); found {
			arches = v
		}
	}
	return arches, true
}

// fakeRunner records every make invocation and can fail a component a set number
// of times before succeeding, to exercise the retry.
type fakeRunner struct {
	*command.Recorder
	mu sync.Mutex
	// failures maps a make dir, or a docker subcommand, to how many times it
	// should fail.
	failures map[string]int
	// output, if set, answers each call that does not fail.
	output func(command.Call) string
}

func newFakeRunner(failures map[string]int) *fakeRunner {
	f := &fakeRunner{failures: failures}
	f.Recorder = &command.Recorder{Reply: f.reply}
	return f
}

func (f *fakeRunner) reply(c command.Call) (string, error) {
	f.mu.Lock()
	key := c.Dir
	if c.Name == "docker" {
		key = c.Args[1]
	}
	n := f.failures[key]
	if n > 0 {
		f.failures[key] = n - 1
	}
	f.mu.Unlock()
	if n > 0 {
		return "boom", fmt.Errorf("push failed")
	}
	if arches, ok := ReplyArches(c); ok {
		return arches, nil
	}
	if f.output != nil {
		return f.output(c), nil
	}
	return "ok", nil
}

// targetsFor returns the make targets invoked for a component directory.
func (f *fakeRunner) targetsFor(dir string) []string {
	var out []string
	for _, c := range f.Calls() {
		if strings.HasSuffix(c.Dir, dir) {
			out = append(out, c.Args...)
		}
	}
	return out
}

// envFor returns the environment of the first call for a component and target.
func (f *fakeRunner) envFor(dir, target string) []string {
	for _, c := range f.Calls() {
		if strings.HasSuffix(c.Dir, dir) && slices.Contains(c.Args, target) {
			return c.Env
		}
	}
	return nil
}

func hasEnv(env []string, want string) bool {
	return slices.Contains(env, want)
}

// ossVariants mirrors the OSS publish shape: windows is a separate target.
func ossVariants() []Variant {
	return []Variant{
		{Name: "standard", Target: "release-publish", ReleaseDirs: []string{"cmd/calico", "node"}},
		{Name: "windows", Target: "release-windows", ReleaseDirs: []string{"node"}},
	}
}

// sharedTargetVariants covers the other way a target tells variants apart: one
// target for all of them, with environment selecting which image is published.
func sharedTargetVariants() []Variant {
	return []Variant{
		{Name: "standard", Target: "publish-image", ReleaseDirs: []string{"cmd/calico", "whisker", "node"}},
		{Name: "alt", Target: "publish-image", Env: []string{"ALT_VARIANT=true"}, ReleaseDirs: []string{"cmd/calico", "whisker"}},
		{Name: "windows", Target: "publish-image", Env: []string{"WINDOWS=true"}, ReleaseDirs: []string{"node"}},
	}
}

// The values every test step is built from. A test names these directly rather
// than through a config object, matching how the verbs are called.
const (
	testRepoRoot = "/repo"
	testVersion  = "v3.30.0"
	testRegistry = "quay.io/calico"
)

// The options every test step needs: a fake runner and a registry to name
// images in. One helper per step, because the option types differ.
func buildOpts(f command.CommandRunner, extra ...BuildOption) []BuildOption {
	return append([]BuildOption{WithRunner(f), WithRegistries(testRegistry)}, extra...)
}

func archiveOpts(f command.CommandRunner, extra ...ArchiveOption) []ArchiveOption {
	return append([]ArchiveOption{WithRunner(f), WithRegistries(testRegistry)}, extra...)
}

func publishOpts(f command.CommandRunner, extra ...PublishOption) []PublishOption {
	return append([]PublishOption{WithRunner(f), WithRegistries(testRegistry)}, extra...)
}

// publish runs a publish with the usual test settings.
func publish(f command.CommandRunner, variants []Variant, extra ...PublishOption) error {
	return Publish(testRepoRoot, testVersion, variants, "", true,
		alwaysResolves("sha256:aaa"), publishOpts(f, extra...)...)
}

// A directory shipping several image kinds runs each variant's target, and one
// shipping only some runs only those.
func TestVariantMatrix(t *testing.T) {
	for _, tc := range []struct {
		name        string
		variants    []Variant
		dir         string
		wantTargets []string
	}{
		{"one target per variant", ossVariants(), "node", []string{"release-publish", "release-windows"}},
		{"standard only", ossVariants(), "cmd/calico", []string{"release-publish"}},
		{"shared target, several variants", sharedTargetVariants(), "cmd/calico", []string{"publish-image", "publish-image"}},
		{"dir outside every variant", sharedTargetVariants(), "third_party/dex", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeRunner(nil)
			if err := publish(f, tc.variants); err != nil {
				t.Fatalf("Publish: %v", err)
			}
			got := f.targetsFor(tc.dir)
			slices.Sort(got)
			want := slices.Clone(tc.wantTargets)
			slices.Sort(want)
			if !slices.Equal(got, want) {
				t.Errorf("targets for %s = %v, want %v", tc.dir, got, want)
			}
		})
	}
}

// A variant's env reaches only its own units, never a sibling variant's.
func TestVariantEnvIsScopedToItsVariant(t *testing.T) {
	f := newFakeRunner(nil)
	if err := publish(f, sharedTargetVariants()); err != nil {
		t.Fatalf("Publish: %v", err)
	}
	// The alt variant's env must not leak onto node, which is not an alt dir.
	for _, c := range f.Calls() {
		if strings.HasSuffix(c.Dir, "node") && hasEnv(c.Env, "ALT_VARIANT=true") {
			t.Errorf("alt env leaked onto node: %v", c.Env)
		}
	}
}

// Retagging inverts DEV_REGISTRIES: it names the source, so the destination
// has to be given separately.
func TestPublishRetagVersusPush(t *testing.T) {
	t.Run("retag passes the source and the release tag", func(t *testing.T) {
		f := newFakeRunner(nil)
		err := publish(f, sharedTargetVariants(),
			WithRetag("gcr.io/unique-caldron/hashrelease", "v3.30.0-abcdef", false))
		if err != nil {
			t.Fatalf("Publish: %v", err)
		}
		env := f.envFor("cmd/calico", "publish-image")
		for _, want := range []string{
			"IMAGE_ONLY=true",
			"DEV_TAG=v3.30.0-abcdef",
			"DEV_REGISTRIES=gcr.io/unique-caldron/hashrelease",
			"RELEASE_REGISTRIES=" + testRegistry,
			"RELEASE_TAG=" + testVersion,
		} {
			if !hasEnv(env, want) {
				t.Errorf("retag env missing %s, got %v", want, env)
			}
		}
	})

	t.Run("a plain push names no source", func(t *testing.T) {
		f := newFakeRunner(nil)
		if err := publish(f, sharedTargetVariants()); err != nil {
			t.Fatalf("Publish: %v", err)
		}
		if env := f.envFor("cmd/calico", "publish-image"); hasEnv(env, "IMAGE_ONLY=true") {
			t.Errorf("a push should not set IMAGE_ONLY: %v", env)
		}
	})

	t.Run("half a source is an error", func(t *testing.T) {
		f := newFakeRunner(nil)
		if err := publish(f, ossVariants(), WithRetag("gcr.io/x", "", false)); err == nil {
			t.Error("a retag without a tag should be rejected")
		}
	})

	t.Run("a hashrelease without a retag is an error", func(t *testing.T) {
		if err := publish(newFakeRunner(nil), ossVariants(), FromHashrelease("some-hashrelease")); err == nil {
			t.Error("FromHashrelease before WithRetag should be rejected")
		}
	})
}

func TestPublishEnv(t *testing.T) {
	t.Run("is replaceable", func(t *testing.T) {
		restore := publishEnv
		t.Cleanup(func() { publishEnv = restore })
		publishEnv = func(s settings) []string {
			return append(slices.DeleteFunc(restore(s), func(e string) bool {
				return strings.HasPrefix(e, "RELEASE=")
			}), "REPLACED=true")
		}

		for _, tc := range []struct {
			name  string
			extra []PublishOption
		}{
			{name: "push"},
			{name: "retag", extra: []PublishOption{WithRetag("gcr.io/unique-caldron/hashrelease", "v3.30.0-abcdef", false)}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				f := newFakeRunner(nil)
				if err := publish(f, sharedTargetVariants(), tc.extra...); err != nil {
					t.Fatalf("Publish: %v", err)
				}
				env := f.envFor("cmd/calico", "publish-image")
				if !hasEnv(env, "REPLACED=true") {
					t.Errorf("env missing the added variable, got %v", env)
				}
				if hasEnv(env, "RELEASE=true") {
					t.Errorf("env still carries the dropped RELEASE, got %v", env)
				}
			})
		}
	})
}

// A publish latches CONFIRM; a dry run latches DRYRUN and pushes nothing.
func TestPublishConfirmLatch(t *testing.T) {
	for _, tc := range []struct {
		name    string
		confirm bool
		want    string
		notWant string
	}{
		{"confirmed", true, "CONFIRM=true", "DRYRUN=true"},
		{"dry run", false, "DRYRUN=true", "CONFIRM=true"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeRunner(nil)
			err := Publish(testRepoRoot, testVersion, ossVariants(), "", tc.confirm,
				alwaysResolves("sha256:aaa"), publishOpts(f)...)
			if err != nil {
				t.Fatalf("Publish: %v", err)
			}
			env := f.envFor("cmd/calico", "release-publish")
			if !hasEnv(env, tc.want) {
				t.Errorf("env missing %s, got %v", tc.want, env)
			}
			if hasEnv(env, tc.notWant) {
				t.Errorf("env should not carry %s, got %v", tc.notWant, env)
			}
		})
	}
}

func TestBuild(t *testing.T) {
	pruned := func(f *fakeRunner) bool {
		for _, c := range f.Calls() {
			if c.Name == "docker" && slices.Equal(c.Args, []string{"builder", "prune", "--all", "--force"}) {
				return true
			}
		}
		return false
	}

	t.Run("keeps the build cache by default", func(t *testing.T) {
		f := newFakeRunner(nil)
		if err := Build(testRepoRoot, testVersion, ossVariants(), buildOpts(f)...); err != nil {
			t.Fatalf("Build: %v", err)
		}
		if pruned(f) {
			t.Error("build cache was pruned without being asked")
		}
	})

	t.Run("one directory's variants never overlap", func(t *testing.T) {
		var mu sync.Mutex
		running := map[string]int{}
		f := newFakeRunner(nil)
		f.output = func(c command.Call) string {
			mu.Lock()
			running[c.Dir]++
			if running[c.Dir] > 1 {
				t.Errorf("%s runs two builds at once", c.Dir)
			}
			mu.Unlock()
			time.Sleep(20 * time.Millisecond)
			mu.Lock()
			running[c.Dir]--
			mu.Unlock()
			return "ok"
		}
		if err := Build(testRepoRoot, testVersion, ossVariants(), buildOpts(f)...); err != nil {
			t.Fatalf("Build: %v", err)
		}
	})

	t.Run("prunes the build cache when asked", func(t *testing.T) {
		f := newFakeRunner(nil)
		if err := Build(testRepoRoot, testVersion, ossVariants(), buildOpts(f, WithPruneCache(true))...); err != nil {
			t.Fatalf("Build: %v", err)
		}
		if !pruned(f) {
			t.Error("build cache was not pruned")
		}
	})

	t.Run("a failed prune does not fail the build", func(t *testing.T) {
		f := newFakeRunner(map[string]int{"prune": 1})
		if err := Build(testRepoRoot, testVersion, ossVariants(), buildOpts(f, WithPruneCache(true))...); err != nil {
			t.Fatalf("Build: %v", err)
		}
	})

	t.Run("a failed build skips the prune", func(t *testing.T) {
		f := newFakeRunner(map[string]int{"/repo/node": 9})
		if err := Build(testRepoRoot, testVersion, ossVariants(), buildOpts(f, WithPruneCache(true))...); err == nil {
			t.Fatal("Build succeeded with a failing component")
		}
		if pruned(f) {
			t.Error("build cache was pruned after a failed build")
		}
	})
}

func TestBuilt(t *testing.T) {
	// absent lists the refs docker reports as not in the local store.
	runner := func(absent ...string) *command.Recorder {
		return &command.Recorder{Reply: func(c command.Call) (string, error) {
			if arches, ok := ReplyArches(c); ok {
				return arches, nil
			}
			switch {
			case slices.Contains(c.Args, "build-images"):
				return "node node-windows", nil
			case c.Name == "docker" && slices.Contains(absent, c.Args[len(c.Args)-1]):
				return "", errors.New("no such image")
			}
			return "", nil
		}}
	}
	inspected := func(r *command.Recorder) []string {
		var out []string
		for _, c := range r.Calls() {
			if c.Name == "docker" {
				out = append(out, c.Args[len(c.Args)-1])
			}
		}
		slices.Sort(out)
		return out
	}
	variants := []Variant{
		{Name: StandardVariant, Target: "release-build", ReleaseDirs: []string{"node"}},
		{Name: WindowsVariant, Target: "image-windows", ReleaseDirs: []string{"node"}},
	}

	t.Run("checks every standard per-arch tag and the bare tag", func(t *testing.T) {
		r := runner()
		if err := Built(testRepoRoot, testVersion, variants, buildOpts(r, WithArches("amd64", "arm64"))...); err != nil {
			t.Fatalf("Built: %v", err)
		}
		want := []string{
			testRegistry + "/node:" + testVersion,
			testRegistry + "/node:" + testVersion + "-amd64",
			testRegistry + "/node:" + testVersion + "-arm64",
		}
		if diff := cmp.Diff(want, inspected(r)); diff != "" {
			t.Errorf("inspected (-want +got):\n%s", diff)
		}
	})

	t.Run("skips the bare tag without amd64", func(t *testing.T) {
		r := runner()
		if err := Built(testRepoRoot, testVersion, variants, buildOpts(r, WithArches("arm64"))...); err != nil {
			t.Fatalf("Built: %v", err)
		}
		if diff := cmp.Diff([]string{testRegistry + "/node:" + testVersion + "-arm64"}, inspected(r)); diff != "" {
			t.Errorf("inspected (-want +got):\n%s", diff)
		}
	})

	// A Makefile that sets ARCHES itself never builds the rest of the run's arches.
	t.Run("checks only the arches a directory builds", func(t *testing.T) {
		r := runner()
		reply := r.Reply
		r.Reply = func(c command.Call) (string, error) {
			if slices.Contains(c.Args, "valid-arches") {
				return "amd64 arm64", nil
			}
			return reply(c)
		}
		if err := Built(testRepoRoot, testVersion, variants, buildOpts(r, WithArches("amd64", "arm64", "s390x"))...); err != nil {
			t.Fatalf("Built: %v", err)
		}
		want := []string{
			testRegistry + "/node:" + testVersion,
			testRegistry + "/node:" + testVersion + "-amd64",
			testRegistry + "/node:" + testVersion + "-arm64",
		}
		if diff := cmp.Diff(want, inspected(r)); diff != "" {
			t.Errorf("inspected (-want +got):\n%s", diff)
		}
	})

	t.Run("names every missing image", func(t *testing.T) {
		missing := []string{testRegistry + "/node:" + testVersion + "-arm64"}
		err := Built(testRepoRoot, testVersion, variants, buildOpts(runner(missing...), WithArches("amd64", "arm64"))...)
		got, ok := OnlyMissing(err)
		if !ok {
			t.Fatalf("Built: %v, want only missing images", err)
		}
		if diff := cmp.Diff(missing, got); diff != "" {
			t.Errorf("missing (-want +got):\n%s", diff)
		}
	})
}

func TestCanPublish(t *testing.T) {
	variants := []Variant{
		{Name: StandardVariant, Target: "release-publish", ReleaseDirs: []string{"node"}},
		{Name: WindowsVariant, Target: "release-windows", ReleaseDirs: []string{"node"}},
	}
	node := testRegistry + "/node:" + testVersion
	for _, tc := range []struct {
		name    string
		arches  []string
		labels  map[string]string // by ref; a ref not listed is not built
		wantErr []string
	}{
		{name: "amd64 checks the bare tag too", arches: []string{"amd64"}, labels: map[string]string{node: testVersion, node + "-amd64": testVersion}},
		{name: "without amd64 there is no bare tag", arches: []string{"arm64"}, labels: map[string]string{node + "-arm64": testVersion}},
		{name: "an arch the directory does not build", arches: []string{"arm64", "s390x"}, labels: map[string]string{node + "-arm64": testVersion}},
		{name: "only arches the directory does not build", arches: []string{"s390x"}},
		{
			name: "names every image it rejects", arches: []string{"amd64", "arm64"},
			labels:  map[string]string{node: testVersion, node + "-amd64": "v0.0.1"},
			wantErr: []string{"version does not match for image " + node + "-amd64", "get version from image " + node + "-arm64"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &command.Recorder{Reply: func(c command.Call) (string, error) {
				switch {
				case slices.Contains(c.Args, "valid-arches"):
					return "amd64 arm64", nil
				case slices.Contains(c.Args, "build-images"):
					return "node node-windows", nil
				case c.Name == "make":
					return "", nil
				}
				if label, ok := tc.labels[c.Args[len(c.Args)-1]]; ok {
					return label, nil
				}
				return "", errors.New("no such image")
			}}
			err := CanPublish(testRepoRoot, testVersion, variants, publishOpts(r, WithArches(tc.arches...))...)
			if len(tc.wantErr) == 0 && err != nil {
				t.Errorf("CanPublish() = %v, want nil", err)
			}
			for _, want := range tc.wantErr {
				if err == nil || !strings.Contains(err.Error(), want) {
					t.Errorf("CanPublish() = %v, want %q", err, want)
				}
			}
		})
	}
}

func TestLogPaths(t *testing.T) {
	t.Run("no logs dir captures in memory", func(t *testing.T) {
		f := newFakeRunner(nil)
		if err := Build(testRepoRoot, testVersion, ossVariants(), buildOpts(f)...); err != nil {
			t.Fatalf("Build: %v", err)
		}
		for _, c := range f.Calls() {
			if c.LogFile != "" {
				t.Errorf("unexpected log file %s", c.LogFile)
			}
		}
	})

	// A component shipping two image kinds must not have one log overwrite the
	// other, so the variant is part of the file name.
	t.Run("each variant logs to its own file", func(t *testing.T) {
		f := newFakeRunner(nil)
		err := Build(testRepoRoot, testVersion, ossVariants(), buildOpts(f, WithLogsDir("/logs"))...)
		if err != nil {
			t.Fatalf("Build: %v", err)
		}
		var got []string
		for _, c := range f.Calls() {
			got = append(got, c.LogFile)
		}
		slices.Sort(got)
		want := []string{
			"/logs/images-build/cmd-calico.log",
			"/logs/images-build/node-windows.log",
			"/logs/images-build/node.log",
		}
		if !slices.Equal(got, want) {
			t.Errorf("log paths\n got %v\nwant %v", got, want)
		}
	})
}

// Scoping the release dirs must scope the work.
func TestScopedVariantPublishesOnlyThoseDirs(t *testing.T) {
	f := newFakeRunner(nil)
	variants := NarrowVariants(ossVariants(), []string{"node"})
	if err := publish(f, variants); err != nil {
		t.Fatalf("Publish: %v", err)
	}
	for _, c := range f.Calls() {
		if !strings.HasSuffix(c.Dir, "node") {
			t.Errorf("published outside the narrowed dirs: %v", c.Args)
		}
	}
}

// Image pushes fail on network flakes, so a unit is retried once.
func TestRetry(t *testing.T) {
	t.Run("one failure is retried", func(t *testing.T) {
		f := newFakeRunner(map[string]int{"/repo/cmd/calico": 1})
		if err := publish(f, ossVariants()); err != nil {
			t.Fatalf("Publish should recover after one failure: %v", err)
		}
	})

	t.Run("a second failure is reported", func(t *testing.T) {
		f := newFakeRunner(map[string]int{"/repo/cmd/calico": 2})
		if err := publish(f, ossVariants()); err == nil {
			t.Error("Publish should report a unit that keeps failing")
		}
	})
}

// One component failing must not hide the rest.
func TestPublishCollectsEveryFailure(t *testing.T) {
	f := newFakeRunner(map[string]int{"/repo/node": 9, "/repo/cmd/calico": 9})
	err := publish(f, ossVariants())
	if err == nil {
		t.Fatal("expected the failures to be reported")
	}
	for _, want := range []string{"node", "cmd/calico"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error should name %s, got %q", want, err)
		}
	}
}

// A step cannot run without the values it needs to name an image.
func TestValidate(t *testing.T) {
	for _, tc := range []struct {
		name     string
		repoRoot string
		version  string
		variants []Variant
	}{
		{"no repo root", "", testVersion, ossVariants()},
		{"no version", testRepoRoot, "", ossVariants()},
		{"no variants", testRepoRoot, testVersion, nil},
		{
			"variant without a target", testRepoRoot, testVersion,
			[]Variant{{Name: "standard", ReleaseDirs: []string{"node"}}},
		},
		{
			"variant without dirs", testRepoRoot, testVersion,
			[]Variant{{Name: "standard", Target: "release-publish"}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeRunner(nil)
			err := Publish(tc.repoRoot, tc.version, tc.variants, "", true, alwaysResolves("sha256:aaa"), publishOpts(f)...)
			if err == nil {
				t.Errorf("Publish should reject %s", tc.name)
			}
		})
	}

	t.Run("reports every invalid input at once", func(t *testing.T) {
		declared := []Variant{
			{Name: StandardVariant, Target: "release-publish", ReleaseDirs: []string{"node"}, Images: []string{"whisker"}},
			{Name: "alt", Target: "release-publish", ReleaseDirs: []string{"node"}, Images: []string{"whisker"}},
		}
		err := Publish("", testVersion, declared, "", true, alwaysResolves("sha256:aaa"), recordingOpts(imageNameRunner{}.runner(), &fakeRecorder{})...)
		for _, want := range []string{"no repository root", `variant "standard" declares`, `variant "alt" declares`} {
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("got %v, want it to contain %q", err, want)
			}
		}
	})

	t.Run("other steps reject declared images", func(t *testing.T) {
		declared := []Variant{{Name: StandardVariant, Target: "release-publish", ReleaseDirs: []string{"node"}, Images: []string{"whisker"}}}
		f := imageNameRunner{images: "node"}.runner()
		err := Publish(testRepoRoot, testVersion, declared, "", true, alwaysResolves("sha256:aaa"), recordingOpts(f, &fakeRecorder{})...)
		if err == nil || !strings.Contains(err.Error(), "declares its images") {
			t.Errorf("expected a publish of declared images to fail, got %v", err)
		}
		if slices.Contains(f.targetsFor("node"), "release-publish") {
			t.Error("the publish ran its target anyway")
		}
	})
}

func TestNarrowVariants(t *testing.T) {
	t.Run("an empty subset leaves the variants alone", func(t *testing.T) {
		got := NarrowVariants(sharedTargetVariants(), nil)
		if len(got) != len(sharedTargetVariants()) {
			t.Errorf("got %d variants, want %d", len(got), len(sharedTargetVariants()))
		}
	})

	t.Run("a subset scopes every variant to it", func(t *testing.T) {
		got := NarrowVariants(sharedTargetVariants(), []string{"whisker"})
		for _, v := range got {
			if !slices.Equal(v.ReleaseDirs, []string{"whisker"}) {
				t.Errorf("variant %s has dirs %v, want [whisker]", v.Name, v.ReleaseDirs)
			}
		}
	})

	t.Run("a variant left with no dirs drops out", func(t *testing.T) {
		got := NarrowVariants(sharedTargetVariants(), []string{"node"})
		for _, v := range got {
			if len(v.ReleaseDirs) == 0 {
				t.Errorf("variant %s kept with no dirs", v.Name)
			}
		}
	})

	// A subset matching nothing yields no work rather than silently running all.
	t.Run("a subset matching nothing yields nothing", func(t *testing.T) {
		if got := NarrowVariants(sharedTargetVariants(), []string{"third_party/dex"}); len(got) != 0 {
			t.Errorf("got %d variants, want none", len(got))
		}
	})
}

// The release tarball ships the standard images only; the Windows images have
// an archive of their own.
func TestStandardVariantsDropsOtherKinds(t *testing.T) {
	got := StandardVariants(PublishVariants)
	if len(got) != 1 {
		t.Fatalf("expected only the standard variant, got %d", len(got))
	}
	if got[0].Name != StandardVariant {
		t.Errorf("kept %q, want %q", got[0].Name, StandardVariant)
	}
}

// fakeRecorder collects the refs a publish records.
type fakeRecorder struct {
	refs []string
}

func (r *fakeRecorder) Add(refs ...string) error {
	r.refs = append(r.refs, refs...)
	return nil
}

// imageNameRunner answers build-images with a canned image list and
// image-tag-prefix with a prefix, so a test can name images without a checkout.
type imageNameRunner struct {
	images string
	// prefix is echoed for image-tag-prefix only when the call carries envKey,
	// mimicking a Makefile that sets IMAGETAG_PREFIX from a variant's env.
	prefix string
	envKey string
	// perDir names each image after its own directory, so a test can tell the
	// units' results apart.
	perDir bool
}

func (r imageNameRunner) runner() *fakeRunner {
	f := newFakeRunner(nil)
	f.output = r.output
	return f
}

func (r imageNameRunner) output(c command.Call) string {
	if slices.Contains(c.Args, "build-images") {
		if r.perDir {
			return path.Base(c.Dir)
		}
		return r.images
	}
	if slices.Contains(c.Args, "image-tag-prefix") && (r.envKey == "" || slices.Contains(c.Env, r.envKey)) {
		return r.prefix
	}
	return ""
}

// alwaysResolves answers every image with the same digest. Suitable for asking
// whether anything was recorded, but NOT for anything comparing digests: it
// cannot tell a repo's tags apart. Use resolvesPerTag for that.
func alwaysResolves(digest string) registry.DigestResolver {
	return func(string) (string, bool, error) { return digest, true, nil }
}

// resolvesPerTag gives each tag its own digest, as a registry does, so a repo
// carrying a manifest list and its arch tags holds several distinct digests.
func resolvesPerTag() registry.DigestResolver {
	return func(image string) (string, bool, error) {
		_, tag, _ := strings.Cut(image, ":")
		return "sha256:" + strings.Repeat(fmt.Sprintf("%x", len(tag))[:1], 64), true, nil
	}
}

// recordingOpts are the options a publish needs to record what it pushed.
func recordingOpts(f *fakeRunner, rec steps.RefRecorder, extra ...PublishOption) []PublishOption {
	return append([]PublishOption{
		WithRunner(f),
		WithRegistries("quay.io/calico"),
		WithArches("amd64", "arm64"),
		WithRecord(rec),
	}, extra...)
}

// recordsWith returns a records directory holding refs as the publish record.
func recordsWith(t testing.TB, refs ...string) string {
	t.Helper()
	dir := t.TempDir()
	if len(refs) == 0 {
		return dir
	}
	w, err := outputs.NewRefsWriter(dir, PublishStep)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Add(refs...); err != nil {
		t.Fatal(err)
	}
	return dir
}

// oneStandardVariant is a single dir shipping a single image kind.
func oneStandardVariant(dir string) []Variant {
	return []Variant{{Name: StandardVariant, Target: "release-publish", ReleaseDirs: []string{dir}}}
}

// A publish records the manifest list and every per-arch tag: neither digest is
// derivable from the other without asking the registry.
func TestPublishRecordsIndexAndArchRefs(t *testing.T) {
	f := imageNameRunner{images: "node node-windows"}.runner()
	rec := &fakeRecorder{}
	err := Publish(testRepoRoot, testVersion, oneStandardVariant("node"), "", true,
		alwaysResolves("sha256:aaa"), recordingOpts(f, rec)...)
	if err != nil {
		t.Fatalf("Publish: %v", err)
	}
	// One manifest list plus one tag per architecture.
	want := []string{
		"quay.io/calico/node:" + testVersion + "@sha256:aaa",
		"quay.io/calico/node:" + testVersion + "-amd64@sha256:aaa",
		"quay.io/calico/node:" + testVersion + "-arm64@sha256:aaa",
	}
	if !slices.Equal(rec.refs, want) {
		t.Errorf("refs\n got %v\nwant %v", rec.refs, want)
	}
}

// The windows variant copies only its manifest list to the release tag, so it
// has no per-arch tags to record.
func TestPublishRecordsWindowsIndexOnly(t *testing.T) {
	f := imageNameRunner{images: "node node-windows"}.runner()
	rec := &fakeRecorder{}
	err := Publish(testRepoRoot, testVersion,
		[]Variant{{Name: WindowsVariant, Target: "release-windows", ReleaseDirs: []string{"node"}}},
		"", true, alwaysResolves("sha256:bbb"), recordingOpts(f, rec)...)
	if err != nil {
		t.Fatalf("Publish: %v", err)
	}
	want := []string{"quay.io/calico/node-windows:" + testVersion + "@sha256:bbb"}
	if !slices.Equal(rec.refs, want) {
		t.Errorf("refs\n got %v\nwant %v", rec.refs, want)
	}
}

// A tag the publish did not produce is skipped, not recorded and not an error:
// the manifest and architecture halves are separately skippable.
func TestPublishSkipsAbsentTags(t *testing.T) {
	f := imageNameRunner{images: "node"}.runner()
	rec := &fakeRecorder{}
	resolve := func(image string) (string, bool, error) {
		if strings.HasSuffix(image, "-arm64") {
			return "", false, nil
		}
		return "sha256:aaa", true, nil
	}
	err := Publish(testRepoRoot, testVersion, oneStandardVariant("node"), "", true,
		resolve, recordingOpts(f, rec)...)
	if err != nil {
		t.Fatalf("Publish: %v", err)
	}
	if len(rec.refs) != 2 {
		t.Errorf("expected the absent arm64 tag to be skipped, got %v", rec.refs)
	}
}

// A registry that cannot be reached must not be read as "not published".
func TestPublishFailsOnUnresolvableDigest(t *testing.T) {
	f := imageNameRunner{images: "node"}.runner()
	resolve := func(string) (string, bool, error) {
		return "", false, fmt.Errorf("network is unreachable")
	}
	err := Publish(testRepoRoot, testVersion, oneStandardVariant("node"), "", true,
		resolve, recordingOpts(f, &fakeRecorder{})...)
	if err == nil {
		t.Fatal("expected an error when a digest cannot be resolved")
	}
	if !strings.Contains(err.Error(), "network is unreachable") {
		t.Errorf("error should carry the cause, got %q", err)
	}
}

// A dry run publishes nothing, so it must record nothing: a record of images
// that do not exist would mislead the run that resumes from it.
func TestDryRunRecordsNothing(t *testing.T) {
	f := imageNameRunner{images: "node"}.runner()
	rec := &fakeRecorder{}
	err := Publish(testRepoRoot, testVersion, oneStandardVariant("node"), "", false,
		alwaysResolves("sha256:aaa"), recordingOpts(f, rec)...)
	if err != nil {
		t.Fatalf("Publish: %v", err)
	}
	if len(rec.refs) != 0 {
		t.Errorf("a dry run recorded refs: %v", rec.refs)
	}
}

// A variant that is neither standard nor windows must publish the unsuffixed
// images and keep its per-architecture tags. Testing "not standard" instead of
// "is windows" gets both wrong.
func TestThirdVariantIsNotTreatedAsWindows(t *testing.T) {
	f := imageNameRunner{images: "node node-windows"}.runner()
	rec := &fakeRecorder{}
	err := Publish(testRepoRoot, testVersion,
		[]Variant{{Name: "alt", Target: "release-publish", Env: []string{"ALT_VARIANT=true"}, ReleaseDirs: []string{"node"}}},
		"", true, alwaysResolves("sha256:aaa"), recordingOpts(f, rec)...)
	if err != nil {
		t.Fatalf("Publish: %v", err)
	}
	if len(rec.refs) != 3 {
		t.Fatalf("expected 3 refs (index + 2 arches), got %v", rec.refs)
	}
	for _, ref := range rec.refs {
		if strings.Contains(ref, windowsImageSuffix) {
			t.Errorf("a non-Windows variant recorded a Windows image: %s", ref)
		}
	}
}

func TestPublish(t *testing.T) {
	failingWhisker := func() (*fakeRecorder, error) {
		f := imageNameRunner{perDir: true}.runner()
		f.failures = map[string]int{"/repo/whisker": steps.MaxRetries + 1}
		rec := &fakeRecorder{}
		err := Publish(testRepoRoot, testVersion,
			[]Variant{{Name: StandardVariant, Target: "release-publish", ReleaseDirs: []string{"node", "whisker"}}},
			"", true, alwaysResolves("sha256:aaa"), recordingOpts(f, rec)...)
		return rec, err
	}

	// The record is what a resumed run reads to decide the work left.
	t.Run("a failed unit still records the units that finished", func(t *testing.T) {
		rec, err := failingWhisker()
		if err == nil {
			t.Fatal("expected the failing unit to be reported")
		}
		if !slices.ContainsFunc(rec.refs, func(ref string) bool { return strings.Contains(ref, "/node:") }) {
			t.Errorf("the finished unit was not recorded: %v", rec.refs)
		}
	})

	// A failed unit may have pushed some tags before it failed. Recording them
	// would make a resume skip the unit with the rest of its tags missing.
	t.Run("a failed unit records nothing of its own", func(t *testing.T) {
		rec, err := failingWhisker()
		if err == nil {
			t.Fatal("expected the failing unit to be reported")
		}
		for _, ref := range rec.refs {
			if strings.Contains(ref, "/whisker:") {
				t.Errorf("recorded %s from the failed unit", ref)
			}
		}
	})
}

// A variant whose Makefile prefixes its tags must publish and record under that
// prefix, not under the unprefixed tag another variant already owns.
func TestPrefixedVariantRecordsPrefixedRefs(t *testing.T) {
	f := imageNameRunner{images: "calico", prefix: "tesla", envKey: "ALT_VARIANT=true"}.runner()
	rec := &fakeRecorder{}
	err := Publish(testRepoRoot, testVersion, []Variant{
		{Name: StandardVariant, Target: "publish-image", ReleaseDirs: []string{"cmd/calico"}},
		{Name: "alt", Target: "publish-image", Env: []string{"ALT_VARIANT=true"}, ReleaseDirs: []string{"cmd/calico"}},
	}, "", true, alwaysResolves("sha256:abc"), recordingOpts(f, rec)...)
	if err != nil {
		t.Fatalf("Publish: %v", err)
	}
	var prefixed, bare int
	for _, c := range f.Calls() {
		if !slices.Contains(c.Args, "image-tag-prefix") {
			continue
		}
		if hasEnv(c.Env, "ALT_VARIANT=true") {
			prefixed++
		} else {
			bare++
		}
	}
	if prefixed != 1 || bare != 1 {
		t.Errorf("tag-prefix lookups: %d with the variant env, %d without; want 1 and 1", prefixed, bare)
	}
	if len(rec.refs) == 0 {
		t.Fatal("nothing recorded")
	}
}

// Users unpack these by name, so a new image directory must not add to them.
func TestArchiveSavesOnlyListedImages(t *testing.T) {
	f := imageNameRunner{images: "node node-windows"}.runner()
	dir := t.TempDir()
	sources, err := Archive(testRepoRoot, testVersion, nil, archiveOpts(f)...)
	if err != nil {
		t.Fatalf("Archive: %v", err)
	}
	for _, a := range sources {
		if err := a.Contribute(dir); err != nil {
			t.Fatalf("Contribute(%s): %v", a.Name(), err)
		}
	}
	got := map[string]string{}
	for _, c := range f.Calls() {
		if i := slices.Index(c.Args, "--output"); i >= 0 {
			got[filepath.Base(c.Args[i+1])] = c.Args[len(c.Args)-1]
		}
	}
	want := map[string]string{
		"calico-cni.tar":                          testRegistry + "/cni:" + testVersion,
		"calico-dikastes.tar":                     testRegistry + "/dikastes:" + testVersion,
		"calico-flannel-migration-controller.tar": testRegistry + "/flannel-migration-controller:" + testVersion,
		"calico-kube-controllers.tar":             testRegistry + "/kube-controllers:" + testVersion,
		"calico-node.tar":                         testRegistry + "/node:" + testVersion,
		"calico-pod2daemon.tar":                   testRegistry + "/pod2daemon-flexvol:" + testVersion,
		"calico-typha.tar":                        testRegistry + "/typha:" + testVersion,
	}
	if !maps.Equal(got, want) {
		t.Errorf("archived\n got %v\nwant %v", got, want)
	}
}

// A release that did not build its own images must fetch what is missing.
func TestArchivePullsWhenAsked(t *testing.T) {
	f := imageNameRunner{images: "node"}.runner()
	f.failures = map[string]int{"inspect": 9}
	sources, err := Archive(testRepoRoot, testVersion, []string{"node"}, archiveOpts(f, WithPull(true))...)
	if err != nil {
		t.Fatalf("Archive: %v", err)
	}
	for _, a := range sources {
		if err := a.Contribute(t.TempDir()); err != nil {
			t.Fatalf("Contribute(%s): %v", a.Name(), err)
		}
	}
	var pulled bool
	for _, c := range f.Calls() {
		if slices.Contains(c.Args, "pull") {
			pulled = true
		}
	}
	if !pulled {
		t.Error("a missing image was not pulled before saving")
	}
}

func TestArchiveRejectsNoDir(t *testing.T) {
	f := imageNameRunner{images: "node"}.runner()
	sources, err := Archive(testRepoRoot, testVersion, []string{"node"}, archiveOpts(f)...)
	if err != nil {
		t.Fatalf("Archive: %v", err)
	}
	for _, a := range sources {
		if err := a.Contribute(""); err == nil {
			t.Fatalf("%s: expected an error when no archive directory is given", a.Name())
		}
	}
}

// Archiving reads the first registry, so an empty list must be reported rather
// than indexed into.
func TestArchiveRejectsNoRegistry(t *testing.T) {
	f := imageNameRunner{images: "node"}.runner()
	if _, err := Archive(testRepoRoot, testVersion, []string{"node"}, WithRunner(f)); err == nil {
		t.Fatal("expected an error when no registry is given")
	}
	if len(f.Calls()) != 0 {
		t.Errorf("ran %d commands before rejecting the archive", len(f.Calls()))
	}
}

func TestArchive(t *testing.T) {
	t.Run("a missing version fails before anything runs", func(t *testing.T) {
		f := imageNameRunner{images: "node"}.runner()
		if _, err := Archive(testRepoRoot, "", []string{"node"}, archiveOpts(f)...); err == nil {
			t.Fatal("expected an error when no version is given")
		}
		if len(f.Calls()) != 0 {
			t.Errorf("ran %d commands before rejecting the archive", len(f.Calls()))
		}
	})
}

// A unit whose refs are already recorded at the digest the registry serves is
// skipped, so an interrupted release resumes on what is left.
func TestPublishSkipsAlreadyPublishedUnits(t *testing.T) {
	f := imageNameRunner{images: "whisker"}.runner()
	err := Publish(testRepoRoot, testVersion, oneStandardVariant("whisker"),
		recordsWith(t, "quay.io/calico/whisker@sha256:aaa"), true, alwaysResolves("sha256:aaa"),
		recordingOpts(f, &fakeRecorder{})...)
	if err != nil {
		t.Fatalf("Publish: %v", err)
	}
	for _, c := range f.Calls() {
		if slices.Contains(c.Args, "release-publish") {
			t.Errorf("republished an already-published unit: %v", c.Args)
		}
	}
}

// A lookup that fails reaches no verdict, so the unit is published rather than
// aborting a resume that a flaky registry would otherwise stop.
func TestPublishOnUnresolvableDigest(t *testing.T) {
	f := imageNameRunner{images: "whisker"}.runner()
	resolve := func(string) (string, bool, error) {
		return "", false, errors.New("unauthorized")
	}
	// Recording resolves too, so this records nowhere to isolate the resume.
	err := Publish(testRepoRoot, testVersion, oneStandardVariant("whisker"), "", true, resolve,
		WithRunner(f), WithRegistries("quay.io/calico"),
		WithResume([]string{"quay.io/calico/whisker@sha256:aaa"}))
	if err != nil {
		t.Fatalf("Publish: %v", err)
	}
	var published bool
	for _, c := range f.Calls() {
		if slices.Contains(c.Args, "release-publish") {
			published = true
		}
	}
	if !published {
		t.Errorf("a failed lookup skipped the unit instead of publishing it: %v", f.Calls())
	}
}

// A tag serving a digest the record does not know is an error: something moved
// it, and republishing over it silently would ship the wrong image.
func TestPublishFailsOnDigestMismatch(t *testing.T) {
	f := imageNameRunner{images: "whisker"}.runner()
	err := Publish(testRepoRoot, testVersion, oneStandardVariant("whisker"),
		recordsWith(t, "quay.io/calico/whisker@sha256:aaa"), true, alwaysResolves("sha256:bbb"),
		recordingOpts(f, &fakeRecorder{})...)
	if err == nil {
		t.Fatal("expected a mismatch to be reported")
	}
	// The message has to be actionable at 2am mid-release: what is published,
	// what this release recorded, and how to override.
	for _, want := range []string{"sha256:aaa", "sha256:bbb", "whisker", "--force"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error should name %q, got %q", want, err)
		}
	}
}

// --force republishes over a mismatch rather than failing.
func TestPublishForceOverridesMismatch(t *testing.T) {
	f := imageNameRunner{images: "whisker"}.runner()
	err := Publish(testRepoRoot, testVersion, oneStandardVariant("whisker"),
		recordsWith(t, "quay.io/calico/whisker@sha256:aaa"), true, alwaysResolves("sha256:bbb"),
		recordingOpts(f, &fakeRecorder{}, WithForce(true))...)
	if err != nil {
		t.Fatalf("Publish with force: %v", err)
	}
	var republished bool
	for _, c := range f.Calls() {
		if slices.Contains(c.Args, "release-publish") {
			republished = true
		}
	}
	if !republished {
		t.Error("force did not republish over the mismatch")
	}
}

// A repo publishes several tags at different digests, so a resume must accept
// any digest the record holds for that repo rather than one of them.
func TestResumeAcceptsEveryRecordedDigestForARepo(t *testing.T) {
	variants := oneStandardVariant("node")
	resolve := resolvesPerTag()

	// First run publishes and records the manifest list plus both arch tags.
	f := imageNameRunner{images: "node"}.runner()
	rec := &fakeRecorder{}
	if err := Publish(testRepoRoot, testVersion, variants, "", true, resolve,
		recordingOpts(f, rec)...); err != nil {
		t.Fatalf("Publish: %v", err)
	}
	if len(rec.refs) < 2 {
		t.Fatalf("expected several refs for one repo, got %v", rec.refs)
	}

	// Resuming against that record must skip, not report a mismatch between
	// two of our own digests.
	f2 := imageNameRunner{images: "node"}.runner()
	err := Publish(testRepoRoot, testVersion, variants, recordsWith(t, rec.refs...), true, resolve,
		recordingOpts(f2, &fakeRecorder{})...)
	if err != nil {
		t.Fatalf("resume of a correct publish failed: %v", err)
	}
	for _, c := range f2.Calls() {
		if slices.Contains(c.Args, "release-publish") {
			t.Error("resume republished an already-recorded unit")
		}
	}
}

// No record means nothing is known to be published, so everything runs and the
// registry is never consulted.
func TestPublishWithoutARecordPublishesEverything(t *testing.T) {
	f := imageNameRunner{images: "whisker"}.runner()
	err := Publish(testRepoRoot, testVersion, oneStandardVariant("whisker"), "", true,
		alwaysResolves("sha256:aaa"), recordingOpts(f, &fakeRecorder{})...)
	if err != nil {
		t.Fatalf("Publish: %v", err)
	}
	var published bool
	for _, c := range f.Calls() {
		if slices.Contains(c.Args, "release-publish") {
			published = true
		}
	}
	if !published {
		t.Error("a run with no record published nothing")
	}
}

// Step-specific helpers are functions taking settings rather than methods on
// it, so a step cannot reach another step's helper at all. What this once
// checked at run time the package structure now prevents.

// The lookups run concurrently, so the record must still come back in the
// units' order: a reader diffing two runs' records compares them line by line.
func TestPublishRecordsInUnitOrder(t *testing.T) {
	dirs := []string{"node", "whisker", "cmd/calico", "istio"}
	f := imageNameRunner{perDir: true}.runner()
	rec := &fakeRecorder{}
	if err := Publish(testRepoRoot, testVersion,
		[]Variant{{Name: StandardVariant, Target: "release-publish", ReleaseDirs: dirs}},
		"", true, resolvesPerTag(), recordingOpts(f, rec)...); err != nil {
		t.Fatalf("publish: %v", err)
	}
	// Each unit names its image after its own directory, so the record's refs
	// must first mention the directories in the order the units were given.
	var seen []string
	for _, ref := range rec.refs {
		name := path.Base(strings.SplitN(strings.SplitN(ref, "@", 2)[0], ":", 2)[0])
		if len(seen) == 0 || seen[len(seen)-1] != name {
			seen = append(seen, name)
		}
	}
	want := []string{"node", "whisker", "calico", "istio"}
	if !slices.Equal(seen, want) {
		t.Errorf("record out of order:\n got %v\nwant %v", seen, want)
	}
}

// A skipped unit must not shift the ones left to publish: pending resolves the
// units concurrently and has to put the survivors back in order.
func TestResumeKeepsPendingUnitsInOrder(t *testing.T) {
	dirs := []string{"node", "whisker", "cmd/calico", "istio"}
	variants := []Variant{{Name: StandardVariant, Target: "release-publish", ReleaseDirs: dirs}}
	resolve := resolvesPerTag()

	// Seed a record covering only whisker, so the other three are still owed.
	seed := &fakeRecorder{}
	if err := Publish(testRepoRoot, testVersion,
		[]Variant{{Name: StandardVariant, Target: "release-publish", ReleaseDirs: []string{"whisker"}}},
		"", true, resolve, recordingOpts(imageNameRunner{perDir: true}.runner(), seed)...); err != nil {
		t.Fatalf("seeding publish: %v", err)
	}

	f := imageNameRunner{perDir: true}.runner()
	if err := Publish(testRepoRoot, testVersion, variants, recordsWith(t, seed.refs...), true, resolve,
		recordingOpts(f, &fakeRecorder{})...); err != nil {
		t.Fatalf("resume: %v", err)
	}
	// Only whisker was recorded, so every other unit must still publish. A
	// mis-indexed skip shows up as the wrong directory being left out.
	for _, dir := range []string{"node", "cmd/calico", "istio"} {
		if !slices.Contains(f.targetsFor(dir), "release-publish") {
			t.Errorf("%s was not recorded, so it should have been published", dir)
		}
	}
	if slices.Contains(f.targetsFor("whisker"), "release-publish") {
		t.Error("whisker was already recorded, so it should have been skipped")
	}
}

func TestOnlyMissing(t *testing.T) {
	missing := func(images ...string) error { return &MissingError{Images: images} }
	for _, tc := range []struct {
		name   string
		err    error
		want   []string
		wantOK bool
	}{
		{name: "nil", err: nil},
		{name: "missing", err: missing("a"), want: []string{"a"}, wantOK: true},
		{name: "wrapped", err: fmt.Errorf("step: %w", missing("a")), want: []string{"a"}, wantOK: true},
		{name: "joined", err: errors.Join(missing("a"), fmt.Errorf("x: %w", missing("b"))), want: []string{"a", "b"}, wantOK: true},
		{name: "joined with a lookup error", err: errors.Join(missing("a"), errors.New("unauthorized"))},
		{name: "a lookup error", err: errors.New("unauthorized")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := OnlyMissing(tc.err)
			if ok != tc.wantOK || !slices.Equal(got, tc.want) {
				t.Errorf("OnlyMissing() = %v, %v; want %v, %v", got, ok, tc.want, tc.wantOK)
			}
		})
	}
}

func TestResolve(t *testing.T) {
	resolveOpts := func(f command.CommandRunner, rec steps.RefRecorder) []ResolveOption {
		return []ResolveOption{
			WithRunner(f),
			WithRegistries("quay.io/calico"),
			WithArches("amd64", "arm64"),
			WithRecord(rec),
		}
	}
	absent := func(suffix string) registry.DigestResolver {
		return func(image string) (string, bool, error) {
			if strings.HasSuffix(image, suffix) {
				return "", false, nil
			}
			return "sha256:aaa", true, nil
		}
	}

	t.Run("records the release tag and each arch tag", func(t *testing.T) {
		f := imageNameRunner{images: "node"}.runner()
		rec := &fakeRecorder{}
		if err := Resolve(testRepoRoot, testVersion, oneStandardVariant("node"), "",
			alwaysResolves("sha256:aaa"), resolveOpts(f, rec)...); err != nil {
			t.Fatalf("Resolve: %v", err)
		}
		if len(rec.refs) != 3 {
			t.Errorf("expected 3 refs (index + 2 arches), got %v", rec.refs)
		}
	})

	t.Run("pushes nothing", func(t *testing.T) {
		f := imageNameRunner{images: "node"}.runner()
		if err := Resolve(testRepoRoot, testVersion, oneStandardVariant("node"), "",
			alwaysResolves("sha256:aaa"), resolveOpts(f, &fakeRecorder{})...); err != nil {
			t.Fatalf("Resolve: %v", err)
		}
		if slices.Contains(f.targetsFor("node"), "release-publish") {
			t.Error("Resolve ran the publish target")
		}
	})

	t.Run("a missing image fails after the rest are recorded", func(t *testing.T) {
		f := imageNameRunner{perDir: true}.runner()
		rec := &fakeRecorder{}
		err := Resolve(testRepoRoot, testVersion,
			[]Variant{{Name: StandardVariant, Target: "release-publish", ReleaseDirs: []string{"node", "typha", "whisker"}}}, "",
			absent("/typha:"+testVersion), resolveOpts(f, rec)...)
		if err == nil {
			t.Fatal("expected a missing image to fail the run")
		}
		if !strings.Contains(err.Error(), "quay.io/calico/typha:"+testVersion) {
			t.Errorf("error should name the missing image, got %q", err)
		}
		for _, repo := range []string{"quay.io/calico/node:", "quay.io/calico/whisker:"} {
			if !slices.ContainsFunc(rec.refs, func(r string) bool { return strings.HasPrefix(r, repo) }) {
				t.Errorf("%s was not recorded before the failure: %v", repo, rec.refs)
			}
		}
	})

	t.Run("every missing image is named", func(t *testing.T) {
		f := imageNameRunner{perDir: true}.runner()
		err := Resolve(testRepoRoot, testVersion,
			[]Variant{{Name: StandardVariant, Target: "release-publish", ReleaseDirs: []string{"node", "typha"}}}, "",
			absent(":"+testVersion), resolveOpts(f, &fakeRecorder{})...)
		missing, ok := OnlyMissing(err)
		if !ok {
			t.Fatalf("got %v, want only missing images", err)
		}
		for _, image := range []string{"quay.io/calico/node:" + testVersion, "quay.io/calico/typha:" + testVersion} {
			if !slices.Contains(missing, image) {
				t.Errorf("missing should name %s, got %v", image, missing)
			}
		}
	})

	t.Run("an absent arch tag is not missing", func(t *testing.T) {
		f := imageNameRunner{images: "node"}.runner()
		rec := &fakeRecorder{}
		if err := Resolve(testRepoRoot, testVersion, oneStandardVariant("node"), "",
			absent("-arm64"), resolveOpts(f, rec)...); err != nil {
			t.Fatalf("Resolve: %v", err)
		}
		if len(rec.refs) != 2 {
			t.Errorf("expected the arm64 tag to be skipped, got %v", rec.refs)
		}
	})

	t.Run("a failed lookup is not reported as missing", func(t *testing.T) {
		f := imageNameRunner{images: "node"}.runner()
		resolve := func(string) (string, bool, error) {
			return "", false, fmt.Errorf("network is unreachable")
		}
		err := Resolve(testRepoRoot, testVersion, oneStandardVariant("node"), "",
			resolve, resolveOpts(f, &fakeRecorder{})...)
		if err == nil {
			t.Fatal("expected a failed lookup to fail the run")
		}
		if !strings.Contains(err.Error(), "network is unreachable") {
			t.Errorf("error should carry the cause, got %q", err)
		}
		if _, ok := OnlyMissing(err); ok {
			t.Errorf("a failed lookup was reported as a missing image: %q", err)
		}
	})

	t.Run("a failed lookup keeps what the others found", func(t *testing.T) {
		f := imageNameRunner{perDir: true}.runner()
		rec := &fakeRecorder{}
		failing := []string{"quay.io/calico/node:" + testVersion + "-amd64", "quay.io/calico/typha:" + testVersion}
		resolve := func(image string) (string, bool, error) {
			if slices.Contains(failing, image) {
				return "", false, fmt.Errorf("network is unreachable")
			}
			return "sha256:aaa", true, nil
		}
		err := Resolve(testRepoRoot, testVersion,
			[]Variant{{Name: StandardVariant, Target: "release-publish", ReleaseDirs: []string{"node", "typha"}}}, "",
			resolve, resolveOpts(f, rec)...)
		for _, image := range failing {
			if err == nil || !strings.Contains(err.Error(), image) {
				t.Errorf("error should name %s, got %v", image, err)
			}
		}
		want := []string{
			"quay.io/calico/node:" + testVersion + "@sha256:aaa",
			"quay.io/calico/node:" + testVersion + "-arm64@sha256:aaa",
			"quay.io/calico/typha:" + testVersion + "-amd64@sha256:aaa",
			"quay.io/calico/typha:" + testVersion + "-arm64@sha256:aaa",
		}
		if !slices.Equal(rec.refs, want) {
			t.Errorf("refs %v, want %v", rec.refs, want)
		}
	})

	t.Run("only the first registry must have the release tag", func(t *testing.T) {
		for _, tc := range []struct {
			name        string
			absent      string
			wantMissing bool
			wantRefs    []string
		}{
			{
				name:     "absent from a later registry",
				absent:   "docker.io/calico/node:" + testVersion,
				wantRefs: []string{"quay.io/calico/node:" + testVersion + "@sha256:aaa"},
			},
			{
				name:        "absent from the first registry",
				absent:      "quay.io/calico/node:" + testVersion,
				wantMissing: true,
				wantRefs:    []string{"docker.io/calico/node:" + testVersion + "@sha256:aaa"},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				rec := &fakeRecorder{}
				resolve := func(image string) (string, bool, error) {
					if image == tc.absent {
						return "", false, nil
					}
					return "sha256:aaa", true, nil
				}
				opts := []ResolveOption{
					WithRunner(imageNameRunner{images: "node"}.runner()),
					WithRegistries("quay.io/calico", "docker.io/calico"),
					WithRecord(rec),
				}
				err := Resolve(testRepoRoot, testVersion, oneStandardVariant("node"), "",
					resolve, opts...)
				if got := err != nil && strings.Contains(err.Error(), tc.absent); got != tc.wantMissing {
					t.Errorf("reported %s missing = %v, want %v (err: %v)", tc.absent, got, tc.wantMissing, err)
				}
				if !slices.Equal(rec.refs, tc.wantRefs) {
					t.Errorf("refs %v, want %v", rec.refs, tc.wantRefs)
				}
			})
		}
	})

	t.Run("a declared variant reads only its tag prefix", func(t *testing.T) {
		f := imageNameRunner{prefix: "alt", envKey: "ALT_VARIANT=true"}.runner()
		rec := &fakeRecorder{}
		variants := []Variant{
			{Name: StandardVariant, Target: "release-publish", ReleaseDirs: []string{"node"}, Images: []string{"whisker"}},
			{Name: "alt", Target: "release-publish", Env: []string{"ALT_VARIANT=true"}, ReleaseDirs: []string{"node"}, Images: []string{"whisker"}},
		}
		var mu sync.Mutex
		var asked []string
		resolve := func(image string) (string, bool, error) {
			mu.Lock()
			defer mu.Unlock()
			asked = append(asked, image)
			return "sha256:aaa", true, nil
		}
		if err := Resolve(testRepoRoot, testVersion, variants, "",
			resolve, resolveOpts(f, rec)...); err != nil {
			t.Fatalf("Resolve: %v", err)
		}
		if slices.Contains(f.targetsFor("node"), "build-images") {
			t.Error("a declared variant read its image names from make")
		}
		for _, image := range []string{
			"quay.io/calico/whisker:" + testVersion,
			"quay.io/calico/whisker:" + testVersion + "-arm64",
			"quay.io/calico/whisker:alt-" + testVersion,
			"quay.io/calico/whisker:alt-" + testVersion + "-amd64",
		} {
			if !slices.Contains(asked, image) {
				t.Errorf("did not resolve %s; asked for %v", image, asked)
			}
		}
		if len(rec.refs) != 6 {
			t.Errorf("expected 6 refs (2 variants x index + 2 arches), got %v", rec.refs)
		}
	})

	t.Run("a failed lookup names the declared image, not its dir", func(t *testing.T) {
		declared := []Variant{{Name: StandardVariant, Target: "release-publish", ReleaseDirs: []string{"node"}, Images: []string{"whisker"}}}
		resolve := func(string) (string, bool, error) { return "", false, fmt.Errorf("network is unreachable") }
		err := Resolve(testRepoRoot, testVersion, declared, "",
			resolve, resolveOpts(imageNameRunner{}.runner(), &fakeRecorder{})...)
		if err == nil || !strings.Contains(err.Error(), "resolving images for whisker:") {
			t.Errorf("got %v, want it to name whisker", err)
		}
	})

	t.Run("needs a checkout", func(t *testing.T) {
		declared := []Variant{{Name: StandardVariant, Target: "release-publish", ReleaseDirs: []string{"node"}, Images: []string{"whisker"}}}
		err := Resolve("", testVersion, declared, "",
			alwaysResolves("sha256:aaa"), resolveOpts(imageNameRunner{}.runner(), &fakeRecorder{})...)
		if err == nil || !strings.Contains(err.Error(), "no repository root") {
			t.Errorf("expected a missing repository root to fail, got %v", err)
		}
	})

	t.Run("scans once every image is found", func(t *testing.T) {
		scan, scans := scanServer(t)
		opts := append(resolveOpts(imageNameRunner{images: "node"}.runner(), &fakeRecorder{}), WithScan(scan))
		if err := Resolve(testRepoRoot, testVersion, oneStandardVariant("node"), "",
			alwaysResolves("sha256:aaa"), opts...); err != nil {
			t.Fatalf("Resolve: %v", err)
		}
		if got := len(scans.sent()); got != 1 {
			t.Errorf("sent %d scan requests, want 1", got)
		}
	})

	t.Run("a dry-run scan sends nothing", func(t *testing.T) {
		scan, scans := scanServer(t)
		scan.DryRun = true
		opts := append(resolveOpts(imageNameRunner{images: "node"}.runner(), &fakeRecorder{}), WithScan(scan))
		if err := Resolve(testRepoRoot, testVersion, oneStandardVariant("node"), "",
			alwaysResolves("sha256:aaa"), opts...); err != nil {
			t.Fatalf("Resolve: %v", err)
		}
		if got := len(scans.sent()); got != 0 {
			t.Errorf("a dry run sent %d scan requests", got)
		}
	})

	t.Run("does not scan when an image is missing", func(t *testing.T) {
		scan, scans := scanServer(t)
		opts := append(resolveOpts(imageNameRunner{images: "node"}.runner(), &fakeRecorder{}), WithScan(scan))
		if err := Resolve(testRepoRoot, testVersion, oneStandardVariant("node"), "",
			absent(":"+testVersion), opts...); err == nil {
			t.Fatal("expected the missing image to fail")
		}
		if got := len(scans.sent()); got != 0 {
			t.Errorf("sent %d scan requests for a run with a missing image", got)
		}
	})

	t.Run("keeps lookups in flight under the limit", func(t *testing.T) {
		var dirs []string
		for i := range 30 {
			dirs = append(dirs, fmt.Sprintf("dir%d", i))
		}
		var inFlight, peak atomic.Int32
		resolve := func(string) (string, bool, error) {
			n := inFlight.Add(1)
			for {
				p := peak.Load()
				if n <= p || peak.CompareAndSwap(p, n) {
					break
				}
			}
			time.Sleep(2 * time.Millisecond)
			inFlight.Add(-1)
			return "sha256:aaa", true, nil
		}
		variants := []Variant{{Name: StandardVariant, Target: "release-publish", ReleaseDirs: dirs}}
		if err := Resolve(testRepoRoot, testVersion, variants, "",
			resolve,
			resolveOpts(imageNameRunner{perDir: true}.runner(), &fakeRecorder{})...); err != nil {
			t.Fatalf("Resolve: %v", err)
		}
		if got, limit := peak.Load(), int32(lookupLimit*lookupLimit); got > limit {
			t.Errorf("%d lookups in flight, want at most %d", got, limit)
		}
	})

	t.Run("needs a registry", func(t *testing.T) {
		err := Resolve(testRepoRoot, testVersion, oneStandardVariant("node"), "",
			alwaysResolves("sha256:aaa"), WithRunner(imageNameRunner{images: "node"}.runner()))
		if err == nil {
			t.Error("expected no registries to fail")
		}
	})
}

type scanLog struct {
	mu    sync.Mutex
	scans [][]string
}

func (l *scanLog) sent() [][]string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.scans)
}

func scanServer(t *testing.T) (*ScanRequest, *scanLog) {
	t.Helper()
	scans := &scanLog{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Images []string `json:"images"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		scans.mu.Lock()
		scans.scans = append(scans.scans, body.Images)
		scans.mu.Unlock()
		_, _ = w.Write([]byte(`{"results_link": "http://example.com/results"}`))
	}))
	t.Cleanup(srv.Close)
	apiURL, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	return &ScanRequest{
		Config:    imagescanner.Config{APIURL: apiURL, Token: "token", Scanner: "scanner"},
		Images:    []string{"quay.io/calico/node:" + testVersion},
		OutputDir: t.TempDir(),
	}, scans
}

func TestWithDependencies(t *testing.T) {
	const node, dependent = "quay.io/calico/node:" + testVersion, "quay.io/calico/dependent:" + testVersion
	resolveOpts := func(f command.CommandRunner, rec steps.RefRecorder) []ResolveOption {
		return []ResolveOption{WithRunner(f), WithRegistries("quay.io/calico"), WithRecord(rec)}
	}
	withDependent := func(t *testing.T) (*ScanRequest, *scanLog) {
		scan, scans := scanServer(t)
		scan.Images = []string{node, dependent}
		return scan, scans
	}

	t.Run("a failed dependency fails the resolve after recording and holds the scan", func(t *testing.T) {
		scan, scans := withDependent(t)
		rec := &fakeRecorder{}
		dep := func() ([]string, error) { return nil, fmt.Errorf("unauthorized") }
		opts := append(resolveOpts(imageNameRunner{images: "node"}.runner(), rec), WithScan(scan), WithDependencies(dep))
		err := Resolve(testRepoRoot, testVersion, oneStandardVariant("node"), "",
			alwaysResolves("sha256:aaa"), opts...)
		if err == nil || !strings.Contains(err.Error(), "unauthorized") {
			t.Fatalf("got %v, want the dependency's error", err)
		}
		if len(rec.refs) == 0 {
			t.Error("the images were not recorded")
		}
		if sent := scans.sent(); len(sent) != 0 {
			t.Errorf("sent %v from a failed resolve", sent)
		}
	})

	t.Run("a dependency leaves its unscanned refs out of the scan", func(t *testing.T) {
		scan, scans := withDependent(t)
		dep := func() ([]string, error) { return []string{dependent}, nil }
		opts := append(resolveOpts(imageNameRunner{images: "node"}.runner(), &fakeRecorder{}), WithScan(scan), WithDependencies(dep))
		if err := Resolve(testRepoRoot, testVersion, oneStandardVariant("node"), "",
			alwaysResolves("sha256:aaa"), opts...); err != nil {
			t.Fatalf("Resolve: %v", err)
		}
		if sent := scans.sent(); len(sent) != 1 || !slices.Equal(sent[0], []string{node}) {
			t.Errorf("sent %v, want one scan of %s", sent, node)
		}
		if !slices.Equal(scan.Images, []string{node, dependent}) {
			t.Errorf("the request was changed to %v", scan.Images)
		}
	})

	t.Run("a failed dependency holds the publish scan", func(t *testing.T) {
		scan, scans := withDependent(t)
		dep := func() ([]string, error) { return nil, fmt.Errorf("unauthorized") }
		opts := recordingOpts(imageNameRunner{images: "node"}.runner(), &fakeRecorder{}, WithScan(scan), WithDependencies(dep))
		if err := Publish(testRepoRoot, testVersion, oneStandardVariant("node"), "", true, alwaysResolves("sha256:aaa"), opts...); err == nil {
			t.Fatal("expected the dependency's error to fail the publish")
		}
		if sent := scans.sent(); len(sent) != 0 {
			t.Errorf("sent %v from a failed publish", sent)
		}
	})
}

func TestRecord(t *testing.T) {
	t.Run("keeps what a unit found before a lookup failed", func(t *testing.T) {
		f := imageNameRunner{images: "node"}.runner()
		rec := &fakeRecorder{}
		resolve := func(image string) (string, bool, error) {
			if strings.HasSuffix(image, "-amd64") {
				return "", false, fmt.Errorf("network is unreachable")
			}
			return "sha256:aaa", true, nil
		}
		err := Publish(testRepoRoot, testVersion, oneStandardVariant("node"), "", true, resolve, recordingOpts(f, rec)...)
		if err == nil || !strings.Contains(err.Error(), "network is unreachable") {
			t.Fatalf("expected the failed lookup to be reported, got %v", err)
		}
		want := []string{
			"quay.io/calico/node:" + testVersion + "@sha256:aaa",
			"quay.io/calico/node:" + testVersion + "-arm64@sha256:aaa",
		}
		if !slices.Equal(rec.refs, want) {
			t.Errorf("refs %v, want %v", rec.refs, want)
		}
	})
}

func TestMetadata(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	node := registry.Component{Registry: "quay.io/calico", Image: "node", Version: "v3.30.0"}
	mustNotResolve := outputs.Digests{Resolve: func(string) (string, bool, error) {
		return "", false, errors.New("must not resolve")
	}}

	for _, step := range []string{PublishStep, ResolveStep} {
		t.Run("reads the digest "+step+" recorded", func(t *testing.T) {
			dir := t.TempDir()
			w, err := outputs.NewRefsWriter(dir, step)
			if err != nil {
				t.Fatal(err)
			}
			if err := w.Add("quay.io/calico/node:v3.30.0@" + digest); err != nil {
				t.Fatal(err)
			}
			got, err := Metadata(dir, map[string]registry.Component{"node": node}, mustNotResolve)
			if err != nil {
				t.Fatal(err)
			}
			want := outputs.Component{Version: "v3.30.0", Image: "quay.io/calico/node:v3.30.0", Digest: digest}
			if got["node"] != want {
				t.Errorf("node = %+v, want %+v", got["node"], want)
			}
		})
	}

	t.Run("fails with no records dir", func(t *testing.T) {
		if _, err := Metadata("", map[string]registry.Component{"node": node}, mustNotResolve); err == nil {
			t.Error("described images with no records dir")
		}
	})
}

func TestReleaseImages(t *testing.T) {
	t.Run("lists each release dir through the given runner", func(t *testing.T) {
		r := &command.Recorder{Reply: func(c command.Call) (string, error) {
			return filepath.Base(c.Dir), nil
		}}
		got, err := ReleaseImages(r, "/repo")
		if err != nil {
			t.Fatalf("ReleaseImages: %v", err)
		}
		var want []string
		for _, d := range ReleaseDirs() {
			want = append(want, filepath.Base(d))
		}
		if diff := cmp.Diff(want, got); diff != "" {
			t.Errorf("images (-want +got):\n%s", diff)
		}
		for _, c := range r.Calls() {
			if c.Name != "make" || !strings.HasPrefix(c.Dir, "/repo/") {
				t.Errorf("unexpected call %s in %q", c.Name, c.Dir)
			}
		}
	})
}

func TestPublished(t *testing.T) {
	opts := func(f *fakeRunner) []PublishOption {
		return []PublishOption{WithRunner(f), WithRegistries("quay.io/calico")}
	}

	t.Run("passes when the registry serves the recorded digest", func(t *testing.T) {
		f := imageNameRunner{images: "whisker"}.runner()
		err := Published(testRepoRoot, testVersion, oneStandardVariant("whisker"),
			recordsWith(t, "quay.io/calico/whisker@sha256:aaa"), alwaysResolves("sha256:aaa"), opts(f)...)
		if err != nil {
			t.Fatalf("Published: %v", err)
		}
		if slices.Contains(f.targetsFor("whisker"), "release-publish") {
			t.Error("Published ran the publish target")
		}
	})

	t.Run("fails with no record", func(t *testing.T) {
		f := imageNameRunner{images: "whisker"}.runner()
		err := Published(testRepoRoot, testVersion, oneStandardVariant("whisker"),
			recordsWith(t), alwaysResolves("sha256:aaa"), opts(f)...)
		if err == nil || !strings.Contains(err.Error(), "whisker") {
			t.Fatalf("expected the unrecorded unit to be named, got %v", err)
		}
	})

	t.Run("fails when the registry serves another digest", func(t *testing.T) {
		f := imageNameRunner{images: "whisker"}.runner()
		err := Published(testRepoRoot, testVersion, oneStandardVariant("whisker"),
			recordsWith(t, "quay.io/calico/whisker@sha256:aaa"), alwaysResolves("sha256:bbb"), opts(f)...)
		if err == nil {
			t.Fatal("expected a digest mismatch to fail")
		}
	})

	t.Run("fails with no registries", func(t *testing.T) {
		f := imageNameRunner{images: "whisker"}.runner()
		err := Published(testRepoRoot, testVersion, oneStandardVariant("whisker"),
			recordsWith(t), alwaysResolves("sha256:aaa"), WithRunner(f))
		if err == nil {
			t.Fatal("expected no registries to fail")
		}
	})
}

func TestResolved(t *testing.T) {
	records := func(t *testing.T, refs ...string) string {
		t.Helper()
		dir := t.TempDir()
		w, err := outputs.NewRefsWriter(dir, ResolveStep)
		if err != nil {
			t.Fatal(err)
		}
		if err := w.Add(refs...); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	opts := func(f *fakeRunner) []ResolveOption {
		return []ResolveOption{
			WithRunner(f),
			WithRegistries("quay.io/calico", "docker.io/calico"),
			WithArches("amd64", "arm64"),
		}
	}

	t.Run("needs only the first registry's release tag", func(t *testing.T) {
		f := imageNameRunner{images: "node"}.runner()
		resolve := func(image string) (string, bool, error) {
			if image != "quay.io/calico/node:"+testVersion {
				return "", false, nil
			}
			return "sha256:aaa", true, nil
		}
		err := Resolved(testRepoRoot, testVersion, oneStandardVariant("node"),
			records(t, "quay.io/calico/node:"+testVersion+"@sha256:aaa"), resolve, opts(f)...)
		if err != nil {
			t.Fatalf("Resolved: %v", err)
		}
	})

	t.Run("fails when the record lacks a unit", func(t *testing.T) {
		f := imageNameRunner{images: "node"}.runner()
		err := Resolved(testRepoRoot, testVersion, oneStandardVariant("node"),
			records(t, "quay.io/calico/typha:"+testVersion+"@sha256:aaa"), alwaysResolves("sha256:aaa"), opts(f)...)
		if err == nil || !strings.Contains(err.Error(), "node") {
			t.Fatalf("expected the unrecorded unit to be named, got %v", err)
		}
	})

	t.Run("reads the resolve record, not the publish one", func(t *testing.T) {
		f := imageNameRunner{images: "node"}.runner()
		err := Resolved(testRepoRoot, testVersion, oneStandardVariant("node"),
			recordsWith(t, "quay.io/calico/node:"+testVersion+"@sha256:aaa"), alwaysResolves("sha256:aaa"), opts(f)...)
		if err == nil {
			t.Fatal("expected a publish record not to count")
		}
	})
}
