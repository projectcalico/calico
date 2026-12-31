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

package operator

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	logtest "github.com/sirupsen/logrus/hooks/test"

	"github.com/projectcalico/calico/release/internal/command"
	"github.com/projectcalico/calico/release/internal/env"
	"github.com/projectcalico/calico/release/internal/images"
	"github.com/projectcalico/calico/release/internal/outputs"
	"github.com/projectcalico/calico/release/internal/registry"
)

func failingRunner(err error) *command.Recorder {
	return &command.Recorder{Reply: func(command.Call) (string, error) { return "", err }}
}

func targets(f *command.Recorder) []string {
	var out []string
	for _, c := range f.Calls() {
		out = append(out, strings.Join(c.Args, " "))
	}
	return out
}

func oneVariant() []Variant {
	return []Variant{{Name: standardVariant}}
}

func testOperator() Operator {
	return Operator{
		RepoRoot:        "/repo",
		Version:         "v1.44.0",
		Image:           registry.OperatorImage,
		Registries:      registry.DefaultOperatorRegistries,
		ProductVersion:  "v3.34.0",
		ProductRegistry: registry.DefaultProductRegistry,
	}
}

func oneRegistryOperator() Operator {
	o := testOperator()
	o.Registries = []string{"quay.io/a"}
	o.Image = "operator"
	return o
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

// recordedRefs is what a run left in dir's publish or resolve record.
func recordedRefs(t testing.TB, dir, step string) []string {
	t.Helper()
	refs, err := outputs.ReadRefs(dir, step)
	if err != nil {
		t.Fatal(err)
	}
	return refs
}

// replyArches answers make valid-arches as lib.Makefile does for a Makefile
// that keeps the ARCHES it is given.
func replyArches(c command.Call) (string, bool) {
	if c.Name != "make" || !slices.Contains(c.Args, "valid-arches") {
		return "", false
	}
	arches, _ := envValue(c.Env, env.Arches)
	return arches, true
}

// archesRecorder stands in for a Makefile that builds every arch it is asked for.
func archesRecorder() *command.Recorder {
	return &command.Recorder{Reply: func(c command.Call) (string, error) {
		arches, _ := replyArches(c)
		return arches, nil
	}}
}

func envValue(vars []string, name string) (string, bool) {
	prefix := name + "="
	// Last wins, as it does for the process the env is handed to.
	for i := len(vars) - 1; i >= 0; i-- {
		if strings.HasPrefix(vars[i], prefix) {
			return strings.TrimPrefix(vars[i], prefix), true
		}
	}
	return "", false
}

func TestOperator(t *testing.T) {
	t.Run("dir", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			o    Operator
			want string
		}{
			{name: "in tree", o: Operator{RepoRoot: "/repo"}, want: "/repo/operator"},
			{name: "no repo root", o: Operator{}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if Dir(tc.o) != tc.want {
					t.Errorf("got %v, want %v", Dir(tc.o), tc.want)
				}
			})
		}
	})

	t.Run("registry", func(t *testing.T) {
		for _, tc := range []struct {
			name       string
			registries []string
			want       string
		}{
			{name: "first of several", registries: []string{"a.io/x", "b.io/x"}, want: "a.io/x"},
			{name: "only one", registries: []string{"a.io/x"}, want: "a.io/x"},
			{name: "none"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				o := testOperator()
				o.Registries = tc.registries
				if Registry(o) != tc.want {
					t.Errorf("got %v, want %v", Registry(o), tc.want)
				}
			})
		}
	})
}

func TestVariants(t *testing.T) {
	t.Run("well formed", func(t *testing.T) {
		got := Variants()
		if len(got) == 0 {
			t.Errorf("expected non-empty")
		}

		seen := map[string]bool{}
		var standard int
		for _, v := range got {
			if len(v.Name) == 0 {
				t.Errorf("expected non-empty")
			}
			if seen[v.Name] {
				t.Errorf("expected false")
			}
			seen[v.Name] = true
			if v.Name == standardVariant {
				standard++
				if len(v.Image) != 0 {
					t.Errorf("expected empty, got %v", v.Image)
				}
			} else {
				if len(v.Image) == 0 {
					t.Errorf("expected non-empty")
				}
			}
		}
		if standard != 1 {
			t.Errorf("got %v, want %v (exactly one variant is the standard one)", standard, 1)
		}
	})

	t.Run("env overrides the environment", func(t *testing.T) {
		t.Setenv("VARIANT", "inherited")
		f := &command.Recorder{}
		variants := []Variant{{Name: "alt", Image: "operator-alt", Env: []string{"VARIANT=alt"}}}
		if err := Build(testOperator(), variants, false, WithRunner(f), WithValidation(false)); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		if len(f.Calls()) != 1 {
			t.Fatalf("len = %d, want 1", len(f.Calls()))
		}
		got, ok := envValue(f.Calls()[0].Env, "VARIANT")
		if !(ok) {
			t.Errorf("expected true")
		}
		if got != "alt" {
			t.Errorf("got %v, want %v", got, "alt")
		}
	})

	// Each variant's make runs in the same tree, where a concurrent clean or tool
	// download breaks the other.
	t.Run("run one at a time", func(t *testing.T) {
		var running atomic.Int32
		var overlapped atomic.Bool
		f := &command.Recorder{Reply: func(command.Call) (string, error) {
			if running.Add(1) > 1 {
				overlapped.Store(true)
			}
			defer running.Add(-1)
			time.Sleep(20 * time.Millisecond)
			return "", nil
		}}
		variants := []Variant{{Name: standardVariant}, {Name: "alt", Image: "operator-alt"}}
		if err := Build(testOperator(), variants, false, WithRunner(f), WithValidation(false)); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if overlapped.Load() {
			t.Error("variants ran at the same time")
		}
	})

	t.Run("component reads the variant image", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			v    Variant
			want string
		}{
			{name: "standard takes the operator image", v: Variant{Name: standardVariant}, want: registry.OperatorImage},
			{name: "a variant names its own", v: Variant{Name: "alt", Image: "operator-alt"}, want: "operator-alt"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if Component(testOperator(), tc.v).Image != tc.want {
					t.Errorf("got %v, want %v", Component(testOperator(), tc.v).Image, tc.want)
				}
			})
		}
	})

	t.Run("narrow", func(t *testing.T) {
		all := []Variant{{Name: standardVariant}, {Name: "alt"}}
		for _, tc := range []struct {
			name  string
			names []string
			want  []Variant
		}{
			{name: "no names leaves the set whole", want: all},
			{name: "one name", names: []string{"alt"}, want: []Variant{{Name: "alt"}}},
			{name: "every name", names: []string{standardVariant, "alt"}, want: all},
			{name: "unknown name", names: []string{"nope"}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				got := Narrow(all, tc.names)
				if len(tc.want) == 0 {
					if len(got) != 0 {
						t.Errorf("expected empty, got %v", got)
					}
					return
				}
				if diff := cmp.Diff(tc.want, got); diff != "" {
					t.Errorf("Narrow() mismatch (-want +got):\n%s", diff)
				}
			})
		}
	})
}

func TestProductEnv(t *testing.T) {
	// The operator bakes the product it deploys into its binary, so every value
	// productEnv names has to survive into the make call.
	t.Run("reaches the build", func(t *testing.T) {
		for _, hashrelease := range []bool{true, false} {
			t.Run(fmt.Sprintf("hashrelease=%v", hashrelease), func(t *testing.T) {
				f := &command.Recorder{}
				if err := Build(testOperator(), oneVariant(), hashrelease, WithRunner(f), WithValidation(false)); err != nil {
					t.Fatalf("unexpected error: %v", err)
				}

				if len(f.Calls()) != 1 {
					t.Fatalf("len = %d, want 1", len(f.Calls()))
				}
				want, err := productEnv(testOperator())
				if err != nil {
					t.Fatalf("productEnv: %v", err)
				}
				if len(want) == 0 {
					t.Fatal("productEnv named nothing")
				}
				for _, e := range want {
					name, value, _ := strings.Cut(e, "=")
					got, ok := envValue(f.Calls()[0].Env, name)
					if !ok {
						t.Errorf("%s is missing", name)
						continue
					}
					if got != value {
						t.Errorf("%s = %q, want %q", name, got, value)
					}
				}
			})
		}
	})

	// Each verb runs through productEnv, so a product's replacement reaches every
	// make call and can drop what the default names.
	t.Run("is replaceable", func(t *testing.T) {
		restore := productEnv
		t.Cleanup(func() { productEnv = restore })
		productEnv = func(o Operator) ([]string, error) {
			return []string{env.Var("REPLACED_VERSION", o.ProductVersion)}, nil
		}

		for _, tc := range verbs() {
			t.Run(tc.name, func(t *testing.T) {
				f := &command.Recorder{}
				if err := tc.run(testOperator(), f); err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				if got, _ := envValue(f.Calls()[0].Env, "REPLACED_VERSION"); got != "v3.34.0" {
					t.Errorf("REPLACED_VERSION = %q, want v3.34.0", got)
				}
				for _, dropped := range []string{"CALICO_VERSION", "CALICO_REGISTRY", "CALICO_IMAGE_PATH"} {
					if got, ok := envValue(f.Calls()[0].Env, dropped); ok {
						t.Errorf("%s = %q, want it dropped by the replacement", dropped, got)
					}
				}
			})
		}
	})

	// A branch tag from the manager names no product, and a push does not need one.
	t.Run("skips a missing product registry", func(t *testing.T) {
		for _, tc := range verbs()[1:] {
			t.Run(tc.name, func(t *testing.T) {
				o := testOperator()
				o.ProductRegistry = ""
				f := &command.Recorder{}
				if err := tc.run(o, f); err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				if got, ok := envValue(f.Calls()[0].Env, "CALICO_REGISTRY"); ok {
					t.Errorf("CALICO_REGISTRY = %q, want it unset", got)
				}
				// The product version still goes, whatever the product names it.
				want, err := productEnv(o)
				if err != nil {
					t.Fatalf("productEnv: %v", err)
				}
				if len(want) == 0 {
					t.Error("productEnv dropped the product version along with the registry")
				}
				for _, e := range want {
					if !slices.Contains(f.Calls()[0].Env, e) {
						t.Errorf("env missing %s", e)
					}
				}
			})
		}
	})

	// The operator deploys its own image too, so a build names where it was pushed.
	t.Run("names the operator's own image", func(t *testing.T) {
		for _, tc := range []struct {
			name       string
			registries []string
			wantReg    string
			wantPath   string
		}{
			{name: "default", registries: []string{"quay.io/calico"}, wantReg: "quay.io/", wantPath: "calico/"},
			{name: "first of several", registries: []string{"localhost:5000/dev", "quay.io/calico"}, wantReg: "localhost:5000/", wantPath: "dev/"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				o := testOperator()
				o.Registries = tc.registries
				f := &command.Recorder{}
				if err := Build(o, oneVariant(), false, WithRunner(f), WithValidation(false)); err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				if got, _ := envValue(f.Calls()[0].Env, "OPERATOR_IMAGE_REGISTRY"); got != tc.wantReg {
					t.Errorf("OPERATOR_IMAGE_REGISTRY = %q, want %q", got, tc.wantReg)
				}
				if got, _ := envValue(f.Calls()[0].Env, "OPERATOR_IMAGE_PATH"); got != tc.wantPath {
					t.Errorf("OPERATOR_IMAGE_PATH = %q, want %q", got, tc.wantPath)
				}
			})
		}
	})

	// A repeated name is silently last-wins, so a build variable that appears
	// twice would take whichever value came later.
	t.Run("names each variable once", func(t *testing.T) {
		f := &command.Recorder{}
		if err := Build(testOperator(), oneVariant(), false, WithRunner(f), WithValidation(false)); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		vars, err := productEnv(testOperator())
		if err != nil {
			t.Fatalf("productEnv: %v", err)
		}
		for _, e := range vars {
			name, _, ok := strings.Cut(e, "=")
			if !ok {
				t.Errorf("%q is not a name=value pair", e)
				continue
			}
			var seen int
			for _, got := range f.Calls()[0].Env {
				if n, _, _ := strings.Cut(got, "="); n == name {
					seen++
				}
			}
			if seen != 1 {
				t.Errorf("%s appears %d times, want 1", name, seen)
			}
		}
	})

	t.Run("splits a registry", func(t *testing.T) {
		for _, tc := range []struct {
			registry     string
			expRegistry  string
			expImagePath string
			shouldErr    bool
		}{
			{registry: "my-registry/my-namespace", expRegistry: "my-registry/", expImagePath: "my-namespace/"},
			{registry: "my-registry", shouldErr: true},
			{registry: "my-registry/extra/my-namespace", expRegistry: "my-registry/extra/", expImagePath: "my-namespace/"},
			{registry: "my-registry//extra/more/ns/", expRegistry: "my-registry/extra/more/", expImagePath: "ns/"},
		} {
			t.Run(tc.registry, func(t *testing.T) {
				reg, imagePath, err := registryParts(tc.registry)
				if tc.shouldErr {
					if err := err; err == nil {
						t.Fatal("expected an error, got nil")
					}
					return
				}
				if err := err; err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				if reg != tc.expRegistry {
					t.Errorf("got %v, want %v", reg, tc.expRegistry)
				}
				if imagePath != tc.expImagePath {
					t.Errorf("got %v, want %v", imagePath, tc.expImagePath)
				}
			})
		}
	})

	t.Run("skips the operator's own image for a bare registry", func(t *testing.T) {
		o := testOperator()
		o.Registries = []string{"localhost:5000"}
		f := &command.Recorder{}
		if err := Publish(o, oneVariant(), "", false, WithRunner(f)); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got, ok := envValue(f.Calls()[0].Env, "OPERATOR_IMAGE_REGISTRY"); ok {
			t.Errorf("OPERATOR_IMAGE_REGISTRY = %q, want it unset", got)
		}
	})
}

func TestVerbs(t *testing.T) {
	t.Run("run every variant", func(t *testing.T) {
		variants := []Variant{
			{Name: standardVariant},
			{Name: "alt", Image: "operator-alt", Env: []string{"VARIANT=alt"}},
		}
		f := &command.Recorder{}
		if err := Build(testOperator(), variants, false, WithRunner(f), WithValidation(false)); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(f.Calls()) != 2 {
			t.Fatalf("len = %d, want 2", len(f.Calls()))
		}

		var got []string
		for _, c := range f.Calls() {
			v, _ := envValue(c.Env, "VARIANT")
			got = append(got, v)
		}
		want := []string{"", "alt"}
		if diff := cmp.Diff(want, got, cmpopts.SortSlices(func(a, b string) bool { return a < b })); diff != "" {
			t.Errorf("variants mismatch (-want +got):\n%s", diff)
		}
	})

	t.Run("report every variant's error", func(t *testing.T) {
		f := failingRunner(fmt.Errorf("boom"))
		variants := []Variant{{Name: standardVariant}, {Name: "alt", Image: "operator-alt"}}
		err := Publish(testOperator(), variants, t.TempDir(), false, WithRunner(f))

		if err := err; err == nil {
			t.Fatal("expected an error, got nil")
		}
		if !strings.Contains(err.Error(), standardVariant) {
			t.Errorf("%q does not contain %q", err.Error(), standardVariant)
		}
		if !strings.Contains(err.Error(), "alt") {
			t.Errorf("%q does not contain %q", err.Error(), "alt")
		}
		if len(f.Calls()) != 2 {
			t.Fatalf("len = %d, want 2", len(f.Calls()))
		}
	})

	t.Run("publish records every variant", func(t *testing.T) {
		records := recordsWith(t)
		variants := []Variant{
			{Name: standardVariant},
			{Name: "alt", Image: "operator-alt"},
		}
		o := testOperator()
		o.Registries = []string{"quay.io/a", "quay.io/b"}
		resolve := fakeResolver{
			"quay.io/a/operator:v1.44.0":           "sha256:a",
			"quay.io/a/operator:v1.44.0-arm64":     "sha256:a-arm64",
			"quay.io/b/operator:v1.44.0":           "sha256:b",
			"quay.io/a/operator-alt:v1.44.0":       "sha256:alt",
			"quay.io/b/operator-alt:v1.44.0-arm64": "sha256:alt-arm64",
		}
		err := Publish(o, variants, records, false, WithRunner(archesRecorder()),
			WithResolver(resolve.resolve), WithArches("arm64"))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		want := []string{
			"quay.io/a/operator:v1.44.0@sha256:a",
			"quay.io/a/operator:v1.44.0-arm64@sha256:a-arm64",
			"quay.io/b/operator:v1.44.0@sha256:b",
			"quay.io/a/operator-alt:v1.44.0@sha256:alt",
			"quay.io/b/operator-alt:v1.44.0-arm64@sha256:alt-arm64",
		}
		if diff := cmp.Diff(want, recordedRefs(t, records, PublishStep)); diff != "" {
			t.Errorf("refs mismatch (-want +got):\n%s", diff)
		}
	})

	t.Run("publish records what a failed push left", func(t *testing.T) {
		records := recordsWith(t)
		resolve := fakeResolver{"quay.io/a/operator:v1.44.0": "sha256:a"}
		err := Publish(oneRegistryOperator(), oneVariant(), records, false,
			WithRunner(failingRunner(fmt.Errorf("boom"))), WithResolver(resolve.resolve))
		if err == nil {
			t.Fatal("expected an error, got nil")
		}
		want := []string{"quay.io/a/operator:v1.44.0@sha256:a"}
		if diff := cmp.Diff(want, recordedRefs(t, records, PublishStep)); diff != "" {
			t.Errorf("refs mismatch (-want +got):\n%s", diff)
		}
	})

	t.Run("dry run records nothing", func(t *testing.T) {
		records := recordsWith(t)
		resolve := fakeResolver{"quay.io/a/operator:v1.44.0": "sha256:a"}
		err := Publish(oneRegistryOperator(), oneVariant(), records, false,
			WithRunner(&command.Recorder{}), WithDryRun(true), WithResolver(resolve.resolve))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got := recordedRefs(t, records, PublishStep); len(got) != 0 {
			t.Errorf("refs = %v, want none", got)
		}
	})

	t.Run("dry run says it publishes nothing", func(t *testing.T) {
		hook := logtest.NewGlobal()
		t.Cleanup(hook.Reset)
		resolve := fakeResolver{"quay.io/a/operator:v1.44.0": "sha256:a"}
		if err := Publish(oneRegistryOperator(), oneVariant(), t.TempDir(), false, WithRunner(&command.Recorder{}), WithDryRun(true),
			WithResolver(resolve.resolve)); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		var reported bool
		for _, e := range hook.AllEntries() {
			reported = reported || e.Message == "Dry run, not publishing operator images"
		}
		if !reported {
			t.Error("the dry run did not say it publishes nothing")
		}
	})

	t.Run("validate their configuration", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			o    func(Operator) Operator
			run  func(Operator) error
			want string
		}{
			{
				name: "build needs a product registry",
				o:    func(o Operator) Operator { o.ProductRegistry = ""; return o },
				run: func(o Operator) error {
					return Build(o, oneVariant(), false, WithRunner(&command.Recorder{}), WithValidation(false))
				},
				want: "no product registry specified",
			},
			{
				name: "hashrelease build needs the product version",
				o:    func(o Operator) Operator { o.ProductVersion = ""; return o },
				run: func(o Operator) error {
					return Build(o, oneVariant(), true, WithRunner(&command.Recorder{}), WithValidation(false))
				},
				want: "hashrelease requires the product version",
			},
			{
				name: "build needs a registry",
				o:    func(o Operator) Operator { o.Registries = []string{""}; return o },
				run: func(o Operator) error {
					return Build(o, oneVariant(), false, WithRunner(&command.Recorder{}), WithValidation(false))
				},
				want: "no operator registries specified",
			},
			{
				name: "build needs an operator registry with a path",
				o:    func(o Operator) Operator { o.Registries = []string{"localhost:5000"}; return o },
				run: func(o Operator) error {
					return Build(o, oneVariant(), false, WithRunner(&command.Recorder{}), WithValidation(false))
				},
				want: "operator registry",
			},
			{
				name: "publish needs registries",
				o:    func(o Operator) Operator { o.Registries = nil; return o },
				run: func(o Operator) error {
					return Publish(o, oneVariant(), t.TempDir(), false, WithRunner(&command.Recorder{}))
				},
				want: "no operator registries specified",
			},
			{
				name: "publish needs a version",
				o:    func(o Operator) Operator { o.Version = ""; return o },
				run: func(o Operator) error {
					return Publish(o, oneVariant(), t.TempDir(), false, WithRunner(&command.Recorder{}))
				},
				want: "no version specified",
			},
			{
				name: "publish needs a repository root",
				o:    func(o Operator) Operator { o.RepoRoot = ""; return o },
				run: func(o Operator) error {
					return Publish(o, oneVariant(), t.TempDir(), false, WithRunner(&command.Recorder{}))
				},
				want: "no repository root specified",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				err := tc.run(tc.o(testOperator()))
				if err := err; err == nil {
					t.Fatal("expected an error, got nil")
				}
				if !strings.Contains(err.Error(), tc.want) {
					t.Errorf("%q does not contain %q", err.Error(), tc.want)
				}
			})
		}
	})

	// Without CONFIRM the make targets echo the pushes and exit 0.
	t.Run("publish latches the push", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			opts   []PublishOption
			want   string
			notSet string
		}{
			{name: "confirms by default", want: "CONFIRM", notSet: "DRYRUN"},
			{name: "dry run", opts: []PublishOption{WithDryRun(true)}, want: "DRYRUN", notSet: "CONFIRM"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				f := &command.Recorder{}
				opts := append([]PublishOption{WithRunner(f)}, tc.opts...)
				if err := Publish(testOperator(), oneVariant(), "", false, opts...); err != nil {
					t.Fatalf("unexpected error: %v", err)
				}

				if len(f.Calls()) != 1 {
					t.Fatalf("len = %d, want 1", len(f.Calls()))
				}
				got, ok := envValue(f.Calls()[0].Env, tc.want)
				if !(ok) {
					t.Errorf("expected true")
				}
				if got != "true" {
					t.Errorf("got %v, want %v", got, "true")
				}
				_, set := envValue(f.Calls()[0].Env, tc.notSet)
				if set {
					t.Errorf("expected false")
				}
			})
		}
	})

	t.Run("build marks a release but not a hashrelease", func(t *testing.T) {
		for _, tc := range []struct {
			hashrelease bool
			wantSet     bool
		}{
			{hashrelease: false, wantSet: true},
			{hashrelease: true, wantSet: false},
		} {
			t.Run(fmt.Sprintf("hashrelease=%v", tc.hashrelease), func(t *testing.T) {
				f := &command.Recorder{}
				if err := Build(testOperator(), oneVariant(), tc.hashrelease, WithRunner(f), WithValidation(false)); err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				_, set := envValue(f.Calls()[0].Env, "RELEASE")
				if set != tc.wantSet {
					t.Errorf("got %v, want %v", set, tc.wantSet)
				}
			})
		}
	})

	t.Run("publish resumes from its record", func(t *testing.T) {
		variants := []Variant{{Name: standardVariant}, {Name: "alt", Image: "operator-alt"}}
		resolve := fakeResolver{
			"quay.io/a/operator:v1.44.0":     "sha256:a",
			"quay.io/a/operator-alt:v1.44.0": "sha256:alt",
		}

		for _, tc := range []struct {
			name      string
			published []string
			resolve   registry.DigestResolver
			force     bool
			wantRuns  int
			wantErr   string
		}{
			{
				name:      "skips what the record holds",
				published: []string{"quay.io/a/operator@sha256:a"},
				wantRuns:  1,
			},
			{
				name:     "skips nothing without a record",
				wantRuns: 2,
			},
			{
				name:      "refuses a tag that moved",
				published: []string{"quay.io/a/operator@sha256:old", "quay.io/a/operator-alt@sha256:alt"},
				wantErr:   "Pass --force",
			},
			{
				name:      "force publishes a tag that moved",
				published: []string{"quay.io/a/operator@sha256:old", "quay.io/a/operator-alt@sha256:alt"},
				force:     true,
				wantRuns:  1,
			},
			{
				name:      "a failed lookup fails rather than publishing over the record",
				published: []string{"quay.io/a/operator@sha256:a", "quay.io/a/operator-alt@sha256:alt"},
				resolve:   func(string) (string, bool, error) { return "", false, errors.New("registry down") },
				wantErr:   "registry down",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if tc.resolve == nil {
					tc.resolve = resolve.resolve
				}
				f := &command.Recorder{}
				err := Publish(oneRegistryOperator(), variants, recordsWith(t, tc.published...), false,
					WithRunner(f), WithResolver(tc.resolve), WithForce(tc.force))
				if tc.wantErr != "" {
					if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
						t.Fatalf("err = %v, want it to contain %q", err, tc.wantErr)
					}
					if len(f.Calls()) != 0 {
						t.Errorf("ran %v", targets(f))
					}
					return
				}
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				if len(f.Calls()) != tc.wantRuns {
					t.Errorf("runs = %d, want %d", len(f.Calls()), tc.wantRuns)
				}
			})
		}
	})
}

type fakeResolver map[string]string

func (f fakeResolver) resolve(ref string) (string, bool, error) {
	digest, ok := f[ref]
	return digest, ok, nil
}

func TestResolve(t *testing.T) {
	twoRegistries := func() Operator {
		o := oneRegistryOperator()
		o.Registries = []string{"quay.io/a", "quay.io/b"}
		return o
	}
	variants := []Variant{{Name: standardVariant}, {Name: "alt", Image: "operator-alt"}}

	t.Run("records what exists and needs only the first registry", func(t *testing.T) {
		records := recordsWith(t)
		f := archesRecorder()
		resolve := fakeResolver{
			"quay.io/a/operator:v1.44.0":       "sha256:a",
			"quay.io/a/operator:v1.44.0-arm64": "sha256:a-arm64",
			"quay.io/a/operator-alt:v1.44.0":   "sha256:alt",
		}
		err := Resolve(twoRegistries(), variants, records, WithRunner(f),
			WithResolver(resolve.resolve), WithArches("arm64"))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		want := []string{"quay.io/a/operator:v1.44.0@sha256:a", "quay.io/a/operator:v1.44.0-arm64@sha256:a-arm64", "quay.io/a/operator-alt:v1.44.0@sha256:alt"}
		if diff := cmp.Diff(want, recordedRefs(t, records, ResolveStep)); diff != "" {
			t.Errorf("refs mismatch (-want +got):\n%s", diff)
		}
		for _, c := range f.Calls() {
			if _, ok := replyArches(c); !ok {
				t.Errorf("ran %s %v, want only the arch reads", c.Name, c.Args)
			}
		}
	})

	t.Run("reports a missing release tag after recording the rest", func(t *testing.T) {
		records := recordsWith(t)
		resolve := fakeResolver{"quay.io/a/operator-alt:v1.44.0": "sha256:alt"}
		err := Resolve(twoRegistries(), variants, records, WithResolver(resolve.resolve))
		missing, ok := images.OnlyMissing(err)
		if !ok {
			t.Fatalf("got %v, want only missing images", err)
		}
		if diff := cmp.Diff([]string{"quay.io/a/operator:v1.44.0"}, missing); diff != "" {
			t.Errorf("missing mismatch (-want +got):\n%s", diff)
		}
		want := []string{"quay.io/a/operator-alt:v1.44.0@sha256:alt"}
		if diff := cmp.Diff(want, recordedRefs(t, records, ResolveStep)); diff != "" {
			t.Errorf("refs mismatch (-want +got):\n%s", diff)
		}
	})

	t.Run("a failed lookup is not a missing image", func(t *testing.T) {
		err := Resolve(twoRegistries(), oneVariant(), t.TempDir(), WithResolver(func(string) (string, bool, error) {
			return "", false, fmt.Errorf("unauthorized")
		}))
		if err == nil {
			t.Fatal("expected an error, got nil")
		}
		if _, ok := images.OnlyMissing(err); ok {
			t.Errorf("a failed lookup reads as missing: %v", err)
		}
	})
}

func TestPublished(t *testing.T) {
	variants := []Variant{{Name: standardVariant}, {Name: "alt", Image: "operator-alt"}}
	resolve := fakeResolver{
		"quay.io/a/operator:v1.44.0":     "sha256:a",
		"quay.io/a/operator-alt:v1.44.0": "sha256:alt",
	}
	for _, tc := range []struct {
		name      string
		published []string
		resolve   registry.DigestResolver
		wantErr   string
	}{
		{
			name:      "every variant at a recorded digest is published",
			published: []string{"quay.io/a/operator@sha256:a", "quay.io/a/operator-alt@sha256:alt"},
		},
		{
			name:      "a variant the record lacks is not",
			published: []string{"quay.io/a/operator@sha256:a"},
			wantErr:   "not published: alt",
		},
		{
			name:    "nothing is published without a record",
			wantErr: "not published: standard, alt",
		},
		{
			name:      "a tag that moved fails",
			published: []string{"quay.io/a/operator@sha256:old", "quay.io/a/operator-alt@sha256:alt"},
			wantErr:   "Pass --force",
		},
		{
			name:      "a failed lookup fails rather than reading as unpublished",
			published: []string{"quay.io/a/operator@sha256:a", "quay.io/a/operator-alt@sha256:alt"},
			resolve:   func(string) (string, bool, error) { return "", false, errors.New("registry down") },
			wantErr:   "registry down",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.resolve == nil {
				tc.resolve = resolve.resolve
			}
			f := &command.Recorder{}
			err := Published(oneRegistryOperator(), variants, recordsWith(t, tc.published...),
				WithRunner(f), WithResolver(tc.resolve))
			if len(f.Calls()) != 0 {
				t.Errorf("ran %v", targets(f))
			}
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v, want it to contain %q", err, tc.wantErr)
			}
		})
	}
}

func TestVariantArches(t *testing.T) {
	narrow := Variant{Name: "alt", Image: "operator-alt", Env: []string{"VARIANT=alt"}}
	variants := []Variant{{Name: standardVariant}, narrow}
	// The narrow variant's Makefile sets ARCHES itself, which only overrides an
	// ARCHES that reaches make through the environment.
	runner := func() *command.Recorder {
		return &command.Recorder{Reply: func(c command.Call) (string, error) {
			arches, ok := replyArches(c)
			if variant, _ := envValue(c.Env, "VARIANT"); ok && variant == "alt" {
				return "amd64", nil
			}
			return arches, nil
		}}
	}
	resolve := fakeResolver{
		"quay.io/a/operator-alt:v1.44.0":       "sha256:alt",
		"quay.io/a/operator-alt:v1.44.0-amd64": "sha256:alt-amd64",
		"quay.io/a/operator:v1.44.0":           "sha256:a",
		"quay.io/a/operator:v1.44.0-amd64":     "sha256:a-amd64",
		"quay.io/a/operator:v1.44.0-arm64":     "sha256:a-arm64",
	}
	records := func(t *testing.T) string {
		return recordsWith(t,
			"quay.io/a/operator-alt@sha256:alt",
			"quay.io/a/operator-alt@sha256:alt-amd64",
			"quay.io/a/operator@sha256:a",
			"quay.io/a/operator@sha256:a-amd64",
			"quay.io/a/operator@sha256:a-arm64",
		)
	}

	// The narrow variant pushes no arm64 tag, so expecting one fails every run.
	t.Run("published checks only the arches a variant builds", func(t *testing.T) {
		err := Published(oneRegistryOperator(), variants, records(t),
			WithRunner(runner()), WithArches("amd64", "arm64"), WithResolver(resolve.resolve))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("a variant that keeps the run's arches needs every arch", func(t *testing.T) {
		partial := maps.Clone(resolve)
		delete(partial, "quay.io/a/operator:v1.44.0-arm64")
		err := Published(oneRegistryOperator(), variants, records(t),
			WithRunner(runner()), WithArches("amd64", "arm64"), WithResolver(partial.resolve))
		if err == nil || !strings.HasSuffix(err.Error(), "not published: "+standardVariant) {
			t.Fatalf("err = %v, want it to name only %s", err, standardVariant)
		}
	})

	t.Run("make gets the run's arches through the environment", func(t *testing.T) {
		f := runner()
		err := Build(testOperator(), variants, false,
			WithRunner(f), WithValidation(false), WithArches("amd64", "arm64"))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		for _, c := range f.Calls() {
			if arches, _ := envValue(c.Env, env.Arches); arches != "amd64 arm64" {
				t.Errorf("make %v: env ARCHES = %q, want %q", c.Args, arches, "amd64 arm64")
			}
			if slices.ContainsFunc(c.Args, func(a string) bool { return strings.HasPrefix(a, env.Arches+"=") }) {
				t.Errorf("make %v: ARCHES on the command line beats the Makefile's own", c.Args)
			}
		}
	})
}

func TestBuilt(t *testing.T) {
	variants := []Variant{{Name: standardVariant}, {Name: "alt", Image: "operator-alt"}}
	for _, tc := range []struct {
		name    string
		arches  []string
		absent  string
		want    []string
		wantErr string
	}{
		{
			name:   "checks every variant's per-arch and bare tags",
			arches: []string{"amd64", "arm64"},
			want: []string{
				"quay.io/a/operator-alt:v1.44.0", "quay.io/a/operator-alt:v1.44.0-amd64", "quay.io/a/operator-alt:v1.44.0-arm64",
				"quay.io/a/operator:v1.44.0", "quay.io/a/operator:v1.44.0-amd64", "quay.io/a/operator:v1.44.0-arm64",
			},
		},
		{
			name:   "skips the bare tag without amd64",
			arches: []string{"arm64"},
			want:   []string{"quay.io/a/operator-alt:v1.44.0-arm64", "quay.io/a/operator:v1.44.0-arm64"},
		},
		{
			name:    "names a missing image",
			arches:  []string{"arm64"},
			absent:  "quay.io/a/operator-alt:v1.44.0-arm64",
			want:    []string{"quay.io/a/operator-alt:v1.44.0-arm64", "quay.io/a/operator:v1.44.0-arm64"},
			wantErr: "not built: quay.io/a/operator-alt:v1.44.0-arm64",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &command.Recorder{Reply: func(c command.Call) (string, error) {
				if arches, ok := replyArches(c); ok {
					return arches, nil
				}
				if c.Args[len(c.Args)-1] == tc.absent {
					return "", errors.New("no such image")
				}
				return "", nil
			}}
			err := Built(oneRegistryOperator(), variants, WithRunner(f), WithArches(tc.arches...))
			var got []string
			for _, c := range f.Calls() {
				if c.Name == "docker" {
					got = append(got, c.Args[len(c.Args)-1])
				}
			}
			slices.Sort(got)
			if diff := cmp.Diff(tc.want, got); diff != "" {
				t.Errorf("inspected (-want +got):\n%s", diff)
			}
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v, want it to contain %q", err, tc.wantErr)
			}
		})
	}
}

func TestPublishBranchTag(t *testing.T) {
	t.Run("retags at the branch", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			version string
			branch  string
			opts    []PublishOption
			wantErr bool
		}{
			{name: "retags at the branch", version: "v1.44.0", branch: "release-v3.33"},
			// The chain retags local images under IMAGETAG, so it needs no version.
			{name: "no version", branch: "release-v3.33"},
			{name: "no branch", version: "v1.44.0", wantErr: true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				o := testOperator()
				o.Version = tc.version
				f := &command.Recorder{}

				opts := append([]PublishOption{WithRunner(f)}, tc.opts...)
				err := PublishBranchTag(o, oneVariant(), tc.branch, opts...)
				if tc.wantErr {
					if err := err; err == nil {
						t.Fatal("expected an error, got nil")
					}
					if len(f.Calls()) != 0 {
						t.Errorf("expected empty, got %v", f.Calls())
					}
					return
				}
				if err := err; err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				if len(f.Calls()) != 1 {
					t.Fatalf("len = %d, want 1", len(f.Calls()))
				}
				got, ok := envValue(f.Calls()[0].Env, env.ImageTag)
				if !(ok) {
					t.Errorf("expected true")
				}
				if got != tc.branch {
					t.Errorf("got %v, want %v", got, tc.branch)
				}
				want := []string{"retag-build-images-with-registries push-images-to-registries push-manifests"}
				if diff := cmp.Diff(want, targets(f)); diff != "" {
					t.Errorf("targets mismatch (-want +got):\n%s", diff)
				}
				if dir := f.Calls()[0].Dir; dir != "/repo/operator" {
					t.Errorf("ran in %q, want /repo/operator", dir)
				}
			})
		}
	})

	// No manifest refers to another variant under a branch tag, so the verb drops
	// them whatever the caller passed.
	t.Run("standard variant only", func(t *testing.T) {
		variants := []Variant{
			{Name: standardVariant},
			{Name: "alt", Image: "operator-alt", Env: []string{"VARIANT=alt"}},
		}
		f := &command.Recorder{}
		if err := PublishBranchTag(testOperator(), variants, "release-v3.33", WithRunner(f)); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		if len(f.Calls()) != 1 {
			t.Fatalf("len = %d, want 1", len(f.Calls()))
		}
		if got, ok := envValue(f.Calls()[0].Env, "VARIANT"); ok {
			t.Errorf("VARIANT = %q, want the standard variant", got)
		}
	})
}

// Build comes first, so a test that cannot build takes verbs()[1:].
func verbs() []struct {
	name string
	run  func(Operator, *command.Recorder) error
} {
	return []struct {
		name string
		run  func(Operator, *command.Recorder) error
	}{
		{name: "build", run: func(o Operator, f *command.Recorder) error {
			return Build(o, oneVariant(), false, WithRunner(f), WithValidation(false))
		}},
		{name: "publish", run: func(o Operator, f *command.Recorder) error {
			return Publish(o, oneVariant(), "", false, WithRunner(f))
		}},
		{name: "branch tag", run: func(o Operator, f *command.Recorder) error {
			return PublishBranchTag(o, oneVariant(), "release-v3.33", WithRunner(f))
		}},
	}
}

func TestMetadata(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	op := registry.Component{Registry: "quay.io/calico", Image: "operator", Version: "v1.38.0"}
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
			if err := w.Add("quay.io/calico/operator:v1.38.0@" + digest); err != nil {
				t.Fatal(err)
			}
			got, err := Metadata(dir, op, mustNotResolve)
			if err != nil {
				t.Fatal(err)
			}
			want := outputs.Component{Version: "v1.38.0", Image: "quay.io/calico/operator:v1.38.0", Digest: digest}
			if got != want {
				t.Errorf("operator = %+v, want %+v", got, want)
			}
		})
	}

	t.Run("falls back to the registry when nothing was recorded", func(t *testing.T) {
		got, err := Metadata(t.TempDir(), op, outputs.Digests{Resolve: func(string) (string, bool, error) {
			return digest, true, nil
		}})
		if err != nil {
			t.Fatal(err)
		}
		if got.Digest != digest {
			t.Errorf("digest = %q, want %q", got.Digest, digest)
		}
	})

	t.Run("fails on an unpublished operator when digests are required", func(t *testing.T) {
		_, err := Metadata(t.TempDir(), op, outputs.Digests{Require: true, Resolve: func(string) (string, bool, error) {
			return "", false, nil
		}})
		if err == nil || !strings.Contains(err.Error(), "quay.io/calico/operator:v1.38.0 is not published") {
			t.Errorf("err = %v, want the operator to be unpublished", err)
		}
	})
}

func TestCanPublish(t *testing.T) {
	const bare = "quay.io/a/operator:v1.44.0"
	for _, tc := range []struct {
		name    string
		regs    []string
		arches  []string
		labels  map[string]string // the version other than the published one an image reports
		absent  string
		want    []string
		wantErr []string
	}{
		{name: "the image reports the published version", want: []string{bare}},
		{
			name:    "the image reports another version",
			labels:  map[string]string{bare: "'v1.41.0'"},
			want:    []string{bare},
			wantErr: []string{"version does not match for image " + bare},
		},
		{name: "the image is missing", absent: bare, want: []string{bare}, wantErr: []string{"no such image"}},
		{
			name:   "checks the per-arch and bare tags",
			arches: []string{"amd64", "arm64"},
			want:   []string{bare, bare + "-amd64", bare + "-arm64"},
		},
		{
			name:   "skips the bare tag without amd64",
			arches: []string{"arm64"},
			want:   []string{bare + "-arm64"},
		},
		{
			name:   "checks every registry",
			regs:   []string{"quay.io/a", "quay.io/b"},
			arches: []string{"arm64"},
			want:   []string{"quay.io/a/operator:v1.44.0-arm64", "quay.io/b/operator:v1.44.0-arm64"},
		},
		{
			name:   "names every bad image",
			arches: []string{"amd64", "arm64"},
			labels: map[string]string{bare + "-amd64": "'v1.41.0'"},
			absent: bare + "-arm64",
			want:   []string{bare, bare + "-amd64", bare + "-arm64"},
			wantErr: []string{
				"version does not match for image " + bare + "-amd64",
				"get version from operator image " + bare + "-arm64",
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o := oneRegistryOperator()
			if len(tc.regs) > 0 {
				o.Registries = tc.regs
			}
			var got []string
			f := &command.Recorder{Reply: func(c command.Call) (string, error) {
				if arches, ok := replyArches(c); ok {
					return arches, nil
				}
				ref := c.Args[len(c.Args)-1]
				got = append(got, ref)
				if ref == tc.absent {
					return "", errors.New("no such image")
				}
				if label, ok := tc.labels[ref]; ok {
					return label, nil
				}
				return "'" + o.Version + "'", nil
			}}
			err := CanPublish(o, WithRunner(f), WithArches(tc.arches...))
			if diff := cmp.Diff(tc.want, got); diff != "" {
				t.Errorf("inspected (-want +got):\n%s", diff)
			}
			if (err != nil) != (len(tc.wantErr) > 0) {
				t.Fatalf("CanPublish() = %v, want error containing %q", err, tc.wantErr)
			}
			for _, want := range tc.wantErr {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("CanPublish() = %v, want it to contain %q", err, want)
				}
			}
		})
	}
}
