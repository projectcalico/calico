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
	"os"
	"path/filepath"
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
		Dir:      os.TempDir(),
		Version:  "v1.44.0",
		Image:    Image,
		Registry: registry.DefaultOperatorRegistry,
		Product: Product{
			RepoRoot: "/repo",
			Version:  "v3.34.0",
			Registry: registry.DefaultProductRegistry,
		},
	}
}

func shortOperator() Operator {
	o := testOperator()
	o.Registry = "quay.io"
	o.Image = "a/operator"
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
		if !ok {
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
			{name: "standard takes the operator image", v: Variant{Name: standardVariant}, want: Image},
			{name: "a variant names its own", v: Variant{Name: "alt", Image: "operator-alt"}, want: "operator-alt"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if Component(testOperator(), tc.v).Image != tc.want {
					t.Errorf("got %v, want %v", Component(testOperator(), tc.v).Image, tc.want)
				}
			})
		}
	})
}

func TestCalicoEnv(t *testing.T) {
	t.Run("names the product's version and tree", func(t *testing.T) {
		got, err := calicoEnv(testOperator())
		if err != nil {
			t.Fatal(err)
		}
		for name, want := range map[string]string{"CALICO_VERSION": "v3.34.0", "CALICO_DIR": "/repo"} {
			if v, _ := envValue(got, name); v != want {
				t.Errorf("%s = %q, want %q", name, v, want)
			}
		}
	})
	t.Run("names nothing without a product", func(t *testing.T) {
		o := testOperator()
		o.Product = Product{}
		got, err := calicoEnv(o)
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != 0 {
			t.Errorf("calicoEnv = %v, want none", got)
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
				o := testOperator()
				if !hashrelease {
					o.Product.Registry = ""
				}
				want, err := productEnv(o)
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
			return []string{env.Var("REPLACED_VERSION", o.Product.Version)}, nil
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

	t.Run("a release leaves out the product registry", func(t *testing.T) {
		all, err := productEnv(testOperator())
		if err != nil {
			t.Fatalf("productEnv: %v", err)
		}
		o := testOperator()
		o.Product.Registry = ""
		kept, err := productEnv(o)
		if err != nil {
			t.Fatalf("productEnv: %v", err)
		}
		fromRegistry := slices.DeleteFunc(all, func(e string) bool { return slices.Contains(kept, e) })
		if len(fromRegistry) == 0 {
			t.Fatal("productEnv named nothing from the registry")
		}
		for _, tc := range verbs() {
			t.Run(tc.name, func(t *testing.T) {
				f := &command.Recorder{}
				if err := tc.run(testOperator(), f); err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				for _, e := range fromRegistry {
					name, _, _ := strings.Cut(e, "=")
					if got, ok := envValue(f.Calls()[0].Env, name); ok {
						t.Errorf("%s = %q, want it unset", name, got)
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
				o.Product.Registry = ""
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

	// The operator branch's release tool reads where to push from the env.
	t.Run("names the operator's image", func(t *testing.T) {
		for _, tc := range []struct {
			name       string
			registries []string
			variant    Variant
			want       map[string]string
		}{
			{
				name:       "default",
				registries: []string{"quay.io/tigera"},
				variant:    Variant{Name: standardVariant},
				want:       map[string]string{"REGISTRY": "quay.io/tigera", "IMAGE_NAME": Image},
			},
			{
				name:       "a registry without a path, and the variant's image",
				registries: []string{"localhost:5000"},
				variant:    Variant{Name: "alt", Image: "operator-alt"},
				want:       map[string]string{"REGISTRY": "localhost:5000", "IMAGE_NAME": "operator-alt"},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				o := testOperator()
				o.Registry = tc.registries[0]
				f := &command.Recorder{}
				if err := Build(o, []Variant{tc.variant}, true, WithRunner(f), WithValidation(false)); err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				for name, want := range tc.want {
					if got, _ := envValue(f.Calls()[0].Env, name); got != want {
						t.Errorf("%s = %q, want %q", name, got, want)
					}
				}
			})
		}
	})

	// A repeated name is silently last-wins, so a build variable that appears
	// twice would take whichever value came later.
	t.Run("names each variable once", func(t *testing.T) {
		f := &command.Recorder{}
		if err := Build(testOperator(), oneVariant(), true, WithRunner(f), WithValidation(false)); err != nil {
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
}

func TestVerbs(t *testing.T) {
	t.Run("run every variant", func(t *testing.T) {
		variants := []Variant{
			{Name: standardVariant},
			{Name: "alt", Image: "a/operator-alt", Env: []string{"VARIANT=alt"}},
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
		variants := []Variant{{Name: standardVariant}, {Name: "alt", Image: "a/operator-alt"}}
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
			{Name: "alt", Image: "a/operator-alt"},
		}
		resolve := fakeResolver{
			"quay.io/a/operator:v1.44.0":           "sha256:a",
			"quay.io/a/operator:v1.44.0-arm64":     "sha256:a-arm64",
			"quay.io/a/operator-alt:v1.44.0":       "sha256:alt",
			"quay.io/a/operator-alt:v1.44.0-arm64": "sha256:alt-arm64",
		}
		err := Publish(shortOperator(), variants, records, false, WithRunner(&command.Recorder{}),
			WithResolver(resolve.resolve), WithArches("arm64"))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		want := []string{
			"quay.io/a/operator:v1.44.0@sha256:a",
			"quay.io/a/operator:v1.44.0-arm64@sha256:a-arm64",
			"quay.io/a/operator-alt:v1.44.0@sha256:alt",
			"quay.io/a/operator-alt:v1.44.0-arm64@sha256:alt-arm64",
		}
		if diff := cmp.Diff(want, recordedRefs(t, records, PublishStep)); diff != "" {
			t.Errorf("refs mismatch (-want +got):\n%s", diff)
		}
	})

	t.Run("publish records what a failed push left", func(t *testing.T) {
		records := recordsWith(t)
		resolve := fakeResolver{"quay.io/a/operator:v1.44.0": "sha256:a"}
		err := Publish(shortOperator(), oneVariant(), records, false,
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
		err := Publish(shortOperator(), oneVariant(), records, false,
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
		if err := Publish(shortOperator(), oneVariant(), t.TempDir(), false, WithRunner(&command.Recorder{}), WithDryRun(true),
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
				o:    func(o Operator) Operator { o.Product.Registry = ""; return o },
				run: func(o Operator) error {
					return Build(o, oneVariant(), false, WithRunner(&command.Recorder{}), WithValidation(false))
				},
				want: "no product registry specified",
			},
			{
				name: "hashrelease build needs the product version",
				o:    func(o Operator) Operator { o.Product.Version = ""; return o },
				run: func(o Operator) error {
					return Build(o, oneVariant(), true, WithRunner(&command.Recorder{}), WithValidation(false))
				},
				want: "hashrelease requires the product version",
			},
			{
				name: "build needs a registry",
				o:    func(o Operator) Operator { o.Registry = ""; return o },
				run: func(o Operator) error {
					return Build(o, oneVariant(), false, WithRunner(&command.Recorder{}), WithValidation(false))
				},
				want: "no operator registry specified",
			},
			{
				name: "publish needs a registry",
				o:    func(o Operator) Operator { o.Registry = ""; return o },
				run: func(o Operator) error {
					return Publish(o, oneVariant(), t.TempDir(), false, WithRunner(&command.Recorder{}))
				},
				want: "no operator registry specified",
			},
			{
				name: "build rejects an image without a path",
				o:    func(o Operator) Operator { o.Image = "operator"; return o },
				run: func(o Operator) error {
					return Build(o, oneVariant(), false, WithRunner(&command.Recorder{}), WithValidation(false))
				},
				want: "must be one path segment and a name",
			},
			{
				name: "build rejects an image with a nested path",
				o:    func(o Operator) Operator { o.Image = "mirror/tigera/operator"; return o },
				run: func(o Operator) error {
					return Build(o, oneVariant(), false, WithRunner(&command.Recorder{}), WithValidation(false))
				},
				want: "must be one path segment and a name",
			},
			{
				name: "build rejects an image without a name",
				o:    func(o Operator) Operator { o.Image = "tigera/"; return o },
				run: func(o Operator) error {
					return Build(o, oneVariant(), false, WithRunner(&command.Recorder{}), WithValidation(false))
				},
				want: "must be one path segment and a name",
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
				name: "publish needs the operator checkout",
				o:    func(o Operator) Operator { o.Dir = ""; return o },
				run: func(o Operator) error {
					return Publish(o, oneVariant(), t.TempDir(), false, WithRunner(&command.Recorder{}))
				},
				want: "no operator checkout specified",
			},
			{
				name: "publish needs the checkout to exist",
				o:    func(o Operator) Operator { o.Dir = filepath.Join(t.TempDir(), "missing"); return o },
				run: func(o Operator) error {
					return Publish(o, oneVariant(), t.TempDir(), false, WithRunner(&command.Recorder{}))
				},
				want: "operator checkout: stat",
			},
			{
				name: "build needs the checkout to exist",
				o:    func(o Operator) Operator { o.Dir = filepath.Join(t.TempDir(), "missing"); return o },
				run: func(o Operator) error {
					return Build(o, oneVariant(), true, WithRunner(&command.Recorder{}))
				},
				want: "operator checkout: stat",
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

	// release-build only builds a tagged checkout, so a hashrelease goes
	// through the operator branch's release tool.
	t.Run("run the operator branch's release targets", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			run  func(*command.Recorder) error
			want []string
		}{
			{name: "build", want: []string{"release"}, run: func(f *command.Recorder) error {
				return Build(testOperator(), oneVariant(), true, WithRunner(f), WithValidation(false))
			}},
			{name: "publish", want: []string{"release-publish"}, run: func(f *command.Recorder) error {
				return Publish(testOperator(), oneVariant(), "", true, WithRunner(f))
			}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				f := &command.Recorder{}
				if err := tc.run(f); err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				var got []string
				for _, c := range f.Calls() {
					if c.Name == "make" {
						got = append(got, c.Args...)
					}
				}
				if diff := cmp.Diff(tc.want, got); diff != "" {
					t.Errorf("make args (-want +got):\n%s", diff)
				}
			})
		}
	})

	// The operator branch's release tool has no dry run, so one must not reach it.
	t.Run("dry run publish runs nothing", func(t *testing.T) {
		f := &command.Recorder{}
		if err := Publish(testOperator(), oneVariant(), "", false, WithRunner(f), WithDryRun(true)); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		for _, c := range f.Calls() {
			if c.Name == "make" {
				t.Errorf("ran make %v, want no make call", c.Args)
			}
		}
	})

	t.Run("build marks a hashrelease but not a release", func(t *testing.T) {
		for _, tc := range []struct {
			hashrelease bool
			wantSet     bool
		}{
			{hashrelease: false, wantSet: false},
			{hashrelease: true, wantSet: true},
		} {
			t.Run(fmt.Sprintf("hashrelease=%v", tc.hashrelease), func(t *testing.T) {
				f := &command.Recorder{}
				if err := Build(testOperator(), oneVariant(), tc.hashrelease, WithRunner(f), WithValidation(false)); err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				if _, set := envValue(f.Calls()[0].Env, "HASHRELEASE"); set != tc.wantSet {
					t.Errorf("HASHRELEASE set = %v, want %v", set, tc.wantSet)
				}
				if _, set := envValue(f.Calls()[0].Env, "RELEASE"); set {
					t.Error("RELEASE set, want it unset")
				}
			})
		}
	})

	t.Run("publish resumes from its record", func(t *testing.T) {
		variants := []Variant{{Name: standardVariant}, {Name: "alt", Image: "a/operator-alt"}}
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
				err := Publish(shortOperator(), variants, recordsWith(t, tc.published...), false,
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
	variants := []Variant{{Name: standardVariant}, {Name: "alt", Image: "a/operator-alt"}}

	t.Run("records what exists", func(t *testing.T) {
		records := recordsWith(t)
		f := &command.Recorder{}
		resolve := fakeResolver{
			"quay.io/a/operator:v1.44.0":       "sha256:a",
			"quay.io/a/operator:v1.44.0-arm64": "sha256:a-arm64",
			"quay.io/a/operator-alt:v1.44.0":   "sha256:alt",
		}
		err := Resolve(shortOperator(), variants, records, WithRunner(f),
			WithResolver(resolve.resolve), WithArches("arm64"))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		want := []string{"quay.io/a/operator:v1.44.0@sha256:a", "quay.io/a/operator:v1.44.0-arm64@sha256:a-arm64", "quay.io/a/operator-alt:v1.44.0@sha256:alt"}
		if diff := cmp.Diff(want, recordedRefs(t, records, ResolveStep)); diff != "" {
			t.Errorf("refs mismatch (-want +got):\n%s", diff)
		}
		for _, c := range f.Calls() {
			t.Errorf("ran %s %v, want no commands", c.Name, c.Args)
		}
	})

	t.Run("reports a missing release tag after recording the rest", func(t *testing.T) {
		records := recordsWith(t)
		resolve := fakeResolver{"quay.io/a/operator-alt:v1.44.0": "sha256:alt"}
		err := Resolve(shortOperator(), variants, records, WithResolver(resolve.resolve))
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
		err := Resolve(shortOperator(), oneVariant(), t.TempDir(), WithResolver(func(string) (string, bool, error) {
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
	variants := []Variant{{Name: standardVariant}, {Name: "alt", Image: "a/operator-alt"}}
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
			err := Published(shortOperator(), variants, recordsWith(t, tc.published...),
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

func TestArches(t *testing.T) {
	variants := []Variant{{Name: standardVariant}}
	resolve := fakeResolver{
		"quay.io/a/operator:v1.44.0":       "sha256:a",
		"quay.io/a/operator:v1.44.0-amd64": "sha256:a-amd64",
		"quay.io/a/operator:v1.44.0-arm64": "sha256:a-arm64",
	}
	records := func(t *testing.T) string {
		return recordsWith(
			t,
			"quay.io/a/operator@sha256:a",
			"quay.io/a/operator@sha256:a-amd64",
			"quay.io/a/operator@sha256:a-arm64",
		)
	}

	// The operator branches have no valid-arches target to narrow the run's arches.
	t.Run("published needs every arch the run asks for", func(t *testing.T) {
		partial := maps.Clone(resolve)
		delete(partial, "quay.io/a/operator:v1.44.0-arm64")
		err := Published(shortOperator(), variants, records(t),
			WithRunner(&command.Recorder{}), WithArches("amd64", "arm64"), WithResolver(partial.resolve))
		if err == nil || !strings.HasSuffix(err.Error(), "not published: "+standardVariant) {
			t.Fatalf("err = %v, want it to name %s", err, standardVariant)
		}
	})

	t.Run("the operator's release tool gets the run's arches", func(t *testing.T) {
		f := &command.Recorder{}
		err := Build(testOperator(), variants, true,
			WithRunner(f), WithValidation(false), WithArches("amd64", "arm64"))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(f.Calls()) != 1 {
			t.Fatalf("calls = %d, want only the build", len(f.Calls()))
		}
		c := f.Calls()[0]
		if arches, _ := envValue(c.Env, env.OperatorArches); arches != "amd64,arm64" {
			t.Errorf("make %v: env ARCHS = %q, want %q", c.Args, arches, "amd64,arm64")
		}
		if _, set := envValue(c.Env, env.Arches); set {
			t.Errorf("make %v: ARCHES set, want only ARCHS", c.Args)
		}
	})
}

func TestBuilt(t *testing.T) {
	variants := []Variant{{Name: standardVariant}, {Name: "alt", Image: "a/operator-alt"}}
	for _, tc := range []struct {
		name    string
		arches  []string
		absent  string
		want    []string
		wantErr string
	}{
		{
			name:   "checks every variant's per-arch tags",
			arches: []string{"amd64", "arm64"},
			want: []string{
				"quay.io/a/operator-alt:v1.44.0-amd64", "quay.io/a/operator-alt:v1.44.0-arm64",
				"quay.io/a/operator:v1.44.0-amd64", "quay.io/a/operator:v1.44.0-arm64",
			},
		},
		{
			name: "checks the bare tag when no arch is named",
			want: []string{"quay.io/a/operator-alt:v1.44.0", "quay.io/a/operator:v1.44.0"},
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
				if c.Args[len(c.Args)-1] == tc.absent {
					return "", errors.New("no such image")
				}
				return "", nil
			}}
			err := Built(shortOperator(), variants, WithRunner(f), WithArches(tc.arches...))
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
	o := shortOperator()
	ref := o.Registry + "/" + o.Image + ":" + o.Version
	good := "'" + o.Version + "'"
	missing := errors.New("no such image")
	for _, tc := range []struct {
		name    string
		arches  []string
		labels  map[string]string
		want    []string
		wantErr string
	}{
		{
			name:   "every arch reports the published version",
			arches: []string{"amd64", "arm64"},
			labels: map[string]string{ref + "-amd64": good, ref + "-arm64": good},
			want:   []string{ref + "-amd64", ref + "-arm64"},
		},
		{
			name:    "one arch reports another version",
			arches:  []string{"amd64", "arm64"},
			labels:  map[string]string{ref + "-amd64": good, ref + "-arm64": "'v1.41.0'"},
			want:    []string{ref + "-amd64", ref + "-arm64"},
			wantErr: "version does not match for image " + ref + "-arm64",
		},
		{
			name:    "one arch is missing",
			arches:  []string{"amd64", "arm64"},
			labels:  map[string]string{ref + "-arm64": good},
			want:    []string{ref + "-amd64", ref + "-arm64"},
			wantErr: "get version from operator image " + ref + "-amd64",
		},
		{
			name:   "no arch named checks the bare tag",
			labels: map[string]string{ref: good},
			want:   []string{ref},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &command.Recorder{Reply: func(c command.Call) (string, error) {
				label, ok := tc.labels[c.Args[len(c.Args)-1]]
				if !ok {
					return "", missing
				}
				return label, nil
			}}
			err := CanPublish(o, WithRunner(f), WithArches(tc.arches...))
			var got []string
			for _, c := range f.Calls() {
				got = append(got, c.Args[len(c.Args)-1])
			}
			if diff := cmp.Diff(tc.want, got); diff != "" {
				t.Errorf("inspected (-want +got):\n%s", diff)
			}
			if tc.wantErr == "" {
				if err != nil {
					t.Errorf("CanPublish() = %v, want nil", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("CanPublish() = %v, want it to contain %q", err, tc.wantErr)
			}
		})
	}
}

func TestDetermineVersion(t *testing.T) {
	for _, tc := range []struct {
		name     string
		describe string
		err      error
		want     string
		wantErr  bool
	}{
		{name: "first release after the dev tag", describe: "v1.44.0-0.dev-12-g0123456789ab", want: "v1.44.0"},
		{name: "patch after a release", describe: "v1.44.2-3-g0123456789ab", want: "v1.44.3"},
		{name: "describe fails", err: errors.New("not a git repository"), wantErr: true},
		{name: "describe is not a version", describe: "not-a-version", wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &command.Recorder{Reply: func(command.Call) (string, error) { return tc.describe, tc.err }}
			got, err := DetermineVersion(r, "/operator", "0.dev")
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tc.wantErr)
			}
			if got.String() != tc.want {
				t.Errorf("DetermineVersion() = %q, want %q", got.String(), tc.want)
			}
			if calls := r.Calls(); len(calls) != 1 || calls[0].Dir != "/operator" {
				t.Errorf("calls = %+v, want one git describe in /operator", calls)
			}
		})
	}
}
