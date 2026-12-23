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

package manifests

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/projectcalico/calico/release/internal/command"
	"github.com/projectcalico/calico/release/internal/defaults"
	"github.com/projectcalico/calico/release/internal/env"
	"github.com/projectcalico/calico/release/internal/registry"
)

func failingOn(name string) *command.Recorder {
	return &command.Recorder{Reply: func(c command.Call) (string, error) {
		if c.Name == name {
			return "boom", fmt.Errorf("%s failed", name)
		}
		return "", nil
	}}
}

func named(r *command.Recorder, name string) []command.Call {
	var out []command.Call
	for _, c := range r.Calls() {
		if c.Name == name {
			out = append(out, c)
		}
	}
	return out
}

// Product-neutral: enterprise replaces Files and the image names, so a test
// pinned to this product's strings fails there for no real reason.
const (
	productVersion  = "v9.9.9"
	operatorVersion = "v8.8.8"
	operatorImage   = "operator"
	testRegistry    = "registry.example/org"
	productRegistry = "registry.example/product"
)

func productRef(ver string) string {
	return testRegistry + "/product:" + ver
}

func operatorRef(ver string) string {
	return testRegistry + "/" + operatorImage + ":" + ver
}

func testManifests(t *testing.T) Manifests {
	t.Helper()
	return Manifests{
		RepoRoot:  t.TempDir(),
		Version:   productVersion,
		Operator:  registry.Component{Version: operatorVersion, Image: operatorImage, Registry: testRegistry},
		OutputDir: t.TempDir(),
	}
}

// The make target is faked, so the bundle it would have produced is written by
// hand for the collection step to find.
func writeBundle(t *testing.T, root string) {
	t.Helper()
	path := filepath.Join(root, ocpBundleTarget)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("bundle"), 0o644); err != nil {
		t.Fatal(err)
	}
}

func writeManifest(t *testing.T, root, name string, images ...string) {
	t.Helper()
	path := filepath.Join(root, DirName, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	b.WriteString("apiVersion: v1\nkind: Pod\nspec:\n  containers:\n")
	for _, img := range images {
		fmt.Fprintf(&b, "    - image: %s\n", img)
	}
	if err := os.WriteFile(path, []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
}

func madeTarget(r *command.Recorder, target string) bool {
	for _, c := range named(r, "make") {
		if slices.Contains(c.Args, target) {
			return true
		}
	}
	return false
}

func TestBuild(t *testing.T) {
	t.Run("generates and collects", func(t *testing.T) {
		r := &command.Recorder{}
		m := testManifests(t)
		writeManifest(t, m.RepoRoot, "calico.yaml")
		if err := Build(m, true, false, WithRunner(r), WithCollect()); err != nil {
			t.Fatalf("Build: %v", err)
		}
		if !madeTarget(r, generateTarget) {
			t.Error("expected the manifests to be generated")
		}
		if _, err := os.Stat(filepath.Join(Dir(m.OutputDir), "calico.yaml")); err != nil {
			t.Errorf("expected the manifests to be collected: %v", err)
		}
		if madeTarget(r, ocpBundleTarget) {
			t.Error("expected no OCP bundle")
		}
	})

	// A release ships the checked-in manifests: it must not regenerate, and it
	// must still get a bundle.
	t.Run("builds the bundle without generating", func(t *testing.T) {
		r := &command.Recorder{}
		m := testManifests(t)
		writeBundle(t, m.RepoRoot)
		if err := Build(m, false, true, WithRunner(r)); err != nil {
			t.Fatalf("Build: %v", err)
		}
		if madeTarget(r, generateTarget) {
			t.Error("expected no manifest generation")
		}
		if _, err := os.Stat(Dir(m.OutputDir)); !os.IsNotExist(err) {
			t.Errorf("expected no manifests copy, got %v", err)
		}
		if !madeTarget(r, ocpBundleTarget) {
			t.Error("expected the OCP bundle to be built")
		}
		if _, err := os.Stat(BundlePath(m.OutputDir)); err != nil {
			t.Errorf("expected the bundle to be collected: %v", err)
		}
	})

	t.Run("resets the tree when generation fails", func(t *testing.T) {
		r := failingOn("make")
		m := testManifests(t)
		if err := Build(m, true, false, WithRunner(r)); err == nil {
			t.Fatal("expected generation to fail")
		}
		reset := named(r, "git")
		if len(reset) != 1 {
			t.Fatalf("expected the tree to be reset once, got %d resets", len(reset))
		}
		if reset[0].Dir != m.RepoRoot {
			t.Errorf("expected the reset to run in %s, got %q", m.RepoRoot, reset[0].Dir)
		}
		if !slices.Contains(reset[0].Args, "checkout") {
			t.Errorf("expected a checkout, got %v", reset[0].Args)
		}
		for _, tree := range generatedTrees {
			if !slices.Contains(reset[0].Args, tree) {
				t.Errorf("expected %s to be restored, got %v", tree, reset[0].Args)
			}
		}
	})

	t.Run("sends the versions the script reads", func(t *testing.T) {
		r := &command.Recorder{}
		m := testManifests(t)
		m.Registry = productRegistry
		if err := Build(m, true, false, WithRunner(r)); err != nil {
			t.Fatalf("Build: %v", err)
		}
		want := map[string]string{
			env.ProductVersion:           productVersion,
			env.OperatorVersion:          operatorVersion,
			env.OperatorRegistryOverride: testRegistry,
			env.OperatorImageOverride:    operatorImage,
			env.Registry:                 productRegistry,
		}
		vars := named(r, "make")[0].Env
		for k, v := range want {
			if !slices.Contains(vars, k+"="+v) {
				t.Errorf("expected %s=%s in the environment", k, v)
			}
		}
	})

	// An empty registry leaves whatever the manifests already carry, so the
	// variable must be absent rather than set to an empty string.
	t.Run("always exports the registry", func(t *testing.T) {
		r := &command.Recorder{}
		m := testManifests(t)
		m.Registry = productRegistry
		if err := Build(m, true, false, WithRunner(r)); err != nil {
			t.Fatalf("Build: %v", err)
		}
		if !slices.Contains(named(r, "make")[0].Env, env.Registry+"="+productRegistry) {
			t.Errorf("expected %s=%s in the environment", env.Registry, productRegistry)
		}
	})

	t.Run("copies only the shipped files", func(t *testing.T) {
		m := testManifests(t)
		nested := filepath.Join("ocp", "02-tigera-operator.yaml")
		writeManifest(t, m.RepoRoot, nested)
		for _, name := range excluded {
			writeManifest(t, m.RepoRoot, name)
			writeManifest(t, m.RepoRoot, filepath.Join("ocp", name))
		}
		writeManifest(t, m.OutputDir, "stale.yaml")
		if err := Build(m, true, false, WithRunner(&command.Recorder{}), WithCollect()); err != nil {
			t.Fatalf("Build: %v", err)
		}
		var got []string
		err := filepath.WalkDir(Dir(m.OutputDir), func(path string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			rel, err := filepath.Rel(Dir(m.OutputDir), path)
			got = append(got, rel)
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(got, []string{nested}) {
			t.Errorf("expected only %s collected, got %v", nested, got)
		}
	})

	t.Run("the environment is a replacement point", func(t *testing.T) {
		original := Env
		t.Cleanup(func() { Env = original })
		Env = func(m Manifests) []string {
			return append(original(m), "EXTRA=set")
		}
		r := &command.Recorder{}
		if err := Build(testManifests(t), true, false, WithRunner(r)); err != nil {
			t.Fatalf("Build: %v", err)
		}
		vars := named(r, "make")[0].Env
		if !slices.Contains(vars, "EXTRA=set") {
			t.Error("expected the override's addition")
		}
		if !slices.Contains(vars, env.ProductVersion+"="+productVersion) {
			t.Error("expected the shared environment to survive the override")
		}
	})

	t.Run("validation", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			mutate   func(*Manifests)
			generate bool
			wantErr  string
		}{
			{
				name:     "no version",
				mutate:   func(m *Manifests) { m.Version = "" },
				generate: true,
				wantErr:  "no version specified",
			},
			{
				name:     "generating without an operator version",
				mutate:   func(m *Manifests) { m.Operator.Version = "" },
				generate: true,
				wantErr:  "no operator version specified",
			},
			{
				name:    "no output directory",
				mutate:  func(m *Manifests) { m.OutputDir = "" },
				wantErr: "no output directory specified",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				m := testManifests(t)
				tc.mutate(&m)
				err := Build(m, tc.generate, false, WithRunner(&command.Recorder{}))
				if err == nil {
					t.Fatalf("expected an error containing %q", tc.wantErr)
				}
				if !strings.Contains(err.Error(), tc.wantErr) {
					t.Errorf("expected %q, got %v", tc.wantErr, err)
				}
			})
		}
	})
}

func TestAssertVersions(t *testing.T) {
	t.Run("image versions", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			images  []string
			wantErr string
		}{
			{
				name:   "product and operator images at their own versions",
				images: []string{productRef(productVersion), operatorRef(operatorVersion)},
			},
			{
				name:    "product image at the wrong version",
				images:  []string{productRef("v0.0.1")},
				wantErr: "expected " + productVersion,
			},
			{
				// The grep version skipped anything containing "operator", so a
				// mis-pinned operator passed silently.
				name:    "operator image at the wrong version",
				images:  []string{operatorRef("v0.0.1")},
				wantErr: "expected " + operatorVersion,
			},
			{
				// An image whose name ends in the operator's carries the
				// product version, so a substring match would fail it.
				name:   "operator-adjacent image at the product version",
				images: []string{testRegistry + "/metrics-" + operatorImage + ":" + productVersion},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				m := testManifests(t)
				for _, name := range Files() {
					writeManifest(t, m.RepoRoot, name, tc.images...)
				}
				err := AssertVersions(m, WithRunner(&command.Recorder{}))
				if tc.wantErr == "" {
					if err != nil {
						t.Fatalf("AssertVersions: %v", err)
					}
					return
				}
				if err == nil {
					t.Fatalf("expected an error containing %q", tc.wantErr)
				}
				if !strings.Contains(err.Error(), tc.wantErr) {
					t.Errorf("expected %q, got %v", tc.wantErr, err)
				}
			})
		}
	})

	// The subset is deliberate: widening it is a behaviour change.
	t.Run("reads only its file list", func(t *testing.T) {
		m := testManifests(t)
		for _, name := range Files() {
			writeManifest(t, m.RepoRoot, name, productRef(productVersion))
		}
		writeManifest(t, m.RepoRoot, "not-in-the-list.yaml", productRef("v0.0.1"))
		if err := AssertVersions(m, WithRunner(&command.Recorder{})); err != nil {
			t.Fatalf("AssertVersions: %v", err)
		}
	})

	t.Run("needs an operator image to check against", func(t *testing.T) {
		m := testManifests(t)
		m.Operator.Image = ""
		err := AssertVersions(m, WithRunner(&command.Recorder{}))
		if err == nil || !strings.Contains(err.Error(), "no operator image specified") {
			t.Errorf("expected a missing operator image error, got %v", err)
		}
	})
}

func TestS3Excludes(t *testing.T) {
	patterns := S3Excludes()
	for _, name := range excluded {
		t.Run(name, func(t *testing.T) {
			for _, want := range []string{name, "*/" + name} {
				if !slices.Contains(patterns, want) {
					t.Errorf("%q missing from %v", want, patterns)
				}
			}
		})
	}
}

func TestPaths(t *testing.T) {
	t.Run("the output directory is named once", func(t *testing.T) {
		if got, want := Dir("/out"), filepath.Join("/out", DirName); got != want {
			t.Errorf("Dir = %s, want %s", got, want)
		}
	})
}

func TestArchive(t *testing.T) {
	root := t.TempDir()
	t.Run("a manifests dir with only excluded files is not present", func(t *testing.T) {
		if err := os.MkdirAll(Dir(root), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(Dir(root), "README.md"), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := Archive(root).Present(); err == nil {
			t.Error("Present() = nil, want an error")
		}
	})
	t.Run("a shipped manifest is present", func(t *testing.T) {
		if err := os.WriteFile(filepath.Join(Dir(root), "calico.yaml"), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := Archive(root).Present(); err != nil {
			t.Errorf("Present() = %v, want nil", err)
		}
	})
}

func TestBuilt(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(Dir(root), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(Dir(root), "calico.yaml"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	out := t.TempDir()

	t.Run("names a missing OCP bundle", func(t *testing.T) {
		err := Built(root, out, true)
		if err == nil || !strings.Contains(err.Error(), OCPBundleFileName) {
			t.Errorf("Built() = %v, want an error naming %s", err, OCPBundleFileName)
		}
	})
	t.Run("skips the OCP bundle when not building one", func(t *testing.T) {
		if err := Built(root, out, false); err != nil {
			t.Errorf("Built() = %v, want nil", err)
		}
	})
	t.Run("passes once the OCP bundle is built", func(t *testing.T) {
		if err := os.WriteFile(BundlePath(out), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := Built(root, out, true); err != nil {
			t.Errorf("Built() = %v, want nil", err)
		}
	})
}

func TestRegistry(t *testing.T) {
	write := func(t *testing.T, root, image string) {
		t.Helper()
		writeManifest(t, root, RegistryFile, image)
	}

	t.Run("reads the registry the manifests carry", func(t *testing.T) {
		root := t.TempDir()
		write(t, root, testRegistry+"/"+registryImage+":"+productVersion)
		got, err := Registry(root)
		if err != nil {
			t.Fatalf("Registry: %v", err)
		}
		if got != testRegistry {
			t.Errorf("Registry = %q, want %q", got, testRegistry)
		}
	})

	// An image with no registry segment reads as empty rather than an error,
	// which is how the manager's reader has always behaved.
	t.Run("reports no registry for an unqualified image", func(t *testing.T) {
		root := t.TempDir()
		write(t, root, registryImage+":"+productVersion)
		got, err := Registry(root)
		if err != nil {
			t.Fatalf("Registry: %v", err)
		}
		if got != "" {
			t.Errorf("Registry = %q, want empty", got)
		}
	})

	t.Run("errors when the file is missing", func(t *testing.T) {
		if _, err := Registry(t.TempDir()); err == nil {
			t.Error("expected an error for a missing manifest")
		}
	})
}

func TestVersions(t *testing.T) {
	describe := func(out string, err error) *command.Recorder {
		return &command.Recorder{Reply: func(c command.Call) (string, error) {
			if c.Name == "git" && slices.Contains(c.Args, "describe") {
				return out, err
			}
			return "", nil
		}}
	}
	noGit := describe("", errors.New("git must not run"))

	for _, tc := range []struct {
		name         string
		productTag   string
		wantProduct  string
		wantOperator string
	}{
		{name: "release tags", productTag: "v3.30.1", wantProduct: "v3.30.1", wantOperator: "v1.38.2"},
		{name: "master tag is the v0.0.0 dev version", productTag: "master", wantProduct: "v0.0.0", wantOperator: "v1.38.2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			writeManifest(t, root, "ocp/02-tigera-operator.yaml", "quay.io/"+productImage+":"+tc.productTag)
			writeManifest(t, root, "tigera-operator.yaml", "quay.io/tigera/operator:v1.38.2")

			product, operator, err := Versions(noGit, root)
			if err != nil {
				t.Fatal(err)
			}
			if product.String() != tc.wantProduct {
				t.Errorf("product = %q, want %q", product, tc.wantProduct)
			}
			if operator.String() != tc.wantOperator {
				t.Errorf("operator = %q, want %q", operator, tc.wantOperator)
			}
		})
	}

	t.Run("matches the image name in any registry and org", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			product  string
			operator string
		}{
			{name: "a release registry", product: "quay.io/calico/calico:v3.30.1", operator: "quay.io/tigera/operator:v1.40.0"},
			{name: "another org", product: "quay.io/example/calico:v3.30.1", operator: "quay.io/example/operator:v1.40.0"},
			{name: "a registry with a port and a nested path", product: "localhost:5000/mirror/calico/calico:v3.30.1", operator: "localhost:5000/mirror/tigera/operator:v1.40.0"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				root := t.TempDir()
				writeManifest(t, root, "ocp/02-tigera-operator.yaml", "quay.io/tigera/operator:v1.40.0", tc.product)
				writeManifest(t, root, "tigera-operator.yaml", "quay.io/tigera/prometheus-operator:v0.80.0", tc.operator)
				product, operator, err := Versions(noGit, root)
				if err != nil {
					t.Fatal(err)
				}
				if product.String() != "v3.30.1" || operator.String() != "v1.40.0" {
					t.Errorf("Versions() = %s, %s, want v3.30.1, v1.40.0", product, operator)
				}
			})
		}
	})

	t.Run("missing image is an error", func(t *testing.T) {
		root := t.TempDir()
		writeManifest(t, root, "ocp/02-tigera-operator.yaml", "quay.io/other/image:v1.0.0")
		if _, _, err := Versions(noGit, root); err == nil {
			t.Error("want an error")
		}
	})

	t.Run("a release branch tag reads the first release from the dev tag", func(t *testing.T) {
		root := t.TempDir()
		writeManifest(t, root, "ocp/02-tigera-operator.yaml", "quay.io/"+productImage+":"+defaults.ReleaseBranchPrefix()+"-v3.34")
		writeManifest(t, root, "tigera-operator.yaml", "quay.io/calico/operator:"+defaults.ReleaseBranchPrefix()+"-v3.34")
		r := describe("v3.34.0-"+defaults.DevTagSuffix()+"-12-g1a2b3c4d5e67", nil)
		product, operator, err := Versions(r, root)
		if err != nil {
			t.Fatal(err)
		}
		if product.String() != "v3.34.0" || operator.String() != "v3.34.0" {
			t.Errorf("Versions() = %s, %s, want v3.34.0, v3.34.0", product, operator)
		}
		if calls := r.Calls(); len(calls) != 1 || calls[0].Dir != root {
			t.Errorf("ran %v, want one git describe in %s", calls, root)
		}
	})

	t.Run("a release branch tag with another stream's dev tag is an error", func(t *testing.T) {
		root := t.TempDir()
		writeManifest(t, root, "ocp/02-tigera-operator.yaml", "quay.io/"+productImage+":"+defaults.ReleaseBranchPrefix()+"-v3.34")
		r := describe("v3.33.0-"+defaults.DevTagSuffix()+"-12-g1a2b3c4d5e67", nil)
		if _, _, err := Versions(r, root); err == nil {
			t.Error("want an error")
		}
	})

	t.Run("a release branch tag with a failed git describe is an error", func(t *testing.T) {
		root := t.TempDir()
		writeManifest(t, root, "ocp/02-tigera-operator.yaml", "quay.io/"+productImage+":"+defaults.ReleaseBranchPrefix()+"-v3.34")
		if _, _, err := Versions(describe("", errors.New("no tags")), root); err == nil {
			t.Error("want an error")
		}
	})

	t.Run("a release branch tag with no version tags says to fetch them", func(t *testing.T) {
		root := t.TempDir()
		writeManifest(t, root, "ocp/02-tigera-operator.yaml", "quay.io/"+productImage+":"+defaults.ReleaseBranchPrefix()+"-v3.34")
		_, _, err := Versions(describe("b394af5027c7", nil), root)
		if err == nil || !strings.Contains(err.Error(), "no version tag found") {
			t.Errorf("Versions() error = %v, want one saying no version tag was found", err)
		}
	})
}
