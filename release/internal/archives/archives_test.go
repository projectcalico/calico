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

package archives

import (
	"archive/tar"
	"compress/gzip"
	"errors"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/projectcalico/calico/release/internal/command"
	"github.com/projectcalico/calico/release/internal/fsutil"
)

const testVersion = "v1.2.3"

const (
	binDir       = "bin"
	imagesDir    = "images"
	manifestsDir = "manifests"
)

// A release's output dir sits inside a parent the staging tree shares, so the
// two are siblings.
func testOutputDir(t *testing.T) string {
	t.Helper()
	out := filepath.Join(t.TempDir(), "output", "upload")
	if err := os.MkdirAll(out, 0o755); err != nil {
		t.Fatal(err)
	}
	return out
}

// A valid archive for a test that is not exercising validation. A var so a
// product whose validate() requires more can fill it in.
var testArchive = func(outputDir string, sources ...Contributor) Archive {
	return Archive{Version: testVersion, OutputDir: outputDir, Sources: sources}
}

// A valid archive for the verb that builds rather than stages.
var testWindowsArchive = func(repoRoot, outputDir string) Archive {
	return Archive{Version: testVersion, RepoRoot: repoRoot, OutputDir: outputDir}
}

// Writes the files it is given, so a test states what reaches the archive
// without a real source tree.
type testContent struct {
	name  string
	to    string
	files []string
	err   error
}

func (c testContent) Name() string { return c.name }

func (c testContent) Contribute(dir string) error {
	if c.err != nil {
		return c.err
	}
	for _, name := range c.files {
		path := filepath.Join(dir, c.to, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(path, []byte(name), 0o644); err != nil {
			return err
		}
	}
	return nil
}

// One contributor failing fails the build: a partial archive must not ship.
func TestBuildFailsWhenAContributorFails(t *testing.T) {
	outputDir := testOutputDir(t)

	a := testArchive(outputDir,
		testContent{name: "manifests", to: manifestsDir, files: []string{"calico.yaml"}},
		testContent{name: "felix", to: binDir, err: errors.New("nothing built")},
	)
	if err := Build(a); err == nil {
		t.Error("Build() = nil, want an error when a contributor fails")
	}
	if _, err := os.Stat(Path(a)); !os.IsNotExist(err) {
		t.Error("a failed build left an archive behind")
	}
}

func TestBuild(t *testing.T) {
	t.Run("keeps each file's bytes, mode and owner", func(t *testing.T) {
		from := t.TempDir()
		for name, mode := range map[string]os.FileMode{"calico-bpf": 0o755, "README": 0o644} {
			if err := os.WriteFile(filepath.Join(from, name), []byte("content of "+name), mode); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(filepath.Join(from, name), mode); err != nil {
				t.Fatal(err)
			}
		}

		a := testArchive(testOutputDir(t), DirSource{Label: "bin", To: binDir, From: from})
		if err := Build(a); err != nil {
			t.Fatalf("Build() = %v", err)
		}

		got := map[string]bool{}
		for hdr, body := range readArchive(t, Path(a)) {
			if hdr.Typeflag != tar.TypeReg {
				continue
			}
			name := filepath.Base(hdr.Name)
			got[name] = true
			src := filepath.Join(from, name)
			info, err := os.Stat(src)
			if err != nil {
				t.Fatalf("%s is not a source file: %v", hdr.Name, err)
			}
			want, err := os.ReadFile(src)
			if err != nil {
				t.Fatal(err)
			}
			st := info.Sys().(*syscall.Stat_t)
			if string(body) != string(want) {
				t.Errorf("%s: body %q, want %q", hdr.Name, body, want)
			}
			if fs.FileMode(hdr.Mode).Perm() != info.Mode().Perm() {
				t.Errorf("%s: mode %v, want %v", hdr.Name, fs.FileMode(hdr.Mode).Perm(), info.Mode().Perm())
			}
			if hdr.Uid != int(st.Uid) || hdr.Gid != int(st.Gid) {
				t.Errorf("%s: owner %d:%d, want %d:%d", hdr.Name, hdr.Uid, hdr.Gid, st.Uid, st.Gid)
			}
			if !hdr.ModTime.Equal(info.ModTime().Round(time.Second)) {
				t.Errorf("%s: mtime %v, want %v", hdr.Name, hdr.ModTime, info.ModTime())
			}
		}
		if !got["calico-bpf"] || !got["README"] {
			t.Errorf("archived %v, want calico-bpf and README", got)
		}
	})

	t.Run("keeps a symlink the source lists", func(t *testing.T) {
		from := t.TempDir()
		if err := os.WriteFile(filepath.Join(from, "tool"), []byte("tool"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("./tool", filepath.Join(from, "alias")); err != nil {
			t.Fatal(err)
		}
		a := testArchive(testOutputDir(t), DirSource{
			Label: "bin", To: binDir, From: from,
			Filter: []fsutil.FileFilter{fsutil.Recursive, fsutil.AddSymlinks},
		})
		if err := Build(a); err != nil {
			t.Fatalf("Build() = %v", err)
		}
		links := map[string]string{}
		for hdr := range readArchive(t, Path(a)) {
			if hdr.Typeflag == tar.TypeSymlink {
				links[filepath.Base(hdr.Name)] = hdr.Linkname
			}
		}
		if want := map[string]string{"alias": "./tool"}; !maps.Equal(links, want) {
			t.Errorf("archived symlinks %v, want %v", links, want)
		}
	})
}

func readArchive(t *testing.T, path string) map[*tar.Header][]byte {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	zr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(zr)
	out := map[*tar.Header][]byte{}
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return out
		}
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(tr)
		if err != nil {
			t.Fatal(err)
		}
		out[hdr] = body
	}
}

// Path reads the name through FileName rather than spelling it, so replacing
// FileName is enough for a product that names its archive differently.
func TestPathNamesTheArchiveOnce(t *testing.T) {
	original := FileName
	t.Cleanup(func() { FileName = original })
	FileName = func(Archive) string { return "renamed" }

	a := Archive{Version: testVersion, OutputDir: "/out"}
	if got, want := Path(a), filepath.Join("/out", "renamed.tgz"); got != want {
		t.Errorf("Path() = %q, want %q", got, want)
	}
}

func TestFileNameUsesTheVersion(t *testing.T) {
	a := Archive{Version: testVersion, OutputDir: "/out"}
	if got, want := FileName(a), "release-"+testVersion; got != want {
		t.Errorf("FileName() = %q, want %q", got, want)
	}
}

func TestBuildValidates(t *testing.T) {
	outputDir := testOutputDir(t)
	content := []Contributor{testContent{name: "manifests", to: manifestsDir, files: []string{"calico.yaml"}}}

	// The message is asserted, not just that it failed: an archive with nothing
	// to stage fails anyway, so "an error" would pass with no validation at all.
	for name, tc := range map[string]struct {
		archive Archive
		want    string
	}{
		"no version":      {Archive{OutputDir: outputDir, Sources: content}, "no version"},
		"no output dir":   {Archive{Version: testVersion, Sources: content}, "no output directory"},
		"no sources":      {Archive{Version: testVersion, OutputDir: outputDir}, "no content specified"},
		"nil contributor": {Archive{Version: testVersion, OutputDir: outputDir, Sources: []Contributor{nil}}, "nothing to contribute"},
	} {
		t.Run(name, func(t *testing.T) {
			err := Build(tc.archive)
			if err == nil {
				t.Fatalf("Build() = nil, want an error for %s", name)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("Build() = %q, want it to mention %q", err, tc.want)
			}
		})
	}
}

// Staging nothing is a release missing a component, not a success: the copy
// skips non-regular files, so an empty result would otherwise pass silently.
func TestDirSourceFailsWhenItStagesNothing(t *testing.T) {
	from := t.TempDir()
	if err := os.WriteFile(filepath.Join(from, "calico-felix"), []byte("felix"), 0o644); err != nil {
		t.Fatal(err)
	}

	d := DirSource{
		To:     binDir,
		From:   from,
		Filter: []fsutil.FileFilter{fsutil.Recursive, fsutil.Exclude("calico-felix")},
	}
	if err := d.Contribute(t.TempDir()); err == nil {
		t.Error("Contribute() = nil, want an error when nothing is staged")
	}
}

// The whole directory when no filter picks files out of it.
func TestDirSourceWithNoFilterTakesEverything(t *testing.T) {
	from := t.TempDir()
	for _, name := range []string{"one", "two"} {
		if err := os.WriteFile(filepath.Join(from, name), []byte(name), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	dest := t.TempDir()
	if err := (DirSource{To: binDir, From: from}).Contribute(dest); err != nil {
		t.Fatalf("Contribute: %v", err)
	}
	want := []string{"bin/one", "bin/two"}
	if got := stagedFiles(t, dest); !slices.Equal(got, want) {
		t.Errorf("staged %v, want %v", got, want)
	}
}

func stagedFiles(t *testing.T, dir string) []string {
	t.Helper()
	var got []string
	if err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, err := filepath.Rel(dir, path)
		got = append(got, rel)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	slices.Sort(got)
	return got
}

// windowsFixture's runner creates the made files where make would, defaulting
// to the archive and the install script.
func windowsFixture(t *testing.T, made ...string) (Archive, *command.Recorder) {
	t.Helper()
	root := t.TempDir()
	w := testWindowsArchive(root, testOutputDir(t))
	if len(made) == 0 {
		made = []string{WindowsFileName(testVersion), WindowsScript}
	}
	dist := filepath.Join(root, windowsComponent, windowsDistDir)
	return w, &command.Recorder{Reply: func(command.Call) (string, error) {
		for _, f := range made {
			path := filepath.Join(dist, f)
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
				return "", err
			}
			if err := os.WriteFile(path, []byte(f), 0o644); err != nil {
				return "", err
			}
		}
		return "", nil
	}}
}

// An option that only implements WindowsOption must still reach the verb.
// WithRunner and WithLogsDir satisfy both interfaces, so they would pass even
// if applyTo had no Windows arm.
type windowsOnlyOption func(*settings) error

func (f windowsOnlyOption) applyWindows(s *settings) error { return f(s) }

func TestBuildWindows(t *testing.T) {
	t.Run("places both files in the output dir", func(t *testing.T) {
		w, runner := windowsFixture(t)
		if err := BuildWindows(w, WithRunner(runner)); err != nil {
			t.Fatalf("BuildWindows() = %v", err)
		}
		for dir, name := range map[string]string{
			WindowsDir(w.OutputDir):       WindowsFileName(testVersion),
			WindowsScriptDir(w.OutputDir): WindowsScript,
		} {
			if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
				t.Errorf("%s: %v", name, err)
			}
		}
	})

	t.Run("runs both targets", func(t *testing.T) {
		w, runner := windowsFixture(t)
		if err := BuildWindows(w, WithRunner(runner)); err != nil {
			t.Fatalf("BuildWindows() = %v", err)
		}
		for _, target := range []string{windowsArchiveTarget, windowsScriptTarget} {
			var ran bool
			for _, c := range runner.Calls() {
				if slices.Contains(c.Args, target) {
					ran = true
				}
			}
			if !ran {
				t.Errorf("did not run %q, ran: %v", target, runner.Calls())
			}
		}
	})

	t.Run("clears a stale install script", func(t *testing.T) {
		// The runner only writes the archive, so anything left is the stale file.
		w, runner := windowsFixture(t, WindowsFileName(testVersion))
		stale := filepath.Join(w.RepoRoot, windowsComponent, windowsScriptTarget)
		if err := os.MkdirAll(filepath.Dir(stale), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(stale, []byte("stale"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := BuildWindows(w, WithRunner(runner)); err == nil {
			t.Error("BuildWindows() = nil, want an error when the script was not rebuilt")
		}
		if _, err := os.Stat(stale); !os.IsNotExist(err) {
			t.Error("the stale install script survived")
		}
	})

	t.Run("applies a Windows-only option", func(t *testing.T) {
		var applied bool
		opt := windowsOnlyOption(func(*settings) error {
			applied = true
			return nil
		})
		w, runner := windowsFixture(t)
		if err := BuildWindows(w, WithRunner(runner), opt); err != nil {
			t.Fatalf("BuildWindows() = %v", err)
		}
		if !applied {
			t.Error("a Windows-only option was not applied")
		}
	})

	out := testOutputDir(t)
	// The message is asserted, not just that it failed: without a repo root the
	// build fails anyway, so "an error" would pass with no validation at all.
	for name, tc := range map[string]struct {
		archive Archive
		want    string
	}{
		"no repo root":  {Archive{Version: testVersion, OutputDir: out}, "no repository root"},
		"no version":    {Archive{RepoRoot: t.TempDir(), OutputDir: out}, "no version"},
		"no output dir": {Archive{RepoRoot: t.TempDir(), Version: testVersion}, "no output directory"},
	} {
		t.Run(name, func(t *testing.T) {
			err := BuildWindows(tc.archive)
			if err == nil {
				t.Fatalf("BuildWindows() = nil, want an error for %s", name)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("BuildWindows() = %q, want it to mention %q", err, tc.want)
			}
		})
	}
}

func TestBuilt(t *testing.T) {
	a := Archive{Version: testVersion, OutputDir: t.TempDir()}

	t.Run("fails before the archive is written", func(t *testing.T) {
		if err := Built(a); err == nil {
			t.Error("Built() = nil, want an error")
		}
	})

	t.Run("passes once the archive is on disk", func(t *testing.T) {
		writeFile(t, Path(a))
		if err := Built(a); err != nil {
			t.Errorf("Built() = %v", err)
		}
	})
}

func TestWindowsBuilt(t *testing.T) {
	a := Archive{Version: testVersion, OutputDir: t.TempDir()}
	zip := filepath.Join(WindowsDir(a.OutputDir), WindowsFileName(testVersion))
	script := filepath.Join(WindowsScriptDir(a.OutputDir), WindowsScript)

	t.Run("fails without the install script", func(t *testing.T) {
		writeFile(t, zip)
		err := WindowsBuilt(a)
		if err == nil || !strings.Contains(err.Error(), WindowsScript) {
			t.Errorf("WindowsBuilt() = %v, want it to name %s", err, WindowsScript)
		}
	})

	t.Run("passes once both files are on disk", func(t *testing.T) {
		writeFile(t, script)
		if err := WindowsBuilt(a); err != nil {
			t.Errorf("WindowsBuilt() = %v", err)
		}
	})
}

func writeFile(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, nil, 0o644); err != nil {
		t.Fatal(err)
	}
}
