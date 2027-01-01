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

package charts

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/google/go-cmp/cmp"
	"sigs.k8s.io/yaml"

	"github.com/projectcalico/calico/release/internal/command"
	"github.com/projectcalico/calico/release/internal/outputs"
	"github.com/projectcalico/calico/release/internal/registry"
	"github.com/projectcalico/calico/release/internal/yamledit"
)

// fakeRunner stands in for helm's side effects and can fail a command a set
// number of times before succeeding, to exercise the retry.
type fakeRunner struct {
	*command.Recorder
	mu sync.Mutex
	// failures maps a key from failKey to how many times it should fail.
	failures map[string]int
	// staged is what the index directory held when helm was asked to index it.
	staged []string
	// onRun stands in for a command's side effects on the tree.
	onRun func(env []string)
}

func newFakeRunner(failures map[string]int) *fakeRunner {
	f := &fakeRunner{failures: failures}
	f.Recorder = &command.Recorder{Reply: f.reply}
	return f
}

func (f *fakeRunner) reply(c command.Call) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.onRun != nil {
		f.onRun(c.Env)
	}
	// `repo index <dir>` writes the index into that dir.
	if c.Name == helmBinary && len(c.Args) > 2 && c.Args[0] == "repo" && c.Args[1] == "index" {
		if entries, err := os.ReadDir(c.Args[2]); err == nil {
			for _, e := range entries {
				f.staged = append(f.staged, e.Name())
			}
		}
		_ = os.WriteFile(filepath.Join(c.Args[2], IndexFileName), []byte("entries:"), 0o644)
	}
	key := failKey(c.Name, c.Args)
	if n := f.failures[key]; n > 0 {
		f.failures[key] = n - 1
		return "boom", fmt.Errorf("command failed")
	}
	return "ok", nil
}

// Keyed on chart file plus destination: keying on the command alone could not
// tell two pushes apart, and would hide a mistargeted one.
func failKey(name string, args []string) string {
	if name == helmBinary && len(args) > 2 && args[0] == "push" {
		return filepath.Base(args[1]) + " " + args[2]
	}
	return name
}

func (f *fakeRunner) pushes() []string {
	var out []string
	for _, c := range f.Calls() {
		if c.Name == helmBinary && len(c.Args) > 2 && c.Args[0] == "push" {
			out = append(out, filepath.Base(c.Args[1])+" "+c.Args[2])
		}
	}
	slices.Sort(out)
	return out
}

func (f *fakeRunner) callsTo(name string) []command.Call {
	var out []command.Call
	for _, c := range f.Calls() {
		if c.Name == name {
			out = append(out, c)
		}
	}
	return out
}

func hasEnv(env []string, want string) bool {
	return slices.Contains(env, want)
}

// A resolver answering every chart alike cannot catch a skip of the wrong one.
func resolvesPerChart(digests map[string]string) registry.DigestResolver {
	return func(ref string) (string, bool, error) {
		for chart, digest := range digests {
			if strings.Contains(ref, "/"+chart+":") {
				return digest, true, nil
			}
		}
		return "", false, nil
	}
}

// resolvesAny keeps the registry out of a test that asserts on pushes rather
// than on digests.
func resolvesAny() registry.DigestResolver {
	return func(string) (string, bool, error) { return "sha256:aaa", true, nil }
}

// testChart is a neutral fixture: the package takes the chart list as data, so
// no product's real chart names belong here.
func testChart(t *testing.T) Chart {
	t.Helper()
	dir := t.TempDir()
	names := []string{"chart-one", "chart-two"}
	orig := Indexed
	t.Cleanup(func() { Indexed = orig })
	Indexed = func() []string { return names }
	return Chart{
		RepoRoot:       dir,
		ProductVersion: "v3.30.0",
		Names:          names,
		BaseDir:        filepath.Join(dir, "output"),
		RepoURL:        serveIndex(t, nil),
	}
}

// serveIndex answers request n with statuses[n] when there is one, else the index.
func serveIndex(t *testing.T, gets *atomic.Int32, statuses ...int) string {
	t.Helper()
	if gets == nil {
		gets = &atomic.Int32{}
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := int(gets.Add(1)) - 1
		if r.URL.Path != "/"+IndexFileName {
			http.NotFound(w, r)
			return
		}
		if n < len(statuses) && statuses[n] != http.StatusOK {
			w.WriteHeader(statuses[n])
			return
		}
		_, _ = w.Write([]byte("entries:"))
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

func writeCharts(t *testing.T, c Chart, names ...string) {
	t.Helper()
	if err := os.MkdirAll(c.BaseDir, 0o755); err != nil {
		t.Fatalf("creating chart dir: %v", err)
	}
	for _, name := range names {
		if err := os.WriteFile(filepath.Join(c.BaseDir, FileName(name, c.Version())), []byte("chart"), 0o644); err != nil {
			t.Fatalf("writing chart %s: %v", name, err)
		}
	}
}

func TestBuildRunsChartTargetOnce(t *testing.T) {
	c := testChart(t)
	writeCharts(t, c, c.Names...)
	f := newFakeRunner(nil)

	if err := Build(c, WithRunner(f)); err != nil {
		t.Fatalf("Build: %v", err)
	}

	// Charts may nest as sub-charts, so make sequences them in one invocation.
	makes := f.callsTo("make")
	if len(makes) != 1 {
		t.Fatalf("expected one make invocation, got %d", len(makes))
	}
	if !slices.Contains(makes[0].Args, chartTarget) {
		t.Errorf("expected the %q target, got %v", chartTarget, makes[0].Args)
	}
	if !hasEnv(makes[0].Env, "GIT_VERSION=v3.30.0") {
		t.Error("expected GIT_VERSION in the build environment")
	}
	if !hasEnv(makes[0].Env, "CHART_DESTINATION="+c.BaseDir) {
		t.Error("expected CHART_DESTINATION in the build environment")
	}
}

func TestBuildPassesExtraEnv(t *testing.T) {
	c := testChart(t)
	writeCharts(t, c, c.Names...)
	f := newFakeRunner(nil)

	if err := Build(c, WithRunner(f), WithEnv("RELEASE_STREAM=v3.30")); err != nil {
		t.Fatalf("Build: %v", err)
	}
	if !hasEnv(f.callsTo("make")[0].Env, "RELEASE_STREAM=v3.30") {
		t.Error("expected the caller's extra environment to reach the target")
	}
}

func TestBuildFailsWhenAChartIsMissing(t *testing.T) {
	c := testChart(t)
	writeCharts(t, c, "chart-one")

	err := Build(c, WithRunner(newFakeRunner(nil)))
	if err == nil {
		t.Fatal("expected a build that packaged only one chart to fail")
	}
	if !strings.Contains(err.Error(), "chart-two") {
		t.Errorf("expected the missing chart to be named, got %v", err)
	}
}

func TestBuildRestoresTreeAfterModifyingValues(t *testing.T) {
	c := testChart(t)
	writeCharts(t, c, c.Names...)
	f := newFakeRunner(nil)

	path := writeChartValues(t, c.RepoRoot, "chart-one", "version: master\n")

	if err := Build(c, WithRunner(f), WithModifiedValues([]ValueEdit{{Chart: "chart-one", Edit: yamledit.Edit{Key: "version", To: "v3.30.0"}}})); err != nil {
		t.Fatalf("Build: %v", err)
	}
	if got, _ := os.ReadFile(path); string(got) != "version: v3.30.0\n" {
		t.Errorf("values not modified, got %q", got)
	}
	if len(f.callsTo("git")) != 1 {
		t.Error("expected the chart tree to be restored after the build")
	}
}

func TestBuildRestoresTreeWhenBuildFails(t *testing.T) {
	c := testChart(t)
	f := newFakeRunner(map[string]int{"make": 1})

	if err := Build(c, WithRunner(f), WithModifiedValues([]ValueEdit{{Chart: "chart-one", Edit: yamledit.Edit{Key: "version", To: "v3.30.0"}}})); err == nil {
		t.Fatal("expected the build to fail")
	}
	if len(f.callsTo("git")) != 1 {
		t.Error("expected the chart tree to be restored after a failed build")
	}
}

// Building the index reaches the network; packaging charts must not.
func TestBuildDoesNotBuildTheIndex(t *testing.T) {
	c := testChart(t)
	var gets atomic.Int32
	c.RepoURL = serveIndex(t, &gets)
	writeCharts(t, c, c.Names...)
	f := newFakeRunner(nil)

	if err := Build(c, WithRunner(f)); err != nil {
		t.Fatalf("Build: %v", err)
	}
	if gets.Load() != 0 {
		t.Error("expected a build not to download the index")
	}
	if len(f.callsTo(helmBinary)) != 0 {
		t.Error("expected a build not to invoke helm")
	}
}

func TestBuildRejectsIncompleteCharts(t *testing.T) {
	for _, tc := range []struct {
		name string
		mut  func(*Chart)
	}{
		{"no repo root", func(c *Chart) { c.RepoRoot = "" }},
		{"no version", func(c *Chart) { c.ProductVersion = "" }},
		{"no charts", func(c *Chart) { c.Names = nil }},
		{"unnamed chart", func(c *Chart) { c.Names = []string{"chart-one", ""} }},
		{"no chart dir", func(c *Chart) { c.BaseDir = "" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := testChart(t)
			tc.mut(&c)
			if err := Build(c, WithRunner(newFakeRunner(nil))); err == nil {
				t.Fatal("expected an incomplete chart set to be rejected")
			}
		})
	}
}

// The step name is the log directory, so the slug is what keeps a build and an
// index build apart.
func TestBuildLogsUnderItsOwnStep(t *testing.T) {
	c := testChart(t)
	writeCharts(t, c, c.Names...)
	f := newFakeRunner(nil)
	logs := filepath.Join(t.TempDir(), "logs")

	if err := Build(c, WithRunner(f), WithLogsDir(logs)); err != nil {
		t.Fatalf("Build: %v", err)
	}
	want := filepath.Join(logs, buildStep, "charts.log")
	if got := f.callsTo("make")[0].LogFile; got != want {
		t.Errorf("log path: got %q, want %q", got, want)
	}
}

func TestBuildWithoutLogsDirCapturesInMemory(t *testing.T) {
	c := testChart(t)
	writeCharts(t, c, c.Names...)
	f := newFakeRunner(nil)

	if err := Build(c, WithRunner(f)); err != nil {
		t.Fatalf("Build: %v", err)
	}
	if got := f.callsTo("make")[0].LogFile; got != "" {
		t.Errorf("expected in-memory capture, got log path %q", got)
	}
}

const testChartURL = "https://example.test/download/v3.30.0"

func TestBuildIndexMergesThePublishedIndex(t *testing.T) {
	c := testChart(t)
	var gets atomic.Int32
	c.RepoURL = serveIndex(t, &gets)
	writeCharts(t, c, c.Names...)
	f := newFakeRunner(nil)
	indexDir := filepath.Join(t.TempDir(), "index")

	if err := Build(c, WithRunner(f),
		WithIndex(testChartURL, indexDir, filepath.Join(c.RepoRoot, "tmp"))); err != nil {
		t.Fatalf("Build: %v", err)
	}

	if got := gets.Load(); got != 1 {
		t.Fatalf("expected the published index to be downloaded once, got %d", got)
	}

	helms := f.callsTo(helmBinary)
	if len(helms) != 1 {
		t.Fatalf("expected one helm invocation, got %d", len(helms))
	}
	// Merging keeps the entries the repository already served; replacing would
	// drop every earlier release from the index.
	if !slices.Contains(helms[0].Args, "--merge") {
		t.Error("expected the published index to be merged rather than replaced")
	}
	// The index tells clients where to download from, which is not the
	// repository it was merged from.
	if !slices.Contains(helms[0].Args, testChartURL) {
		t.Error("expected the index to point at the chart url")
	}
	if slices.Contains(helms[0].Args, c.RepoURL) {
		t.Error("expected the repo url not to be used as the download url")
	}
	// helm indexes a whole directory, so it must be pointed at one holding
	// only this release's charts, not the output directory.
	dir := helms[0].Args[2]
	if dir == c.BaseDir {
		t.Error("expected the index built over a staging dir, not the chart dir")
	}
	for _, name := range c.Names {
		if !slices.Contains(f.staged, FileName(name, c.Version())) {
			t.Errorf("expected %s staged for the index, got %v", name, f.staged)
		}
	}
	if _, err := os.Stat(filepath.Join(indexDir, IndexFileName)); err != nil {
		t.Errorf("expected the finished index in %s: %v", indexDir, err)
	}
}

func TestBuildIndexLeavesOutChartsNotIndexed(t *testing.T) {
	c := testChart(t)
	Indexed = func() []string { return []string{"chart-one"} }
	writeCharts(t, c, c.Names...)
	f := newFakeRunner(nil)

	if err := Build(c, WithRunner(f),
		WithIndex(testChartURL, filepath.Join(t.TempDir(), "index"), t.TempDir())); err != nil {
		t.Fatalf("Build: %v", err)
	}
	if !slices.Contains(f.staged, FileName("chart-one", c.Version())) {
		t.Errorf("expected chart-one staged for the index, got %v", f.staged)
	}
	if slices.Contains(f.staged, FileName("chart-two", c.Version())) {
		t.Errorf("expected chart-two left out of the index, got %v", f.staged)
	}
}

// helm stamps entries with the current time, so UTC keeps the index stable.
func TestBuildIndexUsesUTC(t *testing.T) {
	c := testChart(t)
	writeCharts(t, c, c.Names...)
	f := newFakeRunner(nil)

	if err := Build(c, WithRunner(f),
		WithIndex(testChartURL, filepath.Join(t.TempDir(), "index"), t.TempDir())); err != nil {
		t.Fatalf("Build: %v", err)
	}
	if !hasEnv(f.callsTo(helmBinary)[0].Env, "TZ=UTC") {
		t.Error("expected the index to be built in UTC")
	}
}

// Linking fails on an existing file, so a rebuild must clear the old link.
func TestBuildIndexIsRepeatable(t *testing.T) {
	c := testChart(t)
	writeCharts(t, c, c.Names...)
	indexDir := filepath.Join(t.TempDir(), "index")
	tmp := t.TempDir()

	for i := range 2 {
		if err := Build(c, WithRunner(newFakeRunner(nil)),
			WithIndex(testChartURL, indexDir, tmp)); err != nil {
			t.Fatalf("Build run %d: %v", i, err)
		}
	}
}

// The index builds within the chart build, so the slug is what keeps their
// logs apart.
func TestBuildIndexLogsBesideTheCharts(t *testing.T) {
	c := testChart(t)
	writeCharts(t, c, c.Names...)
	f := newFakeRunner(nil)
	logs := filepath.Join(t.TempDir(), "logs")

	if err := Build(c, WithRunner(f), WithLogsDir(logs),
		WithIndex(testChartURL, filepath.Join(t.TempDir(), "index"), t.TempDir())); err != nil {
		t.Fatalf("Build: %v", err)
	}
	want := filepath.Join(logs, buildStep, "index.log")
	if got := f.callsTo(helmBinary)[0].LogFile; got != want {
		t.Errorf("log path: got %q, want %q", got, want)
	}
}

func TestBuildIndexRejectsMissingLocations(t *testing.T) {
	for _, tc := range []struct{ name, chartURL, indexDir string }{
		{"no chart url", "", "index"},
		{"no index dir", testChartURL, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := testChart(t)
			if err := Build(c, WithRunner(newFakeRunner(nil)),
				WithIndex(tc.chartURL, tc.indexDir, t.TempDir())); err == nil {
				t.Fatal("expected an index build missing a location to be rejected")
			}
		})
	}
}

func TestDownloadIndex(t *testing.T) {
	for _, tc := range []struct {
		name     string
		statuses []int
		wantGets int32
		wantErr  bool
	}{
		{"retries a failed download", []int{http.StatusBadGateway}, 2, false},
		{"fails once the retry fails", []int{http.StatusBadGateway, http.StatusNotFound}, 2, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := testChart(t)
			var gets atomic.Int32
			c.RepoURL = serveIndex(t, &gets, tc.statuses...)
			writeCharts(t, c, c.Names...)

			err := Build(c, WithRunner(newFakeRunner(nil)),
				WithIndex(testChartURL, filepath.Join(t.TempDir(), "index"), t.TempDir()))
			if (err != nil) != tc.wantErr {
				t.Errorf("Build: %v, want error %v", err, tc.wantErr)
			}
			if got := gets.Load(); got != tc.wantGets {
				t.Errorf("downloads = %d, want %d", got, tc.wantGets)
			}
		})
	}
}

func publishable(t *testing.T) Chart {
	t.Helper()
	c := testChart(t)
	writeCharts(t, c, c.Names...)
	return c
}

func TestBuilt(t *testing.T) {
	c := testChart(t)

	t.Run("names a chart that is not on disk", func(t *testing.T) {
		writeCharts(t, c, "chart-one")
		err := Built(c)
		if err == nil || !strings.Contains(err.Error(), "chart chart-two not built") {
			t.Errorf("Built() = %v, want it to name chart-two", err)
		}
	})

	t.Run("passes once every chart is on disk", func(t *testing.T) {
		writeCharts(t, c, c.Names...)
		if err := Built(c); err != nil {
			t.Errorf("Built() = %v", err)
		}
	})
}

// Each push names its own file: pushing one chart repeatedly would pass a
// count-only check.
func TestPublishPushesEveryChartToEveryRegistry(t *testing.T) {
	c := publishable(t)
	f := newFakeRunner(nil)

	if err := Publish(c, []string{"quay.test/charts", "docker.test/charts"}, t.TempDir(), true, WithRunner(f), WithResolver(resolvesAny())); err != nil {
		t.Fatalf("Publish: %v", err)
	}

	want := []string{
		"chart-one-v3.30.0.tgz oci://docker.test/charts",
		"chart-one-v3.30.0.tgz oci://quay.test/charts",
		"chart-two-v3.30.0.tgz oci://docker.test/charts",
		"chart-two-v3.30.0.tgz oci://quay.test/charts",
	}
	if got := f.pushes(); !slices.Equal(got, want) {
		t.Errorf("pushes:\n got %v\nwant %v", got, want)
	}
}

func TestPublishAddsASemverTag(t *testing.T) {
	const reg = "quay.test/charts"
	for _, tc := range []struct {
		name    string
		version string
		want    [][]string
	}{
		{
			name:    "a release",
			version: "v3.30.0",
			want:    [][]string{{"copy", reg + "/chart-one:v3.30.0", reg + "/chart-one:3.30.0"}},
		},
		{
			name:    "a version already in semver form",
			version: "3.30.0",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := testChart(t)
			c.ProductVersion, c.Names = tc.version, []string{"chart-one"}
			writeCharts(t, c, c.Names...)
			f := newFakeRunner(nil)
			if err := Publish(c, []string{reg}, t.TempDir(), true, WithRunner(f), WithResolver(resolvesAny())); err != nil {
				t.Fatalf("Publish: %v", err)
			}
			var got [][]string
			for _, call := range f.callsTo(craneBinary) {
				got = append(got, call.Args)
			}
			if diff := cmp.Diff(tc.want, got); diff != "" {
				t.Errorf("crane calls (-want +got):\n%s", diff)
			}
		})
	}
}

func TestPublishResumeAddsAMissingSemverTag(t *testing.T) {
	c := publishable(t)
	f := newFakeRunner(nil)
	records := recordsWith(t, "quay.test/charts/chart-one@sha256:aaa", "quay.test/charts/chart-two@sha256:aaa")
	resolve := func(ref string) (string, bool, error) {
		if strings.HasSuffix(ref, "/chart-one:3.30.0") {
			return "", false, nil
		}
		return "sha256:aaa", true, nil
	}

	if err := Pushed(c, []string{"quay.test/charts"}, records, WithRunner(f), WithResolver(resolve)); err == nil || !strings.Contains(err.Error(), "chart-one") {
		t.Errorf("Pushed() = %v, want it to name chart-one", err)
	}
	if err := Publish(c, []string{"quay.test/charts"}, records, true, WithRunner(f), WithResolver(resolve)); err != nil {
		t.Fatalf("Publish: %v", err)
	}
	calls := f.callsTo(craneBinary)
	if len(calls) != 1 || !slices.Contains(calls[0].Args, "quay.test/charts/chart-one:3.30.0") {
		t.Errorf("crane calls = %v, want one for chart-one", calls)
	}
}

func TestPublishRetriesAFailedPush(t *testing.T) {
	c := publishable(t)
	f := newFakeRunner(map[string]int{"chart-one-v3.30.0.tgz oci://quay.test/charts": 1})

	if err := Publish(c, []string{"quay.test/charts"}, t.TempDir(), true, WithRunner(f), WithResolver(resolvesAny())); err != nil {
		t.Fatalf("expected the retry to recover the push: %v", err)
	}
	if got := len(f.pushes()); got != 3 {
		t.Errorf("expected the failed push to be retried, got %d pushes", got)
	}
}

func TestPublishReportsFailureAfterRetriesExhausted(t *testing.T) {
	c := publishable(t)
	f := newFakeRunner(map[string]int{"chart-one-v3.30.0.tgz oci://quay.test/charts": 99})

	err := Publish(c, []string{"quay.test/charts"}, t.TempDir(), true, WithRunner(f), WithResolver(resolvesAny()))
	if err == nil {
		t.Fatal("expected the publish to fail")
	}
	if !strings.Contains(err.Error(), "chart-one") {
		t.Errorf("expected the failing chart to be named, got %v", err)
	}
	if !slices.Contains(f.pushes(), "chart-two-v3.30.0.tgz oci://quay.test/charts") {
		t.Error("expected the other chart to be published despite the failure")
	}
}

func TestPublishFailsBeforePushingWhenAChartIsMissing(t *testing.T) {
	c := publishable(t)
	if err := os.Remove(filepath.Join(c.BaseDir, FileName("chart-two", c.Version()))); err != nil {
		t.Fatalf("removing chart: %v", err)
	}
	f := newFakeRunner(nil)

	if err := Publish(c, []string{"quay.test/charts"}, t.TempDir(), true, WithRunner(f), WithResolver(resolvesAny())); err == nil {
		t.Fatal("expected a publish with a missing chart to fail")
	}
	if got := f.pushes(); len(got) != 0 {
		t.Errorf("expected nothing to be pushed, got %v", got)
	}
}

func TestPublishRejectsNoRegistries(t *testing.T) {
	if err := Publish(publishable(t), nil, t.TempDir(), true, WithRunner(newFakeRunner(nil))); err == nil {
		t.Fatal("expected a publish with no registries to be rejected")
	}
}

func TestPublishLogsPerChartAndRegistry(t *testing.T) {
	c := publishable(t)
	f := newFakeRunner(nil)
	logs := filepath.Join(t.TempDir(), "logs")

	if err := Publish(c, []string{"quay.test/charts"}, t.TempDir(), true, WithRunner(f), WithResolver(resolvesAny()), WithLogsDir(logs)); err != nil {
		t.Fatalf("Publish: %v", err)
	}
	// A chart goes to several registries, so the slug carries both.
	want := filepath.Join(logs, PublishStep, "chart-one-quay.test-charts.log")
	if !slices.ContainsFunc(f.callsTo(helmBinary), func(c command.Call) bool { return c.LogFile == want }) {
		t.Errorf("expected a per-chart log at %q", want)
	}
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

// recordedRefs is what a run left in dir's publish record.
func recordedRefs(t testing.TB, dir string) []string {
	t.Helper()
	refs, err := outputs.ReadRefs(dir, PublishStep)
	if err != nil {
		t.Fatal(err)
	}
	return refs
}

// A resolver answering every chart alike could not catch a mismatched digest.
func TestPublishRecordsWhatItPushed(t *testing.T) {
	c := publishable(t)
	records := recordsWith(t)

	err := Publish(c, []string{"quay.test/charts"}, records, true,
		WithRunner(newFakeRunner(nil)),
		WithResolver(resolvesPerChart(map[string]string{
			"chart-one": "sha256:aaa",
			"chart-two": "sha256:bbb",
		})))
	if err != nil {
		t.Fatalf("Publish: %v", err)
	}

	want := []string{
		"quay.test/charts/chart-one:v3.30.0@sha256:aaa",
		"quay.test/charts/chart-two:v3.30.0@sha256:bbb",
	}
	if got := recordedRefs(t, records); !slices.Equal(got, want) {
		t.Errorf("recorded refs:\n got %v\nwant %v", got, want)
	}
}

func TestPublishDryRunPushesAndRecordsNothing(t *testing.T) {
	c := publishable(t)
	f := newFakeRunner(nil)
	records := recordsWith(t)

	if err := Publish(c, []string{"quay.test/charts"}, records, false,
		WithRunner(f), WithResolver(resolvesPerChart(map[string]string{"chart-one": "sha256:aaa"}))); err != nil {
		t.Fatalf("Publish: %v", err)
	}
	if got := f.pushes(); len(got) != 0 {
		t.Errorf("expected a dry run to push nothing, got %v", got)
	}
	if got := recordedRefs(t, records); len(got) != 0 {
		t.Errorf("expected a dry run to record nothing, got %v", got)
	}
}

func TestPublishResumeSkipsChartsAlreadyPublished(t *testing.T) {
	c := publishable(t)
	f := newFakeRunner(nil)

	err := Publish(c, []string{"quay.test/charts"},
		recordsWith(t, "quay.test/charts/chart-one@sha256:aaa"), true,
		WithRunner(f),
		WithResolver(resolvesPerChart(map[string]string{
			"chart-one": "sha256:aaa",
			"chart-two": "sha256:bbb",
		})))
	if err != nil {
		t.Fatalf("Publish: %v", err)
	}

	// Only chart-two is left. A resolver answering every chart alike could not
	// tell this from skipping the wrong one.
	want := []string{"chart-two-v3.30.0.tgz oci://quay.test/charts"}
	if got := f.pushes(); !slices.Equal(got, want) {
		t.Errorf("pushes:\n got %v\nwant %v", got, want)
	}
}

func TestPushed(t *testing.T) {
	both := []string{"quay.test/charts/chart-one@sha256:aaa", "quay.test/charts/chart-two@sha256:bbb"}
	for _, tc := range []struct {
		name     string
		digests  map[string]string
		recorded []string
		wantErr  []string
	}{
		{
			name:     "every chart at its recorded digest is done",
			digests:  map[string]string{"chart-one": "sha256:aaa", "chart-two": "sha256:bbb"},
			recorded: both,
		},
		{
			name:     "a chart the record does not hold is not done",
			digests:  map[string]string{"chart-one": "sha256:aaa", "chart-two": "sha256:bbb"},
			recorded: both[:1],
			wantErr:  []string{"quay.test/charts/chart-two"},
		},
		{
			name:     "a recorded chart missing from the registry is not done",
			digests:  map[string]string{"chart-one": "sha256:aaa"},
			recorded: both,
			wantErr:  []string{"quay.test/charts/chart-two"},
		},
		{
			name:     "a chart at another digest fails",
			digests:  map[string]string{"chart-one": "sha256:zzz", "chart-two": "sha256:bbb"},
			recorded: both,
			wantErr:  []string{"sha256:zzz", "sha256:aaa"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeRunner(nil)
			err := Pushed(publishable(t), []string{"quay.test/charts"}, recordsWith(t, tc.recorded...),
				WithRunner(f),
				WithResolver(resolvesPerChart(tc.digests)))
			if len(tc.wantErr) == 0 && err != nil {
				t.Fatalf("Pushed() = %v, want nil", err)
			}
			if len(tc.wantErr) > 0 && err == nil {
				t.Fatal("Pushed() = nil, want an error")
			}
			for _, want := range tc.wantErr {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error %q does not contain %q", err, want)
				}
			}
			if calls := f.Calls(); len(calls) != 0 {
				t.Errorf("Pushed ran commands: %v", calls)
			}
		})
	}
}

// A digest disagreeing with the record means the tag moved under us.
func TestPublishResumeFailsOnDigestMismatch(t *testing.T) {
	c := publishable(t)
	f := newFakeRunner(nil)

	err := Publish(c, []string{"quay.test/charts"},
		recordsWith(t, "quay.test/charts/chart-one@sha256:aaa"), true,
		WithRunner(f),
		WithResolver(resolvesPerChart(map[string]string{"chart-one": "sha256:zzz"})))
	if err == nil {
		t.Fatal("expected a digest mismatch to fail the publish")
	}
	for _, want := range []string{"chart-one", "sha256:zzz", "sha256:aaa", "--force"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("expected %q in the error, got %v", want, err)
		}
	}
	if got := f.pushes(); len(got) != 0 {
		t.Errorf("expected nothing pushed on a mismatch, got %v", got)
	}
}

func TestPublishResumeForceRepublishesOverAMismatch(t *testing.T) {
	c := publishable(t)
	f := newFakeRunner(nil)

	err := Publish(c, []string{"quay.test/charts"},
		recordsWith(t, "quay.test/charts/chart-one@sha256:aaa"), true,
		WithRunner(f),
		WithResolver(resolvesPerChart(map[string]string{"chart-one": "sha256:zzz"})),
		WithForce(true))
	if err != nil {
		t.Fatalf("Publish with force: %v", err)
	}
	if !slices.Contains(f.pushes(), "chart-one-v3.30.0.tgz oci://quay.test/charts") {
		t.Error("expected force to republish the mismatched chart")
	}
}

func TestPublishResumePublishesUnrecordedCharts(t *testing.T) {
	c := publishable(t)
	f := newFakeRunner(nil)

	err := Publish(c, []string{"quay.test/charts"}, recordsWith(t), true,
		WithRunner(f),
		WithResolver(resolvesPerChart(map[string]string{"chart-one": "sha256:aaa"})))
	if err != nil {
		t.Fatalf("Publish: %v", err)
	}
	if got := len(f.pushes()); got != 2 {
		t.Errorf("expected both charts published with an empty record, got %d", got)
	}
}

// Pinned to a literal: deriving it from FileName would pass for any format.
func TestFileName(t *testing.T) {
	const want = "chart-one-v3.30.0.tgz"
	if got := FileName("chart-one", "v3.30.0"); got != want {
		t.Errorf("FileName = %q, want %q", got, want)
	}
}

func TestChartRef(t *testing.T) {
	t.Run("names the chart in the registry at its version", func(t *testing.T) {
		c := Chart{ProductVersion: "v3.30.0"}
		if got, want := c.Ref("quay.io/calico/charts", "chart-one"), "quay.io/calico/charts/chart-one:v3.30.0"; got != want {
			t.Errorf("Ref = %q, want %q", got, want)
		}
	})

	t.Run("tags with the product version, which helm push takes from Chart.yaml", func(t *testing.T) {
		c := Chart{ProductVersion: "v3.30.0", ChartVersion: "1"}
		if got, want := c.Ref("quay.io/calico/charts", "chart-one"), "quay.io/calico/charts/chart-one:v3.30.0"; got != want {
			t.Errorf("Ref = %q, want %q", got, want)
		}
	})
}

func TestDir(t *testing.T) {
	if got, want := Dir("out"), "out/charts"; got != want {
		t.Errorf("Dir = %q, want %q", got, want)
	}
}

func TestSiteURL(t *testing.T) {
	const site = "https://h.example.test"
	orig := OutputDir
	t.Cleanup(func() { OutputDir = orig })
	for _, tc := range []struct {
		name      string
		outputDir func(string) string
		want      string
	}{
		{"charts at the site root", func(dir string) string { return dir }, site},
		{"charts in their own dir", Dir, site + "/charts"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			OutputDir = tc.outputDir
			got, err := SiteURL(site, "out")
			if err != nil {
				t.Fatalf("SiteURL: %v", err)
			}
			if got != tc.want {
				t.Errorf("SiteURL = %q, want %q", got, tc.want)
			}
		})
	}
}

// The version is what keeps one release's charts apart from another's in a
// shared directory, so an empty one is a caller mistake rather than a default.
func TestVersionedDir(t *testing.T) {
	got, err := versionedDir("out", "v3.30.0")
	if err != nil {
		t.Fatalf("versionedDir: %v", err)
	}
	if want := "out/charts-v3.30.0"; got != want {
		t.Errorf("versionedDir = %q, want %q", got, want)
	}
	if _, err := versionedDir("out", ""); err == nil {
		t.Error("expected an empty version to be rejected")
	}
}

// With both charts recorded, resolving the wrong one would skip a chart that
// never landed.
func TestPublishResumeJudgesEachChartByItsOwnDigest(t *testing.T) {
	c := publishable(t)
	f := newFakeRunner(nil)

	// chart-one still matches its record; chart-two has moved.
	records := recordsWith(t,
		"quay.test/charts/chart-one:v3.30.0@sha256:aaa",
		"quay.test/charts/chart-two:v3.30.0@sha256:bbb")
	err := Publish(c, []string{"quay.test/charts"}, records, true,
		WithRunner(f),
		WithResolver(resolvesPerChart(map[string]string{
			"chart-one": "sha256:aaa",
			"chart-two": "sha256:zzz",
		})))
	if err == nil {
		t.Fatal("expected chart-two's moved digest to fail the publish")
	}
	if !strings.Contains(err.Error(), "chart-two") {
		t.Errorf("expected chart-two named in the error, got %v", err)
	}
	if strings.Contains(err.Error(), "chart-one") {
		t.Errorf("expected chart-one not to be blamed, got %v", err)
	}
}

// A failed lookup must not discard the charts that did land.
func TestPublishRecordsPartialRefsWhenALookupFails(t *testing.T) {
	c := publishable(t)
	records := recordsWith(t)

	err := Publish(c, []string{"quay.test/charts"}, records, true,
		WithRunner(newFakeRunner(nil)),
		WithResolver(func(ref string) (string, bool, error) {
			if strings.Contains(ref, "chart-two") {
				return "", false, fmt.Errorf("registry unreachable")
			}
			return "sha256:aaa", true, nil
		}))
	if err == nil {
		t.Fatal("expected the failed lookup to be reported")
	}
	want := "quay.test/charts/chart-one:v3.30.0@sha256:aaa"
	if got := recordedRefs(t, records); !slices.Contains(got, want) {
		t.Errorf("expected %q recorded despite the failure, got %v", want, got)
	}
}

// A modify that fails partway has already written some edits.
func TestBuildRestoresTreeWhenModifyingValuesFails(t *testing.T) {
	c := testChart(t)
	f := newFakeRunner(nil)
	// No values file to edit, so the modify fails before the build runs.

	if err := Build(c, WithRunner(f), WithModifiedValues([]ValueEdit{{Chart: "chart-one", Edit: yamledit.Edit{Key: "version", To: "v3.30.0"}}})); err == nil {
		t.Fatal("expected the build to fail")
	}
	if len(f.callsTo("git")) != 1 {
		t.Errorf("expected the chart tree to be restored, got %d git calls", len(f.callsTo("git")))
	}
}

// A release that uploads its whole output directory needs the index inside it.
func TestBuildLeavesTheIndexWhereAsked(t *testing.T) {
	c := testChart(t)
	writeCharts(t, c, c.Names...)
	// Such a release points the index at its own output directory.
	indexDir := filepath.Join(c.BaseDir, "charts")

	if err := Build(c, WithRunner(newFakeRunner(nil)),
		WithIndex(testChartURL, indexDir, filepath.Join(c.RepoRoot, "tmp"))); err != nil {
		t.Fatalf("Build: %v", err)
	}
	if _, err := os.Stat(filepath.Join(indexDir, IndexFileName)); err != nil {
		t.Errorf("expected the index in %s: %v", indexDir, err)
	}
}

// Values are rewritten only when a caller asks, so a plain build leaves the
// tree alone.
func TestBuildWithoutModifiedValuesLeavesTheTree(t *testing.T) {
	c := testChart(t)
	writeCharts(t, c, c.Names...)
	f := newFakeRunner(nil)

	if err := Build(c, WithRunner(f)); err != nil {
		t.Fatalf("Build: %v", err)
	}
	if got := len(f.callsTo("git")); got != 0 {
		t.Errorf("expected no tree reset, got %d git calls", got)
	}
}

func TestBuildModifiesValuesWhenAsked(t *testing.T) {
	c := testChart(t)
	writeCharts(t, c, c.Names...)
	f := newFakeRunner(nil)

	path := writeChartValues(t, c.RepoRoot, "chart-one", "version: master\n")

	if err := Build(c, WithRunner(f), WithModifiedValues([]ValueEdit{
		{Chart: "chart-one", Edit: yamledit.Edit{Key: "version", To: "v3.30.0"}},
	})); err != nil {
		t.Fatalf("Build: %v", err)
	}
	if got, _ := os.ReadFile(path); string(got) != "version: v3.30.0\n" {
		t.Errorf("values not rewritten, got %q", got)
	}
	if got := len(f.callsTo("git")); got != 1 {
		t.Errorf("expected the tree restored, got %d git calls", got)
	}
}

// An empty suffix means the charts share the product version; a suffix means
// they rev separately from it.
func TestVersion(t *testing.T) {
	if got := Version("v3.30.0", ""); got != "v3.30.0" {
		t.Errorf("Version without a suffix = %q, want v3.30.0", got)
	}
	if got := Version("v3.30.0", "2"); got != "v3.30.0-2" {
		t.Errorf("Version with a suffix = %q, want v3.30.0-2", got)
	}
}

func TestChartRepo(t *testing.T) {
	for _, tc := range []struct {
		name, repo, want string
	}{
		{name: "an unset repo is the default", want: DefaultRepoURL},
		{name: "a set repo is kept", repo: "https://staging.example.com/charts", want: "https://staging.example.com/charts"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := (Chart{RepoURL: tc.repo}).Repo(); got != tc.want {
				t.Errorf("Repo() = %q, want %q", got, tc.want)
			}
		})
	}
}

// helm push tags a chart with its Chart.yaml version, so the digest ref names
// the product version even when the file name carries a suffix.
func TestPublishRefsNameTheProductVersion(t *testing.T) {
	c := testChart(t)
	c.ChartVersion = "2"
	writeCharts(t, c, c.Names...)
	err := Publish(c, []string{"quay.test/charts"}, t.TempDir(), true,
		WithRunner(newFakeRunner(nil)),
		WithResolver(func(ref string) (string, bool, error) {
			if !strings.HasSuffix(ref, ":"+c.ProductVersion) {
				t.Errorf("ref %q does not name version %q", ref, c.ProductVersion)
			}
			return "sha256:aaa", true, nil
		}))
	if err != nil {
		t.Fatalf("Publish: %v", err)
	}
}

// The staging dir holds only this run's charts, so a chart dropped from the
// build does not linger in the next index.
func TestBuildIndexDropsStaleCharts(t *testing.T) {
	c := testChart(t)
	writeCharts(t, c, c.Names...)
	tmp := t.TempDir()

	staging, err := versionedDir(tmp, c.Version())
	if err != nil {
		t.Fatal(err)
	}
	stale := filepath.Join(staging, "gone-"+c.Version()+".tgz")
	if err := os.MkdirAll(filepath.Dir(stale), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(stale, []byte("stale"), 0o644); err != nil {
		t.Fatal(err)
	}

	f := newFakeRunner(nil)
	if err := Build(c, WithRunner(f),
		WithIndex(testChartURL, filepath.Join(t.TempDir(), "index"), tmp)); err != nil {
		t.Fatalf("Build: %v", err)
	}
	if slices.Contains(f.staged, filepath.Base(stale)) {
		t.Errorf("stale chart %s was indexed, staged: %v", filepath.Base(stale), f.staged)
	}
}

// Chart.yaml carries the product version, since users pass it to helm --version.
// Only the file name carries the chart version suffix.
func TestBuildWithAChartVersionSuffix(t *testing.T) {
	c := testChart(t)
	c.ChartVersion = "2"

	var gitVersion string
	f := newFakeRunner(nil)
	if err := os.MkdirAll(c.BaseDir, 0o755); err != nil {
		t.Fatal(err)
	}
	// Stage under the name the make target produces for the GIT_VERSION it is given.
	f.onRun = func(env []string) {
		for _, e := range env {
			if v, ok := strings.CutPrefix(e, "GIT_VERSION="); ok {
				gitVersion = v
			}
		}
		for _, name := range c.Names {
			_ = os.WriteFile(filepath.Join(c.BaseDir, FileName(name, gitVersion)), []byte("chart"), 0o644)
		}
	}

	if err := Build(c, WithRunner(f)); err != nil {
		t.Fatalf("Build: %v", err)
	}
	if gitVersion != c.ProductVersion {
		t.Errorf("GIT_VERSION = %q, want the product version %q", gitVersion, c.ProductVersion)
	}
	for _, name := range c.Names {
		if _, err := os.Stat(filepath.Join(c.BaseDir, FileName(name, c.Version()))); err != nil {
			t.Errorf("chart %s not named with the chart version: %v", name, err)
		}
		if _, err := os.Stat(filepath.Join(c.BaseDir, FileName(name, c.ProductVersion))); err == nil {
			t.Errorf("chart %s also left under the product version", name)
		}
	}
}

// An edit naming From replaces that value rather than the whole line: a file
// with two lines under one key needs the old value to tell them apart, and a
// bare swap has no key at all.
func TestModifyValues(t *testing.T) {
	root := t.TempDir()
	path := writeChartValues(t, root, "chart-one", "version: master\nimage: quay.io/calico/node # keep\n")

	err := ModifyValues(Values{RepoRoot: root, Edits: []ValueEdit{
		{Chart: "chart-one", Edit: yamledit.Edit{Key: "version", To: "v3.30.0"}},
	}}, WithRunner(newFakeRunner(nil)))
	if err != nil {
		t.Fatalf("ModifyValues: %v", err)
	}

	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	want := "version: v3.30.0\nimage: quay.io/calico/node # keep\n"
	if string(got) != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

// A key the chart no longer has would otherwise ship an unstamped chart.
func TestModifyValuesFailsWhenAKeyIsMissing(t *testing.T) {
	root := t.TempDir()
	writeChartValues(t, root, "chart-one", "version: master\n")

	err := ModifyValues(Values{RepoRoot: root, Edits: []ValueEdit{
		{Chart: "chart-one", Edit: yamledit.Edit{Key: "renamed", To: "v3.30.0"}},
	}}, WithRunner(newFakeRunner(nil)))
	if err == nil {
		t.Fatal("expected a missing key to fail")
	}
}

// An image added to the chart without a registry edit here would be pulled from
// the chart's default registry during a release, while everything else came
// from the release registry.
func TestCalicoChartEditsRewriteEveryImageRegistry(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", DirName, CalicoChart, valuesFileName))
	if err != nil {
		t.Fatal(err)
	}
	values := map[string]any{}
	if err := yaml.Unmarshal(raw, &values); err != nil {
		t.Fatal(err)
	}

	edited := map[string]bool{}
	for _, edit := range calicoChartEdits("v3.30.0", "example.com/calico") {
		edited[edit.Key] = true
	}

	for name, value := range values {
		section, ok := value.(map[string]any)
		if !ok {
			continue
		}
		if _, ok := section["registry"]; !ok {
			continue
		}
		if key := name + ".registry"; !edited[key] {
			t.Errorf("calicoChartEdits does not rewrite %s", key)
		}
	}
}

// The operator chart names its image in full, so an edit can point it at an
// image the release does not publish.
func TestOperatorChartEditsKeepTheImageName(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", DirName, TigeraOperatorChart, valuesFileName))
	if err != nil {
		t.Fatal(err)
	}
	var values struct {
		Calicoctl struct{ Image string }
	}
	if err := yaml.Unmarshal(raw, &values); err != nil {
		t.Fatal(err)
	}
	for _, edit := range operatorChartEdits("v3.30.0", "example.com/calico", "tigera/operator", "v1.40.0", "quay.io") {
		if edit.Key != "calicoctl.image" {
			continue
		}
		if want := "example.com/calico/" + path.Base(values.Calicoctl.Image); edit.To != want {
			t.Errorf("calicoctl.image = %q, want %q", edit.To, want)
		}
		return
	}
	t.Error("operatorChartEdits does not set calicoctl.image")
}

func writeChartValues(t *testing.T, root, chart, content string) string {
	t.Helper()
	dir := filepath.Join(root, DirName, chart)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, valuesFileName)
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestMetadata(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	c := Chart{ProductVersion: "v3.30.0", Names: []string{TigeraOperatorChart}}
	at := Published{
		Registry:    "quay.io/calico/charts",
		DownloadURL: "https://example.com/v3.30.0",
		Index:       "https://example.com/charts",
	}
	unpublished := outputs.Digests{Resolve: func(string) (string, bool, error) { return "", false, nil }}

	t.Run("records each chart at the registry and download URL it was published to", func(t *testing.T) {
		dir := recordsWith(t, "quay.io/calico/charts/tigera-operator:v3.30.0@"+digest)
		got, err := Metadata(dir, c, at, outputs.Digests{Resolve: func(string) (string, bool, error) {
			return "", false, errors.New("must not resolve")
		}})
		if err != nil {
			t.Fatal(err)
		}
		want := &outputs.Charts{Version: "v3.30.0", Index: "https://example.com/charts", Entries: map[string]outputs.Chart{
			TigeraOperatorChart: {
				Image:  "quay.io/calico/charts/tigera-operator:v3.30.0",
				Digest: digest,
				URL:    "https://example.com/v3.30.0/" + FileName(TigeraOperatorChart, "v3.30.0"),
			},
		}}
		if diff := cmp.Diff(want, got); diff != "" {
			t.Errorf("charts (-want +got):\n%s", diff)
		}
	})

	t.Run("names the chart version in its suffix", func(t *testing.T) {
		withSuffix := c
		withSuffix.ChartVersion = "1"
		got, err := Metadata(t.TempDir(), withSuffix, at, unpublished)
		if err != nil {
			t.Fatal(err)
		}
		e := got.Entries[TigeraOperatorChart]
		if got.Version != "v3.30.0-1" || e.Image != "quay.io/calico/charts/tigera-operator:v3.30.0" || !strings.HasSuffix(e.URL, "/tigera-operator-v3.30.0-1.tgz") {
			t.Errorf("charts = %+v, want version v3.30.0-1, image tag v3.30.0 and file v3.30.0-1", got)
		}
	})

	t.Run("fails on an unpublished chart when digests are required", func(t *testing.T) {
		required := unpublished
		required.Require = true
		_, err := Metadata(t.TempDir(), c, at, required)
		if err == nil || !strings.Contains(err.Error(), "chart tigera-operator") {
			t.Errorf("err = %v, want it to name the chart", err)
		}
	})
}
