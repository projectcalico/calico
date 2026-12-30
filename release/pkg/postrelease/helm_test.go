package postrelease

import (
	"fmt"
	"net/http"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/cast"
	"go.yaml.in/yaml/v3"
	"helm.sh/helm/v3/pkg/chart"
	"helm.sh/helm/v3/pkg/chart/loader"

	"github.com/projectcalico/calico/release/internal/charts"
	"github.com/projectcalico/calico/release/internal/command"
)

func TestHelmCharts(t *testing.T) {
	t.Parallel()
	runWhen(t, skipCharts, actionRelease, actionHashrelease)

	checkVersion(t, releaseVersion)
	tag := chartTag()

	t.Run("download", func(t *testing.T) {
		t.Parallel()
		runWhen(t, skipGitHubRelease && downloadURL == "", actionRelease, actionHashrelease)
		for _, name := range charts.All() {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				url := product.ChartURL(name)
				resp, err := http.Get(url)
				if err != nil {
					t.Fatalf("fetching %s: %v", url, err)
				}
				defer func() { _ = resp.Body.Close() }()
				if resp.StatusCode != http.StatusOK {
					t.Fatalf("fetching %s: %s", url, resp.Status)
				}
				c, err := loader.LoadArchive(resp.Body)
				if err != nil {
					t.Fatalf("loading %s: %v", url, err)
				}
				validateChart(t, c)
			})
		}
	})

	t.Run("oci", func(t *testing.T) {
		t.Parallel()
		if len(helmRegistries) == 0 {
			t.Skip("no -helm-registry given")
		}
		checkRepoRoot(t, repoRootDir)
		helm := filepath.Join(repoRootDir, "bin", "helm")
		for _, reg := range helmRegistries {
			t.Run(reg, func(t *testing.T) {
				t.Parallel()
				// helm matches a version only against a tag without the "v".
				tags := slices.Compact([]string{tag, strings.TrimPrefix(tag, "v")})
				for _, name := range charts.All() {
					for _, tag := range tags {
						t.Run(name+"/"+tag, func(t *testing.T) {
							t.Parallel()
							dir := t.TempDir()
							args := []string{"pull", fmt.Sprintf("oci://%s/%s", reg, name), "--version", tag}
							out, err := command.Runner(commandRunner).Run(helm, args, command.WithDir(dir))
							if err != nil {
								t.Fatalf("pulling %s %s from %s: %v\n%s", name, tag, reg, err, out)
							}
							c, err := loader.Load(filepath.Join(dir, charts.FileName(name, tag)))
							if err != nil {
								t.Fatalf("loading %s from %s: %v", name, reg, err)
							}
							validateChart(t, c)
						})
					}
				}
			})
		}
	})

	t.Run("index", func(t *testing.T) {
		t.Parallel()
		runWhen(t, skipGitHubRelease && downloadURL == "", actionRelease, actionHashrelease)
		if chartIndexURL == "" {
			t.Skip("no -chart-index-url given")
		}
		indexURL, err := url.JoinPath(chartIndexURL, charts.IndexFileName)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := http.Get(indexURL)
		if err != nil {
			t.Fatalf("fetching %s: %v", indexURL, err)
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("fetching %s: %s", indexURL, resp.Status)
		}
		var index struct {
			Entries map[string][]map[string]any `yaml:"entries"`
		}
		if err := yaml.NewDecoder(resp.Body).Decode(&index); err != nil {
			t.Fatalf("decoding %s: %v", indexURL, err)
		}

		// Each chart has its own entry, carrying only its own download url.
		for _, name := range charts.Indexed() {
			t.Run(name, func(t *testing.T) {
				var matching []map[string]any
				for _, entry := range index.Entries[name] {
					if entry["version"] == tag {
						matching = append(matching, entry)
					}
				}
				if len(matching) != 1 {
					t.Fatalf("%d %s entries for %s, want 1", len(matching), name, tag)
				}
				want := product.ChartURL(name)
				if urls := cast.ToStringSlice(matching[0]["urls"]); !slices.Contains(urls, want) {
					t.Errorf("%s entry has urls %v, want %q", tag, urls, want)
				}
			})
		}
	})
}

func validateChart(t testing.TB, c *chart.Chart) {
	t.Helper()
	if err := c.Validate(); err != nil {
		t.Fatalf("invalid helm chart: %v", err)
	}
	if c.AppVersion() != releaseVersion {
		t.Fatalf("expected helm chart app version %s, got %s", releaseVersion, c.AppVersion())
	}
}
