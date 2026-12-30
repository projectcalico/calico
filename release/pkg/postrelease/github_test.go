package postrelease

import (
	"context"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"sync"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"github.com/google/go-github/v53/github"

	"github.com/projectcalico/calico/release/internal/archives"
	"github.com/projectcalico/calico/release/internal/binaries"
	"github.com/projectcalico/calico/release/internal/charts"
	"github.com/projectcalico/calico/release/internal/defaults"
	igithub "github.com/projectcalico/calico/release/internal/github"
	"github.com/projectcalico/calico/release/internal/manifests"
	"github.com/projectcalico/calico/release/internal/outputs"
	"github.com/projectcalico/calico/release/internal/version"
)

// The publish step uploads whatever its dir holds, so this list is what
// catches a missing file.
func releaseAssets() []string {
	assets := []string{
		outputs.MetadataFileName,
		outputs.SumsFileName,
		manifests.OCPBundleFileName,
		archives.ArchiveFileName(archives.Archive{Version: releaseVersion}),
	}
	assets = slices.AppendSeq(assets, maps.Keys(archives.WindowsFiles(archives.Archive{Version: releaseVersion})))
	for _, arch := range linuxArches {
		assets = append(assets, fmt.Sprintf("%s-linux-%s", binaries.CalicoctlComponent, arch))
	}
	for _, arch := range darwinArches {
		assets = append(assets, fmt.Sprintf("%s-darwin-%s", binaries.CalicoctlComponent, arch))
	}
	assets = append(assets, binaries.CalicoctlComponent+"-windows-amd64.exe")
	for _, name := range charts.All() {
		assets = append(assets, chartFileName(name))
	}
	return assets
}

var githubClient = sync.OnceValue(func() *github.Client { return igithub.Client(commandRunner) })

func TestGitHub(t *testing.T) {
	t.Parallel()
	runWhen(t, false, actionRelease)

	checkVersion(t, releaseVersion)
	ctx := context.Background()

	t.Run("release assets", func(t *testing.T) {
		t.Parallel()
		runWhen(t, skipGitHubRelease, actionRelease)
		release, resp, err := githubClient().Repositories.GetReleaseByTag(ctx, githubRepo.Owner, githubRepo.Name, releaseVersion)
		if err != nil {
			t.Fatalf("getting release %s: %v", releaseVersion, err)
		}
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("getting release %s: %s", releaseVersion, resp.Status)
		}
		var got []string
		for _, asset := range release.Assets {
			got = append(got, asset.GetName())
		}
		if diff := cmp.Diff(releaseAssets(), got, cmpopts.SortSlices(func(a, b string) bool { return a < b })); diff != "" {
			t.Errorf("release assets mismatch (-want +got):\n%s", diff)
		}
	})

	t.Run("release notes", func(t *testing.T) {
		t.Parallel()
		path := fmt.Sprintf("%s/%s-release-notes.md", outputs.ReleaseNotesDir, releaseVersion)
		_, _, resp, err := githubClient().Repositories.GetContents(ctx, githubRepo.Owner, githubRepo.Name, path, &github.RepositoryContentGetOptions{Ref: releaseVersion})
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("getting release notes %s: %v", path, err)
		}
	})

	t.Run("milestones", func(t *testing.T) {
		t.Parallel()
		ver, err := version.New(releaseVersion)
		if err != nil {
			t.Fatal(err)
		}
		next, err := ver.NextReleaseVersion()
		if err != nil {
			t.Fatalf("next release version: %v", err)
		}
		for _, tt := range []struct {
			title, state string
		}{
			{fmt.Sprintf("%s %s", defaults.ProductName, ver.String()), "closed"},
			{fmt.Sprintf("%s %s", defaults.ProductName, next.String()), "open"},
		} {
			t.Run(tt.title, func(t *testing.T) {
				t.Parallel()
				milestones, resp, err := githubClient().Issues.ListMilestones(ctx, githubRepo.Owner, githubRepo.Name, &github.MilestoneListOptions{
					State:       tt.state,
					Direction:   "desc",
					ListOptions: github.ListOptions{PerPage: 100, Page: 1},
				})
				if err != nil || resp.StatusCode != http.StatusOK {
					t.Fatalf("listing milestones: %v", err)
				}
				for _, m := range milestones {
					if m.GetTitle() == tt.title {
						return
					}
				}
				t.Errorf("no %s milestone %q", tt.state, tt.title)
			})
		}
	})
}
