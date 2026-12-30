package postrelease

import (
	"flag"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/projectcalico/calico/release/internal/charts"
	"github.com/projectcalico/calico/release/internal/command"
	"github.com/projectcalico/calico/release/internal/defaults"
	"github.com/projectcalico/calico/release/internal/github"
	"github.com/projectcalico/calico/release/internal/operator"
	"github.com/projectcalico/calico/release/internal/registry"
)

const (
	actionRelease     = "release"
	actionHashrelease = "hashrelease"
)

var (
	linuxArches  = []string{"amd64", "arm64", "s390x", "ppc64le"}
	darwinArches = []string{"amd64", "arm64"}
)

var (
	repoRootDir, action                                           string
	releaseVersion, operatorVersion, flannelVersion, chartVersion string
	helmRelease                                                   string
	githubRemote                                                  string
	githubRepo                                                    github.Repo
	images                                                        string
	registries, helmRegistries                                    stringList
	operatorRegistry, operatorImage                               string
	downloadURL, chartIndexURL                                    string
	skipImages, skipOperator, skipCharts, skipGitHubRelease       bool
)

type release struct {
	ImageArches     []string
	PrintImagesMode string
	ChartURL        func(chart string) string
}

var product = release{
	ImageArches:     linuxArches,
	PrintImagesMode: "listcalico",
	ChartURL:        func(chart string) string { return downloadFile(chartFileName(chart)) },
}

var commandRunner = command.RealRunner

// Flags register here, not in init(), so a product's init() has set its defaults first.
func TestMain(m *testing.M) {
	flag.StringVar(&repoRootDir, "repo-root", "", "Root directory of the repository")
	flag.StringVar(&action, "action", "", "Release tooling action to check: "+actionRelease+" or "+actionHashrelease)
	flag.StringVar(&releaseVersion, "release-version", "", "Version for the release")
	flag.StringVar(&operatorVersion, "operator-version", "", "Version for Tigera operator")
	flag.StringVar(&flannelVersion, "flannel-version", "", "Version for flannel; empty skips the flannel check")
	flag.StringVar(&chartVersion, "chart-version", "", "Helm chart version; empty means the release version")
	flag.StringVar(&helmRelease, "helm-release", "", "Suffix the chart download file names carry after the chart version")
	flag.StringVar(&githubRepo.Owner, "github-org", defaults.ProjectCalicoOrg, "GitHub organization")
	flag.StringVar(&githubRepo.Name, "github-repo", defaults.CalicoRepoName, "GitHub repository")
	flag.StringVar(&githubRemote, "github-repo-remote", defaults.Remote(), "GitHub repository remote")
	flag.StringVar(&images, "images", "", "List of images to check")
	flag.Var(&registries, "registry", "Registry the images were published to; repeat for each")
	flag.StringVar(&operatorRegistry, "operator-registry", registry.DefaultOperatorRegistry, "Registry the operator was published to")
	flag.StringVar(&operatorImage, "operator-image", operator.Image, "Image path of the operator within its registry")
	flag.Var(&helmRegistries, "helm-registry", "OCI registry the charts were published to; repeat for each, none skips the OCI check")
	flag.StringVar(&downloadURL, "download-url", "", "Base URL of the release files; empty means the GitHub release")
	flag.StringVar(&chartIndexURL, "chart-index-url", "", "Helm chart repository URL; empty skips the index check")
	flag.BoolVar(&skipImages, "skip-images", false, "Skip the product image checks")
	flag.BoolVar(&skipOperator, "skip-operator", false, "Skip the operator image checks")
	flag.BoolVar(&skipCharts, "skip-charts", false, "Skip the Helm chart checks")
	flag.BoolVar(&skipGitHubRelease, "skip-github-release", false, "Skip the checks that need the GitHub release published")
	os.Exit(m.Run())
}

var runWhen = func(t testing.TB, skip bool, actions ...string) {
	t.Helper()
	switch action {
	case "":
		t.Fatal("no -action given")
	case actionRelease, actionHashrelease:
	default:
		t.Fatalf("unknown -action %q", action)
	}
	if !slices.Contains(actions, action) {
		t.Skipf("not checked for %s", action)
	}
	if skip {
		t.Skip("skipped by its -skip flag")
	}
}

func checkVersion(t testing.TB, version string) {
	t.Helper()
	if version == "" {
		t.Fatal("No version provided")
	}
}

func checkImages(t testing.TB, images string) {
	t.Helper()
	if images == "" {
		t.Fatal("No images provided")
	}
	if slices.ContainsFunc(parseImages(images, releaseVersion), func(i imageEntry) bool { return i.name == registry.OperatorImage }) {
		t.Fatal("Operator images are checked separately, do not include in list of images to check")
	}
}

type imageEntry struct {
	name, version string
}

// parseImages reads a comma-separated -images list. An image built outside
// the product carries its own version as name:version.
func parseImages(images, defaultVersion string) []imageEntry {
	var out []imageEntry
	for entry := range strings.SplitSeq(images, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		name, ver, ok := strings.Cut(entry, ":")
		if !ok {
			ver = defaultVersion
		}
		out = append(out, imageEntry{name: name, version: ver})
	}
	return out
}

func TestParseImages(t *testing.T) {
	got := parseImages("node,,addon:v1.2.3", "v3.31.0")
	want := []imageEntry{{name: "node", version: "v3.31.0"}, {name: "addon", version: "v1.2.3"}}
	if !slices.Equal(got, want) {
		t.Errorf("parseImages = %v, want %v", got, want)
	}
}

func checkRegistries(t testing.TB) {
	t.Helper()
	if len(registries) == 0 {
		t.Fatal("No registry provided")
	}
}

func checkRepoRoot(t testing.TB, root string) {
	t.Helper()
	if root == "" {
		t.Fatal("No repo root provided")
	}
	if _, err := os.Stat(filepath.Join(root, "release")); err != nil {
		t.Fatalf("Invalid repo root %q: %v", root, err)
	}
}

// chartFileName is a chart's download file. helm pull names its file from
// Chart.yaml instead, which carries no suffix.
func chartFileName(chart string) string {
	return charts.FileName(chart, charts.Version(chartTag(), helmRelease))
}

func chartTag() string {
	if chartVersion != "" {
		return chartVersion
	}
	return releaseVersion
}

func downloadFile(name string) string {
	if downloadURL == "" {
		return githubRepo.DownloadURL(releaseVersion, name)
	}
	return strings.TrimSuffix(downloadURL, "/") + "/" + name
}

type stringList []string

func (s *stringList) String() string { return strings.Join(*s, ",") }

func (s *stringList) Set(v string) error {
	*s = append(*s, v)
	return nil
}
