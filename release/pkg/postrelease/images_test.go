package postrelease

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"go.yaml.in/yaml/v3"

	"github.com/projectcalico/calico/release/internal/command"
	"github.com/projectcalico/calico/release/internal/operatorimages"
	"github.com/projectcalico/calico/release/internal/outputs"
	"github.com/projectcalico/calico/release/internal/pinnedversion"
	"github.com/projectcalico/calico/release/internal/registry"
)

var excludeImageArch = map[string][]string{
	"envoy-proxy":       {"ppc64le", "s390x"},
	"istio-install-cni": {"ppc64le", "s390x"},
	"istio-pilot":       {"ppc64le", "s390x"},
	"istio-proxyv2":     {"ppc64le", "s390x"},
	"istio-ztunnel":     {"ppc64le", "s390x"},
	"whisker":           {"ppc64le", "s390x"},
}

func TestImages(t *testing.T) {
	t.Parallel()
	runWhen(t, skipImages, actionRelease, actionHashrelease)

	checkVersion(t, releaseVersion)
	checkImages(t, images)
	checkRegistries(t)
	imgs := parseImages(images, releaseVersion)

	t.Run("calico", func(t *testing.T) {
		t.Parallel()
		for _, reg := range registries {
			t.Run(reg, func(t *testing.T) {
				for _, img := range imgs {
					t.Run(img.name, func(t *testing.T) {
						ref := fmt.Sprintf("%s/%s:%s", reg, img.name, img.version)
						checkImage(t, ref)
						if strings.HasSuffix(img.name, "windows") {
							return
						}
						for _, arch := range product.ImageArches {
							if slices.Contains(excludeImageArch[img.name], arch) {
								continue
							}
							t.Run(arch, func(t *testing.T) {
								checkImage(t, ref+"-"+arch)
							})
						}
					})
				}
			})
		}
	})

	t.Run("flannel", func(t *testing.T) {
		t.Parallel()
		if flannelVersion == "" {
			t.Skip("no -flannel-version given")
		}
		f := pinnedversion.FlannelComponent
		checkImage(t, fmt.Sprintf("%s/%s:%s", f.Registry, f.Image, flannelVersion))
	})

	t.Run("metadata", func(t *testing.T) {
		t.Parallel()
		runWhen(t, skipGitHubRelease && downloadURL == "", actionRelease, actionHashrelease)
		var want []string
		for _, img := range imgs {
			want = append(want, fmt.Sprintf("%s/%s:%s", registries[0], img.name, img.version))
		}
		want = append(want, fqOperatorImage(t))
		if flannelVersion != "" {
			f := pinnedversion.FlannelComponent
			want = append(want, fmt.Sprintf("%s/%s:%s", f.Registry, f.Image, flannelVersion))
		}

		metadataURL := downloadFile(outputs.MetadataFileName)
		resp, err := http.Get(metadataURL)
		if err != nil {
			t.Fatalf("fetching %s: %v", metadataURL, err)
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("fetching %s: %s", metadataURL, resp.Status)
		}
		var m outputs.Metadata
		if err := yaml.NewDecoder(resp.Body).Decode(&m); err != nil {
			t.Fatalf("decoding %s: %v", metadataURL, err)
		}
		if diff := cmp.Diff(want, m.Images, cmpopts.SortSlices(func(a, b string) bool { return a < b })); diff != "" {
			t.Errorf("images in metadata do not match (-want +got):\n%s", diff)
		}
	})
}

func TestOperator(t *testing.T) {
	t.Parallel()
	runWhen(t, skipOperator, actionRelease, actionHashrelease)

	ref := fqOperatorImage(t)

	t.Run("image", func(t *testing.T) {
		t.Parallel()
		checkImage(t, ref)
		for _, arch := range product.ImageArches {
			t.Run(arch, func(t *testing.T) {
				checkImage(t, ref+"-"+arch)
			})
		}
	})

	t.Run("printed images", func(t *testing.T) {
		t.Parallel()
		checkImages(t, images)
		checkRegistries(t)

		if _, err := command.Runner(commandRunner).Run("docker", []string{"pull", ref}); err != nil {
			t.Fatalf("pulling %s: %v", ref, err)
		}
		printFlag := "--print-images=" + product.PrintImagesMode
		out, err := command.Runner(commandRunner).Run("docker", []string{"run", "--rm", ref, printFlag})
		if err != nil {
			t.Fatalf("running %s %s: %v\n%s", ref, printFlag, err, out)
		}
		var names []string
		for _, img := range parseImages(images, releaseVersion) {
			names = append(names, img.name)
		}
		if err := operatorimages.CheckPrinted(out, registries, names); err != nil {
			t.Fatalf("%s %s: %v", ref, printFlag, err)
		}
	})
}

func fqOperatorImage(t testing.TB) string {
	t.Helper()
	checkVersion(t, operatorVersion)
	return fmt.Sprintf("%s/%s:%s", operatorRegistry, operatorImage, operatorVersion)
}

// checkImage reports a missing image without stopping, so the caller's other
// checks still run.
func checkImage(t testing.TB, ref string) {
	t.Helper()
	ok, err := registry.CheckImage(ref)
	if err != nil {
		t.Errorf("checking %s: %v", ref, err)
	} else if !ok {
		t.Errorf("%s not found", ref)
	}
}
