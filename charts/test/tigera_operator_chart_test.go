// Package charttest uses 'helm template' to render the helm package with various input values,
// unmarshals the resulting yaml into kubernetes resource types, and then tests that the correct fields
// are set accordingly.
package charttest

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gruntwork-io/terratest/modules/helm"
	. "github.com/onsi/gomega"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
)

func TestTigeraOperatorHelmChart(t *testing.T) {
	t.Run("image pull secrets", func(t *testing.T) {
		t.Run("using toplevel config field", func(t *testing.T) {
			opts := &helm.Options{
				SetValues: map[string]string{
					"imagePullSecrets.my-secret": "secret1",
				},
			}

			t.Run("sets imagePullSecrets on serviceaccount", func(t *testing.T) {
				g := NewWithT(t)
				var serviceAccount corev1.ServiceAccount
				err := renderChartResource(t, opts, "templates/tigera-operator/02-serviceaccount-tigera-operator.yaml", &serviceAccount)
				g.Expect(err).To(HaveOccurred())
				g.Expect(serviceAccount.ImagePullSecrets).To(ConsistOf(
					corev1.LocalObjectReference{Name: "my-secret"},
				))
			})

			t.Run("creates a secret", func(t *testing.T) {
				g := NewWithT(t)
				var secret corev1.Secret
				err := renderChartResource(t, opts, "templates/tigera-operator/01-imagepullsecret.yaml", &secret)
				g.Expect(err).To(HaveOccurred())
				g.Expect(secret.Name).To(Equal("my-secret"))
				g.Expect(secret.Data).To(Equal(map[string][]byte{
					".dockerconfigjson": []byte("secret1"),
				}))
			})
		})

		t.Run("using installation's config field", func(t *testing.T) {
			opts := &helm.Options{
				SetValues: map[string]string{
					"installation.imagePullSecrets[0].name": "my-secret",
				},
			}

			t.Run("sets imagePullSecrets on serviceaccount", func(t *testing.T) {
				g := NewWithT(t)
				var serviceAccount corev1.ServiceAccount
				err := renderChartResource(t, opts, "templates/tigera-operator/02-serviceaccount-tigera-operator.yaml", &serviceAccount)
				g.Expect(err).To(HaveOccurred())
				g.Expect(serviceAccount.ImagePullSecrets).To(ConsistOf(
					corev1.LocalObjectReference{Name: "my-secret"},
				))
			})

			t.Run("does not create a secret", func(t *testing.T) {
				g := NewWithT(t)
				// assert an error occurred. no other way to assert "file was not rendered"
				err := renderChartResource(t, opts, "templates/tigera-operator/01-imagepullsecret.yaml", &corev1.Secret{})
				g.Expect(err).To(HaveOccurred())
			})
		})

		t.Run("using both toplevel and installation fields", func(t *testing.T) {
			opts := &helm.Options{
				SetValues: map[string]string{
					"imagePullSecrets.secret-1":             "secret1",
					"installation.imagePullSecrets[0].name": "secret-2",
				},
			}

			t.Run("sets both imagePullSecrets on serviceaccount", func(t *testing.T) {
				g := NewWithT(t)
				var serviceAccount corev1.ServiceAccount
				err := renderChartResource(t, opts, "templates/tigera-operator/02-serviceaccount-tigera-operator.yaml", &serviceAccount)
				g.Expect(err).ToNot(HaveOccurred())
				g.Expect(serviceAccount.ImagePullSecrets).To(ConsistOf(
					corev1.LocalObjectReference{Name: "secret-1"},
					corev1.LocalObjectReference{Name: "secret-2"},
				))
			})

			t.Run("only creates a secret for the toplevel secret", func(t *testing.T) {
				g := NewWithT(t)
				var secret corev1.Secret
				err := renderChartResource(t, opts, "templates/tigera-operator/01-imagepullsecret.yaml", &secret)
				g.Expect(err).ToNot(HaveOccurred())
				g.Expect(secret.Name).To(Equal("secret-1"))
				g.Expect(secret.Data).To(Equal(map[string][]byte{
					".dockerconfigjson": []byte("secret1"),
				}))
			})
		})
	})
}

func renderChartResource(t *testing.T, options *helm.Options, templatePath string, into any) error {
	helmChartPath, err := filepath.Abs("../tigera-operator")
	Expect(err).ToNot(HaveOccurred())

	output, err := helm.RenderTemplateE(t, options, helmChartPath, "tigera-operator", []string{templatePath})
	if err != nil {
		return err
	}
	helm.UnmarshalK8SYaml(t, output, &into)
	return nil
}

func TestOperatorZapDevelFlag(t *testing.T) {
	t.Run("renders false by default", func(t *testing.T) {
		g := NewWithT(t)

		args, err := renderOperatorArgs(t, &helm.Options{})
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(args).To(ContainElement("-zap-devel=false"))
	})

	// Guards the default against overriding a value the user set.
	t.Run("renders true when enabled", func(t *testing.T) {
		g := NewWithT(t)
		opts := &helm.Options{
			SetValues: map[string]string{"zapDevel": "true"},
		}

		args, err := renderOperatorArgs(t, opts)
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(args).To(ContainElement("-zap-devel=true"))
	})

	// helm upgrade --reuse-values from a release older than zapDevel renders without the key,
	// and the operator exits on an empty -zap-devel flag.
	t.Run("renders false when the key is missing", func(t *testing.T) {
		g := NewWithT(t)
		opts := &helm.Options{
			SetValues: map[string]string{"zapDevel": "null"},
		}

		args, err := renderOperatorArgs(t, opts)
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(args).To(ContainElement("-zap-devel=false"))
	})
}

// renderOperatorArgs renders the operator Deployment and returns the tigera-operator container's arguments,
// so a test can check the flags the operator starts with.
func renderOperatorArgs(t *testing.T, options *helm.Options) ([]string, error) {
	// Render directly rather than through renderChartResource, which asserts with the global Gomega.
	chartDir, err := filepath.Abs("../tigera-operator")
	if err != nil {
		return nil, err
	}
	output, err := helm.RenderTemplateE(t, options, chartDir, "tigera-operator", []string{"templates/tigera-operator/02-tigera-operator.yaml"})
	if err != nil {
		return nil, err
	}
	var deploy appsv1.Deployment
	helm.UnmarshalK8SYaml(t, output, &deploy)
	for _, c := range deploy.Spec.Template.Spec.Containers {
		if c.Name == "tigera-operator" {
			return c.Args, nil
		}
	}
	return nil, fmt.Errorf("no tigera-operator container in the rendered Deployment")
}

func TestInstallationKubernetesProvider(t *testing.T) {
	// Helm 4 applies server-side, so rendering an empty provider conflicts with the
	// value that operators up to v3.33 detect and write to the spec.
	t.Run("leaves the provider out by default", func(t *testing.T) {
		g := NewWithT(t)

		spec, err := renderInstallationSpec(t, &helm.Options{})
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(spec).To(HaveKey("kubeletVolumePluginPath"))
		g.Expect(spec).NotTo(HaveKey("kubernetesProvider"))
	})

	t.Run("renders a configured provider", func(t *testing.T) {
		g := NewWithT(t)
		opts := &helm.Options{
			SetValues: map[string]string{"installation.kubernetesProvider": "EKS"},
		}

		spec, err := renderInstallationSpec(t, opts)
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(spec).To(HaveKeyWithValue("kubernetesProvider", "EKS"))
	})
}

// renderInstallationSpec returns the Installation's spec untyped, so a test can tell an
// empty field from a missing one.
func renderInstallationSpec(t *testing.T, options *helm.Options) (map[string]any, error) {
	chartDir, err := filepath.Abs("../tigera-operator")
	if err != nil {
		return nil, err
	}
	output, err := helm.RenderTemplateE(t, options, chartDir, "tigera-operator", []string{"templates/crs/custom-resources.yaml"})
	if err != nil {
		return nil, err
	}
	for _, doc := range strings.Split(output, "\n---\n") {
		var obj map[string]any
		if err := helm.UnmarshalK8SYamlE(t, doc, &obj); err != nil {
			return nil, err
		}
		if obj["kind"] != "Installation" {
			continue
		}
		spec, ok := obj["spec"].(map[string]any)
		if !ok {
			return nil, fmt.Errorf("no spec in rendered Installation %v", obj)
		}
		return spec, nil
	}
	return nil, fmt.Errorf("no Installation in the rendered chart")
}
