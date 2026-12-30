// Package charttest uses 'helm template' to render the helm package with various input values,
// unmarshals the resulting yaml into kubernetes resource types, and then tests that the correct fields
// are set accordingly.
package charttest

import (
	"fmt"
	"path/filepath"
	"slices"
	"testing"

	"github.com/gruntwork-io/terratest/modules/helm"
	"github.com/gruntwork-io/terratest/modules/k8s"
	. "github.com/onsi/gomega"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
)

func TestOperatorImagePullSecrets(t *testing.T) {
	anySecret := func(s corev1.Secret) bool { return s.Kind == "Secret" }
	anyServiceAccount := func(sa corev1.ServiceAccount) bool { return sa.Kind == "ServiceAccount" }

	t.Run("image pull secrets", func(t *testing.T) {
		t.Run("using toplevel config field", func(t *testing.T) {
			opts := &helm.Options{
				SetValues: map[string]string{
					"imagePullSecrets.my-secret": "secret1",
				},
			}

			t.Run("sets imagePullSecrets on serviceaccount", func(t *testing.T) {
				g := NewWithT(t)

				serviceAccounts, err := renderObjects(t, opts, anyServiceAccount)
				g.Expect(err).ToNot(HaveOccurred())
				g.Expect(serviceAccounts).To(HaveLen(1))
				g.Expect(serviceAccounts[0].ImagePullSecrets).To(ConsistOf(
					corev1.LocalObjectReference{Name: "my-secret"},
				))
			})

			t.Run("creates a secret", func(t *testing.T) {
				g := NewWithT(t)

				secrets, err := renderObjects(t, opts, anySecret)
				g.Expect(err).ToNot(HaveOccurred())
				g.Expect(secrets).To(HaveLen(1))
				g.Expect(secrets[0].Name).To(Equal("my-secret"))
				g.Expect(secrets[0].Data).To(Equal(map[string][]byte{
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

				serviceAccounts, err := renderObjects(t, opts, anyServiceAccount)
				g.Expect(err).ToNot(HaveOccurred())
				g.Expect(serviceAccounts).To(HaveLen(1))
				g.Expect(serviceAccounts[0].ImagePullSecrets).To(ConsistOf(
					corev1.LocalObjectReference{Name: "my-secret"},
				))
			})

			t.Run("does not create a secret", func(t *testing.T) {
				g := NewWithT(t)
				secrets, err := renderObjects(t, opts, anySecret)
				g.Expect(err).ToNot(HaveOccurred())
				g.Expect(secrets).To(BeEmpty())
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

				serviceAccounts, err := renderObjects(t, opts, anyServiceAccount)
				g.Expect(err).ToNot(HaveOccurred())
				g.Expect(serviceAccounts).To(HaveLen(1))
				g.Expect(serviceAccounts[0].ImagePullSecrets).To(ConsistOf(
					corev1.LocalObjectReference{Name: "secret-1"},
					corev1.LocalObjectReference{Name: "secret-2"},
				))
			})

			t.Run("only creates a secret for the toplevel secret", func(t *testing.T) {
				g := NewWithT(t)

				secrets, err := renderObjects(t, opts, anySecret)
				g.Expect(err).ToNot(HaveOccurred())
				g.Expect(secrets).To(HaveLen(1))
				g.Expect(secrets[0].Name).To(Equal("secret-1"))
				g.Expect(secrets[0].Data).To(Equal(map[string][]byte{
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

func TestOperatorServiceAccountNaming(t *testing.T) {
	const (
		operatorName = "tigera-operator"
		secretsName  = "tigera-operator-secrets"
	)

	for _, ns := range []string{
		"tigera-operator",
		"tigera-operator-enterprise",
		"tigera-operator-some-other-namespace",
	} {
		t.Run("namespace="+ns, func(t *testing.T) {
			g := NewWithT(t)
			opts := &helm.Options{KubectlOptions: k8s.NewKubectlOptions("", "", ns)}

			serviceAccounts, err := renderObjects(t, opts, isServiceAccount)
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(serviceAccounts).To(HaveLen(1))
			g.Expect(serviceAccounts[0].Name).To(Equal(operatorName),
				"ServiceAccount name must not follow the release namespace")
			g.Expect(serviceAccounts[0].Namespace).To(Equal(ns))

			deploys, err := renderObjects(t, opts, isDeployment)
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(deploys).To(HaveLen(1))
			g.Expect(deploys[0].Name).To(Equal(operatorName))
			g.Expect(deploys[0].Namespace).To(Equal(ns))
			g.Expect(deploys[0].Spec.Template.Spec.ServiceAccountName).To(Equal(serviceAccounts[0].Name),
				"Deployment must run as the ServiceAccount this chart creates")

			wantSubject := rbacv1.Subject{Kind: "ServiceAccount", Name: serviceAccounts[0].Name, Namespace: ns}

			roleBindings, err := renderObjects(t, opts, isRoleBinding)
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(roleBindings).To(HaveLen(1))
			g.Expect(roleBindings[0].Name).To(Equal(secretsName))
			g.Expect(roleBindings[0].Namespace).To(Equal(ns))
			g.Expect(roleBindings[0].Subjects).To(ConsistOf(wantSubject))

			clusterRoleBindings, err := renderObjects(t, opts, isClusterRoleBinding)
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(clusterRoleBindings).To(HaveLen(1))
			g.Expect(clusterRoleBindings[0].Subjects).To(ConsistOf(wantSubject))

			jobs, err := renderObjects(t, opts, isJob)
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(jobs).To(HaveLen(1), "the pre-delete uninstall hook")
			g.Expect(jobs[0].Name).To(Equal("tigera-operator-uninstall"))
			g.Expect(jobs[0].Spec.Template.Spec.ServiceAccountName).To(Equal(serviceAccounts[0].Name))

			clusterRoles, err := renderObjects(t, opts, isClusterRole)
			g.Expect(err).NotTo(HaveOccurred())

			i := slices.IndexFunc(clusterRoles, func(cr rbacv1.ClusterRole) bool { return cr.Name == clusterRoleBindings[0].RoleRef.Name })
			g.Expect(i).To(BeNumerically(">=", 0))
			g.Expect(finalizerResourceNames(clusterRoles[i])).To(ConsistOf(deploys[0].Name),
				"deployments/finalizers resourceNames must name the Deployment, not the namespace")

		})
	}
}

func TestOperatorDeploymentStrategy(t *testing.T) {
	t.Run("leaves strategy unset by default", func(t *testing.T) {
		g := NewWithT(t)

		deploys, err := renderObjects(t, &helm.Options{}, isDeployment)
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(deploys).To(HaveLen(1))
		g.Expect(deploys[0].Spec.Strategy).To(Equal(appsv1.DeploymentStrategy{}))
	})

	t.Run("renders a configured strategy", func(t *testing.T) {
		g := NewWithT(t)
		opts := &helm.Options{
			SetValues: map[string]string{
				"strategy.type":                         "RollingUpdate",
				"strategy.rollingUpdate.maxSurge":       "0",
				"strategy.rollingUpdate.maxUnavailable": "1",
			},
		}

		deploys, err := renderObjects(t, opts, isDeployment)
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(deploys).To(HaveLen(1))
		maxSurge := intstr.FromInt32(0)
		maxUnavailable := intstr.FromInt32(1)
		g.Expect(deploys[0].Spec.Strategy).To(Equal(appsv1.DeploymentStrategy{
			Type: appsv1.RollingUpdateDeploymentStrategyType,
			RollingUpdate: &appsv1.RollingUpdateDeployment{
				MaxSurge:       &maxSurge,
				MaxUnavailable: &maxUnavailable,
			},
		}))
	})
}

func TestOperatorPreDeleteHook(t *testing.T) {
	const uninstallTemplate = "templates/tigera-operator/00-uninstall.yaml"

	t.Run("renders the uninstall Job as a pre-delete hook by default", func(t *testing.T) {
		g := NewWithT(t)

		jobs, err := renderObjects(t, &helm.Options{}, isJob)
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(jobs).To(HaveLen(1))
		g.Expect(jobs[0].Name).To(Equal("tigera-operator-uninstall"))
		g.Expect(jobs[0].Annotations).To(HaveKeyWithValue("helm.sh/hook", "pre-delete"))
		g.Expect(jobs[0].Spec.Template.Spec.Containers).To(HaveLen(1))
		g.Expect(jobs[0].Spec.Template.Spec.Containers[0].Args).To(Equal([]string{"-pre-delete"}))
	})

	t.Run("renders no Job when disabled", func(t *testing.T) {
		g := NewWithT(t)
		opts := &helm.Options{
			SetValues: map[string]string{"preDeleteHook.enabled": "false"},
		}

		jobs, err := renderObjects(t, opts, isJob)
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(jobs).To(BeEmpty())

		// renderObjects skips a leftover fragment with no kind, so also check the template renders nothing.
		chartDir, err := filepath.Abs("../tigera-operator")
		g.Expect(err).NotTo(HaveOccurred())
		_, err = helm.RenderTemplateE(t, opts, chartDir, "tigera-operator", []string{uninstallTemplate})
		g.Expect(err).To(MatchError(ContainSubstring("could not find template")))
	})

	// Values templated by GitOps tools often arrive as the string "false".
	t.Run("renders no Job when disabled with the string false", func(t *testing.T) {
		g := NewWithT(t)
		opts := &helm.Options{
			SetStrValues: map[string]string{"preDeleteHook.enabled": "false"},
		}

		jobs, err := renderObjects(t, opts, isJob)
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(jobs).To(BeEmpty())
	})

	// helm upgrade --reuse-values renders with the previous chart's values, which may not have the key.
	t.Run("keeps the Job when the key is missing", func(t *testing.T) {
		g := NewWithT(t)
		opts := &helm.Options{
			SetValues: map[string]string{"preDeleteHook": "null"},
		}

		jobs, err := renderObjects(t, opts, isJob)
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(jobs).To(HaveLen(1))
		g.Expect(jobs[0].Name).To(Equal("tigera-operator-uninstall"))
	})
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
	installs, err := renderObjects(t, options, func(o map[string]any) bool { return o["kind"] == "Installation" })
	if err != nil {
		return nil, err
	}
	if len(installs) != 1 {
		return nil, fmt.Errorf("expected 1 Installation, got %d", len(installs))
	}
	spec, ok := installs[0]["spec"].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("no spec in rendered Installation %v", installs[0])
	}
	return spec, nil
}

// renderOperatorArgs renders the chart and returns the tigera-operator container's arguments,
// so a test can check the flags the operator starts with.
func renderOperatorArgs(t *testing.T, options *helm.Options) ([]string, error) {
	deploys, err := renderObjects(t, options, isDeployment)
	if err != nil {
		return nil, err
	}
	for _, d := range deploys {
		for _, c := range d.Spec.Template.Spec.Containers {
			if c.Name == "tigera-operator" {
				return c.Args, nil
			}
		}
	}
	return nil, fmt.Errorf("no tigera-operator container in %d rendered Deployments", len(deploys))
}

func finalizerResourceNames(cr rbacv1.ClusterRole) []string {
	var names []string
	for _, rule := range cr.Rules {
		if slices.Contains(rule.Resources, "deployments/finalizers") {
			names = append(names, rule.ResourceNames...)
		}
	}
	return names
}
