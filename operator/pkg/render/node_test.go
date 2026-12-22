// Copyright (c) 2019-2026 Tigera, Inc. All rights reserved.
//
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

package render_test

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"github.com/onsi/gomega/gstruct"
	v3 "github.com/projectcalico/api/pkg/apis/projectcalico/v3"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	operatorv1 "github.com/projectcalico/calico/operator/api/v1"
	"github.com/projectcalico/calico/operator/pkg/apis"
	"github.com/projectcalico/calico/operator/pkg/common"
	"github.com/projectcalico/calico/operator/pkg/components"
	"github.com/projectcalico/calico/operator/pkg/controller/certificatemanager"
	"github.com/projectcalico/calico/operator/pkg/controller/k8sapi"
	ctrlrfake "github.com/projectcalico/calico/operator/pkg/ctrlruntime/client/fake"
	"github.com/projectcalico/calico/operator/pkg/render"
	rmeta "github.com/projectcalico/calico/operator/pkg/render/common/meta"
	rtest "github.com/projectcalico/calico/operator/pkg/render/common/test"
	tls2 "github.com/projectcalico/calico/operator/pkg/tls"
	"github.com/projectcalico/calico/operator/pkg/tls/certificatemanagement"
)

var (
	bgpEnabled        = operatorv1.BGPEnabled
	bgpDisabled       = operatorv1.BGPDisabled
	logSeverity       = operatorv1.LogLevelDebug
	logFileMaxAgeDays = uint32(5)
	logFileMaxCount   = uint32(5)
	logFileMaxSize    = resource.MustParse("1Mi")
)

var _ = Describe("Node rendering tests", func() {
	type testConf struct {
		EnableIPv4 bool
		EnableIPv6 bool
	}
	for _, testConfig := range []testConf{
		{true, false},
		{false, true},
		{true, true},
	} {
		enableIPv4 := testConfig.EnableIPv4
		enableIPv6 := testConfig.EnableIPv6
		Describe(fmt.Sprintf("IPv4 enabled: %v, IPv6 enabled: %v", enableIPv4, enableIPv6), func() {
			var defaultInstance *operatorv1.InstallationSpec
			var typhaNodeTLS *render.TyphaNodeTLS
			var k8sServiceEp k8sapi.ServiceEndpoint
			one := intstr.FromInt32(1)
			defaultNumExpectedResources := 10
			const defaultClusterDomain = "svc.cluster.local"
			var defaultMode int32 = 420
			var cfg render.NodeConfiguration
			var cli client.Client

			BeforeEach(func() {
				ff := true
				hp := operatorv1.HostPortsEnabled
				miMode := operatorv1.MultiInterfaceModeNone
				defaultInstance = &operatorv1.InstallationSpec{
					CNI: &operatorv1.CNISpec{
						Type: "Calico",
						IPAM: &operatorv1.IPAMSpec{Type: "Calico"},
					},
					CalicoNetwork: &operatorv1.CalicoNetworkSpec{
						BGP:                        &bgpEnabled,
						IPPools:                    []operatorv1.IPPool{},
						NodeAddressAutodetectionV4: &operatorv1.NodeAddressAutodetection{},
						NodeAddressAutodetectionV6: &operatorv1.NodeAddressAutodetection{},
						HostPorts:                  &hp,
						MultiInterfaceMode:         &miMode,
					},
					NodeUpdateStrategy: appsv1.DaemonSetUpdateStrategy{
						RollingUpdate: &appsv1.RollingUpdateDaemonSet{
							MaxUnavailable: &one,
						},
					},
					Logging: &operatorv1.Logging{
						CNI: &operatorv1.CNILogging{
							LogSeverity:       &logSeverity,
							LogFileMaxSize:    &logFileMaxSize,
							LogFileMaxAgeDays: &logFileMaxAgeDays,
							LogFileMaxCount:   &logFileMaxCount,
						},
					},
				}
				if enableIPv4 {
					defaultInstance.CalicoNetwork.IPPools = append(defaultInstance.CalicoNetwork.IPPools, operatorv1.IPPool{CIDR: "192.168.1.0/16"})
					defaultInstance.CalicoNetwork.NodeAddressAutodetectionV4 = &operatorv1.NodeAddressAutodetection{FirstFound: &ff}
				}
				if enableIPv6 {
					defaultInstance.CalicoNetwork.IPPools = append(defaultInstance.CalicoNetwork.IPPools, operatorv1.IPPool{CIDR: "2001:db8:1::/122"})
					defaultInstance.CalicoNetwork.NodeAddressAutodetectionV6 = &operatorv1.NodeAddressAutodetection{FirstFound: &ff}
				}
				scheme := runtime.NewScheme()
				Expect(apis.AddToScheme(scheme, false)).NotTo(HaveOccurred())
				cli = ctrlrfake.DefaultFakeClientBuilder(scheme).Build()

				certificateManager, err := certificatemanager.Create(cli, nil, clusterDomain, common.OperatorNamespace(), certificatemanager.AllowCACreation())
				Expect(err).NotTo(HaveOccurred())

				// Create a dummy secret to pass as input.
				typhaNodeTLS = getTyphaNodeTLS(cli, certificateManager)

				// Dummy service endpoint for k8s API.
				k8sServiceEp = k8sapi.ServiceEndpoint{}

				defaultCNIConfDir, defaultCNIBinDir := render.DefaultCNIDirectories(defaultInstance.KubernetesProvider)
				defaultInstance.CNI.ConfDir, defaultInstance.CNI.BinDir = &defaultCNIConfDir, &defaultCNIBinDir

				// Create a default configuration.
				cfg = render.NodeConfiguration{
					K8sServiceEp:       k8sServiceEp,
					Installation:       defaultInstance,
					TLS:                typhaNodeTLS,
					ClusterDomain:      defaultClusterDomain,
					FelixConfiguration: &v3.FelixConfiguration{Spec: v3.FelixConfigurationSpec{HealthPort: ptr.To(9099)}},
					IPPools:            defaultInstance.CalicoNetwork.IPPools,
				}
			})

			It("should render SecurityContextConstrains properly when provider is OpenShift", func() {
				cfg.Installation.KubernetesProvider = operatorv1.ProviderOpenShift
				component := render.Node(&cfg)
				Expect(component.ResolveImages(nil)).To(BeNil())
				resources, _ := component.Objects()

				role := rtest.GetResource(resources, "calico-node", "", "rbac.authorization.k8s.io", "v1", "ClusterRole").(*rbacv1.ClusterRole)
				Expect(role.Rules).To(ContainElement(rbacv1.PolicyRule{
					APIGroups:     []string{"security.openshift.io"},
					Resources:     []string{"securitycontextconstraints"},
					Verbs:         []string{"use"},
					ResourceNames: []string{"privileged"},
				}))
			})

			It("should grant calico-node access to the IP pool status subresource", func() {
				component := render.Node(&cfg)
				Expect(component.ResolveImages(nil)).To(BeNil())
				resources, _ := component.Objects()

				role := rtest.GetResource(resources, "calico-node", "", "rbac.authorization.k8s.io", "v1", "ClusterRole").(*rbacv1.ClusterRole)
				Expect(role.Rules).To(ContainElement(rbacv1.PolicyRule{
					APIGroups: []string{"projectcalico.org", "crd.projectcalico.org"},
					Resources: []string{"ippools/status"},
					Verbs:     []string{"update"},
				}))
			})

			It("should remove the AWS VPC CNI's annotation grant when told to", func() {
				cfg.OmitAWSVPCAnnotationsGrant = true
				component := render.Node(&cfg)
				Expect(component.ResolveImages(nil)).To(BeNil())
				resources, toDelete := component.Objects()

				for _, kind := range []string{"ClusterRole", "ClusterRoleBinding"} {
					Expect(rtest.GetResource(resources, "calico-aws-vpc-annotations", "", "rbac.authorization.k8s.io", "v1", kind)).To(BeNil(), kind)
					Expect(rtest.GetResource(toDelete, "calico-aws-vpc-annotations", "", "rbac.authorization.k8s.io", "v1", kind)).NotTo(BeNil(), kind)
				}
			})

			It("should render all resources for a default configuration", func() {
				expectedResources := []struct {
					name    string
					ns      string
					group   string
					version string
					kind    string
				}{
					{name: "calico-node", ns: common.CalicoNamespace, group: "", version: "v1", kind: "ServiceAccount"},
					{name: "calico-node", ns: "", group: "rbac.authorization.k8s.io", version: "v1", kind: "ClusterRole"},
					{name: "calico-node", ns: "", group: "rbac.authorization.k8s.io", version: "v1", kind: "ClusterRoleBinding"},
					{name: "calico-cni-plugin", ns: common.CalicoNamespace, group: "", version: "v1", kind: "ServiceAccount"},
					{name: "calico-cni-plugin", ns: "", group: "rbac.authorization.k8s.io", version: "v1", kind: "ClusterRole"},
					{name: "calico-cni-plugin", ns: "", group: "rbac.authorization.k8s.io", version: "v1", kind: "ClusterRoleBinding"},
					{name: "calico-aws-vpc-annotations", ns: "", group: "rbac.authorization.k8s.io", version: "v1", kind: "ClusterRole"},
					{name: "calico-aws-vpc-annotations", ns: "", group: "rbac.authorization.k8s.io", version: "v1", kind: "ClusterRoleBinding"},
					{name: "cni-config", ns: common.CalicoNamespace, group: "", version: "v1", kind: "ConfigMap"},
					{name: common.NodeDaemonSetName, ns: common.CalicoNamespace, group: "apps", version: "v1", kind: "DaemonSet"},
				}

				defaultInstance.FlexVolumePath = "/usr/libexec/kubernetes/kubelet-plugins/volume/exec/"
				component := render.Node(&cfg)
				Expect(component.ResolveImages(nil)).To(BeNil())
				resources, _ := component.Objects()
				Expect(len(resources)).To(Equal(len(expectedResources)))

				// Should render the correct resources.
				i := 0
				for _, expectedRes := range expectedResources {
					rtest.ExpectResourceTypeAndObjectMetadata(resources[i], expectedRes.name, expectedRes.ns, expectedRes.group, expectedRes.version, expectedRes.kind)
					i++
				}

				// calico-cni-plugin clusterRole should have kubevirt.io PolicyRule for IPAM of KubeVirt workloads.
				cniRole := rtest.GetResource(resources, "calico-cni-plugin", "", "rbac.authorization.k8s.io", "v1", "ClusterRole").(*rbacv1.ClusterRole)
				Expect(cniRole.Rules).To(ContainElement(rbacv1.PolicyRule{
					APIGroups: []string{"kubevirt.io"},
					Resources: []string{"virtualmachineinstances", "virtualmachines"},
					Verbs:     []string{"get"},
				}))

				// The permission protect-cni-annotations.projectcalico.org checks for, so the CNI
				// plugin's own pods/status patch is let through.
				Expect(cniRole.Rules).To(ContainElement(rbacv1.PolicyRule{
					APIGroups: []string{"projectcalico.org"},
					Resources: []string{"cniannotations"},
					Verbs:     []string{"write"},
				}))

				// The CNI plugin may read ClusterInformation but never write it, since flipping
				// datastoreReady locks the cluster and the CNI token is on every node's disk.
				Expect(cniRole.Rules).To(ContainElement(rbacv1.PolicyRule{
					APIGroups: []string{"projectcalico.org", "crd.projectcalico.org"},
					Resources: []string{"clusterinformations"},
					Verbs:     []string{"get"},
				}))
				for _, rule := range cniRole.Rules {
					if slices.Contains(rule.Resources, "clusterinformations") {
						Expect(rule.Verbs).To(ConsistOf("get"))
					}
				}

				// The Windows CNI plugin reads NAT outgoing exclusions to program HNS endpoints.
				Expect(cniRole.Rules).To(ContainElement(rbacv1.PolicyRule{
					APIGroups: []string{"projectcalico.org", "crd.projectcalico.org"},
					Resources: []string{"felixconfigurations"},
					Verbs:     []string{"get"},
				}))

				// The permission protect-cni-annotations.projectcalico.org checks for on the AWS VPC CNI's
				// pod IP annotation, granted to the account AWS runs the CNI under.
				awsRole := rtest.GetResource(resources, "calico-aws-vpc-annotations", "", "rbac.authorization.k8s.io", "v1", "ClusterRole").(*rbacv1.ClusterRole)
				Expect(awsRole.Rules).To(ConsistOf(rbacv1.PolicyRule{
					APIGroups: []string{"projectcalico.org"},
					Resources: []string{"awsvpcannotations"},
					Verbs:     []string{"write"},
				}))
				awsBinding := rtest.GetResource(resources, "calico-aws-vpc-annotations", "", "rbac.authorization.k8s.io", "v1", "ClusterRoleBinding").(*rbacv1.ClusterRoleBinding)
				Expect(awsBinding.RoleRef.Name).To(Equal("calico-aws-vpc-annotations"))
				Expect(awsBinding.Subjects).To(ConsistOf(rbacv1.Subject{Kind: "ServiceAccount", Name: "aws-node", Namespace: "kube-system"}))

				// calico-node never writes these annotations, so its role must not carry it.
				nodeRole := rtest.GetResource(resources, "calico-node", "", "rbac.authorization.k8s.io", "v1", "ClusterRole").(*rbacv1.ClusterRole)
				for _, rule := range nodeRole.Rules {
					Expect(rule.Resources).NotTo(ContainElement("cniannotations"))
				}

				// Check CNI configmap.
				cniCmResource := rtest.GetResource(resources, "cni-config", "calico-system", "", "v1", "ConfigMap")
				Expect(cniCmResource).ToNot(BeNil())
				cniCm := cniCmResource.(*corev1.ConfigMap)
				Expect(cniCm.Data["config"]).To(MatchJSON(fmt.Sprintf(`{
  "name": "k8s-pod-network",
  "cniVersion": "1.0.0",
  "plugins": [
    {
      "type": "calico",
			"calico_api_group": "",
      "policy_setup_timeout_seconds": 0,
      "endpoint_status_dir": "/var/run/calico/endpoint-status",
      "datastore_type": "kubernetes",
      "mtu": 0,
      "require_mtu_file": true,
      "nodename_file_optional": false,
      "log_level": "Debug",
      "log_file_path": "/var/log/calico/cni/cni.log",
      "log_file_max_size": 1,
      "log_file_max_age": 5,
      "log_file_max_count": 5,
      "ipam": {
          "type": "calico-ipam",
          "assign_ipv4" : "%t",
          "assign_ipv6" : "%t"
      },
      "container_settings": {
          "allow_ip_forwarding": false
      },
      "policy": {
          "type": "k8s"
      },
      "kubernetes": {
          "kubeconfig": "__KUBECONFIG_FILEPATH__"
      }
    },
    {"type": "portmap", "snat": true, "capabilities": {"portMappings": true}}
  ]
}`, enableIPv4, enableIPv6)))

				dsResource := rtest.GetResource(resources, "calico-node", "calico-system", "apps", "v1", "DaemonSet")
				Expect(dsResource).ToNot(BeNil())

				// The DaemonSet should have the correct configuration.
				ds := dsResource.(*appsv1.DaemonSet)

				// The pod template should have node critical priority
				Expect(ds.Spec.Template.Spec.PriorityClassName).To(Equal(render.NodePriorityClassName))

				rtest.ExpectEnv(ds.Spec.Template.Spec.Containers[0].Env, "NO_DEFAULT_POOLS", "true")

				// The pod template should have node critical priority
				Expect(ds.Spec.Template.Spec.PriorityClassName).To(Equal(render.NodePriorityClassName))

				// Node image override results in correct image.
				Expect(ds.Spec.Template.Spec.Containers).To(HaveLen(1))
				Expect(ds.Spec.Template.Spec.Containers[0].Image).To(Equal(fmt.Sprintf("quay.io/%s%s:%s", components.CalicoImagePath, components.ComponentCalicoNode.Image, components.ComponentCalicoNode.Version)))

				Expect(*ds.Spec.Template.Spec.Containers[0].SecurityContext.AllowPrivilegeEscalation).To(BeTrue())
				Expect(*ds.Spec.Template.Spec.Containers[0].SecurityContext.Privileged).To(BeTrue())
				Expect(*ds.Spec.Template.Spec.Containers[0].SecurityContext.RunAsGroup).To(BeEquivalentTo(0))
				Expect(*ds.Spec.Template.Spec.Containers[0].SecurityContext.RunAsNonRoot).To(BeFalse())
				Expect(*ds.Spec.Template.Spec.Containers[0].SecurityContext.RunAsUser).To(BeEquivalentTo(0))
				Expect(ds.Spec.Template.Spec.Containers[0].SecurityContext.Capabilities).To(Equal(
					&corev1.Capabilities{
						Drop: []corev1.Capability{"ALL"},
					},
				))
				Expect(ds.Spec.Template.Spec.Containers[0].SecurityContext.SeccompProfile).To(Equal(
					&corev1.SeccompProfile{
						Type: corev1.SeccompProfileTypeRuntimeDefault,
					}))

				verifyInitContainers(ds, defaultInstance)
				// Verify env
				expectedNodeEnv := []corev1.EnvVar{
					{Name: "DATASTORE_TYPE", Value: "kubernetes"},
					{Name: "WAIT_FOR_DATASTORE", Value: "true"},
					{Name: "CALICO_MANAGE_CNI", Value: "true"},
					{Name: "CALICO_IPAM_TYPE", Value: "Calico"},
					{Name: "CALICO_NETWORKING_BACKEND", Value: "bird"},
					{Name: "CALICO_DISABLE_FILE_LOGGING", Value: "false"},
					{Name: "CLUSTER_TYPE", Value: "k8s,operator,bgp"},
					{Name: "FELIX_DEFAULTENDPOINTTOHOSTACTION", Value: "ACCEPT"},
					{Name: "FELIX_HEALTHENABLED", Value: "true"},
					{Name: "FELIX_HEALTHPORT", Value: "9099"},
					{
						Name: "NODENAME",
						ValueFrom: &corev1.EnvVarSource{
							FieldRef: &corev1.ObjectFieldSelector{FieldPath: "spec.nodeName"},
						},
					},
					{
						Name: "NAMESPACE",
						ValueFrom: &corev1.EnvVarSource{
							FieldRef: &corev1.ObjectFieldSelector{FieldPath: "metadata.namespace"},
						},
					},
					{Name: "FELIX_TYPHAK8SNAMESPACE", Value: "calico-system"},
					{Name: "FELIX_TYPHAK8SSERVICENAME", Value: "calico-typha"},
					{Name: "FELIX_TYPHACAFILE", Value: certificatemanagement.TrustedCertBundleMountPath},
					{Name: "FELIX_TYPHACERTFILE", Value: "/node-certs/tls.crt"},
					{Name: "FELIX_TYPHACN", Value: "typha-server"},
					{Name: "FELIX_TYPHAKEYFILE", Value: "/node-certs/tls.key"},
					{Name: "NO_DEFAULT_POOLS", Value: "true"},
				}
				expectedNodeEnv = configureExpectedNodeEnvIPVersions(expectedNodeEnv, defaultInstance, enableIPv4, enableIPv6)
				Expect(ds.Spec.Template.Spec.Containers[0].Env).To(ConsistOf(expectedNodeEnv))
				// Expect the SECURITY_GROUP env variables to not be set
				Expect(ds.Spec.Template.Spec.Containers[0].Env).NotTo(ContainElement(gstruct.MatchFields(gstruct.IgnoreExtras, gstruct.Fields{"Name": Equal("TIGERA_DEFAULT_SECURITY_GROUPS")})))
				Expect(ds.Spec.Template.Spec.Containers[0].Env).NotTo(ContainElement(gstruct.MatchFields(gstruct.IgnoreExtras, gstruct.Fields{"Name": Equal("TIGERA_POD_SECURITY_GROUP")})))

				// Verify volumes.
				fileOrCreate := corev1.HostPathFileOrCreate
				dirOrCreate := corev1.HostPathDirectoryOrCreate
				dirMustExist := corev1.HostPathDirectory
				expectedVols := []corev1.Volume{
					{Name: "lib-modules", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/lib/modules"}}},
					{Name: "var-run-calico", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/var/run/calico", Type: &dirOrCreate}}},
					{Name: "var-lib-calico", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/var/lib/calico", Type: &dirOrCreate}}},
					{Name: "xtables-lock", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/run/xtables.lock", Type: &fileOrCreate}}},
					{Name: "cni-bin-dir", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/opt/cni/bin", Type: &dirOrCreate}}},
					{Name: "cni-net-dir", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/etc/cni/net.d"}}},
					{Name: "var-log-calico", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/var/log/calico", Type: &dirOrCreate}}},
					{Name: "cni-plugins-stage", VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}},
					{Name: "policysync", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/var/run/nodeagent", Type: &dirOrCreate}}},
					{Name: "sys-fs", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/sys/fs", Type: &dirOrCreate}}},
					{Name: "bpffs", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/sys/fs/bpf", Type: &dirMustExist}}},
					{Name: "nodeproc", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/proc"}}},
					{
						Name: "tigera-ca-bundle",
						VolumeSource: corev1.VolumeSource{
							ConfigMap: &corev1.ConfigMapVolumeSource{
								LocalObjectReference: corev1.LocalObjectReference{
									Name: "tigera-ca-bundle",
								},
							},
						},
					},
					{
						Name: render.NodeTLSSecretName,
						VolumeSource: corev1.VolumeSource{
							Secret: &corev1.SecretVolumeSource{
								SecretName:  render.NodeTLSSecretName,
								DefaultMode: &defaultMode,
							},
						},
					},
					{Name: "flexvol-driver-host", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/usr", Type: &dirMustExist}}},
				}
				Expect(ds.Spec.Template.Spec.Volumes).To(ConsistOf(expectedVols))

				// Verify volume mounts.
				expectedNodeVolumeMounts := []corev1.VolumeMount{
					{MountPath: "/lib/modules", Name: "lib-modules", ReadOnly: true},
					{MountPath: "/host/etc/cni/net.d", Name: "cni-net-dir"},
					{MountPath: "/run/xtables.lock", Name: "xtables-lock"},
					{MountPath: "/var/run/calico", Name: "var-run-calico"},
					{MountPath: "/var/lib/calico", Name: "var-lib-calico"},
					{MountPath: "/var/run/nodeagent", Name: "policysync"},
					{MountPath: "/etc/pki/tls/certs", Name: "tigera-ca-bundle", ReadOnly: true},
					{MountPath: "/node-certs", Name: render.NodeTLSSecretName, ReadOnly: true},
					{MountPath: "/var/log/calico", Name: "var-log-calico"},
					{MountPath: "/sys/fs/bpf", Name: "bpffs"},
				}
				Expect(ds.Spec.Template.Spec.Containers[0].VolumeMounts).To(ConsistOf(expectedNodeVolumeMounts))

				// Verify tolerations.
				Expect(ds.Spec.Template.Spec.Tolerations).To(ConsistOf(rmeta.TolerateAll))

				verifyProbesAndLifecycle(ds, false)
			})

			It("should render node correctly for BPF dataplane", func() {
				expectedResources := []struct {
					name    string
					ns      string
					group   string
					version string
					kind    string
				}{
					{name: "calico-node", ns: common.CalicoNamespace, group: "", version: "v1", kind: "ServiceAccount"},
					{name: "calico-node", ns: "", group: "rbac.authorization.k8s.io", version: "v1", kind: "ClusterRole"},
					{name: "calico-node", ns: "", group: "rbac.authorization.k8s.io", version: "v1", kind: "ClusterRoleBinding"},
					{name: "calico-cni-plugin", ns: common.CalicoNamespace, group: "", version: "v1", kind: "ServiceAccount"},
					{name: "calico-cni-plugin", ns: "", group: "rbac.authorization.k8s.io", version: "v1", kind: "ClusterRole"},
					{name: "calico-cni-plugin", ns: "", group: "rbac.authorization.k8s.io", version: "v1", kind: "ClusterRoleBinding"},
					{name: "calico-aws-vpc-annotations", ns: "", group: "rbac.authorization.k8s.io", version: "v1", kind: "ClusterRole"},
					{name: "calico-aws-vpc-annotations", ns: "", group: "rbac.authorization.k8s.io", version: "v1", kind: "ClusterRoleBinding"},
					{name: "cni-config", ns: common.CalicoNamespace, group: "", version: "v1", kind: "ConfigMap"},
					{name: common.NodeDaemonSetName, ns: common.CalicoNamespace, group: "apps", version: "v1", kind: "DaemonSet"},
				}

				defaultInstance.FlexVolumePath = "/usr/libexec/kubernetes/kubelet-plugins/volume/exec/"
				dpBPF := operatorv1.LinuxDataplaneBPF
				defaultInstance.CalicoNetwork.LinuxDataplane = &dpBPF
				component := render.Node(&cfg)
				Expect(component.ResolveImages(nil)).To(BeNil())
				resources, _ := component.Objects()
				Expect(len(resources)).To(Equal(len(expectedResources)))

				// Should render the correct resources.
				i := 0
				for _, expectedRes := range expectedResources {
					rtest.ExpectResourceTypeAndObjectMetadata(resources[i], expectedRes.name, expectedRes.ns, expectedRes.group, expectedRes.version, expectedRes.kind)
					i++
				}

				cniCmResource := rtest.GetResource(resources, "cni-config", "calico-system", "", "v1", "ConfigMap")
				Expect(cniCmResource).ToNot(BeNil())
				cniCm := cniCmResource.(*corev1.ConfigMap)
				Expect(cniCm.Data["config"]).To(MatchJSON(fmt.Sprintf(`{
  "name": "k8s-pod-network",
  "cniVersion": "1.0.0",
  "plugins": [
    {
      "type": "calico",
      "calico_api_group": "",
      "datastore_type": "kubernetes",
      "mtu": 0,
      "require_mtu_file": true,
      "nodename_file_optional": false,
      "log_level": "Debug",
      "log_file_path": "/var/log/calico/cni/cni.log",
      "log_file_max_size": 1,
      "log_file_max_age": 5,
      "log_file_max_count": 5,
      "ipam": {
        "type": "calico-ipam",
        "assign_ipv4": "%t",
        "assign_ipv6": "%t"
      },
      "container_settings": {
        "allow_ip_forwarding": false
      },
      "policy": {
        "type": "k8s"
      },
      "policy_setup_timeout_seconds": 0,
      "endpoint_status_dir": "/var/run/calico/endpoint-status",
      "kubernetes": {
        "kubeconfig": "__KUBECONFIG_FILEPATH__"
      }
    },
    {
      "type": "portmap",
      "snat": true,
      "backend": "nftables",
      "capabilities": {
        "portMappings": true
      }
    }
  ]
}`, enableIPv4, enableIPv6)))

				dsResource := rtest.GetResource(resources, "calico-node", "calico-system", "apps", "v1", "DaemonSet")
				Expect(dsResource).ToNot(BeNil())

				// The DaemonSet should have the correct configuration.
				ds := dsResource.(*appsv1.DaemonSet)

				// The pod template should have node critical priority
				Expect(ds.Spec.Template.Spec.PriorityClassName).To(Equal(render.NodePriorityClassName))

				rtest.ExpectEnv(ds.Spec.Template.Spec.Containers[0].Env, "NO_DEFAULT_POOLS", "true")

				// Node image override results in correct image.
				calicoNodeImage := fmt.Sprintf("quay.io/%s%s:%s", components.CalicoImagePath, components.ComponentCalicoNode.Image, components.ComponentCalicoNode.Version)
				Expect(ds.Spec.Template.Spec.Containers[0].Image).To(Equal(calicoNodeImage))

				verifyInitContainers(ds, defaultInstance)
				// Verify env
				expectedNodeEnv := []corev1.EnvVar{
					{Name: "DATASTORE_TYPE", Value: "kubernetes"},
					{Name: "WAIT_FOR_DATASTORE", Value: "true"},
					{Name: "CALICO_NETWORKING_BACKEND", Value: "bird"},
					{Name: "CALICO_MANAGE_CNI", Value: "true"},
					{Name: "CALICO_IPAM_TYPE", Value: "Calico"},
					{Name: "CALICO_DISABLE_FILE_LOGGING", Value: "false"},
					{Name: "CLUSTER_TYPE", Value: "k8s,operator,bgp"},
					{Name: "FELIX_DEFAULTENDPOINTTOHOSTACTION", Value: "ACCEPT"},
					{Name: "FELIX_HEALTHENABLED", Value: "true"},
					{Name: "FELIX_HEALTHPORT", Value: "9099"},
					{
						Name: "NODENAME",
						ValueFrom: &corev1.EnvVarSource{
							FieldRef: &corev1.ObjectFieldSelector{FieldPath: "spec.nodeName"},
						},
					},
					{
						Name: "NAMESPACE",
						ValueFrom: &corev1.EnvVarSource{
							FieldRef: &corev1.ObjectFieldSelector{FieldPath: "metadata.namespace"},
						},
					},
					{Name: "FELIX_TYPHAK8SNAMESPACE", Value: "calico-system"},
					{Name: "FELIX_TYPHAK8SSERVICENAME", Value: "calico-typha"},
					{Name: "FELIX_TYPHACAFILE", Value: certificatemanagement.TrustedCertBundleMountPath},
					{Name: "FELIX_TYPHACERTFILE", Value: "/node-certs/tls.crt"},
					{Name: "FELIX_TYPHACN", Value: "typha-server"},
					{Name: "FELIX_TYPHAKEYFILE", Value: "/node-certs/tls.key"},
					{Name: "NO_DEFAULT_POOLS", Value: "true"},
				}
				expectedNodeEnv = configureExpectedNodeEnvIPVersions(expectedNodeEnv, defaultInstance, enableIPv4, enableIPv6)
				Expect(ds.Spec.Template.Spec.Containers[0].Env).To(ConsistOf(expectedNodeEnv))
				// Expect the SECURITY_GROUP env variables to not be set
				Expect(ds.Spec.Template.Spec.Containers[0].Env).NotTo(ContainElement(gstruct.MatchFields(gstruct.IgnoreExtras, gstruct.Fields{"Name": Equal("TIGERA_DEFAULT_SECURITY_GROUPS")})))
				Expect(ds.Spec.Template.Spec.Containers[0].Env).NotTo(ContainElement(gstruct.MatchFields(gstruct.IgnoreExtras, gstruct.Fields{"Name": Equal("TIGERA_POD_SECURITY_GROUP")})))

				// Verify volumes.
				fileOrCreate := corev1.HostPathFileOrCreate
				dirOrCreate := corev1.HostPathDirectoryOrCreate
				dirMustExist := corev1.HostPathDirectory
				expectedVols := []corev1.Volume{
					{Name: "lib-modules", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/lib/modules"}}},
					{Name: "var-run-calico", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/var/run/calico", Type: &dirOrCreate}}},
					{Name: "var-lib-calico", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/var/lib/calico", Type: &dirOrCreate}}},
					{Name: "xtables-lock", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/run/xtables.lock", Type: &fileOrCreate}}},
					{Name: "cni-bin-dir", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/opt/cni/bin", Type: &dirOrCreate}}},
					{Name: "cni-net-dir", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/etc/cni/net.d"}}},
					{Name: "var-log-calico", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/var/log/calico", Type: &dirOrCreate}}},
					{Name: "cni-plugins-stage", VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}},
					{Name: "sys-fs", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/sys/fs", Type: &dirOrCreate}}},
					{Name: "bpffs", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/sys/fs/bpf", Type: &dirMustExist}}},
					{Name: "nodeproc", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/proc"}}},
					{Name: "policysync", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/var/run/nodeagent", Type: &dirOrCreate}}},
					{
						Name: "tigera-ca-bundle",
						VolumeSource: corev1.VolumeSource{
							ConfigMap: &corev1.ConfigMapVolumeSource{
								LocalObjectReference: corev1.LocalObjectReference{
									Name: "tigera-ca-bundle",
								},
							},
						},
					},
					{
						Name: render.NodeTLSSecretName,
						VolumeSource: corev1.VolumeSource{
							Secret: &corev1.SecretVolumeSource{
								SecretName:  render.NodeTLSSecretName,
								DefaultMode: &defaultMode,
							},
						},
					},
					{Name: "flexvol-driver-host", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/usr", Type: &dirMustExist}}},
				}
				Expect(ds.Spec.Template.Spec.Volumes).To(ConsistOf(expectedVols))

				// Verify volume mounts.
				expectedNodeVolumeMounts := []corev1.VolumeMount{
					{MountPath: "/lib/modules", Name: "lib-modules", ReadOnly: true},
					{MountPath: "/host/etc/cni/net.d", Name: "cni-net-dir"},
					{MountPath: "/run/xtables.lock", Name: "xtables-lock"},
					{MountPath: "/var/run/calico", Name: "var-run-calico"},
					{MountPath: "/var/lib/calico", Name: "var-lib-calico"},
					{MountPath: "/var/run/nodeagent", Name: "policysync"},
					{MountPath: "/etc/pki/tls/certs", Name: "tigera-ca-bundle", ReadOnly: true},
					{MountPath: "/node-certs", Name: render.NodeTLSSecretName, ReadOnly: true},
					{MountPath: "/var/log/calico", Name: "var-log-calico"},
					{MountPath: "/sys/fs/bpf", Name: "bpffs"},
				}
				Expect(ds.Spec.Template.Spec.Containers[0].VolumeMounts).To(ConsistOf(expectedNodeVolumeMounts))

				// Verify tolerations.
				Expect(ds.Spec.Template.Spec.Tolerations).To(ConsistOf(rmeta.TolerateAll))

				verifyProbesAndLifecycle(ds, false)
			})

			It("should render a pinned CNI spec version in the CNI config", func() {
				pinned := operatorv1.CNISpecVersion031
				defaultInstance.CNI.SpecVersion = &pinned

				component := render.Node(&cfg)
				Expect(component.ResolveImages(nil)).To(BeNil())
				resources, _ := component.Objects()

				cniCmResource := rtest.GetResource(resources, "cni-config", "calico-system", "", "v1", "ConfigMap")
				Expect(cniCmResource).ToNot(BeNil())
				cniCm := cniCmResource.(*corev1.ConfigMap)
				Expect(cniCm.Data["config"]).To(ContainSubstring(`"cniVersion": "0.3.1"`))
			})

			It("should render the Auto CNI spec version as 1.0.0", func() {
				auto := operatorv1.CNISpecVersionAuto
				defaultInstance.CNI.SpecVersion = &auto

				component := render.Node(&cfg)
				Expect(component.ResolveImages(nil)).To(BeNil())
				resources, _ := component.Objects()

				cniCmResource := rtest.GetResource(resources, "cni-config", "calico-system", "", "v1", "ConfigMap")
				Expect(cniCmResource).ToNot(BeNil())
				cniCm := cniCmResource.(*corev1.ConfigMap)
				Expect(cniCm.Data["config"]).To(ContainSubstring(`"cniVersion": "1.0.0"`))
			})

			It("should properly render an explicitly configured MTU", func() {
				mtu := int32(1450)
				defaultInstance.FlexVolumePath = "/usr/libexec/kubernetes/kubelet-plugins/volume/exec/"
				defaultInstance.CalicoNetwork.MTU = &mtu

				component := render.Node(&cfg)
				Expect(component.ResolveImages(nil)).To(BeNil())
				resources, _ := component.Objects()

				// Make sure the configmap is populated correctly with the MTU.
				cniCmResource := rtest.GetResource(resources, "cni-config", "calico-system", "", "v1", "ConfigMap")
				Expect(cniCmResource).ToNot(BeNil())
				cniCm := cniCmResource.(*corev1.ConfigMap)
				Expect(cniCm.Data["config"]).To(MatchJSON(fmt.Sprintf(`{
  "name": "k8s-pod-network",
  "cniVersion": "1.0.0",
  "plugins": [
    {
      "type": "calico",
      "calico_api_group": "",
      "datastore_type": "kubernetes",
      "mtu": 1450,
      "nodename_file_optional": false,
      "log_level": "Debug",
      "log_file_path": "/var/log/calico/cni/cni.log",
      "log_file_max_size": 1,
      "log_file_max_age": 5,
      "log_file_max_count": 5,
      "ipam": {
          "type": "calico-ipam",
          "assign_ipv4" : "%t",
          "assign_ipv6" : "%t"
      },
      "container_settings": {
          "allow_ip_forwarding": false
      },
      "policy": {
          "type": "k8s"
      },
      "policy_setup_timeout_seconds": 0,
      "endpoint_status_dir": "/var/run/calico/endpoint-status",
      "kubernetes": {
          "kubeconfig": "__KUBECONFIG_FILEPATH__"
      }
    },
    {"type": "portmap", "snat": true, "capabilities": {"portMappings": true}}
  ]
}`, enableIPv4, enableIPv6)))

				// Make sure daemonset has the MTU set as well.
				dsResource := rtest.GetResource(resources, "calico-node", "calico-system", "apps", "v1", "DaemonSet")
				Expect(dsResource).ToNot(BeNil())
				ds := dsResource.(*appsv1.DaemonSet)

				// Verify env
				expectedNodeEnv := []corev1.EnvVar{
					{Name: "NO_DEFAULT_POOLS", Value: "true"},
				}
				if enableIPv4 {
					expectedNodeEnv = append(expectedNodeEnv, []corev1.EnvVar{
						{Name: "FELIX_IPINIPMTU", Value: "1450"},
						{Name: "FELIX_VXLANMTU", Value: "1450"},
						{Name: "FELIX_WIREGUARDMTU", Value: "1450"},
					}...)
				}
				if enableIPv6 {
					expectedNodeEnv = append(expectedNodeEnv, []corev1.EnvVar{
						{Name: "FELIX_VXLANMTUV6", Value: "1450"},
						{Name: "FELIX_WIREGUARDMTUV6", Value: "1450"},
					}...)
				}
				for _, e := range expectedNodeEnv {
					Expect(ds.Spec.Template.Spec.Containers[0].Env).To(ContainElement(e))
				}
			})

			It("should render all resources when using Calico CNI on EKS", func() {
				expectedResources := []struct {
					name    string
					ns      string
					group   string
					version string
					kind    string
				}{
					{name: "calico-node", ns: common.CalicoNamespace, group: "", version: "v1", kind: "ServiceAccount"},
					{name: "calico-node", ns: "", group: "rbac.authorization.k8s.io", version: "v1", kind: "ClusterRole"},
					{name: "calico-node", ns: "", group: "rbac.authorization.k8s.io", version: "v1", kind: "ClusterRoleBinding"},
					{name: "calico-cni-plugin", ns: common.CalicoNamespace, group: "", version: "v1", kind: "ServiceAccount"},
					{name: "calico-cni-plugin", ns: "", group: "rbac.authorization.k8s.io", version: "v1", kind: "ClusterRole"},
					{name: "calico-cni-plugin", ns: "", group: "rbac.authorization.k8s.io", version: "v1", kind: "ClusterRoleBinding"},
					{name: "calico-aws-vpc-annotations", ns: "", group: "rbac.authorization.k8s.io", version: "v1", kind: "ClusterRole"},
					{name: "calico-aws-vpc-annotations", ns: "", group: "rbac.authorization.k8s.io", version: "v1", kind: "ClusterRoleBinding"},
					{name: "cni-config", ns: common.CalicoNamespace, group: "", version: "v1", kind: "ConfigMap"},
					{name: common.NodeDaemonSetName, ns: common.CalicoNamespace, group: "apps", version: "v1", kind: "DaemonSet"},
				}

				defaultInstance.FlexVolumePath = "/usr/libexec/kubernetes/kubelet-plugins/volume/exec/"
				defaultInstance.KubernetesProvider = operatorv1.ProviderEKS
				defaultInstance.CalicoNetwork.BGP = &bgpDisabled
				defaultInstance.CalicoNetwork.IPPools[0].Encapsulation = operatorv1.EncapsulationVXLAN
				cfg.IPPools = defaultInstance.CalicoNetwork.IPPools
				component := render.Node(&cfg)
				Expect(component.ResolveImages(nil)).To(BeNil())
				resources, _ := component.Objects()
				Expect(len(resources)).To(Equal(len(expectedResources)))

				// Should render the correct resources.
				i := 0
				for _, expectedRes := range expectedResources {
					rtest.ExpectResourceTypeAndObjectMetadata(resources[i], expectedRes.name, expectedRes.ns, expectedRes.group, expectedRes.version, expectedRes.kind)
					i++
				}

				cniCmResource := rtest.GetResource(resources, "cni-config", "calico-system", "", "v1", "ConfigMap")
				Expect(cniCmResource).ToNot(BeNil())
				cniCm := cniCmResource.(*corev1.ConfigMap)
				Expect(cniCm.Data["config"]).To(MatchJSON(fmt.Sprintf(`{
  "name": "k8s-pod-network",
  "cniVersion": "1.0.0",
  "plugins": [
    {
      "type": "calico",
      "calico_api_group": "",
      "datastore_type": "kubernetes",
      "mtu": 0,
      "require_mtu_file": true,
      "nodename_file_optional": false,
      "log_level": "Debug",
      "log_file_path": "/var/log/calico/cni/cni.log",
      "log_file_max_size": 1,
      "log_file_max_age": 5,
      "log_file_max_count": 5,
      "ipam": {
          "type": "calico-ipam",
          "assign_ipv4" : "%t",
          "assign_ipv6" : "%t"
      },
      "container_settings": {
          "allow_ip_forwarding": false
      },
      "policy": {
          "type": "k8s"
      },
      "policy_setup_timeout_seconds": 0,
      "endpoint_status_dir": "/var/run/calico/endpoint-status",
      "kubernetes": {
          "kubeconfig": "__KUBECONFIG_FILEPATH__"
      }
    },
    {"type": "portmap", "snat": true, "capabilities": {"portMappings": true}}
  ]
}`, enableIPv4, enableIPv6)))

				dsResource := rtest.GetResource(resources, "calico-node", "calico-system", "apps", "v1", "DaemonSet")
				Expect(dsResource).ToNot(BeNil())

				// The DaemonSet should have the correct configuration.
				ds := dsResource.(*appsv1.DaemonSet)

				// The pod template should have node critical priority
				Expect(ds.Spec.Template.Spec.PriorityClassName).To(Equal(render.NodePriorityClassName))

				rtest.ExpectEnv(ds.Spec.Template.Spec.Containers[0].Env, "NO_DEFAULT_POOLS", "true")

				// Node image override results in correct image.
				Expect(ds.Spec.Template.Spec.Containers[0].Image).To(Equal(fmt.Sprintf("quay.io/%s%s:%s", components.CalicoImagePath, components.ComponentCalicoNode.Image, components.ComponentCalicoNode.Version)))

				verifyInitContainers(ds, defaultInstance)
				// Verify env
				expectedNodeEnv := []corev1.EnvVar{
					{Name: "DATASTORE_TYPE", Value: "kubernetes"},
					{Name: "WAIT_FOR_DATASTORE", Value: "true"},
					{Name: "CALICO_MANAGE_CNI", Value: "true"},
					{Name: "CALICO_IPAM_TYPE", Value: "Calico"},
					{Name: "CALICO_NETWORKING_BACKEND", Value: "vxlan"},
					{Name: "CALICO_DISABLE_FILE_LOGGING", Value: "false"},
					{Name: "CLUSTER_TYPE", Value: "k8s,operator,ecs"},
					{Name: "FELIX_DEFAULTENDPOINTTOHOSTACTION", Value: "ACCEPT"},
					{Name: "FELIX_HEALTHENABLED", Value: "true"},
					{Name: "FELIX_HEALTHPORT", Value: "9099"},
					{
						Name: "NODENAME",
						ValueFrom: &corev1.EnvVarSource{
							FieldRef: &corev1.ObjectFieldSelector{FieldPath: "spec.nodeName"},
						},
					},
					{
						Name: "NAMESPACE",
						ValueFrom: &corev1.EnvVarSource{
							FieldRef: &corev1.ObjectFieldSelector{FieldPath: "metadata.namespace"},
						},
					},
					{Name: "FELIX_TYPHAK8SNAMESPACE", Value: "calico-system"},
					{Name: "FELIX_TYPHAK8SSERVICENAME", Value: "calico-typha"},
					{Name: "FELIX_TYPHACAFILE", Value: certificatemanagement.TrustedCertBundleMountPath},
					{Name: "FELIX_TYPHACERTFILE", Value: "/node-certs/tls.crt"},
					{Name: "FELIX_TYPHACN", Value: "typha-server"},
					{Name: "FELIX_TYPHAKEYFILE", Value: "/node-certs/tls.key"},
					{Name: "NO_DEFAULT_POOLS", Value: "true"},
				}
				expectedNodeEnv = configureExpectedNodeEnvIPVersions(expectedNodeEnv, defaultInstance, enableIPv4, enableIPv6)
				Expect(ds.Spec.Template.Spec.Containers[0].Env).To(ConsistOf(expectedNodeEnv))
				// Expect the SECURITY_GROUP env variables to not be set
				Expect(ds.Spec.Template.Spec.Containers[0].Env).NotTo(ContainElement(gstruct.MatchFields(gstruct.IgnoreExtras, gstruct.Fields{"Name": Equal("TIGERA_DEFAULT_SECURITY_GROUPS")})))
				Expect(ds.Spec.Template.Spec.Containers[0].Env).NotTo(ContainElement(gstruct.MatchFields(gstruct.IgnoreExtras, gstruct.Fields{"Name": Equal("TIGERA_POD_SECURITY_GROUP")})))

				// Verify volumes.
				fileOrCreate := corev1.HostPathFileOrCreate
				dirOrCreate := corev1.HostPathDirectoryOrCreate
				dirMustExist := corev1.HostPathDirectory
				expectedVols := []corev1.Volume{
					{Name: "lib-modules", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/lib/modules"}}},
					{Name: "var-run-calico", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/var/run/calico", Type: &dirOrCreate}}},
					{Name: "var-lib-calico", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/var/lib/calico", Type: &dirOrCreate}}},
					{Name: "xtables-lock", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/run/xtables.lock", Type: &fileOrCreate}}},
					{Name: "cni-bin-dir", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/opt/cni/bin", Type: &dirOrCreate}}},
					{Name: "cni-net-dir", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/etc/cni/net.d"}}},
					{Name: "var-log-calico", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/var/log/calico", Type: &dirOrCreate}}},
					{Name: "cni-plugins-stage", VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}},
					{Name: "policysync", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/var/run/nodeagent", Type: &dirOrCreate}}},
					{Name: "sys-fs", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/sys/fs", Type: &dirOrCreate}}},
					{Name: "bpffs", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/sys/fs/bpf", Type: &dirMustExist}}},
					{Name: "nodeproc", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/proc"}}},
					{
						Name: "tigera-ca-bundle",
						VolumeSource: corev1.VolumeSource{
							ConfigMap: &corev1.ConfigMapVolumeSource{
								LocalObjectReference: corev1.LocalObjectReference{
									Name: "tigera-ca-bundle",
								},
							},
						},
					},
					{
						Name: render.NodeTLSSecretName,
						VolumeSource: corev1.VolumeSource{
							Secret: &corev1.SecretVolumeSource{
								SecretName:  render.NodeTLSSecretName,
								DefaultMode: &defaultMode,
							},
						},
					},
					{Name: "flexvol-driver-host", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/usr", Type: &dirMustExist}}},
				}
				Expect(ds.Spec.Template.Spec.Volumes).To(ConsistOf(expectedVols))

				// Verify volume mounts.
				expectedNodeVolumeMounts := []corev1.VolumeMount{
					{MountPath: "/lib/modules", Name: "lib-modules", ReadOnly: true},
					{MountPath: "/host/etc/cni/net.d", Name: "cni-net-dir"},
					{MountPath: "/run/xtables.lock", Name: "xtables-lock"},
					{MountPath: "/var/run/calico", Name: "var-run-calico"},
					{MountPath: "/var/lib/calico", Name: "var-lib-calico"},
					{MountPath: "/var/run/nodeagent", Name: "policysync"},
					{MountPath: "/etc/pki/tls/certs", Name: "tigera-ca-bundle", ReadOnly: true},
					{MountPath: "/node-certs", Name: render.NodeTLSSecretName, ReadOnly: true},
					{MountPath: "/var/log/calico", Name: "var-log-calico"},
					{MountPath: "/sys/fs/bpf", Name: "bpffs"},
				}
				Expect(ds.Spec.Template.Spec.Containers[0].VolumeMounts).To(ConsistOf(expectedNodeVolumeMounts))

				// Verify tolerations.
				Expect(ds.Spec.Template.Spec.Tolerations).To(ConsistOf(rmeta.TolerateAll))

				// Verify readiness and liveness probes.

				verifyProbesAndLifecycle(ds, false)
			})

			It("should properly render a configuration using the AmazonVPC CNI plugin", func() {
				// Override the installation with one configured for AmazonVPC CNI.
				amazonVPCInstalllation := &operatorv1.InstallationSpec{
					KubernetesProvider: operatorv1.ProviderEKS,
					CNI:                &operatorv1.CNISpec{Type: operatorv1.PluginAmazonVPC},
					FlexVolumePath:     "/usr/libexec/kubernetes/kubelet-plugins/volume/exec/",
				}
				cfg.Installation = amazonVPCInstalllation

				component := render.Node(&cfg)
				Expect(component.ResolveImages(nil)).To(BeNil())
				resources, _ := component.Objects()
				Expect(len(resources)).To(Equal(defaultNumExpectedResources - 1))

				// Should render the correct resources.
				Expect(rtest.GetResource(resources, "calico-node", "calico-system", "", "v1", "ServiceAccount")).ToNot(BeNil())
				Expect(rtest.GetResource(resources, "calico-node", "", "rbac.authorization.k8s.io", "v1", "ClusterRole")).ToNot(BeNil())
				Expect(rtest.GetResource(resources, "calico-node", "", "rbac.authorization.k8s.io", "v1", "ClusterRoleBinding")).ToNot(BeNil())
				Expect(rtest.GetResource(resources, "calico-node", "calico-system", "apps", "v1", "DaemonSet")).ToNot(BeNil())
				dsResource := rtest.GetResource(resources, "calico-node", "calico-system", "apps", "v1", "DaemonSet")
				Expect(dsResource).ToNot(BeNil())

				// Should not render CNI configuration.
				cniCmResource := rtest.GetResource(resources, "cni-config", "calico-system", "", "v1", "ConfigMap")
				Expect(cniCmResource).To(BeNil())

				// The DaemonSet should have the correct configuration.
				ds := dsResource.(*appsv1.DaemonSet)

				// The pod template should have node critical priority
				Expect(ds.Spec.Template.Spec.PriorityClassName).To(Equal(render.NodePriorityClassName))

				verifyInitContainers(ds, amazonVPCInstalllation)
				// Verify env
				expectedNodeEnv := []corev1.EnvVar{
					{Name: "DATASTORE_TYPE", Value: "kubernetes"},
					{Name: "WAIT_FOR_DATASTORE", Value: "true"},
					{Name: "CALICO_NETWORKING_BACKEND", Value: "none"},
					{Name: "CALICO_DISABLE_FILE_LOGGING", Value: "false"},
					{Name: "CLUSTER_TYPE", Value: "k8s,operator,ecs"},
					{Name: "IP", Value: "none"},
					{Name: "IP6", Value: "none"},
					{Name: "NO_DEFAULT_POOLS", Value: "true"},
					{Name: "CALICO_MANAGE_CNI", Value: "false"},
					{Name: "FELIX_DEFAULTENDPOINTTOHOSTACTION", Value: "ACCEPT"},
					{Name: "FELIX_IPV6SUPPORT", Value: "false"},
					{Name: "FELIX_HEALTHENABLED", Value: "true"},
					{Name: "FELIX_HEALTHPORT", Value: "9099"},
					{
						Name: "NODENAME",
						ValueFrom: &corev1.EnvVarSource{
							FieldRef: &corev1.ObjectFieldSelector{FieldPath: "spec.nodeName"},
						},
					},
					{
						Name: "NAMESPACE",
						ValueFrom: &corev1.EnvVarSource{
							FieldRef: &corev1.ObjectFieldSelector{FieldPath: "metadata.namespace"},
						},
					},
					{Name: "FELIX_TYPHAK8SNAMESPACE", Value: "calico-system"},
					{Name: "FELIX_TYPHAK8SSERVICENAME", Value: "calico-typha"},
					{Name: "FELIX_TYPHACAFILE", Value: certificatemanagement.TrustedCertBundleMountPath},
					{Name: "FELIX_TYPHACERTFILE", Value: "/node-certs/tls.crt"},
					{Name: "FELIX_TYPHACN", Value: "typha-server"},
					{Name: "FELIX_TYPHAKEYFILE", Value: "/node-certs/tls.key"},
					{Name: "FELIX_INTERFACEPREFIX", Value: "eni"},
					{Name: "FELIX_IPTABLESMANGLEALLOWACTION", Value: "Return"},
					{Name: "FELIX_ROUTESOURCE", Value: "WorkloadIPs"},
					{Name: "FELIX_BPFEXTTOSERVICECONNMARK", Value: "0x80"},
					{Name: "FELIX_WIREGUARDHOSTENCRYPTIONENABLED", Value: "true"},
				}
				Expect(ds.Spec.Template.Spec.Containers[0].Env).To(ConsistOf(expectedNodeEnv))

				// Expect the SECURITY_GROUP env variables to not be set
				Expect(ds.Spec.Template.Spec.Containers[0].Env).NotTo(ContainElement(gstruct.MatchFields(gstruct.IgnoreExtras, gstruct.Fields{"Name": Equal("TIGERA_DEFAULT_SECURITY_GROUPS")})))
				Expect(ds.Spec.Template.Spec.Containers[0].Env).NotTo(ContainElement(gstruct.MatchFields(gstruct.IgnoreExtras, gstruct.Fields{"Name": Equal("TIGERA_POD_SECURITY_GROUP")})))

				// Verify volumes.
				fileOrCreate := corev1.HostPathFileOrCreate
				dirOrCreate := corev1.HostPathDirectoryOrCreate
				dirMustExist := corev1.HostPathDirectory
				expectedVols := []corev1.Volume{
					{Name: "lib-modules", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/lib/modules"}}},
					{Name: "var-run-calico", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/var/run/calico", Type: &dirOrCreate}}},
					{Name: "var-lib-calico", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/var/lib/calico", Type: &dirOrCreate}}},
					{Name: "var-log-calico", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/var/log/calico", Type: &dirOrCreate}}},
					{Name: "xtables-lock", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/run/xtables.lock", Type: &fileOrCreate}}},
					{Name: "policysync", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/var/run/nodeagent", Type: &dirOrCreate}}},
					{Name: "sys-fs", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/sys/fs", Type: &dirOrCreate}}},
					{Name: "bpffs", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/sys/fs/bpf", Type: &dirMustExist}}},
					{Name: "nodeproc", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/proc"}}},
					{
						Name: "tigera-ca-bundle",
						VolumeSource: corev1.VolumeSource{
							ConfigMap: &corev1.ConfigMapVolumeSource{
								LocalObjectReference: corev1.LocalObjectReference{
									Name: "tigera-ca-bundle",
								},
							},
						},
					},
					{
						Name: render.NodeTLSSecretName,
						VolumeSource: corev1.VolumeSource{
							Secret: &corev1.SecretVolumeSource{
								SecretName:  render.NodeTLSSecretName,
								DefaultMode: &defaultMode,
							},
						},
					},
					{Name: "flexvol-driver-host", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/usr", Type: &dirMustExist}}},
				}
				Expect(ds.Spec.Template.Spec.Volumes).To(ConsistOf(expectedVols))

				// Verify volume mounts.
				expectedNodeVolumeMounts := []corev1.VolumeMount{
					{MountPath: "/lib/modules", Name: "lib-modules", ReadOnly: true},
					{MountPath: "/run/xtables.lock", Name: "xtables-lock"},
					{MountPath: "/var/run/calico", Name: "var-run-calico"},
					{MountPath: "/var/lib/calico", Name: "var-lib-calico"},
					{MountPath: "/var/log/calico", Name: "var-log-calico"},
					{MountPath: "/var/run/nodeagent", Name: "policysync"},
					{MountPath: "/etc/pki/tls/certs", Name: "tigera-ca-bundle", ReadOnly: true},
					{MountPath: "/node-certs", Name: render.NodeTLSSecretName, ReadOnly: true},
					{MountPath: "/sys/fs/bpf", Name: "bpffs"},
				}
				Expect(ds.Spec.Template.Spec.Containers[0].VolumeMounts).To(ConsistOf(expectedNodeVolumeMounts))

				// Verify tolerations.
				Expect(ds.Spec.Template.Spec.Tolerations).To(ConsistOf(rmeta.TolerateAll))

				// Verify readiness and liveness probes.
				verifyProbesAndLifecycle(ds, false)
			})

			It("should return customized CNI directories when specified", func() {
				customBinDir, customConfDir := "/custom/cni/bin", "/custom/cni/net.d"
				cfg.Installation.CNI.BinDir = &customBinDir
				cfg.Installation.CNI.ConfDir = &customConfDir
				component := render.Node(&cfg)
				Expect(component.ResolveImages(nil)).To(BeNil())
				resources, _ := component.Objects()
				dsResource := rtest.GetResource(resources, "calico-node", "calico-system", "apps", "v1", "DaemonSet")
				Expect(dsResource).ToNot(BeNil())

				// The DaemonSet should have the correct configuration.
				ds := dsResource.(*appsv1.DaemonSet)

				dirOrCreate := corev1.HostPathDirectoryOrCreate
				expectedVols := []corev1.Volume{
					{Name: "cni-bin-dir", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/custom/cni/bin", Type: &dirOrCreate}}},
					{Name: "cni-net-dir", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/custom/cni/net.d"}}},
					{Name: "var-log-calico", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/var/log/calico", Type: &dirOrCreate}}},
					{Name: "cni-plugins-stage", VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}},
				}
				Expect(ds.Spec.Template.Spec.Volumes).To(ContainElements(expectedVols))
				verifyInitContainers(ds, cfg.Installation)
			})

			DescribeTable("should properly render configuration using non-Calico CNI plugin",
				func(cni operatorv1.CNIPluginType, ipam operatorv1.IPAMPluginType, expectedEnvs []corev1.EnvVar) {
					installation := &operatorv1.InstallationSpec{
						CNI: &operatorv1.CNISpec{
							Type: cni,
							IPAM: &operatorv1.IPAMSpec{Type: ipam},
						},
						FlexVolumePath: "/usr/libexec/kubernetes/kubelet-plugins/volume/exec/",
					}
					cfg.Installation = installation

					component := render.Node(&cfg)
					Expect(component.ResolveImages(nil)).To(BeNil())
					resources, _ := component.Objects()

					// Should render the correct resources.
					Expect(rtest.GetResource(resources, "calico-node", "calico-system", "apps", "v1", "DaemonSet")).ToNot(BeNil())
					dsResource := rtest.GetResource(resources, "calico-node", "calico-system", "apps", "v1", "DaemonSet")
					Expect(dsResource).ToNot(BeNil())

					// Should not render CNI configuration.
					cniCmResource := rtest.GetResource(resources, "cni-config", "calico-system", "", "v1", "ConfigMap")
					Expect(cniCmResource).To(BeNil())

					// The DaemonSet should have the correct configuration.
					ds := dsResource.(*appsv1.DaemonSet)

					// The pod template should have node critical priority
					Expect(ds.Spec.Template.Spec.PriorityClassName).To(Equal(render.NodePriorityClassName))

					verifyInitContainers(ds, installation)
					// Verify env
					expectedEnvs = append(expectedEnvs,
						corev1.EnvVar{Name: "CALICO_NETWORKING_BACKEND", Value: "none"},
						corev1.EnvVar{Name: "NO_DEFAULT_POOLS", Value: "true"},
						corev1.EnvVar{Name: "FELIX_DEFAULTENDPOINTTOHOSTACTION", Value: "ACCEPT"},
						corev1.EnvVar{Name: "CALICO_IPAM_TYPE", Value: string(ipam)},
					)
					for _, expected := range expectedEnvs {
						Expect(ds.Spec.Template.Spec.Containers[0].Env).To(ContainElement(expected))
					}

					// Verify readiness and liveness probes.
					verifyProbesAndLifecycle(ds, false)
				},
				Entry("GKE", operatorv1.PluginGKE, operatorv1.IPAMPluginHostLocal, []corev1.EnvVar{
					{Name: "FELIX_INTERFACEPREFIX", Value: "gke"},
					{Name: "FELIX_IPTABLESMANGLEALLOWACTION", Value: "Return"},
					{Name: "FELIX_IPTABLESFILTERALLOWACTION", Value: "Return"},
				}),
				Entry("AmazonVPC", operatorv1.PluginAmazonVPC, operatorv1.IPAMPluginAmazonVPC, []corev1.EnvVar{
					{Name: "FELIX_INTERFACEPREFIX", Value: "eni"},
					{Name: "FELIX_IPTABLESMANGLEALLOWACTION", Value: "Return"},
				}),
				Entry("AzureVNET", operatorv1.PluginAzureVNET, operatorv1.IPAMPluginAzureVNET, []corev1.EnvVar{
					{Name: "FELIX_INTERFACEPREFIX", Value: "azv"},
				}),
			)
			It("should render all resources when using Calico CNI on EKS", func() {
				expectedResources := []struct {
					name    string
					ns      string
					group   string
					version string
					kind    string
				}{
					{name: "calico-node", ns: common.CalicoNamespace, group: "", version: "v1", kind: "ServiceAccount"},
					{name: "calico-node", ns: "", group: "rbac.authorization.k8s.io", version: "v1", kind: "ClusterRole"},
					{name: "calico-node", ns: "", group: "rbac.authorization.k8s.io", version: "v1", kind: "ClusterRoleBinding"},
					{name: "calico-cni-plugin", ns: common.CalicoNamespace, group: "", version: "v1", kind: "ServiceAccount"},
					{name: "calico-cni-plugin", ns: "", group: "rbac.authorization.k8s.io", version: "v1", kind: "ClusterRole"},
					{name: "calico-cni-plugin", ns: "", group: "rbac.authorization.k8s.io", version: "v1", kind: "ClusterRoleBinding"},
					{name: "calico-aws-vpc-annotations", ns: "", group: "rbac.authorization.k8s.io", version: "v1", kind: "ClusterRole"},
					{name: "calico-aws-vpc-annotations", ns: "", group: "rbac.authorization.k8s.io", version: "v1", kind: "ClusterRoleBinding"},
					{name: "cni-config", ns: common.CalicoNamespace, group: "", version: "v1", kind: "ConfigMap"},
					{name: common.NodeDaemonSetName, ns: common.CalicoNamespace, group: "apps", version: "v1", kind: "DaemonSet"},
				}

				disabled := operatorv1.BGPDisabled
				defaultInstance.FlexVolumePath = "/usr/libexec/kubernetes/kubelet-plugins/volume/exec/"
				defaultInstance.KubernetesProvider = operatorv1.ProviderEKS
				defaultInstance.CalicoNetwork.BGP = &disabled
				defaultInstance.CalicoNetwork.IPPools[0].Encapsulation = operatorv1.EncapsulationVXLAN
				cfg.IPPools = defaultInstance.CalicoNetwork.IPPools
				component := render.Node(&cfg)
				Expect(component.ResolveImages(nil)).To(BeNil())
				resources, _ := component.Objects()
				Expect(len(resources)).To(Equal(len(expectedResources)))

				// Should render the correct resources.
				i := 0
				for _, expectedRes := range expectedResources {
					rtest.ExpectResourceTypeAndObjectMetadata(resources[i], expectedRes.name, expectedRes.ns, expectedRes.group, expectedRes.version, expectedRes.kind)
					i++
				}

				cniCmResource := rtest.GetResource(resources, "cni-config", "calico-system", "", "v1", "ConfigMap")
				Expect(cniCmResource).ToNot(BeNil())
				cniCm := cniCmResource.(*corev1.ConfigMap)
				Expect(cniCm.Data["config"]).To(MatchJSON(fmt.Sprintf(`{
  "name": "k8s-pod-network",
  "cniVersion": "1.0.0",
  "plugins": [
    {
      "type": "calico",
      "calico_api_group": "",
      "datastore_type": "kubernetes",
      "mtu": 0,
      "require_mtu_file": true,
      "nodename_file_optional": false,
      "log_level": "Debug",
      "log_file_path": "/var/log/calico/cni/cni.log",
      "log_file_max_size": 1,
      "log_file_max_age": 5,
      "log_file_max_count": 5,
      "ipam": {
          "type": "calico-ipam",
          "assign_ipv4" : "%t",
          "assign_ipv6" : "%t"
      },
      "container_settings": {
          "allow_ip_forwarding": false
      },
      "policy": {
          "type": "k8s"
      },
      "policy_setup_timeout_seconds": 0,
      "endpoint_status_dir": "/var/run/calico/endpoint-status",
      "kubernetes": {
          "kubeconfig": "__KUBECONFIG_FILEPATH__"
      }
    },
    {"type": "portmap", "snat": true, "capabilities": {"portMappings": true}}
  ]
}`, enableIPv4, enableIPv6)))

				dsResource := rtest.GetResource(resources, "calico-node", "calico-system", "apps", "v1", "DaemonSet")
				Expect(dsResource).ToNot(BeNil())

				// The DaemonSet should have the correct configuration.
				ds := dsResource.(*appsv1.DaemonSet)

				// The pod template should have node critical priority
				Expect(ds.Spec.Template.Spec.PriorityClassName).To(Equal(render.NodePriorityClassName))

				rtest.ExpectEnv(ds.Spec.Template.Spec.Containers[0].Env, "NO_DEFAULT_POOLS", "true")

				// Node image override results in correct image.
				Expect(ds.Spec.Template.Spec.Containers[0].Image).To(Equal(fmt.Sprintf("quay.io/%s%s:%s", components.CalicoImagePath, components.ComponentCalicoNode.Image, components.ComponentCalicoNode.Version)))

				verifyInitContainers(ds, defaultInstance)
				// Verify env
				expectedNodeEnv := []corev1.EnvVar{
					{Name: "DATASTORE_TYPE", Value: "kubernetes"},
					{Name: "WAIT_FOR_DATASTORE", Value: "true"},
					{Name: "CALICO_MANAGE_CNI", Value: "true"},
					{Name: "CALICO_IPAM_TYPE", Value: "Calico"},
					{Name: "CALICO_NETWORKING_BACKEND", Value: "vxlan"},
					{Name: "CALICO_DISABLE_FILE_LOGGING", Value: "false"},
					{Name: "CLUSTER_TYPE", Value: "k8s,operator,ecs"},
					{Name: "FELIX_DEFAULTENDPOINTTOHOSTACTION", Value: "ACCEPT"},
					{Name: "FELIX_HEALTHENABLED", Value: "true"},
					{Name: "FELIX_HEALTHPORT", Value: "9099"},
					{
						Name: "NODENAME",
						ValueFrom: &corev1.EnvVarSource{
							FieldRef: &corev1.ObjectFieldSelector{FieldPath: "spec.nodeName"},
						},
					},
					{
						Name: "NAMESPACE",
						ValueFrom: &corev1.EnvVarSource{
							FieldRef: &corev1.ObjectFieldSelector{FieldPath: "metadata.namespace"},
						},
					},
					{Name: "FELIX_TYPHAK8SNAMESPACE", Value: "calico-system"},
					{Name: "FELIX_TYPHAK8SSERVICENAME", Value: "calico-typha"},
					{Name: "FELIX_TYPHACAFILE", Value: certificatemanagement.TrustedCertBundleMountPath},
					{Name: "FELIX_TYPHACERTFILE", Value: "/node-certs/tls.crt"},
					{Name: "FELIX_TYPHACN", Value: "typha-server"},
					{Name: "FELIX_TYPHAKEYFILE", Value: "/node-certs/tls.key"},
					{Name: "NO_DEFAULT_POOLS", Value: "true"},
				}
				expectedNodeEnv = configureExpectedNodeEnvIPVersions(expectedNodeEnv, defaultInstance, enableIPv4, enableIPv6)
				Expect(ds.Spec.Template.Spec.Containers[0].Env).To(ConsistOf(expectedNodeEnv))
				// Expect the SECURITY_GROUP env variables to not be set
				Expect(ds.Spec.Template.Spec.Containers[0].Env).NotTo(ContainElement(gstruct.MatchFields(gstruct.IgnoreExtras, gstruct.Fields{"Name": Equal("TIGERA_DEFAULT_SECURITY_GROUPS")})))
				Expect(ds.Spec.Template.Spec.Containers[0].Env).NotTo(ContainElement(gstruct.MatchFields(gstruct.IgnoreExtras, gstruct.Fields{"Name": Equal("TIGERA_POD_SECURITY_GROUP")})))
				// Verify volumes.
				fileOrCreate := corev1.HostPathFileOrCreate
				dirOrCreate := corev1.HostPathDirectoryOrCreate
				dirMustExist := corev1.HostPathDirectory
				expectedVols := []corev1.Volume{
					{Name: "lib-modules", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/lib/modules"}}},
					{Name: "var-run-calico", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/var/run/calico", Type: &dirOrCreate}}},
					{Name: "var-lib-calico", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/var/lib/calico", Type: &dirOrCreate}}},
					{Name: "xtables-lock", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/run/xtables.lock", Type: &fileOrCreate}}},
					{Name: "cni-bin-dir", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/opt/cni/bin", Type: &dirOrCreate}}},
					{Name: "cni-net-dir", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/etc/cni/net.d"}}},
					{Name: "var-log-calico", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/var/log/calico", Type: &dirOrCreate}}},
					{Name: "cni-plugins-stage", VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}},
					{Name: "policysync", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/var/run/nodeagent", Type: &dirOrCreate}}},
					{Name: "sys-fs", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/sys/fs", Type: &dirOrCreate}}},
					{Name: "bpffs", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/sys/fs/bpf", Type: &dirMustExist}}},
					{Name: "nodeproc", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/proc"}}},
					{
						Name: "tigera-ca-bundle",
						VolumeSource: corev1.VolumeSource{
							ConfigMap: &corev1.ConfigMapVolumeSource{
								LocalObjectReference: corev1.LocalObjectReference{
									Name: "tigera-ca-bundle",
								},
							},
						},
					},
					{
						Name: render.NodeTLSSecretName,
						VolumeSource: corev1.VolumeSource{
							Secret: &corev1.SecretVolumeSource{
								SecretName:  render.NodeTLSSecretName,
								DefaultMode: &defaultMode,
							},
						},
					},
					{Name: "flexvol-driver-host", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/usr", Type: &dirMustExist}}},
				}
				Expect(ds.Spec.Template.Spec.Volumes).To(ConsistOf(expectedVols))

				// Verify volume mounts.
				expectedNodeVolumeMounts := []corev1.VolumeMount{
					{MountPath: "/lib/modules", Name: "lib-modules", ReadOnly: true},
					{MountPath: "/host/etc/cni/net.d", Name: "cni-net-dir"},
					{MountPath: "/run/xtables.lock", Name: "xtables-lock"},
					{MountPath: "/var/run/calico", Name: "var-run-calico"},
					{MountPath: "/var/lib/calico", Name: "var-lib-calico"},
					{MountPath: "/var/run/nodeagent", Name: "policysync"},
					{MountPath: "/etc/pki/tls/certs", Name: "tigera-ca-bundle", ReadOnly: true},
					{MountPath: "/node-certs", Name: render.NodeTLSSecretName, ReadOnly: true},
					{MountPath: "/var/log/calico", Name: "var-log-calico"},
					{MountPath: "/sys/fs/bpf", Name: "bpffs"},
				}
				Expect(ds.Spec.Template.Spec.Containers[0].VolumeMounts).To(ConsistOf(expectedNodeVolumeMounts))

				// Verify tolerations.
				Expect(ds.Spec.Template.Spec.Tolerations).To(ConsistOf(rmeta.TolerateAll))

				// Verify readiness and liveness probes.
				verifyProbesAndLifecycle(ds, false)
			})

			It("should properly render a configuration using the AmazonVPC CNI plugin", func() {
				cfg.Installation = &operatorv1.InstallationSpec{
					KubernetesProvider: operatorv1.ProviderEKS,
					CNI:                &operatorv1.CNISpec{Type: operatorv1.PluginAmazonVPC},
					FlexVolumePath:     "/usr/libexec/kubernetes/kubelet-plugins/volume/exec/",
				}

				component := render.Node(&cfg)
				Expect(component.ResolveImages(nil)).To(BeNil())
				resources, _ := component.Objects()
				Expect(len(resources)).To(Equal(defaultNumExpectedResources - 1))

				// Should render the correct resources.
				Expect(rtest.GetResource(resources, "calico-node", "calico-system", "", "v1", "ServiceAccount")).ToNot(BeNil())
				Expect(rtest.GetResource(resources, "calico-node", "", "rbac.authorization.k8s.io", "v1", "ClusterRole")).ToNot(BeNil())
				Expect(rtest.GetResource(resources, "calico-node", "", "rbac.authorization.k8s.io", "v1", "ClusterRoleBinding")).ToNot(BeNil())
				Expect(rtest.GetResource(resources, "calico-node", "calico-system", "apps", "v1", "DaemonSet")).ToNot(BeNil())
				dsResource := rtest.GetResource(resources, "calico-node", "calico-system", "apps", "v1", "DaemonSet")
				Expect(dsResource).ToNot(BeNil())

				// Should not render CNI configuration.
				cniCmResource := rtest.GetResource(resources, "cni-config", "calico-system", "", "v1", "ConfigMap")
				Expect(cniCmResource).To(BeNil())

				// The DaemonSet should have the correct configuration.
				ds := dsResource.(*appsv1.DaemonSet)

				// The pod template should have node critical priority
				Expect(ds.Spec.Template.Spec.PriorityClassName).To(Equal(render.NodePriorityClassName))

				verifyInitContainers(ds, cfg.Installation)
				// Verify env
				expectedNodeEnv := []corev1.EnvVar{
					{Name: "DATASTORE_TYPE", Value: "kubernetes"},
					{Name: "WAIT_FOR_DATASTORE", Value: "true"},
					{Name: "CALICO_NETWORKING_BACKEND", Value: "none"},
					{Name: "CALICO_DISABLE_FILE_LOGGING", Value: "false"},
					{Name: "CLUSTER_TYPE", Value: "k8s,operator,ecs"},
					{Name: "IP", Value: "none"},
					{Name: "IP6", Value: "none"},
					{Name: "NO_DEFAULT_POOLS", Value: "true"},
					{Name: "CALICO_MANAGE_CNI", Value: "false"},
					{Name: "FELIX_DEFAULTENDPOINTTOHOSTACTION", Value: "ACCEPT"},
					{Name: "FELIX_IPV6SUPPORT", Value: "false"},
					{Name: "FELIX_HEALTHENABLED", Value: "true"},
					{Name: "FELIX_HEALTHPORT", Value: "9099"},
					{
						Name: "NODENAME",
						ValueFrom: &corev1.EnvVarSource{
							FieldRef: &corev1.ObjectFieldSelector{FieldPath: "spec.nodeName"},
						},
					},
					{
						Name: "NAMESPACE",
						ValueFrom: &corev1.EnvVarSource{
							FieldRef: &corev1.ObjectFieldSelector{FieldPath: "metadata.namespace"},
						},
					},
					{Name: "FELIX_TYPHAK8SNAMESPACE", Value: "calico-system"},
					{Name: "FELIX_TYPHAK8SSERVICENAME", Value: "calico-typha"},
					{Name: "FELIX_TYPHACAFILE", Value: certificatemanagement.TrustedCertBundleMountPath},
					{Name: "FELIX_TYPHACERTFILE", Value: "/node-certs/tls.crt"},
					{Name: "FELIX_TYPHACN", Value: "typha-server"},
					{Name: "FELIX_TYPHAKEYFILE", Value: "/node-certs/tls.key"},
					{Name: "FELIX_INTERFACEPREFIX", Value: "eni"},
					{Name: "FELIX_IPTABLESMANGLEALLOWACTION", Value: "Return"},
					{Name: "FELIX_ROUTESOURCE", Value: "WorkloadIPs"},
					{Name: "FELIX_BPFEXTTOSERVICECONNMARK", Value: "0x80"},
					{Name: "FELIX_WIREGUARDHOSTENCRYPTIONENABLED", Value: "true"},
				}
				Expect(ds.Spec.Template.Spec.Containers[0].Env).To(ConsistOf(expectedNodeEnv))

				// Expect the SECURITY_GROUP env variables to not be set
				Expect(ds.Spec.Template.Spec.Containers[0].Env).NotTo(ContainElement(gstruct.MatchFields(gstruct.IgnoreExtras, gstruct.Fields{"Name": Equal("TIGERA_DEFAULT_SECURITY_GROUPS")})))
				Expect(ds.Spec.Template.Spec.Containers[0].Env).NotTo(ContainElement(gstruct.MatchFields(gstruct.IgnoreExtras, gstruct.Fields{"Name": Equal("TIGERA_POD_SECURITY_GROUP")})))

				// Verify volumes.
				fileOrCreate := corev1.HostPathFileOrCreate
				dirOrCreate := corev1.HostPathDirectoryOrCreate
				dirMustExist := corev1.HostPathDirectory
				expectedVols := []corev1.Volume{
					{Name: "lib-modules", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/lib/modules"}}},
					{Name: "var-run-calico", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/var/run/calico", Type: &dirOrCreate}}},
					{Name: "var-lib-calico", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/var/lib/calico", Type: &dirOrCreate}}},
					{Name: "var-log-calico", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/var/log/calico", Type: &dirOrCreate}}},
					{Name: "xtables-lock", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/run/xtables.lock", Type: &fileOrCreate}}},
					{Name: "policysync", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/var/run/nodeagent", Type: &dirOrCreate}}},
					{Name: "sys-fs", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/sys/fs", Type: &dirOrCreate}}},
					{Name: "bpffs", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/sys/fs/bpf", Type: &dirMustExist}}},
					{Name: "nodeproc", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/proc"}}},
					{
						Name: "tigera-ca-bundle",
						VolumeSource: corev1.VolumeSource{
							ConfigMap: &corev1.ConfigMapVolumeSource{
								LocalObjectReference: corev1.LocalObjectReference{
									Name: "tigera-ca-bundle",
								},
							},
						},
					},
					{
						Name: render.NodeTLSSecretName,
						VolumeSource: corev1.VolumeSource{
							Secret: &corev1.SecretVolumeSource{
								SecretName:  render.NodeTLSSecretName,
								DefaultMode: &defaultMode,
							},
						},
					},
					{Name: "flexvol-driver-host", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/usr", Type: &dirMustExist}}},
				}
				Expect(ds.Spec.Template.Spec.Volumes).To(ConsistOf(expectedVols))

				// Verify volume mounts.
				expectedNodeVolumeMounts := []corev1.VolumeMount{
					{MountPath: "/lib/modules", Name: "lib-modules", ReadOnly: true},
					{MountPath: "/run/xtables.lock", Name: "xtables-lock"},
					{MountPath: "/var/run/calico", Name: "var-run-calico"},
					{MountPath: "/var/lib/calico", Name: "var-lib-calico"},
					{MountPath: "/var/log/calico", Name: "var-log-calico"},
					{MountPath: "/var/run/nodeagent", Name: "policysync"},
					{MountPath: "/etc/pki/tls/certs", Name: "tigera-ca-bundle", ReadOnly: true},
					{MountPath: "/node-certs", Name: render.NodeTLSSecretName, ReadOnly: true},
					{MountPath: "/sys/fs/bpf", Name: "bpffs"},
				}
				Expect(ds.Spec.Template.Spec.Containers[0].VolumeMounts).To(ConsistOf(expectedNodeVolumeMounts))

				// Verify tolerations.
				Expect(ds.Spec.Template.Spec.Tolerations).To(ConsistOf(rmeta.TolerateAll))

				// Verify readiness and liveness probes.
				verifyProbesAndLifecycle(ds, false)
			})

			It("should render all resources when running on openshift", func() {
				expectedResources := []struct {
					name    string
					ns      string
					group   string
					version string
					kind    string
				}{
					{name: "calico-node", ns: common.CalicoNamespace, group: "", version: "v1", kind: "ServiceAccount"},
					{name: "calico-node", ns: "", group: "rbac.authorization.k8s.io", version: "v1", kind: "ClusterRole"},
					{name: "calico-node", ns: "", group: "rbac.authorization.k8s.io", version: "v1", kind: "ClusterRoleBinding"},
					{name: "calico-cni-plugin", ns: common.CalicoNamespace, group: "", version: "v1", kind: "ServiceAccount"},
					{name: "calico-cni-plugin", ns: "", group: "rbac.authorization.k8s.io", version: "v1", kind: "ClusterRole"},
					{name: "calico-cni-plugin", ns: "", group: "rbac.authorization.k8s.io", version: "v1", kind: "ClusterRoleBinding"},
					{name: "calico-aws-vpc-annotations", ns: "", group: "rbac.authorization.k8s.io", version: "v1", kind: "ClusterRole"},
					{name: "calico-aws-vpc-annotations", ns: "", group: "rbac.authorization.k8s.io", version: "v1", kind: "ClusterRoleBinding"},
					{name: "cni-config", ns: common.CalicoNamespace, group: "", version: "v1", kind: "ConfigMap"},
					{name: common.NodeDaemonSetName, ns: common.CalicoNamespace, group: "apps", version: "v1", kind: "DaemonSet"},
				}

				defaultInstance.FlexVolumePath = "/etc/kubernetes/kubelet-plugins/volume/exec/"
				defaultInstance.KubernetesProvider = operatorv1.ProviderOpenShift
				defaultCNIConfDir, defaultCNIBinDir := render.DefaultCNIDirectories(defaultInstance.KubernetesProvider)
				defaultInstance.CNI.ConfDir, defaultInstance.CNI.BinDir = &defaultCNIConfDir, &defaultCNIBinDir
				cfg.FelixConfiguration = &v3.FelixConfiguration{Spec: v3.FelixConfigurationSpec{HealthPort: ptr.To(9199)}}
				component := render.Node(&cfg)
				Expect(component.ResolveImages(nil)).To(BeNil())
				resources, _ := component.Objects()
				Expect(len(resources)).To(Equal(len(expectedResources)))

				// Should render the correct resources.
				i := 0
				for _, expectedRes := range expectedResources {
					rtest.ExpectResourceTypeAndObjectMetadata(resources[i], expectedRes.name, expectedRes.ns, expectedRes.group, expectedRes.version, expectedRes.kind)
					i++
				}

				// calico-node clusterRole should have openshift securitycontextconstraints PolicyRule
				nodeRole := rtest.GetResource(resources, "calico-node", "", "rbac.authorization.k8s.io", "v1", "ClusterRole").(*rbacv1.ClusterRole)
				Expect(nodeRole.Rules).To(ContainElement(rbacv1.PolicyRule{
					APIGroups:     []string{"security.openshift.io"},
					Resources:     []string{"securitycontextconstraints"},
					Verbs:         []string{"use"},
					ResourceNames: []string{"privileged"},
				}))

				// The DaemonSet should have the correct configuration.
				ds := rtest.GetResource(resources, "calico-node", "calico-system", "apps", "v1", "DaemonSet").(*appsv1.DaemonSet)
				Expect(ds.Spec.Template.Spec.Containers[0].Image).To(Equal(fmt.Sprintf("quay.io/%s%s:%s", components.CalicoImagePath, components.ComponentCalicoNode.Image, components.ComponentCalicoNode.Version)))

				// The pod template should have node critical priority
				Expect(ds.Spec.Template.Spec.PriorityClassName).To(Equal(render.NodePriorityClassName))

				verifyInitContainers(ds, defaultInstance)
				// Verify volumes. In particular, we want to make sure the flexvol-driver-host volume uses the right
				// host path for flexvolume drivers.
				fileOrCreate := corev1.HostPathFileOrCreate
				dirOrCreate := corev1.HostPathDirectoryOrCreate
				dirMustExist := corev1.HostPathDirectory
				expectedVols := []corev1.Volume{
					{Name: "lib-modules", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/lib/modules"}}},
					{Name: "var-run-calico", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/var/run/calico", Type: &dirOrCreate}}},
					{Name: "var-lib-calico", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/var/lib/calico", Type: &dirOrCreate}}},
					{Name: "xtables-lock", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/run/xtables.lock", Type: &fileOrCreate}}},
					{Name: "cni-bin-dir", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/var/lib/cni/bin", Type: &dirOrCreate}}},
					{Name: "cni-net-dir", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/var/run/multus/cni/net.d"}}},
					{Name: "var-log-calico", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/var/log/calico", Type: &dirOrCreate}}},
					{Name: "cni-plugins-stage", VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}},
					{Name: "policysync", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/var/run/nodeagent", Type: &dirOrCreate}}},
					{Name: "flexvol-driver-host", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/etc/kubernetes", Type: &dirMustExist}}},
					{Name: "sys-fs", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/sys/fs", Type: &dirOrCreate}}},
					{Name: "bpffs", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/sys/fs/bpf", Type: &dirMustExist}}},
					{Name: "nodeproc", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/proc"}}},
					{
						Name: "tigera-ca-bundle",
						VolumeSource: corev1.VolumeSource{
							ConfigMap: &corev1.ConfigMapVolumeSource{
								LocalObjectReference: corev1.LocalObjectReference{
									Name: "tigera-ca-bundle",
								},
							},
						},
					},
					{
						Name: render.NodeTLSSecretName,
						VolumeSource: corev1.VolumeSource{
							Secret: &corev1.SecretVolumeSource{
								SecretName:  render.NodeTLSSecretName,
								DefaultMode: &defaultMode,
							},
						},
					},
				}
				Expect(ds.Spec.Template.Spec.Volumes).To(ConsistOf(expectedVols))

				expectedNodeEnv := []corev1.EnvVar{
					// Default envvars.
					{Name: "DATASTORE_TYPE", Value: "kubernetes"},
					{Name: "WAIT_FOR_DATASTORE", Value: "true"},
					{Name: "CALICO_MANAGE_CNI", Value: "true"},
					{Name: "CALICO_IPAM_TYPE", Value: "Calico"},
					{Name: "CALICO_NETWORKING_BACKEND", Value: "bird"},
					{Name: "CLUSTER_TYPE", Value: "k8s,operator,openshift,bgp"},
					{Name: "CALICO_DISABLE_FILE_LOGGING", Value: "false"},
					{Name: "FELIX_DEFAULTENDPOINTTOHOSTACTION", Value: "ACCEPT"},
					{Name: "FELIX_HEALTHENABLED", Value: "true"},
					{Name: "FELIX_HEALTHPORT", Value: "9199"},
					{
						Name: "NODENAME",
						ValueFrom: &corev1.EnvVarSource{
							FieldRef: &corev1.ObjectFieldSelector{FieldPath: "spec.nodeName"},
						},
					},
					{
						Name: "NAMESPACE",
						ValueFrom: &corev1.EnvVarSource{
							FieldRef: &corev1.ObjectFieldSelector{FieldPath: "metadata.namespace"},
						},
					},
					{Name: "FELIX_TYPHAK8SNAMESPACE", Value: "calico-system"},
					{Name: "FELIX_TYPHAK8SSERVICENAME", Value: "calico-typha"},
					{Name: "FELIX_TYPHACAFILE", Value: certificatemanagement.TrustedCertBundleMountPath},
					{Name: "FELIX_TYPHACERTFILE", Value: "/node-certs/tls.crt"},
					{Name: "FELIX_TYPHACN", Value: "typha-server"},
					{Name: "FELIX_TYPHAKEYFILE", Value: "/node-certs/tls.key"},
					{Name: "NO_DEFAULT_POOLS", Value: "true"},
				}
				expectedNodeEnv = configureExpectedNodeEnvIPVersions(expectedNodeEnv, defaultInstance, enableIPv4, enableIPv6)
				Expect(ds.Spec.Template.Spec.Containers[0].Env).To(ConsistOf(expectedNodeEnv))
				Expect(len(ds.Spec.Template.Spec.Containers[0].Env)).To(Equal(len(expectedNodeEnv)))

				verifyProbesAndLifecycle(ds, true)
			})

			It("should render volumes and node volumemounts when bird templates are provided", func() {
				expectedResources := []struct {
					name    string
					ns      string
					group   string
					version string
					kind    string
				}{
					{name: "calico-node", ns: common.CalicoNamespace, group: "", version: "v1", kind: "ServiceAccount"},
					{name: "calico-node", ns: "", group: "rbac.authorization.k8s.io", version: "v1", kind: "ClusterRole"},
					{name: "calico-node", ns: "", group: "rbac.authorization.k8s.io", version: "v1", kind: "ClusterRoleBinding"},
					{name: "calico-cni-plugin", ns: common.CalicoNamespace, group: "", version: "v1", kind: "ServiceAccount"},
					{name: "calico-cni-plugin", ns: "", group: "rbac.authorization.k8s.io", version: "v1", kind: "ClusterRole"},
					{name: "calico-cni-plugin", ns: "", group: "rbac.authorization.k8s.io", version: "v1", kind: "ClusterRoleBinding"},
					{name: "calico-aws-vpc-annotations", ns: "", group: "rbac.authorization.k8s.io", version: "v1", kind: "ClusterRole"},
					{name: "calico-aws-vpc-annotations", ns: "", group: "rbac.authorization.k8s.io", version: "v1", kind: "ClusterRoleBinding"},
					{name: "cni-config", ns: common.CalicoNamespace, group: "", version: "v1", kind: "ConfigMap"},
					{name: render.BirdTemplatesConfigMapName, ns: common.CalicoNamespace, group: "", version: "v1", kind: "ConfigMap"},
					{name: common.NodeDaemonSetName, ns: common.CalicoNamespace, group: "apps", version: "v1", kind: "DaemonSet"},
				}

				cfg.BirdTemplates = map[string]string{
					"template-1.yaml": "dataforTemplate1 that is not used here",
				}
				defaultInstance.KubernetesProvider = operatorv1.ProviderOpenShift
				defaultCNIConfDir, defaultCNIBinDir := render.DefaultCNIDirectories(defaultInstance.KubernetesProvider)
				defaultInstance.CNI.ConfDir, defaultInstance.CNI.BinDir = &defaultCNIConfDir, &defaultCNIBinDir
				component := render.Node(&cfg)
				Expect(component.ResolveImages(nil)).To(BeNil())
				resources, _ := component.Objects()
				Expect(len(resources)).To(Equal(len(expectedResources)))

				// Should render the correct resources.
				i := 0
				for _, expectedRes := range expectedResources {
					rtest.ExpectResourceTypeAndObjectMetadata(resources[i], expectedRes.name, expectedRes.ns, expectedRes.group, expectedRes.version, expectedRes.kind)
					i++
				}

				// The DaemonSet should have the correct configuration.
				ds := rtest.GetResource(resources, "calico-node", "calico-system", "apps", "v1", "DaemonSet").(*appsv1.DaemonSet)

				// The pod template should have node critical priority
				Expect(ds.Spec.Template.Spec.PriorityClassName).To(Equal(render.NodePriorityClassName))

				volumes := ds.Spec.Template.Spec.Volumes
				// Expect(ds.Spec.Template.Spec.Volumes).To(Equal())
				Expect(volumes).To(ContainElement(
					corev1.Volume{
						Name: "bird-templates",
						VolumeSource: corev1.VolumeSource{
							ConfigMap: &corev1.ConfigMapVolumeSource{
								LocalObjectReference: corev1.LocalObjectReference{
									Name: "bird-templates",
								},
							},
						},
					}))

				volumeMounts := ds.Spec.Template.Spec.Containers[0].VolumeMounts
				Expect(volumeMounts).To(ContainElement(
					corev1.VolumeMount{
						Name:      "bird-templates",
						ReadOnly:  true,
						MountPath: "/etc/calico/confd/templates/template-1.yaml",
						SubPath:   "template-1.yaml",
					}))
			})
			Describe("AKS", func() {
				It("should avoid virtual nodes", func() {
					defaultInstance.KubernetesProvider = operatorv1.ProviderAKS
					defaultCNIConfDir, defaultCNIBinDir := render.DefaultCNIDirectories(defaultInstance.KubernetesProvider)
					defaultInstance.CNI.ConfDir, defaultInstance.CNI.BinDir = &defaultCNIConfDir, &defaultCNIBinDir
					component := render.Node(&cfg)
					Expect(component.ResolveImages(nil)).To(BeNil())
					resources, _ := component.Objects()
					dsResource := rtest.GetResource(resources, "calico-node", "calico-system", "apps", "v1", "DaemonSet")
					Expect(dsResource).ToNot(BeNil())

					// The DaemonSet should have the correct configuration.
					ds := dsResource.(*appsv1.DaemonSet)

					// The pod template should have node critical priority
					Expect(ds.Spec.Template.Spec.PriorityClassName).To(Equal(render.NodePriorityClassName))

					Expect(ds.Spec.Template.Spec.Affinity.NodeAffinity.RequiredDuringSchedulingIgnoredDuringExecution.NodeSelectorTerms).To(ContainElement(
						corev1.NodeSelectorTerm{
							MatchExpressions: []corev1.NodeSelectorRequirement{{
								Key:      "type",
								Operator: corev1.NodeSelectorOpNotIn,
								Values:   []string{"virtual-kubelet"},
							}},
						},
					))
				})
			})
			Describe("EKS", func() {
				It("should avoid virtual fargate nodes", func() {
					defaultInstance.KubernetesProvider = operatorv1.ProviderEKS
					defaultCNIConfDir, defaultCNIBinDir := render.DefaultCNIDirectories(defaultInstance.KubernetesProvider)
					defaultInstance.CNI.ConfDir, defaultInstance.CNI.BinDir = &defaultCNIConfDir, &defaultCNIBinDir
					component := render.Node(&cfg)
					Expect(component.ResolveImages(nil)).To(BeNil())
					resources, _ := component.Objects()
					dsResource := rtest.GetResource(resources, "calico-node", "calico-system", "apps", "v1", "DaemonSet")
					Expect(dsResource).ToNot(BeNil())

					// The DaemonSet should have the correct configuration.
					ds := dsResource.(*appsv1.DaemonSet)

					// The pod template should have node critical priority
					Expect(ds.Spec.Template.Spec.PriorityClassName).To(Equal(render.NodePriorityClassName))

					Expect(ds.Spec.Template.Spec.Affinity.NodeAffinity.RequiredDuringSchedulingIgnoredDuringExecution.NodeSelectorTerms).To(ContainElement(
						corev1.NodeSelectorTerm{
							MatchExpressions: []corev1.NodeSelectorRequirement{{
								Key:      "eks.amazonaws.com/compute-type",
								Operator: corev1.NodeSelectorOpNotIn,
								Values:   []string{"fargate"},
							}},
						},
					))
				})
			})
			Describe("test IP auto detection", func() {
				It("should support canReach", func() {
					defaultInstance.CalicoNetwork.NodeAddressAutodetectionV4.FirstFound = nil
					defaultInstance.CalicoNetwork.NodeAddressAutodetectionV4.CanReach = "1.1.1.1"
					component := render.Node(&cfg)
					Expect(component.ResolveImages(nil)).To(BeNil())
					resources, _ := component.Objects()
					Expect(len(resources)).To(Equal(defaultNumExpectedResources))

					dsResource := rtest.GetResource(resources, "calico-node", "calico-system", "apps", "v1", "DaemonSet")
					Expect(dsResource).ToNot(BeNil())

					// The DaemonSet should have the correct configuration.
					ds := dsResource.(*appsv1.DaemonSet)
					rtest.ExpectEnv(ds.Spec.Template.Spec.Containers[0].Env, "IP_AUTODETECTION_METHOD", "can-reach=1.1.1.1")
				})

				It("should support interface regex", func() {
					defaultInstance.CalicoNetwork.NodeAddressAutodetectionV4.FirstFound = nil
					defaultInstance.CalicoNetwork.NodeAddressAutodetectionV4.Interface = "eth*"
					component := render.Node(&cfg)
					Expect(component.ResolveImages(nil)).To(BeNil())
					resources, _ := component.Objects()
					Expect(len(resources)).To(Equal(defaultNumExpectedResources))

					dsResource := rtest.GetResource(resources, "calico-node", "calico-system", "apps", "v1", "DaemonSet")
					Expect(dsResource).ToNot(BeNil())

					// The DaemonSet should have the correct configuration.
					ds := dsResource.(*appsv1.DaemonSet)

					// The pod template should have node critical priority
					Expect(ds.Spec.Template.Spec.PriorityClassName).To(Equal(render.NodePriorityClassName))

					rtest.ExpectEnv(ds.Spec.Template.Spec.Containers[0].Env, "IP_AUTODETECTION_METHOD", "interface=eth*")
				})

				It("should support skip-interface regex", func() {
					defaultInstance.CalicoNetwork.NodeAddressAutodetectionV4.FirstFound = nil
					defaultInstance.CalicoNetwork.NodeAddressAutodetectionV4.SkipInterface = "eth*"
					component := render.Node(&cfg)
					Expect(component.ResolveImages(nil)).To(BeNil())
					resources, _ := component.Objects()
					Expect(len(resources)).To(Equal(defaultNumExpectedResources))

					dsResource := rtest.GetResource(resources, "calico-node", "calico-system", "apps", "v1", "DaemonSet")
					Expect(dsResource).ToNot(BeNil())

					// The DaemonSet should have the correct configuration.
					ds := dsResource.(*appsv1.DaemonSet)

					// The pod template should have node critical priority
					Expect(ds.Spec.Template.Spec.PriorityClassName).To(Equal(render.NodePriorityClassName))

					rtest.ExpectEnv(ds.Spec.Template.Spec.Containers[0].Env, "IP_AUTODETECTION_METHOD", "skip-interface=eth*")
				})

				It("should support cidr", func() {
					defaultInstance.CalicoNetwork.NodeAddressAutodetectionV4.FirstFound = nil
					defaultInstance.CalicoNetwork.NodeAddressAutodetectionV4.CIDRS = []string{"10.0.1.0/24", "10.0.2.0/24"}
					component := render.Node(&cfg)
					Expect(component.ResolveImages(nil)).To(BeNil())
					resources, _ := component.Objects()
					Expect(len(resources)).To(Equal(defaultNumExpectedResources))

					dsResource := rtest.GetResource(resources, "calico-node", "calico-system", "apps", "v1", "DaemonSet")
					Expect(dsResource).ToNot(BeNil())

					// The DaemonSet should have the correct configuration.
					ds := dsResource.(*appsv1.DaemonSet)

					// The pod template should have node critical priority
					Expect(ds.Spec.Template.Spec.PriorityClassName).To(Equal(render.NodePriorityClassName))

					rtest.ExpectEnv(ds.Spec.Template.Spec.Containers[0].Env, "IP_AUTODETECTION_METHOD", "cidr=10.0.1.0/24,10.0.2.0/24")
				})
			})

			It("should include updates needed for the core upgrade", func() {
				defaultInstance.KubernetesProvider = operatorv1.ProviderOpenShift
				defaultCNIConfDir, defaultCNIBinDir := render.DefaultCNIDirectories(defaultInstance.KubernetesProvider)
				defaultInstance.CNI.ConfDir, defaultInstance.CNI.BinDir = &defaultCNIConfDir, &defaultCNIBinDir
				cfg.MigrateNamespaces = true
				component := render.Node(&cfg)
				Expect(component.ResolveImages(nil)).To(BeNil())
				resources, _ := component.Objects()
				// +2 for temporary calico-node ClusterRole and ClusterRoleBinding during namespace migration
				Expect(len(resources)).To(Equal(defaultNumExpectedResources+2), fmt.Sprintf("resources are %v", resources))

				// Should render the correct resources.
				Expect(rtest.GetResource(resources, "calico-node", "calico-system", "", "v1", "ServiceAccount")).ToNot(BeNil())
				Expect(rtest.GetResource(resources, "calico-node", "", "rbac.authorization.k8s.io", "v1", "ClusterRole")).ToNot(BeNil())

				crbResource := rtest.GetResource(resources, "calico-node", "", "rbac.authorization.k8s.io", "v1", "ClusterRoleBinding")
				Expect(crbResource).ToNot(BeNil())
				crb := crbResource.(*rbacv1.ClusterRoleBinding)
				Expect(crb.Subjects).To(ContainElement(
					rbacv1.Subject{
						Kind:      "ServiceAccount",
						Name:      "calico-node",
						Namespace: "kube-system",
					},
				))

				cniCrbResource := rtest.GetResource(resources, "calico-cni-plugin", "", "rbac.authorization.k8s.io", "v1", "ClusterRoleBinding")
				Expect(cniCrbResource).ToNot(BeNil())
				cniCrb := cniCrbResource.(*rbacv1.ClusterRoleBinding)
				Expect(cniCrb.Subjects).To(ContainElement(
					rbacv1.Subject{
						Kind:      "ServiceAccount",
						Name:      "calico-cni-plugin",
						Namespace: "kube-system",
					},
				))

				Expect(rtest.GetResource(resources, "cni-config", "calico-system", "", "v1", "ConfigMap")).ToNot(BeNil())

				dsResource := rtest.GetResource(resources, "calico-node", "calico-system", "apps", "v1", "DaemonSet")
				Expect(dsResource).ToNot(BeNil())

				// The DaemonSet should have the correct configuration.
				ds := dsResource.(*appsv1.DaemonSet)

				// The pod template should have node critical priority
				Expect(ds.Spec.Template.Spec.PriorityClassName).To(Equal(render.NodePriorityClassName))

				ns := ds.Spec.Template.Spec.NodeSelector
				Expect(ns).To(HaveKey("projectcalico.org/operator-node-migration"))
				Expect(ns["projectcalico.org/operator-node-migration"]).To(Equal("migrated"))
			})

			It("should not enable prometheus metrics if NodeMetricsPort is nil", func() {
				defaultInstance.NodeMetricsPort = nil

				component := render.Node(&cfg)
				Expect(component.ResolveImages(nil)).To(BeNil())
				resources, _ := component.Objects()
				Expect(len(resources)).To(Equal(defaultNumExpectedResources))

				dsResource := rtest.GetResource(resources, "calico-node", "calico-system", "apps", "v1", "DaemonSet")
				Expect(dsResource).ToNot(BeNil())

				notExpectedEnvVar := corev1.EnvVar{Name: "FELIX_PROMETHEUSMETRICSPORT"}
				ds := dsResource.(*appsv1.DaemonSet)
				Expect(ds.Spec.Template.Spec.Containers[0].Env).ToNot(ContainElement(notExpectedEnvVar))

				// The reporter port env is not part of the base render.
				expected := corev1.EnvVar{Name: "FELIX_PROMETHEUSREPORTERPORT"}
				Expect(ds.Spec.Template.Spec.Containers[0].Env).ToNot(ContainElement(expected))
			})

			Context("metrics Service", func() {
				// renderMetricsService returns the rendered Service, or nil, and whether the
				// component queued one for deletion.
				renderMetricsService := func() (*corev1.Service, bool) {
					component := render.Node(&cfg)
					Expect(component.ResolveImages(nil)).To(BeNil())
					resources, toDelete := component.Objects()
					created := rtest.GetResource(resources, "calico-node-metrics", "calico-system", "", "v1", "Service")
					deleted := rtest.GetResource(toDelete, "calico-node-metrics", "calico-system", "", "v1", "Service")
					if created == nil {
						return nil, deleted != nil
					}
					svc, ok := created.(*corev1.Service)
					Expect(ok).To(BeTrue())
					return svc, deleted != nil
				}

				felixPortOnly := func(port int) []corev1.ServicePort {
					return []corev1.ServicePort{{
						Name:       "felix-metrics-port",
						Port:       int32(port),
						TargetPort: intstr.FromInt32(int32(port)),
						Protocol:   corev1.ProtocolTCP,
					}}
				}

				BeforeEach(func() {
					defaultInstance.NodeMetricsPort = nil
				})

				It("should render only Felix's port, from FelixConfiguration, when metrics are on", func() {
					cfg.FelixConfiguration.Spec.PrometheusMetricsEnabled = ptr.To(true)
					cfg.FelixConfiguration.Spec.PrometheusMetricsPort = ptr.To(9092)

					svc, deleted := renderMetricsService()
					Expect(svc).NotTo(BeNil())
					Expect(deleted).To(BeFalse())
					Expect(svc.Spec.Ports).To(Equal(felixPortOnly(9092)))
					Expect(svc.Spec.ClusterIP).To(Equal("None"))
					Expect(svc.Spec.Selector).To(Equal(map[string]string{"k8s-app": "calico-node"}))
				})

				It("should use the default Felix port when FelixConfiguration enables metrics without one", func() {
					cfg.FelixConfiguration.Spec.PrometheusMetricsEnabled = ptr.To(true)

					svc, _ := renderMetricsService()
					Expect(svc).NotTo(BeNil())
					Expect(svc.Spec.Ports).To(Equal(felixPortOnly(render.DefaultFelixMetricsPort)))
				})

				It("should let NodeMetricsPort turn metrics on and win over FelixConfiguration's port", func() {
					defaultInstance.NodeMetricsPort = ptr.To(int32(1234))
					cfg.FelixConfiguration.Spec.PrometheusMetricsPort = ptr.To(9092)

					svc, deleted := renderMetricsService()
					Expect(svc).NotTo(BeNil())
					Expect(deleted).To(BeFalse())
					Expect(svc.Spec.Ports).To(Equal(felixPortOnly(1234)))
				})

				It("should delete the Service when Felix metrics are off", func() {
					svc, deleted := renderMetricsService()
					Expect(svc).To(BeNil())
					Expect(deleted).To(BeTrue())
				})

				It("should delete the Service when FelixConfiguration disables metrics explicitly", func() {
					cfg.FelixConfiguration.Spec.PrometheusMetricsEnabled = ptr.To(false)
					cfg.FelixConfiguration.Spec.PrometheusMetricsPort = ptr.To(9092)

					svc, deleted := renderMetricsService()
					Expect(svc).To(BeNil())
					Expect(deleted).To(BeTrue())
				})
			})

			It("should set FELIX_PROMETHEUSMETRICSPORT with a custom value if NodeMetricsPort is set", func() {
				var nodeMetricsPort int32 = 1234
				defaultInstance.NodeMetricsPort = &nodeMetricsPort
				component := render.Node(&cfg)
				Expect(component.ResolveImages(nil)).To(BeNil())
				resources, _ := component.Objects()

				// NodeMetricsPort turns Felix metrics on, which adds the metrics Service.
				Expect(len(resources)).To(Equal(defaultNumExpectedResources + 1))

				dsResource := rtest.GetResource(resources, "calico-node", "calico-system", "apps", "v1", "DaemonSet")
				Expect(dsResource).ToNot(BeNil())

				// Assert on expected env vars.
				expectedEnvVars := []corev1.EnvVar{
					{Name: "FELIX_PROMETHEUSMETRICSPORT", Value: "1234"},
					{Name: "FELIX_PROMETHEUSMETRICSENABLED", Value: "true"},
				}
				ds := dsResource.(*appsv1.DaemonSet)
				for _, v := range expectedEnvVars {
					Expect(ds.Spec.Template.Spec.Containers[0].Env).To(ContainElement(v))
				}

				// Assert we set annotations properly.
				Expect(ds.Spec.Template.Annotations["prometheus.io/scrape"]).To(Equal("true"))
				Expect(ds.Spec.Template.Annotations["prometheus.io/port"]).To(Equal("1234"))
			})

			It("should set CALICO_CGROUP_PATH from FelixConfiguration", func() {
				cfg.FelixConfiguration.Spec.CgroupV2Path = "/run/calico/cgroup"
				component := render.Node(&cfg)
				Expect(component.ResolveImages(nil)).To(BeNil())
				resources, _ := component.Objects()

				ds := rtest.GetResource(resources, "calico-node", "calico-system", "apps", "v1", "DaemonSet").(*appsv1.DaemonSet)
				bootstrap := rtest.GetContainer(ds.Spec.Template.Spec.InitContainers, "ebpf-bootstrap")
				Expect(bootstrap).NotTo(BeNil())
				rtest.ExpectEnv(bootstrap.Env, "CALICO_CGROUP_PATH", "/run/calico/cgroup")
			})

			It("should not set CALICO_CGROUP_PATH when FelixConfiguration has no override", func() {
				component := render.Node(&cfg)
				Expect(component.ResolveImages(nil)).To(BeNil())
				resources, _ := component.Objects()

				ds := rtest.GetResource(resources, "calico-node", "calico-system", "apps", "v1", "DaemonSet").(*appsv1.DaemonSet)
				bootstrap := rtest.GetContainer(ds.Spec.Template.Spec.InitContainers, "ebpf-bootstrap")
				Expect(bootstrap).NotTo(BeNil())
				for _, e := range bootstrap.Env {
					Expect(e.Name).NotTo(Equal("CALICO_CGROUP_PATH"))
				}
			})

			DescribeTable("should remove a FlexVolume driver from the default and the configured plugin dirs",
				func(provider operatorv1.Provider, flexVolumePath, defaultRoot, defaultDriverDir, customPluginDir string) {
					defaultInstance.FlexVolumePath = flexVolumePath
					defaultInstance.KubernetesProvider = provider
					component := render.Node(&cfg)
					Expect(component.ResolveImages(nil)).To(BeNil())
					resources, _ := component.Objects()

					dsResource := rtest.GetResource(resources, "calico-node", "calico-system", "apps", "v1", "DaemonSet")
					Expect(dsResource).ToNot(BeNil())
					ds := dsResource.(*appsv1.DaemonSet)

					// A driver directory itself must never be the hostPath: mounting it would create it.
					dirMustExist := corev1.HostPathDirectory
					expectedCommand := []string{components.CalicoBinaryPath, "component", "flexvol", "uninstall", "--host-root", "/host/flexvol-driver-host"}
					if customPluginDir != "" {
						expectedCommand = append(expectedCommand, "--host-root", "/host/flexvol-driver-custom-host")
					}
					expectedCommand = append(expectedCommand, "--target", defaultDriverDir, "--target", defaultDriverDir+"nodeagent~uds")
					expectedMounts := []corev1.VolumeMount{{MountPath: "/host/flexvol-driver-host", Name: "flexvol-driver-host"}}
					expectedVolumes := []corev1.Volume{{
						Name:         "flexvol-driver-host",
						VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: defaultRoot, Type: &dirMustExist}},
					}}
					if customPluginDir != "" {
						dirOrCreate := corev1.HostPathDirectoryOrCreate
						expectedCommand = append(expectedCommand,
							"--target", "/host/flexvol-driver-custom-host/nodeagent~uds",
							"--target", "/host/flexvol-driver-custom-host/nodeagent~udsnodeagent~uds",
						)
						expectedMounts = append(expectedMounts, corev1.VolumeMount{MountPath: "/host/flexvol-driver-custom-host", Name: "flexvol-driver-custom-host"})
						expectedVolumes = append(expectedVolumes, corev1.Volume{
							Name:         "flexvol-driver-custom-host",
							VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: customPluginDir, Type: &dirOrCreate}},
						})
					}

					fv := rtest.GetContainer(ds.Spec.Template.Spec.InitContainers, "flexvol-driver")
					Expect(fv).NotTo(BeNil())
					Expect(fv.Command).To(Equal(expectedCommand))
					Expect(fv.VolumeMounts).To(Equal(expectedMounts))
					for _, volume := range expectedVolumes {
						Expect(ds.Spec.Template.Spec.Volumes).To(ContainElement(volume))
					}
					if customPluginDir == "" {
						Expect(ds.Spec.Template.Spec.Volumes).NotTo(ContainElement(HaveField("Name", "flexvol-driver-custom-host")))
					}
				},
				Entry("None, default provider", operatorv1.ProviderNone, "None", "/usr", "/host/flexvol-driver-host/libexec/kubernetes/kubelet-plugins/volume/exec/nodeagent~uds", ""),
				Entry("None, OpenShift", operatorv1.ProviderOpenShift, "None", "/etc/kubernetes", "/host/flexvol-driver-host/kubelet-plugins/volume/exec/nodeagent~uds", ""),
				Entry("None, GKE", operatorv1.ProviderGKE, "None", "/home/kubernetes", "/host/flexvol-driver-host/flexvolume/nodeagent~uds", ""),
				Entry("None, AKS", operatorv1.ProviderAKS, "None", "/etc/kubernetes", "/host/flexvol-driver-host/volumeplugins/nodeagent~uds", ""),
				Entry("None, RKE2", operatorv1.ProviderRKE2, "None", "/var/lib/kubelet", "/host/flexvol-driver-host/volumeplugins/nodeagent~uds", ""),
				Entry("provider default path", operatorv1.ProviderGKE, "/home/kubernetes/flexvolume/", "/home/kubernetes", "/host/flexvol-driver-host/flexvolume/nodeagent~uds", ""),
				Entry("migrated default driver dir", operatorv1.ProviderNone, "/usr/libexec/kubernetes/kubelet-plugins/volume/exec/nodeagent~uds", "/usr", "/host/flexvol-driver-host/libexec/kubernetes/kubelet-plugins/volume/exec/nodeagent~uds", ""),
				Entry("custom path", operatorv1.ProviderNone, "/opt/custom/plugins/", "/usr", "/host/flexvol-driver-host/libexec/kubernetes/kubelet-plugins/volume/exec/nodeagent~uds", "/opt/custom/plugins"),
				Entry("migrated custom driver dir", operatorv1.ProviderNone, "/opt/custom/plugins/nodeagent~uds", "/usr", "/host/flexvol-driver-host/libexec/kubernetes/kubelet-plugins/volume/exec/nodeagent~uds", "/opt/custom/plugins"),
			)

			It("should leave the FlexVolume plugin dirs alone when the driver cleanup is disabled", func() {
				cleanupDisabled := operatorv1.FlexVolumeDriverCleanupDisabled
				defaultInstance.FlexVolumeDriverCleanup = &cleanupDisabled
				defaultInstance.FlexVolumePath = "/opt/custom/plugins/"
				component := render.Node(&cfg)
				Expect(component.ResolveImages(nil)).To(BeNil())
				resources, _ := component.Objects()

				dsResource := rtest.GetResource(resources, "calico-node", "calico-system", "apps", "v1", "DaemonSet")
				Expect(dsResource).ToNot(BeNil())
				ds := dsResource.(*appsv1.DaemonSet)

				Expect(rtest.GetContainer(ds.Spec.Template.Spec.InitContainers, "flexvol-driver")).To(BeNil())
				Expect(ds.Spec.Template.Spec.Volumes).NotTo(ContainElement(HaveField("Name", HavePrefix("flexvol-driver"))))
				verifyInitContainers(ds, defaultInstance)
			})

			It("should omit the cni-plugins init container when CNI.InstallMode is CalicoOnly", func() {
				mode := operatorv1.CNIInstallModeCalicoOnly
				defaultInstance.CNI.InstallMode = &mode
				component := render.Node(&cfg)
				Expect(component.ResolveImages(nil)).To(BeNil())
				resources, _ := component.Objects()

				dsResource := rtest.GetResource(resources, "calico-node", "calico-system", "apps", "v1", "DaemonSet")
				Expect(dsResource).ToNot(BeNil())
				ds := dsResource.(*appsv1.DaemonSet)
				Expect(ds).ToNot(BeNil())

				// cni-plugins init container is absent and install-cni does not mount
				// the staging volume.
				Expect(rtest.GetContainer(ds.Spec.Template.Spec.InitContainers, "cni-plugins")).To(BeNil())
				installCNI := rtest.GetContainer(ds.Spec.Template.Spec.InitContainers, "install-cni")
				Expect(installCNI).NotTo(BeNil())
				for _, m := range installCNI.VolumeMounts {
					Expect(m.Name).NotTo(Equal("cni-plugins-stage"))
				}
				// Pod has no cni-plugins-stage volume.
				for _, v := range ds.Spec.Template.Spec.Volumes {
					Expect(v.Name).NotTo(Equal("cni-plugins-stage"))
				}

				verifyInitContainers(ds, defaultInstance)
			})

			It("should render MaxUnavailable if a custom value was set", func() {
				two := intstr.FromInt32(2)
				defaultInstance.NodeUpdateStrategy.RollingUpdate.MaxUnavailable = &two
				component := render.Node(&cfg)
				Expect(component.ResolveImages(nil)).To(BeNil())
				resources, _ := component.Objects()
				Expect(len(resources)).To(Equal(defaultNumExpectedResources))

				dsResource := rtest.GetResource(resources, "calico-node", "calico-system", "apps", "v1", "DaemonSet")
				Expect(dsResource).ToNot(BeNil())
				ds := dsResource.(*appsv1.DaemonSet)
				Expect(ds).ToNot(BeNil())

				Expect(ds.Spec.UpdateStrategy.RollingUpdate.MaxUnavailable).To(Equal(&two))
			})

			It("should render LinuxPolicySetupTimeoutSeconds if a custom value was set", func() {
				two := int32(2)
				defaultInstance.CalicoNetwork.LinuxPolicySetupTimeoutSeconds = &two
				component := render.Node(&cfg)
				Expect(component.ResolveImages(nil)).To(BeNil())
				resources, _ := component.Objects()
				Expect(len(resources)).To(Equal(defaultNumExpectedResources))

				dsResource := rtest.GetResource(resources, "calico-node", "calico-system", "apps", "v1", "DaemonSet")
				Expect(dsResource).ToNot(BeNil())
				ds := dsResource.(*appsv1.DaemonSet)
				Expect(ds).ToNot(BeNil())

				for _, c := range ds.Spec.Template.Spec.Containers {
					Expect(c.Env).To(ContainElement(corev1.EnvVar{
						Name:  "FELIX_ENDPOINTSTATUSPATHPREFIX",
						Value: "/var/run/calico",
					}))
				}
			})

			DescribeTable("should render the nftables backend for portmap when the dataplane uses nftables", func(dataplane operatorv1.LinuxDataplaneOption) {
				defaultInstance.CalicoNetwork.LinuxDataplane = &dataplane

				component := render.Node(&cfg)
				Expect(component.ResolveImages(nil)).To(BeNil())
				resources, _ := component.Objects()
				cniCmResource := rtest.GetResource(resources, "cni-config", "calico-system", "", "v1", "ConfigMap")
				Expect(cniCmResource).ToNot(BeNil())

				var config cniNetworkConfig
				cniCm := cniCmResource.(*corev1.ConfigMap)
				Expect(json.Unmarshal([]byte(cniCm.Data["config"]), &config)).NotTo(HaveOccurred())
				Expect(config.Plugins).To(HaveLen(2))
				Expect(config.Plugins[1].Type).To(Equal("portmap"))
				Expect(config.Plugins[1].Backend).To(Equal("nftables"))
			},
				Entry("with the nftables dataplane", operatorv1.LinuxDataplaneNftables),
				Entry("with the BPF dataplane", operatorv1.LinuxDataplaneBPF),
			)

			It("should render cni config without portmap when HostPorts disabled", func() {
				expectedResources := []struct {
					name    string
					ns      string
					group   string
					version string
					kind    string
				}{
					{name: "calico-node", ns: common.CalicoNamespace, group: "", version: "v1", kind: "ServiceAccount"},
					{name: "calico-node", ns: "", group: "rbac.authorization.k8s.io", version: "v1", kind: "ClusterRole"},
					{name: "calico-node", ns: "", group: "rbac.authorization.k8s.io", version: "v1", kind: "ClusterRoleBinding"},
					{name: "calico-cni-plugin", ns: common.CalicoNamespace, group: "", version: "v1", kind: "ServiceAccount"},
					{name: "calico-cni-plugin", ns: "", group: "rbac.authorization.k8s.io", version: "v1", kind: "ClusterRole"},
					{name: "calico-cni-plugin", ns: "", group: "rbac.authorization.k8s.io", version: "v1", kind: "ClusterRoleBinding"},
					{name: "calico-aws-vpc-annotations", ns: "", group: "rbac.authorization.k8s.io", version: "v1", kind: "ClusterRole"},
					{name: "calico-aws-vpc-annotations", ns: "", group: "rbac.authorization.k8s.io", version: "v1", kind: "ClusterRoleBinding"},
					{name: "cni-config", ns: common.CalicoNamespace, group: "", version: "v1", kind: "ConfigMap"},
					{name: common.NodeDaemonSetName, ns: common.CalicoNamespace, group: "apps", version: "v1", kind: "DaemonSet"},
				}

				defaultInstance.FlexVolumePath = "/usr/libexec/kubernetes/kubelet-plugins/volume/exec/"
				hpd := operatorv1.HostPortsDisabled
				defaultInstance.CalicoNetwork.HostPorts = &hpd
				component := render.Node(&cfg)
				Expect(component.ResolveImages(nil)).To(BeNil())
				resources, _ := component.Objects()
				Expect(len(resources)).To(Equal(len(expectedResources)))

				// Should render the correct resources.
				i := 0
				for _, expectedRes := range expectedResources {
					rtest.ExpectResourceTypeAndObjectMetadata(resources[i], expectedRes.name, expectedRes.ns, expectedRes.group, expectedRes.version, expectedRes.kind)
					i++
				}

				cniCmResource := rtest.GetResource(resources, "cni-config", "calico-system", "", "v1", "ConfigMap")
				Expect(cniCmResource).ToNot(BeNil())
				cniCm := cniCmResource.(*corev1.ConfigMap)
				Expect(cniCm.Data["config"]).To(MatchJSON(fmt.Sprintf(`{
  "name": "k8s-pod-network",
  "cniVersion": "1.0.0",
  "plugins": [
    {
      "type": "calico",
      "calico_api_group": "",
      "datastore_type": "kubernetes",
      "mtu": 0,
      "require_mtu_file": true,
      "nodename_file_optional": false,
      "log_level": "Debug",
      "log_file_path": "/var/log/calico/cni/cni.log",
      "log_file_max_size": 1,
      "log_file_max_age": 5,
      "log_file_max_count": 5,
      "ipam": {
          "type": "calico-ipam",
          "assign_ipv4" : "%t",
          "assign_ipv6" : "%t"
      },
      "container_settings": {
          "allow_ip_forwarding": false
      },
      "policy": {
          "type": "k8s"
      },
      "policy_setup_timeout_seconds": 0,
      "endpoint_status_dir": "/var/run/calico/endpoint-status",
      "kubernetes": {
          "kubeconfig": "__KUBECONFIG_FILEPATH__"
      }
    }
  ]
}`, enableIPv4, enableIPv6)))

				// The DaemonSet should have the correct configuration.
				ds := rtest.GetResource(resources, "calico-node", "calico-system", "apps", "v1", "DaemonSet").(*appsv1.DaemonSet)

				// The pod template should have node critical priority
				Expect(ds.Spec.Template.Spec.PriorityClassName).To(Equal(render.NodePriorityClassName))

				verifyInitContainers(ds, defaultInstance)
				Expect(ds.Spec.Template.Spec.Volumes).To(ContainElement(
					corev1.Volume{Name: "cni-net-dir", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/etc/cni/net.d"}}}))
			})

			It("should render cni config with sysctl parameters", func() {
				sysctl := []operatorv1.Sysctl{
					{
						Key:   "net.ipv4.tcp_keepalive_intvl",
						Value: "15",
					},
					{
						Key:   "net.ipv4.tcp_keepalive_probes",
						Value: "6",
					},
					{
						Key:   "net.ipv4.tcp_keepalive_time",
						Value: "40",
					},
				}
				defaultInstance.CalicoNetwork.Sysctl = sysctl
				component := render.Node(&cfg)
				Expect(component.ResolveImages(nil)).To(BeNil())
				resources, _ := component.Objects()
				Expect(len(resources)).To(Equal(defaultNumExpectedResources))

				// Should render the correct resources.
				cniCmResource := rtest.GetResource(resources, "cni-config", "calico-system", "", "v1", "ConfigMap")
				Expect(cniCmResource).ToNot(BeNil())
				cniCm := cniCmResource.(*corev1.ConfigMap)
				Expect(cniCm.Data["config"]).To(MatchJSON(fmt.Sprintf(`{
  "name": "k8s-pod-network",
  "cniVersion": "1.0.0",
  "plugins": [
    {
      "container_settings": {
        "allow_ip_forwarding": false
      },
      "calico_api_group": "",
      "datastore_type": "kubernetes",
        "ipam": {
          "assign_ipv4":  "%t",
          "assign_ipv6":  "%t",
          "type": "calico-ipam"
      },
      "kubernetes": {
        "kubeconfig": "__KUBECONFIG_FILEPATH__"
      },
      "log_file_max_age": 5,
      "log_file_max_count": 5,
      "log_file_max_size": 1,
      "log_file_path": "/var/log/calico/cni/cni.log",
      "log_level": "Debug",
      "mtu": 0,
      "require_mtu_file": true,
      "nodename_file_optional": false,
      "policy": {
        "type": "k8s"
      },
      "policy_setup_timeout_seconds": 0,
      "endpoint_status_dir": "/var/run/calico/endpoint-status",
      "type": "calico"
    },
    {
      "capabilities": {
        "portMappings": true
      },
      "snat": true,
      "type": "portmap"
    },
    {
      "sysctl":
		  {
			"net.ipv4.tcp_keepalive_intvl": "15",
			"net.ipv4.tcp_keepalive_probes": "6",
			"net.ipv4.tcp_keepalive_time": "40"
		  },
      "type": "tuning"
	}
  ]
  }`, enableIPv4, enableIPv6)))
			})

			It("should render a proper 'policy_setup_timeout_seconds' setting in the cni config", func() {
				one := int32(1)
				defaultInstance.CalicoNetwork.LinuxPolicySetupTimeoutSeconds = &one
				component := render.Node(&cfg)
				Expect(component.ResolveImages(nil)).To(BeNil())
				resources, _ := component.Objects()
				Expect(len(resources)).To(Equal(defaultNumExpectedResources))

				// Should render the correct resources.
				cniCmResource := rtest.GetResource(resources, "cni-config", "calico-system", "", "v1", "ConfigMap")
				Expect(cniCmResource).ToNot(BeNil())
				cniCm := cniCmResource.(*corev1.ConfigMap)
				Expect(cniCm.Data["config"]).To(MatchJSON(fmt.Sprintf(`{
  "name": "k8s-pod-network",
  "cniVersion": "1.0.0",
  "plugins": [
    {
      "type": "calico",
      "calico_api_group": "",
      "datastore_type": "kubernetes",
      "mtu": 0,
      "require_mtu_file": true,
      "nodename_file_optional": false,
      "log_level": "Debug",
      "log_file_path": "/var/log/calico/cni/cni.log",
      "log_file_max_size": 1,
      "log_file_max_age": 5,
      "log_file_max_count": 5,
      "ipam": {
          "type": "calico-ipam",
          "assign_ipv4" : "%t",
          "assign_ipv6" : "%t"
      },
      "container_settings": {
          "allow_ip_forwarding": false
      },
      "policy_setup_timeout_seconds": 1,
      "endpoint_status_dir": "/var/run/calico/endpoint-status",
      "policy": {
          "type": "k8s"
      },
      "kubernetes": {
          "kubeconfig": "__KUBECONFIG_FILEPATH__"
      }
    },
    {"type": "portmap", "snat": true, "capabilities": {"portMappings": true}}
  ]
}`, enableIPv4, enableIPv6)))
			})

			It("should render a proper 'allow_ip_forwarding' container setting in the cni config", func() {
				cif := operatorv1.ContainerIPForwardingEnabled
				defaultInstance.CalicoNetwork.ContainerIPForwarding = &cif
				component := render.Node(&cfg)
				Expect(component.ResolveImages(nil)).To(BeNil())
				resources, _ := component.Objects()
				Expect(len(resources)).To(Equal(defaultNumExpectedResources))

				// Should render the correct resources.
				cniCmResource := rtest.GetResource(resources, "cni-config", "calico-system", "", "v1", "ConfigMap")
				Expect(cniCmResource).ToNot(BeNil())
				cniCm := cniCmResource.(*corev1.ConfigMap)
				Expect(cniCm.Data["config"]).To(MatchJSON(fmt.Sprintf(`{
  "name": "k8s-pod-network",
  "cniVersion": "1.0.0",
  "plugins": [
    {
      "type": "calico",
      "calico_api_group": "",
      "datastore_type": "kubernetes",
      "mtu": 0,
      "require_mtu_file": true,
      "nodename_file_optional": false,
      "log_level": "Debug",
      "log_file_path": "/var/log/calico/cni/cni.log",
      "log_file_max_size": 1,
      "log_file_max_age": 5,
      "log_file_max_count": 5,
      "ipam": {
          "type": "calico-ipam",
          "assign_ipv4" : "%t",
          "assign_ipv6" : "%t"
      },
      "container_settings": {
          "allow_ip_forwarding": true
      },
      "policy_setup_timeout_seconds": 0,
      "endpoint_status_dir": "/var/run/calico/endpoint-status",
      "policy": {
          "type": "k8s"
      },
      "kubernetes": {
          "kubeconfig": "__KUBECONFIG_FILEPATH__"
      }
    },
    {"type": "portmap", "snat": true, "capabilities": {"portMappings": true}}
  ]
}`, enableIPv4, enableIPv6)))
			})

			It("should render device_type=netkit in the cni config when LinuxPodInterface is Netkit", func() {
				nk := operatorv1.LinuxPodInterfaceNetkit
				defaultInstance.CalicoNetwork.LinuxPodInterfaceType = &nk
				component := render.Node(&cfg)
				Expect(component.ResolveImages(nil)).To(BeNil())
				resources, _ := component.Objects()
				Expect(len(resources)).To(Equal(defaultNumExpectedResources))

				cniCmResource := rtest.GetResource(resources, "cni-config", "calico-system", "", "v1", "ConfigMap")
				Expect(cniCmResource).ToNot(BeNil())
				cniCm := cniCmResource.(*corev1.ConfigMap)
				Expect(cniCm.Data["config"]).To(MatchJSON(fmt.Sprintf(`{
  "name": "k8s-pod-network",
  "cniVersion": "1.0.0",
  "plugins": [
    {
      "type": "calico",
      "calico_api_group": "",
      "datastore_type": "kubernetes",
      "mtu": 0,
      "require_mtu_file": true,
      "nodename_file_optional": false,
      "log_level": "Debug",
      "log_file_path": "/var/log/calico/cni/cni.log",
      "log_file_max_size": 1,
      "log_file_max_age": 5,
      "log_file_max_count": 5,
      "device_type": "netkit",
      "ipam": {
          "type": "calico-ipam",
          "assign_ipv4" : "%t",
          "assign_ipv6" : "%t"
      },
      "container_settings": {
          "allow_ip_forwarding": false
      },
      "policy_setup_timeout_seconds": 0,
      "endpoint_status_dir": "/var/run/calico/endpoint-status",
      "policy": {
          "type": "k8s"
      },
      "kubernetes": {
          "kubeconfig": "__KUBECONFIG_FILEPATH__"
      }
    },
    {"type": "portmap", "snat": true, "capabilities": {"portMappings": true}}
  ]
}`, enableIPv4, enableIPv6)))
			})

			It("should not emit device_type in the cni config when LinuxPodInterface is Veth (default)", func() {
				veth := operatorv1.LinuxPodInterfaceVeth
				defaultInstance.CalicoNetwork.LinuxPodInterfaceType = &veth
				component := render.Node(&cfg)
				Expect(component.ResolveImages(nil)).To(BeNil())
				resources, _ := component.Objects()
				Expect(len(resources)).To(Equal(defaultNumExpectedResources))

				cniCmResource := rtest.GetResource(resources, "cni-config", "calico-system", "", "v1", "ConfigMap")
				Expect(cniCmResource).ToNot(BeNil())
				cniCm := cniCmResource.(*corev1.ConfigMap)
				Expect(cniCm.Data["config"]).NotTo(ContainSubstring("device_type"))
			})

			It("should render cni config with host-local", func() {
				defaultInstance.CNI.IPAM.Type = operatorv1.IPAMPluginHostLocal
				component := render.Node(&cfg)
				Expect(component.ResolveImages(nil)).To(BeNil())
				resources, _ := component.Objects()
				Expect(len(resources)).To(Equal(defaultNumExpectedResources))

				// Should render the correct resources.
				cniCmResource := rtest.GetResource(resources, "cni-config", "calico-system", "", "v1", "ConfigMap")
				Expect(cniCmResource).ToNot(BeNil())
				cniCm := cniCmResource.(*corev1.ConfigMap)

				// Assemble subnet JSON based on whether IPv4 and/or IPv6 are enabled
				var subnetStr string
				if enableIPv4 && enableIPv6 {
					subnetStr = `"ranges": [
                  [
                    {
                      "subnet": "usePodCidr"
                    }
                  ],
                  [
                    {
                      "subnet": "usePodCidrIPv6"
                    }
                  ]
                ]`
				} else if enableIPv4 {
					subnetStr = `"subnet" : "usePodCidr"`
				} else if enableIPv6 {
					subnetStr = `"subnet" : "usePodCidrIPv6"`
				}

				Expect(cniCm.Data["config"]).To(MatchJSON(fmt.Sprintf(`{
  "name": "k8s-pod-network",
  "cniVersion": "1.0.0",
  "plugins": [
    {
      "type": "calico",
      "calico_api_group": "",
      "datastore_type": "kubernetes",
      "mtu": 0,
      "require_mtu_file": true,
      "nodename_file_optional": false,
      "log_level": "Debug",
      "log_file_path": "/var/log/calico/cni/cni.log",
      "log_file_max_size": 1,
      "log_file_max_age": 5,
      "log_file_max_count": 5,
      "ipam": {
          "type": "host-local",
          %s
      },
      "policy_setup_timeout_seconds": 0,
      "endpoint_status_dir": "/var/run/calico/endpoint-status",
      "container_settings": { "allow_ip_forwarding": false },
      "policy": { "type": "k8s" },
      "kubernetes": { "kubeconfig": "__KUBECONFIG_FILEPATH__" }
    },
    {"type": "portmap", "snat": true, "capabilities": {"portMappings": true}}
  ]
}`, subnetStr)))
			})

			It("should render cni config with host-local (dual-stack)", func() {
				defaultInstance.CNI.IPAM.Type = operatorv1.IPAMPluginHostLocal
				defaultInstance.CalicoNetwork.IPPools = []operatorv1.IPPool{
					{
						CIDR:          "192.168.0.0/24",
						Encapsulation: operatorv1.EncapsulationNone,
						NATOutgoing:   operatorv1.NATOutgoingEnabled,
						NodeSelector:  "all()",
					},
					{
						CIDR:          "fe80:00::00/64",
						Encapsulation: operatorv1.EncapsulationNone,
						NATOutgoing:   operatorv1.NATOutgoingEnabled,
						NodeSelector:  "all()",
					},
				}
				cfg.IPPools = defaultInstance.CalicoNetwork.IPPools

				component := render.Node(&cfg)
				Expect(component.ResolveImages(nil)).To(BeNil())
				resources, _ := component.Objects()
				Expect(len(resources)).To(Equal(defaultNumExpectedResources))

				// Should render the correct resources.
				cniCmResource := rtest.GetResource(resources, "cni-config", "calico-system", "", "v1", "ConfigMap")
				Expect(cniCmResource).ToNot(BeNil())
				cniCm := cniCmResource.(*corev1.ConfigMap)
				Expect(cniCm.Data["config"]).To(MatchJSON(`{
  "name": "k8s-pod-network",
  "cniVersion": "1.0.0",
  "plugins": [
    {
      "type": "calico",
      "calico_api_group": "",
      "datastore_type": "kubernetes",
      "mtu": 0,
      "require_mtu_file": true,
      "nodename_file_optional": false,
      "log_level": "Debug",
      "log_file_path": "/var/log/calico/cni/cni.log",
      "log_file_max_size": 1,
      "log_file_max_age": 5,
      "log_file_max_count": 5,
      "ipam": {
          "type": "host-local",
          "ranges": [[{"subnet": "usePodCidr"}], [{"subnet": "usePodCidrIPv6"}]]
      },
      "policy_setup_timeout_seconds": 0,
      "endpoint_status_dir": "/var/run/calico/endpoint-status",
      "container_settings": { "allow_ip_forwarding": false },
      "policy": { "type": "k8s" },
      "kubernetes": { "kubeconfig": "__KUBECONFIG_FILEPATH__" }
    },
    {"type": "portmap", "snat": true, "capabilities": {"portMappings": true}}
  ]
}`))
			})

			It("should render cni config with host-local (v6-only)", func() {
				defaultInstance.CNI.IPAM.Type = operatorv1.IPAMPluginHostLocal
				defaultInstance.CalicoNetwork.IPPools = []operatorv1.IPPool{
					{
						CIDR:          "fe80:00::00/64",
						Encapsulation: operatorv1.EncapsulationNone,
						NATOutgoing:   operatorv1.NATOutgoingEnabled,
						NodeSelector:  "all()",
					},
				}
				cfg.IPPools = defaultInstance.CalicoNetwork.IPPools

				component := render.Node(&cfg)
				Expect(component.ResolveImages(nil)).To(BeNil())
				resources, _ := component.Objects()
				Expect(len(resources)).To(Equal(defaultNumExpectedResources))

				// Should render the correct resources.
				cniCmResource := rtest.GetResource(resources, "cni-config", "calico-system", "", "v1", "ConfigMap")
				Expect(cniCmResource).ToNot(BeNil())
				cniCm := cniCmResource.(*corev1.ConfigMap)
				Expect(cniCm.Data["config"]).To(MatchJSON(`{
  "name": "k8s-pod-network",
  "cniVersion": "1.0.0",
  "plugins": [
    {
      "type": "calico",
      "calico_api_group": "",
      "datastore_type": "kubernetes",
      "mtu": 0,
      "require_mtu_file": true,
      "nodename_file_optional": false,
      "log_level": "Debug",
      "log_file_path": "/var/log/calico/cni/cni.log",
      "log_file_max_size": 1,
      "log_file_max_age": 5,
      "log_file_max_count": 5,
      "ipam": {
          "type": "host-local",
          "subnet" : "usePodCidrIPv6"
      },
      "policy_setup_timeout_seconds": 0,
      "endpoint_status_dir": "/var/run/calico/endpoint-status",
      "container_settings": { "allow_ip_forwarding": false },
      "policy": { "type": "k8s" },
      "kubernetes": { "kubeconfig": "__KUBECONFIG_FILEPATH__" }
    },
    {"type": "portmap", "snat": true, "capabilities": {"portMappings": true}}
  ]
}`))
			})

			It("should render cni config with k8s endpoint", func() {
				k8sServiceEp.Host = "k8shost"
				k8sServiceEp.Port = "1234"
				cfg.K8sServiceEp = k8sServiceEp
				component := render.Node(&cfg)
				Expect(component.ResolveImages(nil)).To(BeNil())
				resources, _ := component.Objects()
				Expect(len(resources)).To(Equal(defaultNumExpectedResources))

				// Should render the correct resources.
				cniCmResource := rtest.GetResource(resources, "cni-config", "calico-system", "", "v1", "ConfigMap")
				Expect(cniCmResource).ToNot(BeNil())
				cniCm := cniCmResource.(*corev1.ConfigMap)
				Expect(cniCm.Data["config"]).To(MatchJSON(fmt.Sprintf(`{
  "name": "k8s-pod-network",
  "cniVersion": "1.0.0",
  "plugins": [
    {
      "type": "calico",
      "calico_api_group": "",
      "policy_setup_timeout_seconds": 0,
      "endpoint_status_dir": "/var/run/calico/endpoint-status",
      "datastore_type": "kubernetes",
      "mtu": 0,
      "require_mtu_file": true,
      "nodename_file_optional": false,
      "log_level": "Debug",
      "log_file_path": "/var/log/calico/cni/cni.log",
      "log_file_max_size": 1,
      "log_file_max_age": 5,
      "log_file_max_count": 5,
      "ipam": {
        "type": "calico-ipam",
        "assign_ipv4" : "%t",
        "assign_ipv6" : "%t"
      },
      "container_settings": {
        "allow_ip_forwarding": false
      },
      "policy": {
        "type": "k8s"
      },
      "kubernetes": {
        "k8s_api_root": "https://k8shost:1234",
        "kubeconfig": "__KUBECONFIG_FILEPATH__"
      }
    },
    {
      "type": "portmap",
      "snat": true,
      "capabilities": {
        "portMappings": true
      }
    }
  ]
}`, enableIPv4, enableIPv6)))
			})

			It("should render seccomp profiles", func() {
				seccompProf := "localhost/calico-node-v1"
				cfg.NodeAppArmorProfile = seccompProf
				component := render.Node(&cfg)
				Expect(component.ResolveImages(nil)).To(BeNil())
				resources, _ := component.Objects()

				dsResource := rtest.GetResource(resources, "calico-node", "calico-system", "apps", "v1", "DaemonSet")
				Expect(dsResource).ToNot(BeNil())
				ds := dsResource.(*appsv1.DaemonSet)
				Expect(ds).ToNot(BeNil())

				Expect(ds.Spec.Template.Annotations["container.apparmor.security.beta.kubernetes.io/calico-node"]).To(Equal(seccompProf))
			})

			It("should render resourcerequirements", func() {
				rr := &corev1.ResourceRequirements{
					Requests: corev1.ResourceList{
						corev1.ResourceCPU:    resource.MustParse("250m"),
						corev1.ResourceMemory: resource.MustParse("64Mi"),
					},
					Limits: corev1.ResourceList{
						corev1.ResourceCPU:    resource.MustParse("500m"),
						corev1.ResourceMemory: resource.MustParse("500Mi"),
					},
				}

				defaultInstance.ComponentResources = []operatorv1.ComponentResource{
					{
						ComponentName:        operatorv1.ComponentNameNode,
						ResourceRequirements: rr,
					},
				}

				component := render.Node(&cfg)
				Expect(component.ResolveImages(nil)).To(BeNil())
				resources, _ := component.Objects()

				dsResource := rtest.GetResource(resources, "calico-node", "calico-system", "apps", "v1", "DaemonSet")
				Expect(dsResource).ToNot(BeNil())
				ds := dsResource.(*appsv1.DaemonSet)

				passed := false
				for _, container := range ds.Spec.Template.Spec.Containers {
					if container.Name == "calico-node" {
						Expect(container.Resources).To(Equal(*rr))
						passed = true
					}
				}
				Expect(passed).To(Equal(true))
			})

			It("should render when configured to use cloud routes with host-local", func() {
				expectedResources := []struct {
					name    string
					ns      string
					group   string
					version string
					kind    string
				}{
					{name: "calico-node", ns: common.CalicoNamespace, group: "", version: "v1", kind: "ServiceAccount"},
					{name: "calico-node", ns: "", group: "rbac.authorization.k8s.io", version: "v1", kind: "ClusterRole"},
					{name: "calico-node", ns: "", group: "rbac.authorization.k8s.io", version: "v1", kind: "ClusterRoleBinding"},
					{name: "calico-cni-plugin", ns: common.CalicoNamespace, group: "", version: "v1", kind: "ServiceAccount"},
					{name: "calico-cni-plugin", ns: "", group: "rbac.authorization.k8s.io", version: "v1", kind: "ClusterRole"},
					{name: "calico-cni-plugin", ns: "", group: "rbac.authorization.k8s.io", version: "v1", kind: "ClusterRoleBinding"},
					{name: "calico-aws-vpc-annotations", ns: "", group: "rbac.authorization.k8s.io", version: "v1", kind: "ClusterRole"},
					{name: "calico-aws-vpc-annotations", ns: "", group: "rbac.authorization.k8s.io", version: "v1", kind: "ClusterRoleBinding"},
					{name: "cni-config", ns: common.CalicoNamespace, group: "", version: "v1", kind: "ConfigMap"},
					{name: common.NodeDaemonSetName, ns: common.CalicoNamespace, group: "apps", version: "v1", kind: "DaemonSet"},
				}

				disabled := operatorv1.BGPDisabled
				defaultInstance.CalicoNetwork.BGP = &disabled
				defaultInstance.CNI.Type = operatorv1.PluginCalico
				defaultInstance.CNI.IPAM.Type = operatorv1.IPAMPluginHostLocal
				defaultInstance.CalicoNetwork.IPPools = []operatorv1.IPPool{{
					CIDR:          "192.168.1.0/16",
					Encapsulation: operatorv1.EncapsulationNone,
					NATOutgoing:   operatorv1.NATOutgoingEnabled,
				}}
				cfg.IPPools = defaultInstance.CalicoNetwork.IPPools
				component := render.Node(&cfg)
				Expect(component.ResolveImages(nil)).To(BeNil())
				resources, _ := component.Objects()
				Expect(len(resources)).To(Equal(len(expectedResources)))

				// Should render the correct resources.
				i := 0
				for _, expectedRes := range expectedResources {
					rtest.ExpectResourceTypeAndObjectMetadata(resources[i], expectedRes.name, expectedRes.ns, expectedRes.group, expectedRes.version, expectedRes.kind)
					i++
				}

				cniCmResource := rtest.GetResource(resources, "cni-config", "calico-system", "", "v1", "ConfigMap")
				Expect(cniCmResource).ToNot(BeNil())
				cniCm := cniCmResource.(*corev1.ConfigMap)
				Expect(cniCm.Data["config"]).To(MatchJSON(`{
  "name": "k8s-pod-network",
  "cniVersion": "1.0.0",
  "plugins": [
    {
      "type": "calico",
      "calico_api_group": "",
      "policy_setup_timeout_seconds": 0,
      "endpoint_status_dir": "/var/run/calico/endpoint-status",
      "datastore_type": "kubernetes",
      "mtu": 0,
      "require_mtu_file": true,
      "nodename_file_optional": false,
      "log_level": "Debug",
      "log_file_path": "/var/log/calico/cni/cni.log",
      "log_file_max_size": 1,
      "log_file_max_age": 5,
      "log_file_max_count": 5,
      "ipam": {
          "type": "host-local",
          "subnet": "usePodCidr"
      },
      "container_settings": {
          "allow_ip_forwarding": false
      },
      "policy": {
          "type": "k8s"
      },
      "kubernetes": {
          "kubeconfig": "__KUBECONFIG_FILEPATH__"
      }
    },
    {"type": "portmap", "snat": true, "capabilities": {"portMappings": true}}
  ]
}`))

				dsResource := rtest.GetResource(resources, "calico-node", "calico-system", "apps", "v1", "DaemonSet")
				Expect(dsResource).ToNot(BeNil())

				// The DaemonSet should have the correct configuration.
				ds := dsResource.(*appsv1.DaemonSet)

				// The pod template should have node critical priority
				Expect(ds.Spec.Template.Spec.PriorityClassName).To(Equal(render.NodePriorityClassName))

				rtest.ExpectEnv(ds.Spec.Template.Spec.Containers[0].Env, "NO_DEFAULT_POOLS", "true")

				// Node image override results in correct image.
				Expect(ds.Spec.Template.Spec.Containers[0].Image).To(Equal(fmt.Sprintf("quay.io/%s%s:%s", components.CalicoImagePath, components.ComponentCalicoNode.Image, components.ComponentCalicoNode.Version)))

				verifyInitContainers(ds, defaultInstance)
				// Verify env
				expectedNodeEnv := []corev1.EnvVar{
					{Name: "DATASTORE_TYPE", Value: "kubernetes"},
					{Name: "WAIT_FOR_DATASTORE", Value: "true"},
					{Name: "CALICO_NETWORKING_BACKEND", Value: "none"},
					{Name: "CALICO_MANAGE_CNI", Value: "true"},
					{Name: "CALICO_IPAM_TYPE", Value: "HostLocal"},
					{Name: "CALICO_DISABLE_FILE_LOGGING", Value: "false"},
					{Name: "CLUSTER_TYPE", Value: "k8s,operator"},
					{Name: "USE_POD_CIDR", Value: "true"},
					{Name: "FELIX_DEFAULTENDPOINTTOHOSTACTION", Value: "ACCEPT"},
					{Name: "FELIX_HEALTHENABLED", Value: "true"},
					{Name: "FELIX_HEALTHPORT", Value: "9099"},
					{
						Name: "NODENAME",
						ValueFrom: &corev1.EnvVarSource{
							FieldRef: &corev1.ObjectFieldSelector{FieldPath: "spec.nodeName"},
						},
					},
					{
						Name: "NAMESPACE",
						ValueFrom: &corev1.EnvVarSource{
							FieldRef: &corev1.ObjectFieldSelector{FieldPath: "metadata.namespace"},
						},
					},
					{Name: "FELIX_TYPHAK8SNAMESPACE", Value: "calico-system"},
					{Name: "FELIX_TYPHAK8SSERVICENAME", Value: "calico-typha"},
					{Name: "FELIX_TYPHACAFILE", Value: certificatemanagement.TrustedCertBundleMountPath},
					{Name: "FELIX_TYPHACERTFILE", Value: "/node-certs/tls.crt"},
					{Name: "FELIX_TYPHACN", Value: "typha-server"},
					{Name: "FELIX_TYPHAKEYFILE", Value: "/node-certs/tls.key"},
					{Name: "NO_DEFAULT_POOLS", Value: "true"},
				}
				expectedNodeEnv = configureExpectedNodeEnvIPVersions(expectedNodeEnv, defaultInstance, enableIPv4, enableIPv6)
				Expect(ds.Spec.Template.Spec.Containers[0].Env).To(ConsistOf(expectedNodeEnv))

				// Verify readiness and liveness probes.
				verifyProbesAndLifecycle(ds, false)
			})

			DescribeTable("test node probes",
				func(isOpenshift bool, bgpOption operatorv1.BGPOption) {
					if isOpenshift {
						defaultInstance.KubernetesProvider = operatorv1.ProviderOpenShift
						defaultCNIConfDir, defaultCNIBinDir := render.DefaultCNIDirectories(defaultInstance.KubernetesProvider)
						defaultInstance.CNI.ConfDir, defaultInstance.CNI.BinDir = &defaultCNIConfDir, &defaultCNIBinDir
						cfg.FelixConfiguration = &v3.FelixConfiguration{Spec: v3.FelixConfigurationSpec{HealthPort: ptr.To(9199)}}
					}

					defaultInstance.CalicoNetwork.BGP = &bgpOption

					component := render.Node(&cfg)
					Expect(component.ResolveImages(nil)).To(BeNil())
					resources, _ := component.Objects()
					dsResource := rtest.GetResource(resources, "calico-node", "calico-system", "apps", "v1", "DaemonSet")
					Expect(dsResource).ToNot(BeNil())

					ds := dsResource.(*appsv1.DaemonSet)
					verifyProbesAndLifecycle(ds, isOpenshift)
				},

				Entry("k8s Calico OS no BGP", false, operatorv1.BGPDisabled),
				Entry("k8s Calico OS w/ BGP", false, operatorv1.BGPEnabled),
				Entry("OCP Calico OS no BGP", true, operatorv1.BGPDisabled),
				Entry("OCP Calico OSS w/ BGP", true, operatorv1.BGPEnabled),
			)

			Context("With VPP dataplane", func() {
				It("should set cluster type correctly", func() {
					vpp := operatorv1.LinuxDataplaneVPP
					cfg.Installation.CalicoNetwork.LinuxDataplane = &vpp
					component := render.Node(&cfg)
					Expect(component.ResolveImages(nil)).To(BeNil())
					resources, _ := component.Objects()
					Expect(len(resources)).To(Equal(defaultNumExpectedResources))

					dsResource := rtest.GetResource(resources, "calico-node", "calico-system", "apps", "v1", "DaemonSet")
					ds := dsResource.(*appsv1.DaemonSet)

					Expect(ds.Spec.Template.Spec.Containers[0].Env).To(ContainElement(
						corev1.EnvVar{Name: "CLUSTER_TYPE", Value: "k8s,operator,bgp,vpp"},
					))
				})
			})

			Context("with k8s overrides set", func() {
				It("should override k8s endpoints", func() {
					cfg.K8sServiceEp = k8sapi.ServiceEndpoint{
						Host: "k8shost",
						Port: "1234",
					}
					component := render.Node(&cfg)
					Expect(component.ResolveImages(nil)).To(BeNil())
					resources, _ := component.Objects()
					Expect(len(resources)).To(Equal(defaultNumExpectedResources))

					dsResource := rtest.GetResource(resources, "calico-node", "calico-system", "apps", "v1", "DaemonSet")
					ds := dsResource.(*appsv1.DaemonSet)

					// FIXME update gomega to include ContainElements
					Expect(ds.Spec.Template.Spec.Containers[0].Env).To(ContainElement(
						corev1.EnvVar{Name: "KUBERNETES_SERVICE_HOST", Value: "k8shost"},
					))
					Expect(ds.Spec.Template.Spec.Containers[0].Env).To(ContainElement(
						corev1.EnvVar{Name: "KUBERNETES_SERVICE_PORT", Value: "1234"},
					))

					var cni corev1.Container

					for _, c := range ds.Spec.Template.Spec.InitContainers {
						if c.Name == "install-cni" {
							cni = c
							break
						}
					}
					Expect(cni).NotTo(BeNil())

					Expect(cni.Env).To(ContainElement(
						corev1.EnvVar{Name: "KUBERNETES_SERVICE_HOST", Value: "k8shost"},
					))
					Expect(cni.Env).To(ContainElement(
						corev1.EnvVar{Name: "KUBERNETES_SERVICE_PORT", Value: "1234"},
					))
				})
			})

			It("should render extra resources when certificate management is enabled", func() {
				ca, _ := tls2.MakeCA(rmeta.DefaultOperatorCASignerName())
				cert, _, _ := ca.Config.GetPEMBytes() // create a valid pem block
				cfg.Installation.CertificateManagement = &operatorv1.CertificateManagement{SignerName: "a.b/c", CACert: cert}

				certificateManager, err := certificatemanager.Create(cli, cfg.Installation, clusterDomain, common.OperatorNamespace(), certificatemanager.AllowCACreation())
				Expect(err).NotTo(HaveOccurred())

				cfg.TLS = getTyphaNodeTLS(cli, certificateManager)
				expectedResources := []struct {
					name    string
					ns      string
					group   string
					version string
					kind    string
				}{
					{name: "calico-node", ns: common.CalicoNamespace, group: "", version: "v1", kind: "ServiceAccount"},
					{name: "calico-node", ns: "", group: "rbac.authorization.k8s.io", version: "v1", kind: "ClusterRole"},
					{name: "calico-node", ns: "", group: "rbac.authorization.k8s.io", version: "v1", kind: "ClusterRoleBinding"},
					{name: "calico-cni-plugin", ns: common.CalicoNamespace, group: "", version: "v1", kind: "ServiceAccount"},
					{name: "calico-cni-plugin", ns: "", group: "rbac.authorization.k8s.io", version: "v1", kind: "ClusterRole"},
					{name: "calico-cni-plugin", ns: "", group: "rbac.authorization.k8s.io", version: "v1", kind: "ClusterRoleBinding"},
					{name: "calico-aws-vpc-annotations", ns: "", group: "rbac.authorization.k8s.io", version: "v1", kind: "ClusterRole"},
					{name: "calico-aws-vpc-annotations", ns: "", group: "rbac.authorization.k8s.io", version: "v1", kind: "ClusterRoleBinding"},
					{name: "cni-config", ns: common.CalicoNamespace, group: "", version: "v1", kind: "ConfigMap"},
					{name: common.NodeDaemonSetName, ns: common.CalicoNamespace, group: "apps", version: "v1", kind: "DaemonSet"},
				}

				component := render.Node(&cfg)
				Expect(component.ResolveImages(nil)).To(BeNil())
				resources, _ := component.Objects()

				// Should render the correct resources.
				i := 0
				for _, expectedRes := range expectedResources {
					rtest.ExpectResourceTypeAndObjectMetadata(resources[i], expectedRes.name, expectedRes.ns, expectedRes.group, expectedRes.version, expectedRes.kind)
					i++
				}
				Expect(len(resources)).To(Equal(len(expectedResources)))

				dep := rtest.GetResource(resources, common.NodeDaemonSetName, common.CalicoNamespace, "apps", "v1", "DaemonSet")
				Expect(dep).ToNot(BeNil())
				deploy, ok := dep.(*appsv1.DaemonSet)
				Expect(ok).To(BeTrue())
				verifyInitContainers(deploy, cfg.Installation)
			})

			It("should handle BGP layout", func() {
				cfg.BGPLayouts = &corev1.ConfigMap{Data: map[string]string{"test": "data"}}
				component := render.Node(&cfg)
				resources, _ := component.Objects()

				dep := rtest.GetResource(resources, common.NodeDaemonSetName, common.CalicoNamespace, "apps", "v1", "DaemonSet")
				Expect(dep).ToNot(BeNil())
				deploy, ok := dep.(*appsv1.DaemonSet)
				Expect(ok).To(BeTrue())
				Expect(deploy.Spec.Template.Annotations).To(HaveKey("hash.operator.tigera.io/bgp-layout"))
				Expect(deploy.Spec.Template.Annotations["hash.operator.tigera.io/bgp-layout"]).To(Equal("46aec5c60cd6c6fc95979e247a8370bdb9f23b0f"))
				Expect(deploy.Spec.Template.Spec.Volumes).To(ContainElement(corev1.Volume{
					Name: render.BGPLayoutVolumeName,
					VolumeSource: corev1.VolumeSource{
						ConfigMap: &corev1.ConfigMapVolumeSource{
							LocalObjectReference: corev1.LocalObjectReference{
								Name: render.BGPLayoutConfigMapName,
							},
						},
					},
				}))
				Expect(deploy.Spec.Template.Spec.Containers[0].VolumeMounts).To(ContainElement(corev1.VolumeMount{
					Name:      render.BGPLayoutVolumeName,
					ReadOnly:  true,
					MountPath: render.BGPLayoutPath,
					SubPath:   render.BGPLayoutConfigMapKey,
				}))
				rtest.ExpectEnv(deploy.Spec.Template.Spec.Containers[0].Env, "CALICO_EARLY_NETWORKING", render.BGPLayoutPath)
			})

			Context("With calico-node DaemonSet overrides", func() {
				rr1 := corev1.ResourceRequirements{
					Limits: corev1.ResourceList{
						"cpu":     resource.MustParse("2"),
						"memory":  resource.MustParse("300Mi"),
						"storage": resource.MustParse("20Gi"),
					},
					Requests: corev1.ResourceList{
						"cpu":     resource.MustParse("1"),
						"memory":  resource.MustParse("150Mi"),
						"storage": resource.MustParse("10Gi"),
					},
				}
				rr2 := corev1.ResourceRequirements{
					Requests: corev1.ResourceList{
						corev1.ResourceCPU:    resource.MustParse("250m"),
						corev1.ResourceMemory: resource.MustParse("64Mi"),
					},
					Limits: corev1.ResourceList{
						corev1.ResourceCPU:    resource.MustParse("500m"),
						corev1.ResourceMemory: resource.MustParse("500Mi"),
					},
				}

				It("should default to the node's own DNS resolver", func() {
					component := render.Node(&cfg)
					resources, _ := component.Objects()
					dsResource := rtest.GetResource(resources, "calico-node", "calico-system", "apps", "v1", "DaemonSet")
					Expect(dsResource).ToNot(BeNil())

					ds := dsResource.(*appsv1.DaemonSet)
					Expect(ds.Spec.Template.Spec.DNSPolicy).To(Equal(corev1.DNSDefault))
					Expect(ds.Spec.Template.Spec.DNSConfig).To(BeNil())
				})

				It("should handle calicoNodeDaemonSet overrides", func() {
					var minReadySeconds int32 = 20

					affinity := &corev1.Affinity{
						NodeAffinity: &corev1.NodeAffinity{
							RequiredDuringSchedulingIgnoredDuringExecution: &corev1.NodeSelector{
								NodeSelectorTerms: []corev1.NodeSelectorTerm{{
									MatchExpressions: []corev1.NodeSelectorRequirement{{
										Key:      "custom-affinity-key",
										Operator: corev1.NodeSelectorOpExists,
									}},
								}},
							},
						},
					}
					toleration := corev1.Toleration{
						Key:      "foo",
						Operator: corev1.TolerationOpEqual,
						Value:    "bar",
					}

					defaultInstance.CalicoNodeDaemonSet = &operatorv1.CalicoNodeDaemonSet{
						Metadata: &operatorv1.Metadata{
							Labels:      map[string]string{"top-level": "label1"},
							Annotations: map[string]string{"top-level": "annot1"},
						},
						Spec: &operatorv1.CalicoNodeDaemonSetSpec{
							MinReadySeconds: &minReadySeconds,
							Template: &operatorv1.CalicoNodeDaemonSetPodTemplateSpec{
								Metadata: &operatorv1.Metadata{
									Labels:      map[string]string{"template-level": "label2"},
									Annotations: map[string]string{"template-level": "annot2"},
								},
								Spec: &operatorv1.CalicoNodeDaemonSetPodSpec{
									DNSPolicy: ptr.To(corev1.DNSNone),
									DNSConfig: &corev1.PodDNSConfig{
										Nameservers: []string{"5.5.5.5"},
										Searches:    []string{"ns1.svc.cluster.local"},
										Options: []corev1.PodDNSConfigOption{{
											Name:  "ndots",
											Value: ptr.To("2"),
										}},
									},
									Containers: []operatorv1.CalicoNodeDaemonSetContainer{
										{
											Name:      "calico-node",
											Resources: &rr1,
										},
									},
									NodeSelector: map[string]string{
										"custom-node-selector": "value",
									},
									Affinity:    affinity,
									Tolerations: []corev1.Toleration{toleration},
								},
							},
						},
					}

					component := render.Node(&cfg)
					resources, _ := component.Objects()
					dsResource := rtest.GetResource(resources, "calico-node", "calico-system", "apps", "v1", "DaemonSet")
					Expect(dsResource).ToNot(BeNil())

					ds := dsResource.(*appsv1.DaemonSet)

					Expect(ds.Labels).To(HaveLen(1))
					Expect(ds.Labels["top-level"]).To(Equal("label1"))
					Expect(ds.Annotations).To(HaveLen(2))
					Expect(ds.Annotations["top-level"]).To(Equal("annot1"))
					// The render package records the applied resource override in an annotation.
					Expect(ds.Annotations["operator.tigera.io/custom-overrides"]).To(Equal("resources"))

					Expect(ds.Spec.MinReadySeconds).To(Equal(minReadySeconds))

					// At runtime, the operator's setStandardSelectorAndLabels helper
					// adds standard labels such as "k8s-app=calico-node" and the
					// host-networked marker. The daemonset object produced by the
					// render itself only carries the override-supplied template-level
					// label; the rest are layered on during apply.
					Expect(ds.Spec.Template.Labels).To(HaveLen(1))
					Expect(ds.Spec.Template.Labels["template-level"]).To(Equal("label2"))

					// With the default instance we expect 3 template-level annotations
					// - 2 added by the operator by default
					// - 1 added by the calicoNodeDaemonSet override
					Expect(ds.Spec.Template.Annotations).To(HaveLen(3))
					Expect(ds.Spec.Template.Annotations).To(HaveKey("tigera-operator.hash.operator.tigera.io/tigera-ca-private"))
					Expect(ds.Spec.Template.Annotations).To(HaveKey("hash.operator.tigera.io/cni-config"))
					Expect(ds.Spec.Template.Annotations["template-level"]).To(Equal("annot2"))

					Expect(ds.Spec.Template.Spec.Containers).To(HaveLen(1))
					Expect(ds.Spec.Template.Spec.Containers[0].Resources).To(Equal(rr1))

					Expect(ds.Spec.Template.Spec.NodeSelector).To(HaveLen(1))
					Expect(ds.Spec.Template.Spec.NodeSelector).To(HaveKeyWithValue("custom-node-selector", "value"))

					Expect(ds.Spec.Template.Spec.Tolerations).To(HaveLen(1))
					Expect(ds.Spec.Template.Spec.Tolerations[0]).To(Equal(toleration))

					// Verify DNS policy and config.
					Expect(ds.Spec.Template.Spec.DNSPolicy).To(Equal(corev1.DNSNone))
					Expect(ds.Spec.Template.Spec.DNSConfig).ToNot(BeNil())
					Expect(ds.Spec.Template.Spec.DNSConfig.Nameservers).To(HaveLen(1))
					Expect(ds.Spec.Template.Spec.DNSConfig.Nameservers[0]).To(Equal("5.5.5.5"))
					Expect(ds.Spec.Template.Spec.DNSConfig.Searches).To(HaveLen(1))
					Expect(ds.Spec.Template.Spec.DNSConfig.Searches[0]).To(Equal("ns1.svc.cluster.local"))
					Expect(ds.Spec.Template.Spec.DNSConfig.Options).To(HaveLen(1))
					Expect(ds.Spec.Template.Spec.DNSConfig.Options[0].Name).To(Equal("ndots"))
					Expect(*ds.Spec.Template.Spec.DNSConfig.Options[0].Value).To(Equal("2"))
				})

				It("should override ComponentResources", func() {
					defaultInstance.ComponentResources = []operatorv1.ComponentResource{
						{
							ComponentName:        operatorv1.ComponentNameNode,
							ResourceRequirements: &rr1,
						},
					}

					defaultInstance.CalicoNodeDaemonSet = &operatorv1.CalicoNodeDaemonSet{
						Spec: &operatorv1.CalicoNodeDaemonSetSpec{
							Template: &operatorv1.CalicoNodeDaemonSetPodTemplateSpec{
								Spec: &operatorv1.CalicoNodeDaemonSetPodSpec{
									Containers: []operatorv1.CalicoNodeDaemonSetContainer{
										{
											Name:      "calico-node",
											Resources: &rr2,
										},
									},
								},
							},
						},
					}

					component := render.Node(&cfg)
					resources, _ := component.Objects()
					dsResource := rtest.GetResource(resources, "calico-node", "calico-system", "apps", "v1", "DaemonSet")
					Expect(dsResource).ToNot(BeNil())

					ds := dsResource.(*appsv1.DaemonSet)
					Expect(ds.Spec.Template.Spec.Containers).To(HaveLen(1))
					Expect(ds.Spec.Template.Spec.Containers[0].Resources).To(Equal(rr2))
				})
			})
		})
	}
})

// verifyProbesAndLifecycle asserts the expected node startup, liveness and readiness probes plus pod lifecycle settings.
func verifyProbesAndLifecycle(ds *appsv1.DaemonSet, isOpenshift bool) {
	// Verify readiness and liveness probes.
	expectedReadiness := &corev1.Probe{
		PeriodSeconds:  10,
		TimeoutSeconds: 5,
	}
	expectedStartup := &corev1.Probe{
		PeriodSeconds:    2,
		TimeoutSeconds:   5,
		FailureThreshold: 150,
	}
	expectedLiveness := &corev1.Probe{
		ProbeHandler: corev1.ProbeHandler{
			HTTPGet: &corev1.HTTPGetAction{
				Host: "localhost",
				Path: "/liveness",
				Port: intstr.FromInt32(9099),
			},
		},
		TimeoutSeconds: 10,
	}

	if isOpenshift {
		expectedLiveness.HTTPGet.Port = intstr.FromInt32(9199)
	}

	var found bool
	var bgp bool
	for _, env := range ds.Spec.Template.Spec.Containers[0].Env {
		if env.Name == "CLUSTER_TYPE" {
			if strings.Contains(env.Value, ",bgp") {
				bgp = true
			}
			found = true
			break
		}
	}
	ExpectWithOffset(1, found).To(BeTrue())

	// The base render produces the same readiness command for every configuration.
	var expectedReadinessCmd []string
	if bgp {
		expectedReadinessCmd = []string{"/usr/bin/calico", "component", "node", "health", "--bird-ready", "--felix-ready"}
	} else {
		expectedReadinessCmd = []string{"/usr/bin/calico", "component", "node", "health", "--felix-ready"}
	}
	expectedReadiness.ProbeHandler = corev1.ProbeHandler{Exec: &corev1.ExecAction{Command: expectedReadinessCmd}}
	expectedStartup.ProbeHandler = corev1.ProbeHandler{Exec: &corev1.ExecAction{Command: expectedReadinessCmd}}

	ExpectWithOffset(1, ds.Spec.Template.Spec.Containers[0].ReadinessProbe).To(Equal(expectedReadiness))
	ExpectWithOffset(1, ds.Spec.Template.Spec.Containers[0].LivenessProbe).To(Equal(expectedLiveness))
	ExpectWithOffset(1, ds.Spec.Template.Spec.Containers[0].StartupProbe).To(Equal(expectedStartup))

	expectedLifecycle := &corev1.Lifecycle{
		PreStop: &corev1.LifecycleHandler{Exec: &corev1.ExecAction{
			Command: []string{"/usr/bin/calico", "component", "node", "shutdown"},
		}},
	}
	ExpectWithOffset(1, ds.Spec.Template.Spec.Containers[0].Lifecycle).To(Equal(expectedLifecycle))

	ExpectWithOffset(1, int(*ds.Spec.Template.Spec.TerminationGracePeriodSeconds)).To(Equal(5))
}

// configureExpectedNodeEnvIPVersions is a helper function to configure the right expected calico-node env var values based on if IPv4 and/or IPv6 are enabled
func configureExpectedNodeEnvIPVersions(expectedNodeEnv []corev1.EnvVar, defaultInstance *operatorv1.InstallationSpec, enableIPv4, enableIPv6 bool) []corev1.EnvVar {
	if enableIPv4 {
		expectedNodeEnv = append(expectedNodeEnv, []corev1.EnvVar{
			{Name: "IP", Value: "autodetect"},
			{Name: "IP_AUTODETECTION_METHOD", Value: "first-found"},
		}...)
	} else {
		expectedNodeEnv = append(expectedNodeEnv, corev1.EnvVar{Name: "IP", Value: "none"})
	}

	if enableIPv6 {
		expectedNodeEnv = append(expectedNodeEnv, []corev1.EnvVar{
			{Name: "FELIX_IPV6SUPPORT", Value: "true"},
			{Name: "IP6", Value: "autodetect"},
			{Name: "IP6_AUTODETECTION_METHOD", Value: "first-found"},
		}...)
		if !enableIPv4 && defaultInstance.CalicoNetwork.BGP == &bgpEnabled {
			expectedNodeEnv = append(expectedNodeEnv, corev1.EnvVar{Name: "CALICO_ROUTER_ID", Value: "hash"})
		}
	} else {
		expectedNodeEnv = append(expectedNodeEnv, []corev1.EnvVar{
			{Name: "FELIX_IPV6SUPPORT", Value: "false"},
			{Name: "IP6", Value: "none"},
		}...)
	}

	return expectedNodeEnv
}

var _ = DescribeTable("IsBPFNodeTemplate",
	func(initContainer corev1.Container, expected bool) {
		template := &corev1.PodTemplateSpec{Spec: corev1.PodSpec{InitContainers: []corev1.Container{{Name: "install-cni"}, initContainer}}}
		Expect(render.IsBPFNodeTemplate(template)).To(Equal(expected))
	},
	Entry("eBPF", corev1.Container{Name: "ebpf-bootstrap", Command: []string{"calico", "component", "node", "init"}}, true),
	Entry("another dataplane", corev1.Container{Name: "ebpf-bootstrap", Command: []string{"calico", "component", "node", "init", "--best-effort"}}, false),
	Entry("eBPF, from an older operator", corev1.Container{Name: "ebpf-bootstrap", Command: []string{"calico-node", "-init"}}, true),
	Entry("another dataplane, from an older operator", corev1.Container{Name: "ebpf-bootstrap", Command: []string{"calico-node", "-init", "-best-effort"}}, false),
	Entry("no bootstrap container", corev1.Container{Name: "flexvol-driver"}, false),
)

func verifyInitContainers(ds *appsv1.DaemonSet, instance *operatorv1.InstallationSpec) {
	// Validate correct number of init containers.
	numInitContainers := 1
	isCalicoCNI := instance.CNI != nil && instance.CNI.Type == operatorv1.PluginCalico
	// Default to InstallMode=All when unset.
	installUpstreamPlugins := isCalicoCNI &&
		(instance.CNI.InstallMode == nil || *instance.CNI.InstallMode != operatorv1.CNIInstallModeCalicoOnly)
	if isCalicoCNI {
		numInitContainers++
	}
	if installUpstreamPlugins {
		numInitContainers++
	}
	// Certificate management adds an additional key/cert init container.
	if instance.CertificateManagement != nil {
		numInitContainers++
	}
	if instance.FlexVolumeDriverCleanupEnabled() {
		numInitContainers++
	}
	Expect(ds.Spec.Template.Spec.InitContainers).To(HaveLen(numInitContainers))

	// Verify the key/cert init container is correct when certificate management is enabled.
	if instance.CertificateManagement != nil {
		certInit := rtest.GetContainer(ds.Spec.Template.Spec.InitContainers, fmt.Sprintf("%s-key-cert-provisioner", render.NodeTLSSecretName))
		Expect(certInit).NotTo(BeNil())
		rtest.ExpectEnv(certInit.Env, "SIGNER", instance.CertificateManagement.SignerName)
	}

	// Verify the CNI install container is correct when using Calico CNI.
	cniContainer := rtest.GetContainer(ds.Spec.Template.Spec.InitContainers, "install-cni")
	if isCalicoCNI {
		Expect(cniContainer).NotTo(BeNil())
		rtest.ExpectEnv(cniContainer.Env, "CNI_CONF_NAME", "10-calico.conflist")
		rtest.ExpectEnv(cniContainer.Env, "SLEEP", "false")
		cniImage := fmt.Sprintf("quay.io/%s%s:%s", components.CalicoImagePath, components.ComponentCalico.Image, components.ComponentCalico.Version)
		Expect(cniContainer.Image).To(Equal(cniImage))
		Expect(cniContainer.Command).To(Equal([]string{"/usr/bin/calico", "component", "cni", "install"}))
		Expect(*cniContainer.SecurityContext.AllowPrivilegeEscalation).To(BeTrue())
		Expect(*cniContainer.SecurityContext.Privileged).To(BeTrue())
		Expect(*cniContainer.SecurityContext.RunAsGroup).To(BeEquivalentTo(0))
		Expect(*cniContainer.SecurityContext.RunAsNonRoot).To(BeFalse())
		Expect(*cniContainer.SecurityContext.RunAsUser).To(BeEquivalentTo(0))
		Expect(cniContainer.SecurityContext.Capabilities).To(Equal(
			&corev1.Capabilities{
				Drop: []corev1.Capability{"ALL"},
			},
		))
		Expect(cniContainer.SecurityContext.SeccompProfile).To(Equal(
			&corev1.SeccompProfile{
				Type: corev1.SeccompProfileTypeRuntimeDefault,
			}))
		expectedCNIEnv := []corev1.EnvVar{
			{Name: "CNI_CONF_NAME", Value: "10-calico.conflist"},
			{Name: "SLEEP", Value: "false"},
			{Name: "CNI_NET_DIR", Value: *instance.CNI.ConfDir},
			{
				Name: "CNI_NETWORK_CONFIG",
				ValueFrom: &corev1.EnvVarSource{
					ConfigMapKeyRef: &corev1.ConfigMapKeySelector{
						Key: "config",
						LocalObjectReference: corev1.LocalObjectReference{
							Name: "cni-config",
						},
					},
				},
			},
		}
		Expect(cniContainer.Env).To(ConsistOf(expectedCNIEnv))
		expectedCNIVolumeMounts := []corev1.VolumeMount{
			{MountPath: "/host/opt/cni/bin", Name: "cni-bin-dir"},
			{MountPath: "/host/etc/cni/net.d", Name: "cni-net-dir"},
		}
		if installUpstreamPlugins {
			expectedCNIVolumeMounts = append(expectedCNIVolumeMounts, corev1.VolumeMount{MountPath: "/opt/cni/bin", Name: "cni-plugins-stage"})
		}
		Expect(cniContainer.VolumeMounts).To(ConsistOf(expectedCNIVolumeMounts))
	} else {
		Expect(cniContainer).To(BeNil())
	}

	// Verify the cni-plugins init container is present and runs before
	// install-cni when using Calico CNI with the default InstallMode.
	cniPluginsContainer := rtest.GetContainer(ds.Spec.Template.Spec.InitContainers, "cni-plugins")
	if installUpstreamPlugins {
		Expect(cniPluginsContainer).NotTo(BeNil())
		expectedImage := fmt.Sprintf("quay.io/%s%s:%s", components.CalicoImagePath, components.ComponentCalicoCNIPlugins.Image, components.ComponentCalicoCNIPlugins.Version)
		Expect(cniPluginsContainer.Image).To(Equal(expectedImage))
		Expect(cniPluginsContainer.VolumeMounts).To(ConsistOf([]corev1.VolumeMount{
			{MountPath: "/stage", Name: "cni-plugins-stage"},
		}))
		// cni-plugins must come before install-cni so it populates the staging
		// volume before install-cni reads from it.
		pluginsIdx, installIdx := -1, -1
		for i, ic := range ds.Spec.Template.Spec.InitContainers {
			switch ic.Name {
			case "cni-plugins":
				pluginsIdx = i
			case "install-cni":
				installIdx = i
			}
		}
		Expect(pluginsIdx).To(BeNumerically(">=", 0))
		Expect(installIdx).To(BeNumerically(">=", 0))
		Expect(pluginsIdx).To(BeNumerically("<", installIdx))
	} else {
		Expect(cniPluginsContainer).To(BeNil())
	}

	// Verify the ebpf-bootstrap container image and security context.
	ebpfBootstrap := rtest.GetContainer(ds.Spec.Template.Spec.InitContainers, "ebpf-bootstrap")
	Expect(ebpfBootstrap).NotTo(BeNil())
	ebpfImage := fmt.Sprintf("quay.io/%s%s:%s", components.CalicoImagePath, components.ComponentCalicoNode.Image, components.ComponentCalicoNode.Version)
	Expect(ebpfBootstrap.Image).To(Equal(ebpfImage))
	if instance.CalicoNetwork != nil {
		bpf := instance.CalicoNetwork.LinuxDataplane != nil && *instance.CalicoNetwork.LinuxDataplane == operatorv1.LinuxDataplaneBPF
		expectedEbpfCmd := []string{"/usr/bin/calico", "component", "node", "init"}
		if !bpf {
			expectedEbpfCmd = append(expectedEbpfCmd, "--best-effort")
		}
		Expect(ebpfBootstrap.Command).To(Equal(expectedEbpfCmd))
		Expect(render.IsBPFNodeTemplate(&ds.Spec.Template)).To(Equal(bpf))
	}
	Expect(*ebpfBootstrap.SecurityContext.AllowPrivilegeEscalation).To(BeTrue())
	Expect(*ebpfBootstrap.SecurityContext.Privileged).To(BeTrue())
	Expect(*ebpfBootstrap.SecurityContext.RunAsGroup).To(BeEquivalentTo(0))
	Expect(*ebpfBootstrap.SecurityContext.RunAsNonRoot).To(BeFalse())
	Expect(*ebpfBootstrap.SecurityContext.RunAsUser).To(BeEquivalentTo(0))
	Expect(ebpfBootstrap.SecurityContext.Capabilities).To(Equal(
		&corev1.Capabilities{
			Drop: []corev1.Capability{"ALL"},
		},
	))
	Expect(ebpfBootstrap.SecurityContext.SeccompProfile).To(Equal(
		&corev1.SeccompProfile{
			Type: corev1.SeccompProfileTypeRuntimeDefault,
		}))

	flexvolContainer := rtest.GetContainer(ds.Spec.Template.Spec.InitContainers, "flexvol-driver")
	if !instance.FlexVolumeDriverCleanupEnabled() {
		Expect(flexvolContainer).To(BeNil())
		return
	}
	Expect(flexvolContainer).NotTo(BeNil())
	Expect(flexvolContainer.Image).To(Equal(fmt.Sprintf("quay.io/%s%s:%s", components.CalicoImagePath, components.ComponentCalico.Image, components.ComponentCalico.Version)))
	verifyFlexVolumeCommand(ds, flexvolContainer)

	Expect(*flexvolContainer.SecurityContext.AllowPrivilegeEscalation).To(BeTrue())
	Expect(*flexvolContainer.SecurityContext.Privileged).To(BeTrue())
	Expect(*flexvolContainer.SecurityContext.RunAsGroup).To(BeEquivalentTo(0))
	Expect(*flexvolContainer.SecurityContext.RunAsNonRoot).To(BeFalse())
	Expect(*flexvolContainer.SecurityContext.RunAsUser).To(BeEquivalentTo(0))
	Expect(flexvolContainer.SecurityContext.Capabilities).To(Equal(
		&corev1.Capabilities{
			Drop: []corev1.Capability{"ALL"},
		},
	))
	Expect(flexvolContainer.SecurityContext.SeccompProfile).To(Equal(
		&corev1.SeccompProfile{
			Type: corev1.SeccompProfileTypeRuntimeDefault,
		}))
}

// verifyFlexVolumeCommand checks that the cleanup only names driver directories on host directories that it mounts,
// and that it covers both driver directories under every mount.
func verifyFlexVolumeCommand(ds *appsv1.DaemonSet, flexvolContainer *corev1.Container) {
	Expect(len(flexvolContainer.Command)).To(BeNumerically(">", 4))
	Expect(flexvolContainer.Command[:4]).To(Equal([]string{"/usr/bin/calico", "component", "flexvol", "uninstall"}))
	flagArgs := flexvolContainer.Command[4:]
	Expect(len(flagArgs) % 2).To(BeZero())

	var hostRoots, targets []string
	for i := 0; i < len(flagArgs); i += 2 {
		switch flagArgs[i] {
		case "--host-root":
			hostRoots = append(hostRoots, flagArgs[i+1])
		case "--target":
			targets = append(targets, flagArgs[i+1])
		default:
			Fail(fmt.Sprintf("unexpected flag %q in %v", flagArgs[i], flexvolContainer.Command))
		}
	}

	Expect(flexvolContainer.VolumeMounts).NotTo(BeEmpty())
	var mountPaths []string
	targetsUnderMounts := 0
	for _, mount := range flexvolContainer.VolumeMounts {
		mountPaths = append(mountPaths, mount.MountPath)
		Expect(ds.Spec.Template.Spec.Volumes).To(ContainElement(HaveField("Name", mount.Name)))

		var driverDirNames []string
		for _, target := range targets {
			if strings.HasPrefix(target, mount.MountPath+"/") {
				driverDirNames = append(driverDirNames, target[strings.LastIndex(target, "/")+1:])
			}
		}
		Expect(driverDirNames).To(ConsistOf("nodeagent~uds", "nodeagent~udsnodeagent~uds"), "targets under %s", mount.MountPath)
		targetsUnderMounts += len(driverDirNames)
	}
	Expect(hostRoots).To(ConsistOf(mountPaths))
	Expect(targets).To(HaveLen(targetsUnderMounts))
}

var _ = Describe("Node CNI address family selection", func() {
	const l2Workload = operatorv1.IPPoolAllowedUse("L2Workload")

	var cfg render.NodeConfiguration
	var instance *operatorv1.InstallationSpec

	// ipamConfig renders the CNI config map and returns the ipam block of the calico plugin.
	ipamConfig := func() map[string]any {
		component := render.Node(&cfg)
		Expect(component.ResolveImages(nil)).To(BeNil())
		resources, _ := component.Objects()

		cm, ok := rtest.GetResource(resources, "cni-config", "calico-system", "", "v1", "ConfigMap").(*corev1.ConfigMap)
		Expect(ok).To(BeTrue())

		var parsed cniNetworkConfig
		Expect(json.Unmarshal([]byte(cm.Data["config"]), &parsed)).NotTo(HaveOccurred())
		Expect(parsed.Plugins).NotTo(BeEmpty())
		return parsed.Plugins[0].IPAM
	}

	BeforeEach(func() {
		ff := true
		instance = &operatorv1.InstallationSpec{
			CNI: &operatorv1.CNISpec{
				Type: operatorv1.PluginCalico,
				IPAM: &operatorv1.IPAMSpec{Type: operatorv1.IPAMPluginCalico},
			},
			CalicoNetwork: &operatorv1.CalicoNetworkSpec{
				BGP:                        &bgpEnabled,
				IPPools:                    []operatorv1.IPPool{{CIDR: "192.168.0.0/16"}},
				NodeAddressAutodetectionV4: &operatorv1.NodeAddressAutodetection{FirstFound: &ff},
			},
		}
		defaultCNIConfDir, defaultCNIBinDir := render.DefaultCNIDirectories(instance.KubernetesProvider)
		instance.CNI.ConfDir, instance.CNI.BinDir = &defaultCNIConfDir, &defaultCNIBinDir

		scheme := runtime.NewScheme()
		Expect(apis.AddToScheme(scheme, false)).NotTo(HaveOccurred())
		cli := ctrlrfake.DefaultFakeClientBuilder(scheme).Build()
		certificateManager, err := certificatemanager.Create(cli, nil, clusterDomain, common.OperatorNamespace(), certificatemanager.AllowCACreation())
		Expect(err).NotTo(HaveOccurred())

		cfg = render.NodeConfiguration{
			K8sServiceEp:       k8sapi.ServiceEndpoint{},
			Installation:       instance,
			TLS:                getTyphaNodeTLS(cli, certificateManager),
			ClusterDomain:      clusterDomain,
			FelixConfiguration: &v3.FelixConfiguration{Spec: v3.FelixConfigurationSpec{HealthPort: ptr.To(9099)}},
			IPPools:            instance.CalicoNetwork.IPPools,
		}
	})

	It("should not enable IPv6 assignment for a pool that doesn't allow workloads", func() {
		cfg.IPPools = append(cfg.IPPools, operatorv1.IPPool{
			CIDR:        "2001:db8:1::/122",
			AllowedUses: []operatorv1.IPPoolAllowedUse{l2Workload},
		})
		ipam := ipamConfig()
		Expect(ipam).To(HaveKeyWithValue("assign_ipv4", "true"))
		Expect(ipam).To(HaveKeyWithValue("assign_ipv6", "false"))
	})

	It("should enable IPv6 assignment for a pool that allows workloads", func() {
		cfg.IPPools = append(cfg.IPPools, operatorv1.IPPool{
			CIDR:        "2001:db8:1::/122",
			AllowedUses: []operatorv1.IPPoolAllowedUse{l2Workload, operatorv1.IPPoolAllowedUseWorkload},
		})
		Expect(ipamConfig()).To(HaveKeyWithValue("assign_ipv6", "true"))
	})

	It("should enable IPv6 assignment for a pool with no allowed uses set", func() {
		cfg.IPPools = append(cfg.IPPools, operatorv1.IPPool{CIDR: "2001:db8:1::/122"})
		Expect(ipamConfig()).To(HaveKeyWithValue("assign_ipv6", "true"))
	})

	It("should disable IPv4 assignment when the only IPv4 pool is tunnel-only", func() {
		cfg.IPPools = []operatorv1.IPPool{{
			CIDR:        "192.168.0.0/16",
			AllowedUses: []operatorv1.IPPoolAllowedUse{operatorv1.IPPoolAllowedUseTunnel},
		}}
		Expect(ipamConfig()).To(HaveKeyWithValue("assign_ipv4", "false"))
	})

	It("should render host-local as single-stack when the IPv6 pool doesn't allow workloads", func() {
		instance.CNI.IPAM.Type = operatorv1.IPAMPluginHostLocal
		cfg.IPPools = append(cfg.IPPools, operatorv1.IPPool{
			CIDR:        "2001:db8:1::/122",
			AllowedUses: []operatorv1.IPPoolAllowedUse{l2Workload},
		})
		Expect(ipamConfig()).To(Equal(map[string]any{"type": "host-local", "subnet": "usePodCidr"}))
	})
})

// cniNetworkConfig mirrors the parts of the rendered CNI network config the tests assert on.
type cniNetworkConfig struct {
	Plugins []cniPluginConfig `json:"plugins"`
}

type cniPluginConfig struct {
	Type    string         `json:"type"`
	Backend string         `json:"backend"`
	IPAM    map[string]any `json:"ipam"`
}
