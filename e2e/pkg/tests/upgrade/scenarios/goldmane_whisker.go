// Copyright (c) 2026 Tigera, Inc. All rights reserved.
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

package scenarios

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/onsi/ginkgo/v2"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/kubernetes/test/e2e/framework"

	"github.com/projectcalico/calico/e2e/pkg/area"
	"github.com/projectcalico/calico/e2e/pkg/capability"
	"github.com/projectcalico/calico/e2e/pkg/describe"
	"github.com/projectcalico/calico/e2e/pkg/tests/upgrade"
	"github.com/projectcalico/calico/e2e/pkg/utils"
	"github.com/projectcalico/calico/lib/httpmachinery/pkg/apiutil"
	whiskerv1 "github.com/projectcalico/calico/whisker-backend/pkg/apis/v1"
)

//go:embed testdata/goldmane-whisker
var goldmaneWhiskerFS embed.FS

var (
	goldmaneGVR         = schema.GroupVersionResource{Group: "operator.tigera.io", Version: "v1", Resource: "goldmanes"}
	felixConfigV3GVR    = schema.GroupVersionResource{Group: "projectcalico.org", Version: "v3", Resource: "felixconfigurations"}
	goldmaneMetricsPort = 9094
)

// Goldmane and Whisker must keep serving across the upgrade, and flows
// reported after it must carry source IPs with nothing configured: Felix's
// flowLogsGoldmaneIncludeIPs defaults to Enabled while unset, and the upgrade
// mustn't write it.
//
// Whisker is checked through a port-forward to whisker-backend: its
// operator-rendered policy admits no ingress but an ingress gateway's, which
// rules out the API server proxy a sampler would use.
func init() {
	upgrade.Register(upgrade.Scenario{
		Name:     "goldmane-whisker",
		Area:     area.FlowLogs,
		From:     []string{"v3.32", "v3.33"},
		Labels:   []any{describe.Requires(capability.Goldmane), describe.Requires(capability.Operator)},
		Serial:   true, // patches the cluster's Goldmane CR, which rolls Goldmane
		Fixtures: upgrade.Sub(goldmaneWhiskerFS, "testdata/goldmane-whisker"),
		Probes: []upgrade.Probe{
			{Name: "client", Client: "client", Target: "svc:server:80", Protocol: "http", Expect: upgrade.AlwaysAllowed},
		},
		Seed:    seedGoldmaneMetrics,
		Verify:  verifyGoldmaneWhisker,
		Restore: restoreGoldmaneMetrics,
	})
}

func seedGoldmaneMetrics(ctx context.Context, e *upgrade.Env) error {
	gm, err := e.Dynamic.Resource(goldmaneGVR).Get(ctx, "default", metav1.GetOptions{})
	if err != nil {
		return fmt.Errorf("reading Goldmane default: %w", err)
	}
	old := ""
	if v, ok, _ := unstructured.NestedInt64(gm.Object, "spec", "metricsPort"); ok {
		old = strconv.FormatInt(v, 10)
	}
	e.Record.Values["oldGoldmaneMetricsPort"] = old
	return setGoldmaneMetricsPort(ctx, e, strconv.Itoa(goldmaneMetricsPort))
}

func restoreGoldmaneMetrics(ctx context.Context, e *upgrade.Env) error {
	old, ok := e.Record.Values["oldGoldmaneMetricsPort"]
	if !ok {
		return nil // seed stopped before changing it
	}
	return setGoldmaneMetricsPort(ctx, e, old)
}

// setGoldmaneMetricsPort sets the port, "" removing it, and waits for the
// operator to roll Goldmane with it.
func setGoldmaneMetricsPort(ctx context.Context, e *upgrade.Env, port string) error {
	var val any
	if port != "" {
		n, err := strconv.Atoi(port)
		if err != nil {
			return err
		}
		val = n
	}
	patch, err := json.Marshal(map[string]any{"spec": map[string]any{"metricsPort": val}})
	if err != nil {
		return err
	}
	if _, err := e.Dynamic.Resource(goldmaneGVR).Patch(ctx, "default", types.MergePatchType, patch, metav1.PatchOptions{}); err != nil {
		return fmt.Errorf("setting Goldmane metricsPort to %q: %w", port, err)
	}
	return waitForOperatorRollout(ctx, e, "goldmane", "Deployment", e.CalicoNamespace, "goldmane", func(d appsv1.DeploymentSpec, _ appsv1.DaemonSetSpec) bool {
		return podEnv(d.Template.Spec, "goldmane", "PROMETHEUS_PORT") == port
	})
}

// podEnv returns a container's literal env value, "" if unset.
func podEnv(spec corev1.PodSpec, container, name string) string {
	for _, c := range spec.Containers {
		if c.Name != container {
			continue
		}
		for _, env := range c.Env {
			if env.Name == name {
				return env.Value
			}
		}
	}
	return ""
}

func verifyGoldmaneWhisker(ctx context.Context, e *upgrade.Env) error {
	var errs []error

	ginkgo.By("Checking the upgrade left flowLogsGoldmaneIncludeIPs unset")
	fc, err := e.Dynamic.Resource(felixConfigV3GVR).Get(ctx, "default", metav1.GetOptions{})
	if err != nil {
		return fmt.Errorf("reading FelixConfiguration default: %w", err)
	}
	if v, ok, _ := unstructured.NestedFieldNoCopy(fc.Object, "spec", "flowLogsGoldmaneIncludeIPs"); ok {
		errs = append(errs, fmt.Errorf("FelixConfiguration default has flowLogsGoldmaneIncludeIPs %v; the upgrade must leave it unset so it defaults to Enabled", v))
	}

	ginkgo.By("Checking Goldmane's metrics are the new histogram")
	if err := checkGoldmaneMetrics(ctx, e); err != nil {
		errs = append(errs, err)
	}

	ginkgo.By("Checking the whisker Service still exposes 8443")
	svc, err := e.Kube.CoreV1().Services(e.CalicoNamespace).Get(ctx, "whisker", metav1.GetOptions{})
	if err != nil {
		errs = append(errs, fmt.Errorf("reading Service whisker: %w", err))
	} else if !servicePort(svc, 8443) {
		errs = append(errs, fmt.Errorf("Service whisker has ports %v, want 8443", svc.Spec.Ports))
	}

	ginkgo.By("Finding a post-upgrade flow to the server with source IPs, through Whisker")
	if err := findServerFlow(ctx, e); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

func servicePort(svc *corev1.Service, port int32) bool {
	for _, p := range svc.Spec.Ports {
		if p.Port == port {
			return true
		}
	}
	return false
}

func checkGoldmaneMetrics(ctx context.Context, e *upgrade.Env) error {
	pods, err := e.Kube.CoreV1().Pods(e.CalicoNamespace).List(ctx, metav1.ListOptions{LabelSelector: "k8s-app=goldmane"})
	if err != nil {
		return err
	}
	if len(pods.Items) == 0 {
		return fmt.Errorf("no goldmane pods in %s", e.CalicoNamespace)
	}
	metrics, err := upgrade.ScrapeMetrics(ctx, e, e.CalicoNamespace, pods.Items[0].Name, goldmaneMetricsPort)
	if err != nil {
		return fmt.Errorf("scraping goldmane metrics on %d: %w", goldmaneMetricsPort, err)
	}
	var errs []error
	if !strings.Contains(metrics, "goldmane_aggr_flow_index_latency_seconds_") {
		errs = append(errs, fmt.Errorf("goldmane metrics lack goldmane_aggr_flow_index_latency_seconds"))
	}
	if strings.Contains(metrics, "goldmane_aggr_flow_index_latency_ms") {
		errs = append(errs, fmt.Errorf("goldmane still exports goldmane_aggr_flow_index_latency_ms"))
	}
	return errors.Join(errs...)
}

// findServerFlow pages through the last 30 minutes of flows until one to the
// fixture Service carries source IPs. It retries because flows reach Whisker
// only after Goldmane's aggregation interval.
func findServerFlow(ctx context.Context, e *upgrade.Env) error {
	httpc, err := whiskerClient(ctx, e)
	if err != nil {
		return err
	}
	stop := make(chan time.Time, 1)
	defer close(stop)
	port, err := (&utils.Kubectl{}).PortForward(e.CalicoNamespace, "deployment/whisker", "3002", "", stop)
	if err != nil {
		return fmt.Errorf("port-forwarding to whisker-backend: %w", err)
	}
	base := fmt.Sprintf("https://localhost:%d%s", port, whiskerv1.FlowsPath)

	var lastErr error
	err = wait.PollUntilContextTimeout(ctx, 10*time.Second, 3*time.Minute, true, func(ctx context.Context) (bool, error) {
		for page := 0; ; page++ {
			q := url.Values{"startTimeGte": {strconv.FormatInt(e.Window.End.Unix(), 10)}, "pageSize": {"100"}, "page": {strconv.Itoa(page)}}
			list, err := whiskerFlows(ctx, httpc, base+"?"+q.Encode())
			if err != nil {
				lastErr = err
				return false, nil
			}
			for _, f := range list.Items {
				if f.Service != nil && f.Service.Name == "server" && f.Service.Namespace == e.Namespace && len(f.SourceIPs) > 0 {
					framework.Logf("flow %s/%s -> service %s/%s carries source IPs %v", f.SourceNamespace, f.SourceName, f.Service.Namespace, f.Service.Name, f.SourceIPs)
					return true, nil
				}
			}
			if len(list.Items) == 0 || page+1 >= list.Meta.TotalPages {
				lastErr = fmt.Errorf("no flow to service %s/server with source IPs in %d pages", e.Namespace, page+1)
				return false, nil
			}
		}
	})
	if err != nil {
		return fmt.Errorf("finding a flow with source IPs through Whisker: %w", errors.Join(err, lastErr))
	}
	return nil
}

func whiskerFlows(ctx context.Context, httpc *http.Client, u string) (*apiutil.List[whiskerv1.FlowResponse], error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	resp, err := httpc.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("whisker-backend returned %d: %s", resp.StatusCode, body)
	}
	list := &apiutil.List[whiskerv1.FlowResponse]{}
	if err := json.Unmarshal(body, list); err != nil {
		return nil, fmt.Errorf("decoding the flow list: %w", err)
	}
	return list, nil
}

// whiskerClient trusts the cluster's CA bundle, which signs whisker-backend's
// certificate.
func whiskerClient(ctx context.Context, e *upgrade.Env) (*http.Client, error) {
	bundle, err := e.Kube.CoreV1().ConfigMaps(e.CalicoNamespace).Get(ctx, "tigera-ca-bundle", metav1.GetOptions{})
	if err != nil {
		return nil, fmt.Errorf("reading tigera-ca-bundle: %w", err)
	}
	roots := x509.NewCertPool()
	added := false
	for _, pem := range bundle.Data {
		added = roots.AppendCertsFromPEM([]byte(pem)) || added
	}
	if !added {
		return nil, fmt.Errorf("tigera-ca-bundle holds no certificates")
	}
	return &http.Client{
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}},
		Timeout:   30 * time.Second,
	}, nil
}
