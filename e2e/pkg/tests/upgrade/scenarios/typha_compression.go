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
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/onsi/ginkgo/v2"
	appsv1 "k8s.io/api/apps/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/kubernetes/test/e2e/framework"

	"github.com/projectcalico/calico/e2e/pkg/area"
	"github.com/projectcalico/calico/e2e/pkg/capability"
	"github.com/projectcalico/calico/e2e/pkg/describe"
	"github.com/projectcalico/calico/e2e/pkg/tests/upgrade"
)

const (
	typhaMetricsPort    = 9093
	typhaDeployment     = "calico-typha"
	typhaContainer      = "calico-typha"
	streamingMetric     = "typha_connections_streaming"
	typhaSampleInterval = 10 * time.Second
	// settleAfterUpgrade is how long after the window ends every Felix must
	// be on the new Typha's preferred codec.
	settleAfterUpgrade = 60 * time.Second
	// The skew check reads each Typha's latest sample no older than this,
	// and tolerates the total staying low for this many ticks in a row: the
	// time Felixes take to reconnect when their Typha goes away.
	skewSampleMaxAge = 20 * time.Second
	skewLowTicks     = 3
)

// A normal codec fallback logs nothing at warning or error; those levels mean
// a protocol violation or a missing snapshot cache.
var compressionTroubleRE = regexp.MustCompile(`(?i)(\[(warning|error)\]|level=(warning|error)).*(compression|algorithm)`)

// Felix and Typha from v3.34 negotiate zstd; older ones only speak snappy.
// The upgrade replaces Typha well before it has rolled calico-node to every
// node, so for minutes old Felixes must stream from new Typhas, falling back
// to snappy. If they couldn't, they would drop off Typha until their own
// node rolled.
func init() {
	upgrade.Register(upgrade.Scenario{
		Name:   "typha-compression",
		Area:   area.Datapath,
		From:   []string{"v3.32", "v3.33"},
		Labels: []any{describe.Requires(capability.Operator)},
		// Rolls Typha to expose its metrics.
		Serial: true,
		Samplers: []upgrade.Sampler{{
			Name:     "typha",
			Pods:     upgrade.CalicoNamespaceVar + "/k8s-app=calico-typha",
			Port:     typhaMetricsPort,
			Path:     "/metrics",
			Match:    []string{"^" + streamingMetric},
			Interval: typhaSampleInterval,
		}},
		Seed:    seedTyphaCompression,
		Verify:  verifyTyphaCompression,
		Restore: restoreTyphaMetricsPort,
	})

	// Separate and not Serial, because non-Serial verifies run before any
	// Serial one: a later Serial Restore that rolls calico-node would take
	// the upgrade-time logs with it.
	upgrade.Register(upgrade.Scenario{
		Name:   "typha-compression-logs",
		Area:   area.Datapath,
		From:   []string{"v3.32", "v3.33"},
		Labels: []any{describe.Requires(capability.Operator)},
		Verify: verifyCompressionLogs,
	})
}

func seedTyphaCompression(ctx context.Context, e *upgrade.Env) error {
	pods, err := e.Kube.CoreV1().Pods(e.CalicoNamespace).List(ctx, metav1.ListOptions{LabelSelector: "k8s-app=calico-typha"})
	if err != nil {
		return err
	}
	if len(pods.Items) == 0 {
		return fmt.Errorf("no Typha pods in %s; this scenario needs Typha", e.CalicoNamespace)
	}
	nodes, err := e.Kube.CoreV1().Nodes().List(ctx, metav1.ListOptions{})
	if err != nil {
		return err
	}
	e.Record.Values["nodes"] = strconv.Itoa(len(nodes.Items))

	inst, err := e.Dynamic.Resource(installationGVR).Get(ctx, "default", metav1.GetOptions{})
	if err != nil {
		return fmt.Errorf("reading Installation default: %w", err)
	}
	old := ""
	if v, found, _ := unstructured.NestedInt64(inst.Object, "spec", "typhaMetricsPort"); found {
		old = strconv.FormatInt(v, 10)
	}
	e.Record.Values["oldTyphaMetricsPort"] = old
	if err := setTyphaMetricsPort(ctx, e, strconv.Itoa(typhaMetricsPort)); err != nil {
		return err
	}

	d, err := e.Kube.AppsV1().Deployments(e.CalicoNamespace).Get(ctx, typhaDeployment, metav1.GetOptions{})
	if err != nil {
		return err
	}
	for _, c := range d.Spec.Template.Spec.Containers {
		if c.Name == typhaContainer {
			e.Record.Values["typhaImage"] = c.Image
		}
	}
	if e.Record.Values["typhaImage"] == "" {
		return fmt.Errorf("deployment %s has no %s container", typhaDeployment, typhaContainer)
	}
	return nil
}

func restoreTyphaMetricsPort(ctx context.Context, e *upgrade.Env) error {
	old, ok := e.Record.Values["oldTyphaMetricsPort"]
	if !ok {
		return nil // seed stopped before changing it
	}
	return setTyphaMetricsPort(ctx, e, old)
}

// setTyphaMetricsPort sets the port ("" removes it) and waits for Typha to
// roll out with it.
func setTyphaMetricsPort(ctx context.Context, e *upgrade.Env, port string) error {
	var val any
	if port != "" {
		p, err := strconv.Atoi(port)
		if err != nil {
			return err
		}
		val = p
	}
	patch, err := json.Marshal(map[string]any{"spec": map[string]any{"typhaMetricsPort": val}})
	if err != nil {
		return err
	}
	if _, err := e.Dynamic.Resource(installationGVR).Patch(ctx, "default", types.MergePatchType, patch, metav1.PatchOptions{}); err != nil {
		return fmt.Errorf("patching Installation typhaMetricsPort: %w", err)
	}
	return waitForOperatorRollout(ctx, e, "calico", "Deployment", e.CalicoNamespace, typhaDeployment, func(d appsv1.DeploymentSpec, _ appsv1.DaemonSetSpec) bool {
		for _, c := range d.Template.Spec.Containers {
			if c.Name != typhaContainer {
				continue
			}
			got := ""
			for _, env := range c.Env {
				if env.Name == "TYPHA_PROMETHEUSMETRICSPORT" {
					got = env.Value
				}
			}
			return got == port
		}
		return false
	})
}

func verifyCompressionLogs(ctx context.Context, e *upgrade.Env) error {
	ginkgo.By("Checking Typha and Felix logged no codec trouble")
	var troubles []string
	for _, sel := range []string{"k8s-app=calico-typha", "k8s-app=calico-node"} {
		m, err := upgrade.LogMatches(ctx, e, e.CalicoNamespace, sel, compressionTroubleRE, e.Window.Start)
		if err != nil {
			return err
		}
		for pod, lines := range m {
			for _, l := range lines {
				troubles = append(troubles, pod+": "+l)
			}
		}
	}
	if len(troubles) > 0 {
		return fmt.Errorf("compression warnings or errors since the upgrade started:\n%s", strings.Join(troubles, "\n"))
	}
	return nil
}

func verifyTyphaCompression(ctx context.Context, e *upgrade.Env) error {
	ginkgo.By("Reading Typha's samples")
	samples, err := typhaSamplesUntil(ctx, e, e.Window.End.Add(settleAfterUpgrade+typhaSampleInterval))
	if err != nil {
		return err
	}
	nodes, err := strconv.Atoi(e.Record.Values["nodes"])
	if err != nil {
		return fmt.Errorf("seed record nodes: %w", err)
	}

	ginkgo.By("Checking every Felix streams zstd once the upgrade settles")
	problems := checkSettledOnZstd(samples, e.Window.End.Add(settleAfterUpgrade))

	ginkgo.By("Checking old Felixes kept streaming from new Typhas")
	problems = append(problems, checkSkew(samples, e.Window, e.Record.Values["typhaImage"], nodes)...)
	if len(problems) > 0 {
		return errors.New(strings.Join(problems, "\n"))
	}
	return nil
}

// typhaSamplesUntil waits until the samples reach past t. Verify may start
// before they do, as it runs beside the rest of the post-upgrade suite.
func typhaSamplesUntil(ctx context.Context, e *upgrade.Env, t time.Time) ([]upgrade.Sample, error) {
	var samples []upgrade.Sample
	var lastErr error
	err := wait.PollUntilContextTimeout(ctx, typhaSampleInterval, 5*time.Minute, true, func(ctx context.Context) (bool, error) {
		var err error
		samples, err = upgrade.Samples(ctx, e, "typha")
		var inc *upgrade.Inconclusive
		if errors.As(err, &inc) {
			return false, err
		}
		if err != nil {
			lastErr = err
			return false, nil
		}
		if len(samples) == 0 || !samples[len(samples)-1].At.After(t) {
			lastErr = fmt.Errorf("no sample after %s yet", t.Format(time.RFC3339))
			return false, nil
		}
		return true, nil
	})
	if err != nil {
		return nil, errors.Join(err, lastErr)
	}
	return samples, nil
}

// checkSettledOnZstd judges the samples after settled: every streaming
// connection is zstd, and there is at least one.
func checkSettledOnZstd(samples []upgrade.Sample, settled time.Time) []string {
	var problems []string
	zstd, judged := 0.0, 0
	for _, s := range samples {
		if s.At.Before(settled) || s.Status != 200 {
			continue
		}
		judged++
		for _, m := range parseMetrics(strings.Join(s.Lines, "\n"), streamingMetric) {
			codec, labelled := m.labels["compression"]
			switch {
			case !labelled:
				problems = append(problems, fmt.Sprintf("%s at %s still reports %s without a compression label: a pre-upgrade Typha", s.Source, s.At.Format(time.RFC3339), streamingMetric))
			case codec == "zstd":
				zstd += m.value
			case m.value > 0:
				problems = append(problems, fmt.Sprintf("%s at %s has %v %s connections after the upgrade settled (%v)", s.Source, s.At.Format(time.RFC3339), m.value, codec, m.labels))
			}
		}
	}
	if judged == 0 {
		problems = append(problems, fmt.Sprintf("no successful Typha metrics sample after %s", settled.Format(time.RFC3339)))
	} else if zstd == 0 {
		problems = append(problems, fmt.Sprintf("no zstd connections in any Typha sample after %s", settled.Format(time.RFC3339)))
	}
	return problems
}

// checkSkew judges the upgrade itself. Old Felixes on new Typhas show as
// non-zstd connections on a Typha whose image differs from seed's; there
// must be some, or the check below proved nothing. And the total streaming
// connections across Typhas may dip while a Typha is replaced, but not stay
// down: Felixes that can't stream from a new Typha would stay off it.
func checkSkew(samples []upgrade.Sample, w upgrade.Window, oldImage string, nodes int) []string {
	from, to := w.Start.Add(-5*time.Second), w.End.Add(settleAfterUpgrade)
	skewed := 0
	bySource := map[string][]upgrade.Sample{}
	for _, s := range samples {
		if s.At.Before(from.Add(-skewSampleMaxAge)) || s.At.After(to) {
			continue
		}
		bySource[s.Source] = append(bySource[s.Source], s)
		if s.At.Before(from) || s.Image == oldImage || s.Status != 200 {
			continue
		}
		for _, m := range parseMetrics(strings.Join(s.Lines, "\n"), streamingMetric) {
			if c, ok := m.labels["compression"]; ok && m.labels["syncer"] == "felix" && c != "zstd" && m.value > 0 {
				skewed++
				break
			}
		}
	}
	var problems []string
	if skewed == 0 {
		problems = append(problems, fmt.Sprintf("skew not observed: no sample from a new Typha between %s and %s had an old Felix streaming snappy or uncompressed; the sampler or metric is broken",
			from.Format(time.RFC3339), to.Format(time.RFC3339)))
	}

	floor := float64(nodes - 2)
	run, worst, worstAt := 0, 0, time.Time{}
	for t := from; !t.After(to); t = t.Add(typhaSampleInterval) {
		total := 0.0
		for _, ss := range bySource {
			if s, ok := latestAt(ss, t); ok && s.Status == 200 {
				for _, m := range parseMetrics(strings.Join(s.Lines, "\n"), streamingMetric) {
					// BGP and tunnel-IP syncers also stream; counting them would
					// hide Felixes that dropped off.
					if m.labels["syncer"] == "felix" {
						total += m.value
					}
				}
			}
		}
		if total >= floor {
			run = 0
			continue
		}
		if run++; run > worst {
			worst, worstAt = run, t
		}
	}
	if worst > skewLowTicks {
		problems = append(problems, fmt.Sprintf("Typha streamed to fewer than %v Felixes for %d samples in a row up to %s: Felixes stayed disconnected during the upgrade",
			floor, worst, worstAt.Format(time.RFC3339)))
	}
	return problems
}

// latestAt is a source's latest sample at or before t, if it's recent
// enough to describe t; a Typha with none has gone.
func latestAt(ss []upgrade.Sample, t time.Time) (upgrade.Sample, bool) {
	i := sort.Search(len(ss), func(i int) bool { return ss[i].At.After(t) })
	if i == 0 || t.Sub(ss[i-1].At) > skewSampleMaxAge {
		return upgrade.Sample{}, false
	}
	return ss[i-1], true
}

type metricSample struct {
	labels map[string]string
	value  float64
}

var metricLineRE = regexp.MustCompile(`^([a-zA-Z_:][a-zA-Z0-9_:]*)(?:\{(.*)\})?\s+(\S+)`)
var metricLabelRE = regexp.MustCompile(`([a-zA-Z_][a-zA-Z0-9_]*)="((?:[^"\\]|\\.)*)"`)

// parseMetrics returns the samples of one metric from Prometheus text
// output. Lines it can't parse are skipped, since only the named metric is
// being judged.
func parseMetrics(text, name string) []metricSample {
	var out []metricSample
	for _, line := range strings.Split(text, "\n") {
		m := metricLineRE.FindStringSubmatch(strings.TrimSpace(line))
		if m == nil || m[1] != name {
			continue
		}
		v, err := strconv.ParseFloat(m[3], 64)
		if err != nil {
			framework.Logf("skipping metric line %q: %v", line, err)
			continue
		}
		labels := map[string]string{}
		for _, l := range metricLabelRE.FindAllStringSubmatch(m[2], -1) {
			labels[l[1]] = l[2]
		}
		out = append(out, metricSample{labels: labels, value: v})
	}
	return out
}
