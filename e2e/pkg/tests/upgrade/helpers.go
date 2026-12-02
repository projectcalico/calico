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

package upgrade

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	utilrand "k8s.io/apimachinery/pkg/util/rand"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/util/jsonpath"
	e2ekubectl "k8s.io/kubernetes/test/e2e/framework/kubectl"
	"k8s.io/utils/ptr"

	"github.com/projectcalico/calico/e2e/pkg/utils"
	"github.com/projectcalico/calico/e2e/pkg/utils/images"
)

// Get reads one object; ns "" means cluster-scoped.
func Get(ctx context.Context, e *Env, gvr schema.GroupVersionResource, ns, name string) (*unstructured.Unstructured, error) {
	if ns == "" {
		return e.Dynamic.Resource(gvr).Get(ctx, name, metav1.GetOptions{})
	}
	return e.Dynamic.Resource(gvr).Namespace(ns).Get(ctx, name, metav1.GetOptions{})
}

// ExpectField checks that a JSONPath (e.g. "{.spec.natOutgoing}") on an
// object renders as fmt.Sprint(want).
func ExpectField(ctx context.Context, e *Env, gvr schema.GroupVersionResource, ns, name, path string, want any) error {
	obj, err := Get(ctx, e, gvr, ns, name)
	if err != nil {
		return fmt.Errorf("reading %s %s: %w", gvr.Resource, name, err)
	}
	jp := jsonpath.New("field")
	if err := jp.Parse(path); err != nil {
		return fmt.Errorf("jsonpath %q: %w", path, err)
	}
	var out bytes.Buffer
	if err := jp.Execute(&out, obj.Object); err != nil {
		return fmt.Errorf("%s %s %s: %w", gvr.Resource, name, path, err)
	}
	if got := out.String(); got != fmt.Sprint(want) {
		return fmt.Errorf("%s %s %s = %q, want %q", gvr.Resource, name, path, got, fmt.Sprint(want))
	}
	return nil
}

// PodsReady checks that the scenario namespace has pods matching selector
// and all of them are Ready.
func PodsReady(ctx context.Context, e *Env, selector string) error {
	pods, err := e.Kube.CoreV1().Pods(e.Namespace).List(ctx, metav1.ListOptions{LabelSelector: selector})
	if err != nil {
		return err
	}
	if len(pods.Items) == 0 {
		return fmt.Errorf("no pods match %q in %s", selector, e.Namespace)
	}
	for i := range pods.Items {
		if p := &pods.Items[i]; !podReady(p) {
			return fmt.Errorf("pod %s is not Ready (phase %s)", p.Name, p.Status.Phase)
		}
	}
	return nil
}

func podReady(p *corev1.Pod) bool {
	for _, c := range p.Status.Conditions {
		if c.Type == corev1.PodReady && c.Status == corev1.ConditionTrue {
			return true
		}
	}
	return false
}

// PodIP returns a fixture pod's IPv4 (family 4) or IPv6 (family 6) address.
func PodIP(ctx context.Context, e *Env, pod string, family int) (string, error) {
	p, err := e.Kube.CoreV1().Pods(e.Namespace).Get(ctx, pod, metav1.GetOptions{})
	if err != nil {
		return "", err
	}
	for _, a := range p.Status.PodIPs {
		if ip := net.ParseIP(a.IP); ip != nil && (ip.To4() != nil) == (family == 4) {
			return ip.String(), nil
		}
	}
	return "", fmt.Errorf("pod %s has no IPv%d address (has %v)", pod, family, p.Status.PodIPs)
}

// LogsContain reports whether any current container log of the pods matching
// selector in namespace has a line matching re since the given time.
func LogsContain(ctx context.Context, e *Env, namespace, selector string, re *regexp.Regexp, since time.Time) (bool, error) {
	m, err := LogMatches(ctx, e, namespace, selector, re, since)
	return len(m) > 0, err
}

// LogMatches returns the log lines matching re since the given time, per pod.
// The API only serves a container's current and previous logs, so it
// returns an *Inconclusive error if a container restarted after since, or,
// in verify, if a pod started after the upgrade ended: either way some of
// the lines it was asked about are gone.
func LogMatches(ctx context.Context, e *Env, namespace, selector string, re *regexp.Regexp, since time.Time) (map[string][]string, error) {
	pods, err := e.Kube.CoreV1().Pods(namespace).List(ctx, metav1.ListOptions{LabelSelector: selector})
	if err != nil {
		return nil, err
	}
	if len(pods.Items) == 0 {
		return nil, fmt.Errorf("no pods match %q in %s", selector, namespace)
	}
	st := metav1.NewTime(since)
	out := map[string][]string{}
	for _, p := range pods.Items {
		if end := e.Window.End; !end.IsZero() && p.CreationTimestamp.After(end) {
			return nil, &Inconclusive{fmt.Sprintf("pod %s/%s started at %s, after the upgrade ended; the logs of the pod it replaced are gone", namespace, p.Name, p.CreationTimestamp.Format(time.RFC3339))}
		}
		for _, cs := range p.Status.ContainerStatuses {
			if t := cs.LastTerminationState.Terminated; t != nil && t.FinishedAt.After(since) {
				return nil, &Inconclusive{fmt.Sprintf("container %s/%s/%s restarted at %s; its earlier log is gone", namespace, p.Name, cs.Name, t.FinishedAt.Format(time.RFC3339))}
			}
		}
		for _, c := range p.Spec.Containers {
			raw, err := e.Kube.CoreV1().Pods(namespace).GetLogs(p.Name, &corev1.PodLogOptions{Container: c.Name, SinceTime: &st}).DoRaw(ctx)
			if err != nil {
				return nil, fmt.Errorf("logs of %s/%s: %w", p.Name, c.Name, err)
			}
			sc := bufio.NewScanner(bytes.NewReader(raw))
			sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
			for sc.Scan() {
				if re.Match(sc.Bytes()) {
					out[p.Name] = append(out[p.Name], sc.Text())
				}
			}
			if err := sc.Err(); err != nil {
				return nil, fmt.Errorf("logs of %s/%s: %w", p.Name, c.Name, err)
			}
		}
	}
	return out, nil
}

// ScrapeMetrics reads one pod's /metrics over a port-forward, which enters
// the pod's network namespace. The API server's pod proxy would dial the pod
// IP instead, which Calico components' own policies block and which EKS's
// control plane can't route to.
func ScrapeMetrics(ctx context.Context, e *Env, namespace, pod string, port int) (string, error) {
	stop := make(chan time.Time)
	defer close(stop)
	local, err := (&utils.Kubectl{}).PortForward(calicoNS(e, namespace), "pod/"+pod, strconv.Itoa(port), "", stop)
	if err != nil {
		return "", fmt.Errorf("port-forwarding to %s/%s:%d: %w", namespace, pod, port, err)
	}
	addr := fmt.Sprintf("http://127.0.0.1:%d/metrics", local)
	var body string
	var lastErr error
	err = wait.PollUntilContextTimeout(ctx, time.Second, time.Minute, true, func(ctx context.Context) (bool, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, addr, nil)
		if err != nil {
			return false, err
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			lastErr = err
			return false, nil
		}
		defer func() { _ = resp.Body.Close() }()
		raw, err := io.ReadAll(resp.Body)
		if err != nil || resp.StatusCode != http.StatusOK {
			lastErr = fmt.Errorf("status %d: %v", resp.StatusCode, err)
			return false, nil
		}
		body = string(raw)
		return true, nil
	})
	if err != nil {
		return "", fmt.Errorf("scraping %s/%s:%d/metrics: %w", namespace, pod, port, errors.Join(err, lastErr))
	}
	return body, nil
}

// ProxyGet makes one GET through the API server's service proxy and returns
// the body and status. A non-2xx status is not an error; failing to get a
// status at all is. namespace "$calico" means the Calico namespace.
func ProxyGet(ctx context.Context, e *Env, namespace, svc, scheme string, port int, path string) ([]byte, int, error) {
	p, rawQuery, _ := strings.Cut(path, "?")
	req := e.Kube.CoreV1().RESTClient().Get().
		Namespace(calicoNS(e, namespace)).
		Resource("services").
		Name(fmt.Sprintf("%s:%s:%d", scheme, svc, port)).
		SubResource("proxy").
		Suffix(p)
	q, err := url.ParseQuery(rawQuery)
	if err != nil {
		return nil, 0, fmt.Errorf("query %q: %w", rawQuery, err)
	}
	for k, vs := range q {
		for _, v := range vs {
			req = req.Param(k, v)
		}
	}
	res := req.Do(ctx)
	var code int
	res.StatusCode(&code)
	body, err := res.Raw()
	if code != 0 {
		return body, code, nil
	}
	return nil, 0, err
}

func calicoNS(e *Env, ns string) string {
	if ns == CalicoNamespaceVar {
		return e.CalicoNamespace
	}
	return ns
}

// ConnectOnce checks a connection right now, which a long-running probe
// can't do for policy created after seed. It runs pods impersonating fixture
// pod client, up to one attempt a second for 30s, and returns nil at the
// first attempt that gives want. Retrying covers the new pod's own policy
// still being programmed; the caller pairs a Denied check with an Allowed
// one to the same destination, since a dead target is also "denied".
func ConnectOnce(ctx context.Context, e *Env, client, targetSpec, protocol string, want State) error {
	return connect(ctx, e, client, targetSpec, protocol, want, false)
}

// ConnectHolds is ConnectOnce with every one of 20 attempts, a second apart,
// required to give want. Use it where a change shouldn't move the result, so
// there is no new result to wait for and a regression may land seconds later.
func ConnectHolds(ctx context.Context, e *Env, client, targetSpec, protocol string, want State) error {
	return connect(ctx, e, client, targetSpec, protocol, want, true)
}

func connect(ctx context.Context, e *Env, client, targetSpec, protocol string, want State, hold bool) error {
	if want == Any {
		return fmt.Errorf("connect: want Allowed or Denied")
	}
	tg, err := parseTarget(targetSpec)
	if err != nil {
		return err
	}
	host, port, err := resolveTarget(ctx, e, tg)
	if err != nil {
		return err
	}
	check, err := attempt(protocol, host, port)
	if err != nil {
		return err
	}
	src, err := e.Kube.CoreV1().Pods(e.Namespace).Get(ctx, client, metav1.GetOptions{})
	if err != nil {
		return fmt.Errorf("client %s: %w", client, err)
	}
	wantResult := map[State]string{Allowed: "ok", Denied: "fail"}[want]
	script := fmt.Sprintf(`for i in $(seq 30); do
  if timeout 2 %s >/dev/null 2>&1; then r=ok; else r=fail; fi
  echo "attempt $i: $r"
  [ $r = %s ] && exit 0
  sleep 1
done
exit 1`, check, wantResult)
	failMsg := "never gave %s in 30 attempts"
	if hold {
		script = fmt.Sprintf(`for i in $(seq 20); do
  if timeout 2 %s >/dev/null 2>&1; then r=ok; else r=fail; fi
  echo "attempt $i: $r"
  [ $r = %s ] || exit 1
  sleep 1
done`, check, wantResult)
		failMsg = "didn't give %s on every one of 20 attempts"
	}

	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "connect-" + client + "-" + utilrand.String(5),
			Namespace: e.Namespace,
			Labels:    src.Labels,
		},
		Spec: corev1.PodSpec{
			ServiceAccountName:            src.Spec.ServiceAccountName,
			RestartPolicy:                 corev1.RestartPolicyNever,
			TerminationGracePeriodSeconds: ptr.To[int64](1),
			Containers: []corev1.Container{{
				Name:            "connect",
				Image:           images.Netshoot,
				ImagePullPolicy: corev1.PullIfNotPresent,
				Command:         []string{"bash", "-c", script},
				SecurityContext: &corev1.SecurityContext{
					AllowPrivilegeEscalation: ptr.To(false),
					Capabilities:             &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}},
					SeccompProfile:           &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault},
				},
			}},
		},
	}
	out, err := runPod(ctx, e, pod)
	if err != nil {
		return fmt.Errorf("%s -> %s (%s) %s: %w\n%s", client, targetSpec, protocol, fmt.Sprintf(failMsg, want), err, out)
	}
	return nil
}

// ExecOnNode runs cmd in the host network namespace of node, in a throwaway
// privileged pod in the scenario namespace. It reads node state (ip, bridge,
// /sys) without depending on what the calico-node image contains.
func ExecOnNode(ctx context.Context, e *Env, node string, cmd ...string) (string, error) {
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "exec-" + utilrand.String(8), Namespace: e.Namespace},
		Spec: corev1.PodSpec{
			NodeName:                      node,
			HostNetwork:                   true,
			RestartPolicy:                 corev1.RestartPolicyNever,
			TerminationGracePeriodSeconds: ptr.To[int64](1),
			Tolerations:                   []corev1.Toleration{{Operator: corev1.TolerationOpExists}},
			Containers: []corev1.Container{{
				Name:            "exec",
				Image:           images.Netshoot,
				ImagePullPolicy: corev1.PullIfNotPresent,
				Command:         cmd,
				SecurityContext: &corev1.SecurityContext{Privileged: ptr.To(true)},
			}},
		},
	}
	out, err := runPod(ctx, e, pod)
	if err != nil {
		return out, fmt.Errorf("%v on node %s: %w", cmd, node, err)
	}
	return out, nil
}

// NodeFiles reads small files from directory dir on node, through a read-only
// hostPath mount. A missing file reads as "".
func NodeFiles(ctx context.Context, e *Env, node, dir string, names ...string) (map[string]string, error) {
	var script strings.Builder
	for _, n := range names {
		if strings.ContainsAny(n, "/'") {
			return nil, fmt.Errorf("file name %q must be a plain name", n)
		}
		fmt.Fprintf(&script, "printf '%%s=%%s\\n' '%s' \"$(cat '/host/%s' 2>/dev/null)\"\n", n, n)
	}
	out, err := runPod(ctx, e, hostDirPod(e, node, dir, true, script.String()))
	if err != nil {
		return nil, fmt.Errorf("reading %v in %s on node %s: %w", names, dir, node, err)
	}
	files := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		if k, v, ok := strings.Cut(line, "="); ok {
			files[k] = strings.TrimSpace(v)
		}
	}
	return files, nil
}

// WriteNodeFile writes value to file name in directory dir on node.
func WriteNodeFile(ctx context.Context, e *Env, node, dir, name, value string) error {
	if strings.ContainsAny(name, "/'") || strings.Contains(value, "'") {
		return fmt.Errorf("file name %q must be a plain name and value %q unquoted", name, value)
	}
	script := fmt.Sprintf("printf '%%s' '%s' > '/host/%s'", value, name)
	if out, err := runPod(ctx, e, hostDirPod(e, node, dir, false, script)); err != nil {
		return fmt.Errorf("writing %s in %s on node %s: %w\n%s", name, dir, node, err, out)
	}
	return nil
}

func hostDirPod(e *Env, node, dir string, readOnly bool, script string) *corev1.Pod {
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "files-" + utilrand.String(8), Namespace: e.Namespace},
		Spec: corev1.PodSpec{
			NodeName:                      node,
			RestartPolicy:                 corev1.RestartPolicyNever,
			TerminationGracePeriodSeconds: ptr.To[int64](1),
			Tolerations:                   []corev1.Toleration{{Operator: corev1.TolerationOpExists}},
			Volumes: []corev1.Volume{{
				Name:         "host",
				VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: dir}},
			}},
			Containers: []corev1.Container{{
				Name:            "files",
				Image:           images.Netshoot,
				ImagePullPolicy: corev1.PullIfNotPresent,
				Command:         []string{"sh", "-c", script},
				VolumeMounts:    []corev1.VolumeMount{{Name: "host", MountPath: "/host", ReadOnly: readOnly}},
			}},
		},
	}
}

// runPod runs a pod to completion and returns its log. It fails if the pod
// fails or hasn't finished within two minutes.
func runPod(ctx context.Context, e *Env, pod *corev1.Pod) (string, error) {
	pods := e.Kube.CoreV1().Pods(e.Namespace)
	created, err := pods.Create(ctx, pod, metav1.CreateOptions{})
	if err != nil {
		return "", err
	}
	defer func() {
		_ = pods.Delete(context.WithoutCancel(ctx), created.Name, metav1.DeleteOptions{})
	}()
	var phase corev1.PodPhase
	err = wait.PollUntilContextTimeout(ctx, time.Second, 2*time.Minute, true, func(ctx context.Context) (bool, error) {
		p, err := pods.Get(ctx, created.Name, metav1.GetOptions{})
		if err != nil {
			return false, nil
		}
		phase = p.Status.Phase
		return phase == corev1.PodSucceeded || phase == corev1.PodFailed, nil
	})
	raw, lerr := pods.GetLogs(created.Name, &corev1.PodLogOptions{}).DoRaw(ctx)
	out := string(raw)
	if err != nil {
		return out, fmt.Errorf("pod %s still %s after 2m: %w", created.Name, phase, err)
	}
	if lerr != nil {
		return "", fmt.Errorf("logs of pod %s: %w", created.Name, lerr)
	}
	if phase == corev1.PodFailed {
		return out, fmt.Errorf("pod %s failed", created.Name)
	}
	return out, nil
}

// Mode is how the cluster serves projectcalico.org/v3.
type Mode int

const (
	// ModeV1 is the aggregated Calico API server, storing in
	// crd.projectcalico.org/v1 CRDs.
	ModeV1 Mode = iota
	// ModeV3CRD is kube-apiserver serving projectcalico.org/v3 CRDs directly.
	ModeV3CRD
)

func (m Mode) String() string { return [...]string{"V1", "V3CRD"}[m] }

var apiServiceGVR = schema.GroupVersionResource{Group: "apiregistration.k8s.io", Version: "v1", Resource: "apiservices"}

// APIMode reports how the cluster serves projectcalico.org/v3.
func APIMode(ctx context.Context, e *Env) (Mode, error) {
	svc, err := e.Dynamic.Resource(apiServiceGVR).Get(ctx, "v3.projectcalico.org", metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return ModeV3CRD, nil
	}
	if err != nil {
		return 0, fmt.Errorf("reading APIService v3.projectcalico.org: %w", err)
	}
	return apiServiceMode(svc), nil
}

// kube-apiserver registers a local APIService (no spec.service) for every
// group it serves from CRDs, so the object existing does not mean the
// aggregated Calico API server is up.
func apiServiceMode(svc *unstructured.Unstructured) Mode {
	if s, found, _ := unstructured.NestedMap(svc.Object, "spec", "service"); found && s != nil {
		return ModeV1
	}
	return ModeV3CRD
}

// WatchChanges counts MODIFIED events on one object over d, to tell a
// controller that settles from one that keeps rewriting what it manages.
func WatchChanges(ctx context.Context, e *Env, gvr schema.GroupVersionResource, ns, name string, d time.Duration) (int, error) {
	res := e.Dynamic.Resource(gvr).Namespace(ns)
	sel := metav1.ListOptions{FieldSelector: "metadata.name=" + name}
	deadline := time.Now().Add(d)
	n, expired := 0, 0
	// Start from a list's version, not the object's: the aggregated API
	// server can answer a watch from an object's version with 410 Gone.
	rv := ""
	for time.Now().Before(deadline) {
		if rv == "" {
			l, err := res.List(ctx, sel)
			if err != nil {
				return n, fmt.Errorf("listing %s %s: %w", gvr.Resource, name, err)
			}
			if len(l.Items) == 0 {
				return n, fmt.Errorf("%s %s not found", gvr.Resource, name)
			}
			rv = l.GetResourceVersion()
		}
		wctx, cancel := context.WithDeadline(ctx, deadline)
		opts := sel
		opts.ResourceVersion = rv
		w, err := res.Watch(wctx, opts)
		if err != nil {
			cancel()
			if ctx.Err() != nil {
				return n, ctx.Err()
			}
			if isExpired(err) && expired < 5 {
				expired++
				rv = ""
				continue
			}
			return n, fmt.Errorf("watching %s %s: %w", gvr.Resource, name, err)
		}
		// The API server may close a watch early; resume from the last version.
		for ev := range w.ResultChan() {
			if ev.Type == watch.Error {
				err := apierrors.FromObject(ev.Object)
				if isExpired(err) && expired < 5 {
					// Changes between the old version and the re-list go
					// uncounted, which can only hide churn, never invent it.
					expired++
					rv = ""
					break
				}
				w.Stop()
				cancel()
				return n, fmt.Errorf("watching %s %s: %w", gvr.Resource, name, err)
			}
			if u, ok := ev.Object.(*unstructured.Unstructured); ok {
				rv = u.GetResourceVersion()
			}
			if ev.Type == watch.Modified {
				n++
			}
		}
		w.Stop()
		cancel()
	}
	return n, ctx.Err()
}

func isExpired(err error) bool {
	return apierrors.IsResourceExpired(err) || apierrors.IsGone(err)
}

// ExecCalicoNode runs a command in the calico-node container on node, for
// state probes can't see, such as BGP sessions ("birdcl show protocols").
func ExecCalicoNode(ctx context.Context, e *Env, node string, cmd ...string) (string, error) {
	pods, err := e.Kube.CoreV1().Pods(e.CalicoNamespace).List(ctx, metav1.ListOptions{
		LabelSelector: "k8s-app=calico-node",
		FieldSelector: "spec.nodeName=" + node,
	})
	if err != nil {
		return "", err
	}
	if len(pods.Items) != 1 {
		return "", fmt.Errorf("found %d calico-node pods on %s, want 1", len(pods.Items), node)
	}
	args := append([]string{"exec", pods.Items[0].Name, "-c", "calico-node", "--"}, cmd...)
	return e2ekubectl.RunKubectl(e.CalicoNamespace, args...)
}
