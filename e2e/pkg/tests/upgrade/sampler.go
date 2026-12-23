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
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/utils/ptr"

	"github.com/projectcalico/calico/e2e/pkg/utils/images"
)

const (
	samplerLabel           = "e2e-upgrade/sampler"
	samplerServiceAccount  = "sampler"
	defaultSamplerInterval = 10 * time.Second
	// CalicoNamespaceVar stands for the namespace calico-node runs in, which
	// differs by installer.
	CalicoNamespaceVar = "$calico"
)

// Sampler polls an HTTP endpoint through the API server proxy from the end of
// seed until verify, for state no probe can see, such as a component's
// metrics while the upgrade replaces it. Verify reads the samples with
// Samples and judges them itself.
type Sampler struct {
	// Name is DNS-1123; the Deployment is sample-<Name>.
	Name string
	// Pods is "<ns>/<labelSelector>": every Running match is sampled on each
	// tick. Service is "<ns>/<svc>". Set exactly one. Namespace "$calico"
	// means the Calico namespace.
	Pods, Service string
	// Scheme is "http" (the default) or "https".
	Scheme string
	Port   int
	Path   string
	// Match keeps the body lines matching any of these regexps (POSIX ERE).
	// With none, a sample keeps only the status.
	Match []string
	// Interval defaults to 10s.
	Interval time.Duration
}

// Sample is one poll of one source.
type Sample struct {
	At time.Time `json:"at"`
	// Source is the pod name, or "<ns>/<svc>".
	Source string `json:"src"`
	// Image is the pod's first container image; empty for a Service.
	Image string `json:"image"`
	// Status is the HTTP status, or 0 if the request failed.
	Status int      `json:"status"`
	Lines  []string `json:"lines"`
}

const shellUnsafe = "'\"$`\\"

func validateSamplers(ss []Sampler) error {
	names := map[string]bool{}
	for _, sp := range ss {
		if !dns1123.MatchString(sp.Name) || len(sp.Name) > 56 || names[sp.Name] {
			return fmt.Errorf("sampler name %q must be unique, DNS-1123 and at most 56 characters", sp.Name)
		}
		names[sp.Name] = true
		if (sp.Pods == "") == (sp.Service == "") {
			return fmt.Errorf("sampler %s: set exactly one of Pods and Service", sp.Name)
		}
		for _, src := range []string{sp.Pods, sp.Service} {
			if ns, rest, ok := strings.Cut(src, "/"); src != "" && (!ok || ns == "" || rest == "") {
				return fmt.Errorf("sampler %s: %q: want <ns>/<selector or service>", sp.Name, src)
			}
		}
		if sp.Scheme != "" && sp.Scheme != "http" && sp.Scheme != "https" {
			return fmt.Errorf("sampler %s: scheme %q: want http or https", sp.Name, sp.Scheme)
		}
		if sp.Port < 1 || sp.Port > 65535 || !strings.HasPrefix(sp.Path, "/") {
			return fmt.Errorf("sampler %s: needs a port and a path starting with /", sp.Name)
		}
		// These land inside single-quoted shell words in the sampler script.
		for _, f := range []string{sp.Pods, sp.Service, sp.Path} {
			if strings.ContainsAny(strings.TrimPrefix(f, CalicoNamespaceVar), shellUnsafe) {
				return fmt.Errorf("sampler %s: %q can't contain any of %s", sp.Name, f, shellUnsafe)
			}
		}
		for _, m := range sp.Match {
			if _, err := regexp.Compile(m); err != nil {
				return fmt.Errorf("sampler %s: match %q: %w", sp.Name, m, err)
			}
			if strings.Contains(m, "'") {
				return fmt.Errorf("sampler %s: match %q can't contain a single quote", sp.Name, m)
			}
		}
	}
	return nil
}

// startSamplers runs the samplers under their own service account, with only
// the proxy access they need. The RBAC is cluster-scoped because the samplers
// read Calico's namespace, so it is cleaned up like a cluster-scoped fixture.
func startSamplers(ctx context.Context, s *Scenario, e *Env) error {
	if err := samplerRBAC(ctx, s, e); err != nil {
		return err
	}
	if e.Record.SamplerUIDs == nil {
		e.Record.SamplerUIDs = map[string]string{}
	}
	for _, sp := range s.Samplers {
		if sp.Interval == 0 {
			sp.Interval = defaultSamplerInterval
		}
		if sp.Scheme == "" {
			sp.Scheme = "http"
		}
		e.Record.Values["sampler."+sp.Name+".interval"] = sp.Interval.String()
		if _, err := e.Kube.AppsV1().Deployments(e.Namespace).Create(ctx, samplerDeployment(e, sp), metav1.CreateOptions{}); err != nil {
			return fmt.Errorf("creating sampler %s: %w", sp.Name, err)
		}
	}
	for _, sp := range s.Samplers {
		var lastErr error
		err := wait.PollUntilContextTimeout(ctx, 2*time.Second, warmupTimeout, true, func(ctx context.Context) (bool, error) {
			pod, err := samplerPod(ctx, e, sp.Name)
			if err != nil {
				lastErr = err
				return false, nil
			}
			raw, err := e.Kube.CoreV1().Pods(e.Namespace).GetLogs(pod.Name, &corev1.PodLogOptions{Container: "sample"}).DoRaw(ctx)
			if err != nil || len(raw) == 0 {
				lastErr = fmt.Errorf("no samples yet (%v)", err)
				return false, nil
			}
			e.Record.SamplerUIDs[sp.Name] = string(pod.UID)
			return true, nil
		})
		if err != nil {
			return fmt.Errorf("sampler %s never logged a sample: %w", sp.Name, errors.Join(err, lastErr))
		}
	}
	return nil
}

func samplerRBAC(ctx context.Context, s *Scenario, e *Env) error {
	name := "e2e-upgrade-" + s.Name + "-sampler"
	sa := &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: samplerServiceAccount, Namespace: e.Namespace}}
	if _, err := e.Kube.CoreV1().ServiceAccounts(e.Namespace).Create(ctx, sa, metav1.CreateOptions{}); err != nil {
		return fmt.Errorf("creating the sampler service account: %w", err)
	}
	role := &rbacv1.ClusterRole{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Rules: []rbacv1.PolicyRule{
			{APIGroups: []string{""}, Resources: []string{"pods"}, Verbs: []string{"get", "list"}},
			{APIGroups: []string{""}, Resources: []string{"pods/proxy", "services/proxy"}, Verbs: []string{"get"}},
		},
	}
	binding := &rbacv1.ClusterRoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: name},
		Subjects:   []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Name: samplerServiceAccount, Namespace: e.Namespace}},
	}
	// Left over from a seed whose verify failed; this seed replaces it.
	for _, del := range []func() error{
		func() error { return e.Kube.RbacV1().ClusterRoleBindings().Delete(ctx, name, metav1.DeleteOptions{}) },
		func() error { return e.Kube.RbacV1().ClusterRoles().Delete(ctx, name, metav1.DeleteOptions{}) },
	} {
		if err := del(); err != nil && !apierrors.IsNotFound(err) {
			return err
		}
	}
	if _, err := e.Kube.RbacV1().ClusterRoles().Create(ctx, role, metav1.CreateOptions{}); err != nil {
		return fmt.Errorf("creating ClusterRole %s: %w", name, err)
	}
	e.Record.Objects = append(e.Record.Objects, ObjRef{APIVersion: "rbac.authorization.k8s.io/v1", Kind: "ClusterRole", Name: name})
	if _, err := e.Kube.RbacV1().ClusterRoleBindings().Create(ctx, binding, metav1.CreateOptions{}); err != nil {
		return fmt.Errorf("creating ClusterRoleBinding %s: %w", name, err)
	}
	e.Record.Objects = append(e.Record.Objects, ObjRef{APIVersion: "rbac.authorization.k8s.io/v1", Kind: "ClusterRoleBinding", Name: name})
	return nil
}

func samplerDeployment(e *Env, sp Sampler) *appsv1.Deployment {
	lbls := map[string]string{samplerLabel: sp.Name}
	return &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Name: "sample-" + sp.Name, Namespace: e.Namespace},
		Spec: appsv1.DeploymentSpec{
			Replicas: ptr.To[int32](1),
			Selector: &metav1.LabelSelector{MatchLabels: lbls},
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: lbls},
				Spec: corev1.PodSpec{
					ServiceAccountName:            samplerServiceAccount,
					TerminationGracePeriodSeconds: ptr.To[int64](1),
					Containers: []corev1.Container{{
						Name:            "sample",
						Image:           images.Netshoot,
						ImagePullPolicy: corev1.PullIfNotPresent,
						Command:         []string{"bash", "-c", samplerScript(sp, e.CalicoNamespace)},
						SecurityContext: &corev1.SecurityContext{
							AllowPrivilegeEscalation: ptr.To(false),
							Capabilities:             &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}},
							SeccompProfile:           &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault},
						},
					}},
				},
			},
		},
	}
}

// samplerScript logs one JSON Sample per source per tick. A tick with no
// source logs a line with an empty src, so an empty selector still shows the
// sampler was alive.
func samplerScript(sp Sampler, calicoNS string) string {
	src := sp.Pods
	if src == "" {
		src = sp.Service
	}
	ns, what, _ := strings.Cut(src, "/")
	if ns == CalicoNamespaceVar {
		ns = calicoNS
	}
	filter := "true"
	if len(sp.Match) > 0 {
		var args []string
		for _, m := range sp.Match {
			args = append(args, "-e '"+m+"'")
		}
		filter = "grep -E " + strings.Join(args, " ") + " /tmp/body"
	}
	var sources string
	if sp.Pods != "" {
		sources = fmt.Sprintf(`curl -sf -G --data-urlencode 'labelSelector=%s' --cacert $sa/ca.crt -H "Authorization: Bearer $(cat $sa/token)" --max-time 5 "$api/api/v1/namespaces/%s/pods" |
    jq -r '.items[] | select(.status.phase == "Running") | "pods/%s:\(.metadata.name):%d \(.metadata.name) \(.spec.containers[0].image)"'`,
			what, ns, sp.Scheme, sp.Port)
	} else {
		sources = fmt.Sprintf(`echo "services/%s:%s:%d %s/%s -"`, sp.Scheme, what, sp.Port, ns, what)
	}
	return fmt.Sprintf(`api=https://kubernetes.default.svc
sa=/var/run/secrets/kubernetes.io/serviceaccount
while :; do at=$(date -u +%%Y-%%m-%%dT%%H:%%M:%%SZ); n=0
  while read -r res name image; do
    [ -n "$res" ] || continue
    n=$((n+1)); [ "$image" = - ] && image=
    rm -f /tmp/body
    code=$(curl -s --cacert $sa/ca.crt -H "Authorization: Bearer $(cat $sa/token)" --max-time 5 -o /tmp/body -w '%%{http_code}' "$api/api/v1/namespaces/%s/$res/proxy%s")
    lines=$( { [ -f /tmp/body ] && %s; } | jq -R . | jq -sc .)
    jq -nc --arg at "$at" --arg src "$name" --arg image "$image" --argjson status "$((10#${code:-0}))" --argjson lines "${lines:-[]}" \
      '{at: $at, src: $src, image: $image, status: $status, lines: $lines}'
  done < <(%s)
  [ $n = 0 ] && jq -nc --arg at "$at" '{at: $at, src: "", image: "", status: 0, lines: []}'
  sleep %d
done`, ns, sp.Path, filter, sources, int(sp.Interval.Seconds()))
}

func samplerPod(ctx context.Context, e *Env, name string) (*corev1.Pod, error) {
	pods, err := e.Kube.CoreV1().Pods(e.Namespace).List(ctx, metav1.ListOptions{LabelSelector: samplerLabel + "=" + name})
	if err != nil {
		return nil, err
	}
	var live []corev1.Pod
	for _, pod := range pods.Items {
		if pod.DeletionTimestamp == nil {
			live = append(live, pod)
		}
	}
	if len(live) != 1 {
		return nil, fmt.Errorf("sampler %s has %d pods, want 1", name, len(live))
	}
	return &live[0], nil
}

// Samples returns what sampler name has logged since seed. It returns an
// *Inconclusive error if the sampler was replaced or restarted, or went
// quiet for more than three intervals, since a missing sample could have
// been the one that mattered.
func Samples(ctx context.Context, e *Env, name string) ([]Sample, error) {
	interval, err := time.ParseDuration(e.Record.Values["sampler."+name+".interval"])
	if err != nil {
		return nil, fmt.Errorf("sampler %s: no interval in the seed record; is it one of the scenario's samplers? %w", name, err)
	}
	pod, err := samplerPod(ctx, e, name)
	if err != nil {
		return nil, &Inconclusive{err.Error()}
	}
	if want := e.Record.SamplerUIDs[name]; string(pod.UID) != want {
		return nil, &Inconclusive{fmt.Sprintf("sampler pod %s replaced the one seeded (uid %s)", pod.Name, want)}
	}
	for _, cs := range pod.Status.ContainerStatuses {
		if cs.RestartCount > 0 {
			return nil, &Inconclusive{fmt.Sprintf("sampler %s restarted %d times; its earlier samples are gone", name, cs.RestartCount)}
		}
	}
	raw, err := e.Kube.CoreV1().Pods(e.Namespace).GetLogs(pod.Name, &corev1.PodLogOptions{Container: "sample"}).DoRaw(ctx)
	if err != nil {
		return nil, err
	}
	return parseSamples(string(raw), interval)
}

func parseSamples(log string, interval time.Duration) ([]Sample, error) {
	var all []Sample
	sc := bufio.NewScanner(strings.NewReader(log))
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		if strings.TrimSpace(sc.Text()) == "" {
			continue
		}
		var s Sample
		if err := json.Unmarshal(sc.Bytes(), &s); err != nil {
			return nil, fmt.Errorf("sample line %q: %w", sc.Text(), err)
		}
		all = append(all, s)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	sort.SliceStable(all, func(i, j int) bool { return all[i].At.Before(all[j].At) })

	var out []Sample
	for i, s := range all {
		if i > 0 {
			if gap := s.At.Sub(all[i-1].At); gap > 3*interval {
				return nil, &Inconclusive{fmt.Sprintf("no samples for %s after %s", gap, all[i-1].At.Format(time.RFC3339))}
			}
		}
		if s.Source != "" {
			out = append(out, s)
		}
	}
	return out, nil
}
