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
	"errors"
	"fmt"
	"net"
	"os/exec"
	"regexp"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

// echoServer answers each line on one connection as reply says: the line to
// send back, how long to wait first, and whether to hang up instead.
func echoServer(t *testing.T, reply func(n int, line string) (string, time.Duration, bool)) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		sc := bufio.NewScanner(c)
		for n := 1; sc.Scan(); n++ {
			out, delay, hangUp := reply(n, sc.Text())
			time.Sleep(delay)
			if hangUp {
				return
			}
			if _, err := fmt.Fprintln(c, out); err != nil {
				return
			}
		}
	}()
	return l.Addr().(*net.TCPAddr).Port
}

// runScript runs a prober script and returns the result word of its first n
// lines.
func runScript(t *testing.T, script string, n int) []string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "bash", "-c", script)
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	var got []string
	sc := bufio.NewScanner(out)
	for len(got) < n && sc.Scan() {
		_, res, _ := strings.Cut(sc.Text(), " ")
		got = append(got, res)
	}
	if len(got) < n {
		t.Fatalf("script printed %v, want %d lines", got, n)
	}
	return got
}

func TestStreamScript(t *testing.T) {
	echo := func(n int, line string) (string, time.Duration, bool) { return line, 0, false }
	for _, tc := range []struct {
		name  string
		reply func(n int, line string) (string, time.Duration, bool)
		want  string
	}{
		{"healthy", echo, "ok ok ok ok"},
		// The stalled number is still the one in flight when its echo arrives,
		// so the connection recovers.
		{"stall recovers", func(n int, line string) (string, time.Duration, bool) {
			if n == 2 {
				return line, 3500 * time.Millisecond, false
			}
			return line, 0, false
		}, "ok fail ok ok"},
		{"reset is permanent", func(n int, line string) (string, time.Duration, bool) {
			return line, 0, n == 3
		}, "ok ok fail fail fail"},
		{"wrong echo is permanent", func(n int, line string) (string, time.Duration, bool) {
			if n == 2 {
				return "nope", 0, false
			}
			return line, 0, false
		}, "ok fail fail fail"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			port := echoServer(t, tc.reply)
			want := strings.Fields(tc.want)
			if got := runScript(t, streamScript("127.0.0.1", port), len(want)); strings.Join(got, " ") != tc.want {
				t.Fatalf("got %v, want %v", got, want)
			}
		})
	}
}

func TestTCPScript(t *testing.T) {
	if _, err := exec.LookPath("nc"); err != nil {
		t.Skip("no nc on this host")
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	port := l.Addr().(*net.TCPAddr).Port
	script, err := probeScript("tcp", "127.0.0.1", port)
	if err != nil {
		t.Fatal(err)
	}
	if got := runScript(t, script, 2); strings.Join(got, " ") != "ok ok" {
		t.Fatalf("got %v against a listener", got)
	}
	_ = l.Close()
	if got := runScript(t, script, 2); strings.Join(got, " ") != "fail fail" {
		t.Fatalf("got %v with nothing listening", got)
	}
}

func TestProbeScriptBracketsIPv6ForHTTP(t *testing.T) {
	s, err := probeScript("http", "fd00::1", 80)
	if err != nil || !strings.Contains(s, "http://[fd00::1]:80/") {
		t.Fatalf("probeScript = %q, %v", s, err)
	}
	if _, err := probeScript("udp", "x", 1); err == nil {
		t.Fatal("unknown protocol accepted")
	}
}

func TestMaxTotalFails(t *testing.T) {
	warm, w := testWindow()
	// Five two-attempt blips: each within MaxConsecutiveFails, ten in total.
	log := repeat("o", 70) + strings.Repeat("xxooooo", 5) + repeat("o", 145)
	p := testProbe(AlwaysAllowed)
	if problems, err := evaluate(pattern(log), p, warm, w); err != nil || len(problems) != 0 {
		t.Fatalf("without a cap: problems=%v err=%v", problems, err)
	}
	p.MaxTotalFails = 9
	problems, err := evaluate(pattern(log), p, warm, w)
	if err != nil || len(problems) != 1 || !strings.Contains(problems[0], "in total") {
		t.Fatalf("with a cap of 9: problems=%v err=%v", problems, err)
	}
	// Before is the old version's baseline and isn't counted.
	p.MaxTotalFails = 1
	before := repeat("o", 20) + "xx" + repeat("o", 228)
	if problems, err := evaluate(pattern(before), p, warm, w); err != nil || len(problems) != 0 {
		t.Fatalf("fails before the upgrade counted: problems=%v err=%v", problems, err)
	}
}

const (
	srvPod = `apiVersion: v1
kind: Pod
metadata:
  name: srv
  labels: {app: srv}
spec:
  containers: [{name: c, image: x}]
`
	nodePortSvc = `apiVersion: v1
kind: Service
metadata: {name: np}
spec:
  type: NodePort
  selector: {app: srv}
  ports: [{port: 8080}]
`
)

func TestValidateNewProbeKinds(t *testing.T) {
	files := map[string]string{"cli.yaml": clientPod, "srv.yaml": srvPod, "np.yaml": nodePortSvc}
	podAllowed := Probe{Name: "pa", Client: "cli", Target: "pod:srv:8080", Protocol: "tcp", Expect: AlwaysAllowed}
	podDenied := Probe{Name: "pd", Client: "cli", Target: "pod:srv:80", Protocol: "tcp", Expect: AlwaysDenied}
	dnsAllowed := Probe{Name: "da", Client: "cli", Target: "dns:kubernetes.default", Protocol: "dns", Expect: AlwaysAllowed}
	dnsDenied := Probe{Name: "dd", Client: "cli", Target: "dns:kubernetes.default", Protocol: "dns", Expect: Expect{Allowed, Any, Denied}}

	for _, tc := range []struct {
		name string
		s    Scenario
		want string
	}{
		{"pod deny with a control on another port", validScenario(files, podAllowed, podDenied), ""},
		{"pod deny with only a service control", validScenario(files, podDenied,
			Probe{Name: "sa", Client: "cli", Target: "svc:np:8080", Protocol: "tcp", Expect: AlwaysAllowed}), "pod srv is expected Denied"},
		{"dns deny with a dns control", validScenario(files, dnsAllowed, dnsDenied), ""},
		{"dns deny without a control", validScenario(files, dnsDenied), "DNS is expected Denied after"},
		{"dns target with tcp", validScenario(files, Probe{Name: "x", Client: "cli", Target: "dns:a", Protocol: "tcp", Expect: AlwaysAllowed}), "needs protocol dns"},
		{"dns protocol with a pod target", validScenario(files, Probe{Name: "x", Client: "cli", Target: "pod:srv:80", Protocol: "dns", Expect: AlwaysAllowed}), "needs a dns: target"},
		{"stream", validScenario(files, Probe{Name: "x", Client: "cli", Target: "pod:srv:7", Protocol: "stream", Expect: AlwaysAllowed}), ""},
		{"unknown protocol", validScenario(files, Probe{Name: "x", Client: "cli", Target: "pod:srv:7", Protocol: "udp", Expect: AlwaysAllowed}), "want tcp, http, dns or stream"},
		{"pod target not a fixture", validScenario(files, Probe{Name: "x", Client: "cli", Target: "pod:nope:80", Protocol: "tcp", Expect: AlwaysAllowed}), "not a bare fixture Pod"},
		{"avoiding a non-fixture", validScenario(files, Probe{Name: "x", Client: "cli", Target: "pod:srv:80", Protocol: "tcp", Expect: AlwaysAllowed, NotOnNodesOf: []string{"nope"}}), "not a bare fixture Pod"},
		{"host network", validScenario(files, Probe{Name: "x", HostNetwork: true, Target: "nodeport:np:8080@cli", Protocol: "http", Expect: AlwaysAllowed, NotOnNodesOf: []string{"srv", "cli"}}), ""},
		{"host network with a client", validScenario(files, Probe{Name: "x", HostNetwork: true, Client: "cli", Target: "pod:srv:80", Protocol: "tcp", Expect: AlwaysAllowed}), "no client"},
		{"nodeport to a non-fixture service", validScenario(files, Probe{Name: "x", Client: "cli", Target: "nodeport:other:80@srv", Protocol: "tcp", Expect: AlwaysAllowed}), "not a fixture Service"},
		{"nodeport via a non-fixture pod", validScenario(files, Probe{Name: "x", Client: "cli", Target: "nodeport:np:8080@nope", Protocol: "tcp", Expect: AlwaysAllowed}), "not a bare fixture Pod"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.s.validate()
			if tc.want == "" {
				if err != nil {
					t.Fatalf("validate: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("validate = %v, want error containing %q", err, tc.want)
			}
		})
	}
}

func TestValidateSamplers(t *testing.T) {
	ok := Sampler{Name: "s", Pods: "$calico/k8s-app=calico-typha", Port: 9093, Path: "/metrics"}
	for _, tc := range []struct {
		name string
		ss   []Sampler
		want string
	}{
		{"valid", []Sampler{ok}, ""},
		{"duplicate", []Sampler{ok, ok}, "unique"},
		{"both sources", []Sampler{{Name: "s", Pods: "a/b", Service: "a/b", Port: 1, Path: "/"}}, "exactly one"},
		{"no source", []Sampler{{Name: "s", Port: 1, Path: "/"}}, "exactly one"},
		{"no namespace", []Sampler{{Name: "s", Service: "whisker", Port: 1, Path: "/"}}, "<ns>/"},
		{"bad scheme", []Sampler{{Name: "s", Service: "a/b", Scheme: "ftp", Port: 1, Path: "/"}}, "scheme"},
		{"relative path", []Sampler{{Name: "s", Service: "a/b", Port: 1, Path: "metrics"}}, "path"},
		{"bad regexp", []Sampler{{Name: "s", Service: "a/b", Port: 1, Path: "/", Match: []string{"("}}}, "match"},
		{"quote in path", []Sampler{{Name: "s", Service: "a/b", Port: 1, Path: "/x'$(id)"}}, "can't contain"},
		{"dollar in selector", []Sampler{{Name: "s", Pods: "a/$(id)", Port: 1, Path: "/"}}, "can't contain"},
		{"quote in regexp", []Sampler{{Name: "s", Service: "a/b", Port: 1, Path: "/", Match: []string{"a'b"}}}, "single quote"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := validateSamplers(tc.ss)
			if tc.want == "" {
				if err != nil {
					t.Fatalf("validateSamplers: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("validateSamplers = %v, want error containing %q", err, tc.want)
			}
		})
	}
}

func TestSamplerScriptResolvesCalicoNamespace(t *testing.T) {
	s := samplerScript(Sampler{Name: "t", Pods: "$calico/k8s-app=calico-typha", Scheme: "http", Port: 9093, Path: "/metrics",
		Match: []string{"^typha_connections_streaming"}, Interval: 10 * time.Second}, "calico-system")
	for _, want := range []string{"namespaces/calico-system/pods\"", "labelSelector=k8s-app=calico-typha", "pods/http:\\(.metadata.name):9093", "-e '^typha_connections_streaming'", "sleep 10"} {
		if !strings.Contains(s, want) {
			t.Errorf("sampler script lacks %q:\n%s", want, s)
		}
	}
}

func TestParseSamples(t *testing.T) {
	line := func(sec int, src string) string {
		return fmt.Sprintf(`{"at":"%s","src":"%s","image":"i","status":200,"lines":["a 1"]}`, t0.Add(time.Duration(sec)*time.Second).Format(time.RFC3339), src)
	}
	log := strings.Join([]string{line(0, "p1"), line(0, "p2"), line(10, ""), line(20, "p1")}, "\n")
	got, err := parseSamples(log, 10*time.Second)
	if err != nil || len(got) != 3 || got[0].Status != 200 || got[0].Lines[0] != "a 1" {
		t.Fatalf("parseSamples = %+v, %v", got, err)
	}
	var inc *Inconclusive
	if _, err := parseSamples(line(0, "p1")+"\n"+line(31, "p1"), 10*time.Second); !errors.As(err, &inc) {
		t.Fatalf("a 31s gap at a 10s interval: err = %v, want inconclusive", err)
	}
}

func TestAvoidNodes(t *testing.T) {
	if avoidNodes(nil) != nil {
		t.Fatal("no nodes to avoid should leave affinity unset")
	}
	a := avoidNodes([]string{"n1", "n2"})
	terms := a.NodeAffinity.RequiredDuringSchedulingIgnoredDuringExecution.NodeSelectorTerms
	if len(terms) != 1 || len(terms[0].MatchFields) != 2 {
		t.Fatalf("want one term of two requirements, got %+v", terms)
	}
	// The API server rejects a node field selector with more than one value.
	for i, req := range terms[0].MatchFields {
		want := []string{"n1", "n2"}[i]
		if req.Key != "metadata.name" || req.Operator != corev1.NodeSelectorOpNotIn || len(req.Values) != 1 || req.Values[0] != want {
			t.Fatalf("requirement %d = %+v, want metadata.name NotIn [%s]", i, req, want)
		}
	}
}

func TestLogMatchesRestartIsInconclusive(t *testing.T) {
	since := t0
	pod := func(name string, created time.Time, restartedAt *time.Time) *corev1.Pod {
		p := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "ns", Labels: map[string]string{"app": "x"}, CreationTimestamp: metav1.NewTime(created)},
			Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "c"}}},
		}
		if restartedAt != nil {
			p.Status.ContainerStatuses = []corev1.ContainerStatus{{Name: "c", LastTerminationState: corev1.ContainerState{
				Terminated: &corev1.ContainerStateTerminated{FinishedAt: metav1.NewTime(*restartedAt)},
			}}}
		}
		return p
	}
	before, after := since.Add(-time.Minute), since.Add(time.Minute)
	var inc *Inconclusive
	for _, tc := range []struct {
		name         string
		pod          *corev1.Pod
		window       Window
		inconclusive bool
	}{
		{"steady", pod("p", before, nil), Window{}, false},
		{"restarted before since", pod("p", before, &before), Window{}, false},
		{"restarted after since", pod("p", before, &after), Window{}, true},
		{"started after the upgrade ended", pod("p", after, nil), Window{Start: before, End: since}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := &Env{Kube: fake.NewClientset(tc.pod), Window: tc.window}
			// The fake clientset serves every log as "fake logs".
			m, err := LogMatches(context.Background(), e, "ns", "app=x", regexp.MustCompile("fake"), since)
			if tc.inconclusive {
				if !errors.As(err, &inc) {
					t.Fatalf("err = %v, want inconclusive", err)
				}
				return
			}
			if err != nil || len(m["p"]) != 1 {
				t.Fatalf("LogMatches = %v, %v", m, err)
			}
		})
	}
}
