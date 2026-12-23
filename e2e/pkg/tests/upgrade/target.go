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
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// target is a parsed Probe.Target.
type target struct {
	// kind is svc, ip, pod, pod6, nodeport or dns.
	kind string
	// name is the Service, address, fixture Pod or DNS name.
	name string
	port int
	// via is the fixture Pod whose node serves a nodeport target.
	via string
}

const targetForms = "svc:<svc>:<port>, ip:<addr>:<port>, pod:<pod>:<port>, pod6:<pod>:<port>, nodeport:<svc>:<port>@<pod> or dns:<name>"

func parseTarget(t string) (target, error) {
	kind, rest, ok := strings.Cut(t, ":")
	if !ok {
		return target{}, fmt.Errorf("target %q: want %s", t, targetForms)
	}
	switch kind {
	case "dns":
		if rest == "" || strings.ContainsAny(rest, " :/@"+shellUnsafe) {
			return target{}, fmt.Errorf("target %q: bad DNS name", t)
		}
		return target{kind: kind, name: rest}, nil
	case "svc", "ip", "pod", "pod6", "nodeport":
	default:
		return target{}, fmt.Errorf("target %q: want %s", t, targetForms)
	}

	tg := target{kind: kind}
	if kind == "nodeport" {
		rest, tg.via, ok = strings.Cut(rest, "@")
		if !ok || !dns1123.MatchString(tg.via) {
			return target{}, fmt.Errorf("target %q: want nodeport:<svc>:<port>@<pod>", t)
		}
	}
	i := strings.LastIndex(rest, ":")
	if i <= 0 {
		return target{}, fmt.Errorf("target %q has no port", t)
	}
	tg.name = rest[:i]
	port, err := strconv.Atoi(rest[i+1:])
	if err != nil || port < 1 || port > 65535 {
		return target{}, fmt.Errorf("target %q: bad port", t)
	}
	tg.port = port
	if kind == "ip" {
		if net.ParseIP(strings.Trim(tg.name, "[]")) == nil {
			return target{}, fmt.Errorf("target %q: bad IP", t)
		}
	} else if !dns1123.MatchString(tg.name) {
		return target{}, fmt.Errorf("target %q: bad %s name", t, kind)
	}
	return tg, nil
}

// destination is what a Denied probe's positive control must reach: a pod
// and a Service selecting it are different destinations, and the port
// doesn't matter.
func (t target) destination() string {
	switch t.kind {
	case "pod", "pod6":
		return "pod " + t.name
	case "svc", "nodeport":
		return "service " + t.name
	case "dns":
		return "DNS"
	}
	return "address " + net.ParseIP(strings.Trim(t.name, "[]")).String()
}

// pods returns the fixture Pods the target names.
func (t target) pods() []string {
	switch t.kind {
	case "pod", "pod6":
		return []string{t.name}
	case "nodeport":
		return []string{t.via}
	}
	return nil
}

// resolveTarget gives the host and port a prober dials. Pod and node
// addresses are fixed for the life of a bare pod, which is why only bare
// pods can be targets.
func resolveTarget(ctx context.Context, e *Env, t target) (host string, port int, err error) {
	switch t.kind {
	case "svc":
		return t.name + "." + e.Namespace + ".svc", t.port, nil
	case "ip":
		return net.ParseIP(strings.Trim(t.name, "[]")).String(), t.port, nil
	case "dns":
		return t.name, 0, nil
	case "pod":
		ip, err := PodIP(ctx, e, t.name, 4)
		return ip, t.port, err
	case "pod6":
		ip, err := PodIP(ctx, e, t.name, 6)
		return ip, t.port, err
	}

	svc, err := e.Kube.CoreV1().Services(e.Namespace).Get(ctx, t.name, metav1.GetOptions{})
	if err != nil {
		return "", 0, fmt.Errorf("nodeport target: %w", err)
	}
	for _, p := range svc.Spec.Ports {
		if int(p.Port) == t.port && p.NodePort != 0 {
			port = int(p.NodePort)
		}
	}
	if port == 0 {
		return "", 0, fmt.Errorf("service %s has no node port for service port %d", t.name, t.port)
	}
	pod, err := e.Kube.CoreV1().Pods(e.Namespace).Get(ctx, t.via, metav1.GetOptions{})
	if err != nil {
		return "", 0, fmt.Errorf("nodeport target: %w", err)
	}
	host, err = nodeIPv4(ctx, e, pod.Spec.NodeName)
	return host, port, err
}

func nodeIPv4(ctx context.Context, e *Env, name string) (string, error) {
	node, err := e.Kube.CoreV1().Nodes().Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		return "", err
	}
	for _, a := range node.Status.Addresses {
		if ip := net.ParseIP(a.Address); a.Type == corev1.NodeInternalIP && ip != nil && ip.To4() != nil {
			return a.Address, nil
		}
	}
	return "", fmt.Errorf("node %s has no IPv4 InternalIP", name)
}
