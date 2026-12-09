// Copyright (c) 2026 Tigera, Inc. All rights reserved.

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

// Package plan runs a release as an ordered list of named nodes.
package plan

import (
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/sirupsen/logrus"
)

type Node struct {
	Name string

	// When reports whether the node runs; nil means it always does. An off node
	// stays in the list, so Replace and Remove still find it.
	When func() bool

	// Requires names nodes that must be done first: on and earlier, or off
	// with a passing Verify and no requirement on in this run.
	Requires []string

	// Preflight runs for every node that is on, before any node's Do.
	Preflight func() error

	// Do may be nil for a node that only checks.
	Do func() error

	// Verify reports whether this node's output exists, read-only. nil means it
	// cannot tell.
	Verify func() error

	// Rollback undoes Do when this node's Verify or any later node fails.
	Rollback func() error
}

type Options struct {
	// Preview runs every Preflight, but no Do, and logs what would run.
	Preview bool
	// Local skips Verify: a dry run publishes nothing to check.
	Local bool
	Skip  map[string]bool
}

type Plan struct {
	nodes []Node
	named map[string]Node
	on    map[string]bool
	opts  Options
}

// New rejects a plan that cannot run as written, before any node runs.
func New(opts Options, nodes ...Node) (*Plan, error) {
	var errs []error
	named := map[string]Node{}
	on := map[string]bool{}
	for i, n := range nodes {
		_, dup := named[n.Name]
		switch {
		case n.Name == "":
			errs = append(errs, fmt.Errorf("node %d has no name", i))
		case dup:
			errs = append(errs, fmt.Errorf("node %q appears more than once", n.Name))
		case n.Do == nil && n.Preflight == nil:
			errs = append(errs, fmt.Errorf("node %q has nothing to do", n.Name))
		}
		named[n.Name] = n
		on[n.Name] = (n.When == nil || n.When()) && !opts.Skip[n.Name]
	}
	if err := errors.Join(errs...); err != nil {
		return nil, fmt.Errorf("cannot assemble plan: %w", err)
	}
	return &Plan{nodes: nodes, named: named, on: on, opts: opts}, nil
}

// Replace and Remove fail when the name is absent, so a renamed node fails
// loudly instead of being silently added or left in place.
func Replace(nodes []Node, n Node) ([]Node, error) {
	i := slices.IndexFunc(nodes, func(m Node) bool { return m.Name == n.Name })
	if i < 0 {
		return nil, fmt.Errorf("cannot replace %q: no such node", n.Name)
	}
	out := slices.Clone(nodes)
	out[i] = n
	return out, nil
}

func Remove(nodes []Node, name string) ([]Node, error) {
	i := slices.IndexFunc(nodes, func(m Node) bool { return m.Name == name })
	if i < 0 {
		return nil, fmt.Errorf("cannot remove %q: no such node", name)
	}
	return slices.Delete(slices.Clone(nodes), i, i+1), nil
}

// Run reports every Preflight failure together, so one run names all of them.
func (p *Plan) Run() (err error) {
	var errs []error
	failed := map[string][]error{}
	before := map[string]bool{}
	doneErrs := map[string]error{}
	for _, n := range p.nodes {
		for _, req := range n.Requires {
			r, exists := p.named[req]
			var reqErr error
			switch {
			case !p.on[n.Name]:
			case !exists:
				reqErr = fmt.Errorf("node %q requires %q, which does not exist", n.Name, req)
			case !p.on[req] && r.Verify == nil:
				reqErr = fmt.Errorf("node %q requires %q, which is off in this run", n.Name, req)
			case !p.on[req] && p.onRequirement(r) != "":
				reqErr = fmt.Errorf("node %q requires %q, which is off but would be stale: it requires %q, which runs in this run", n.Name, req, p.onRequirement(r))
			// A dry run reaches no remote, so it has nothing to check against.
			case !p.on[req] && p.opts.Local:
			case !p.on[req]:
				doneErr, checked := doneErrs[req]
				if !checked {
					doneErr = r.Verify()
					doneErrs[req] = doneErr
				}
				if doneErr != nil {
					reqErr = fmt.Errorf("node %q requires %q, which is off and not done: %w", n.Name, req, doneErr)
				}
			case !before[req]:
				reqErr = fmt.Errorf("node %q requires %q, which runs after it", n.Name, req)
			}
			if reqErr != nil {
				failed[n.Name] = append(failed[n.Name], reqErr)
				errs = append(errs, reqErr)
			}
		}
		before[n.Name] = true
	}
	for _, n := range p.nodes {
		if !p.on[n.Name] || n.Preflight == nil {
			continue
		}
		if err := n.Preflight(); err != nil {
			failed[n.Name] = append(failed[n.Name], err)
			errs = append(errs, fmt.Errorf("%s: %w", n.Name, err))
		}
	}
	err = errors.Join(errs...)
	if p.opts.Preview {
		var failing []string
		for _, n := range p.nodes {
			log := logrus.WithField("step", n.Name)
			if !p.on[n.Name] {
				log.Info("Will skip")
				continue
			}
			log.Info("Will run")
			if err := errors.Join(failed[n.Name]...); err != nil {
				log.WithError(err).Warn("Will fail")
				failing = append(failing, n.Name)
			}
		}
		if len(failing) > 0 {
			logrus.WithField("steps", failing).Warn("A real run would fail these steps")
		}
		return nil
	}
	if err != nil {
		return fmt.Errorf("validating plan: %w", err)
	}

	var done []Node
	defer func() {
		if p := recover(); p != nil {
			if err := rollback(done); err != nil {
				logrus.WithError(err).Error("Rollback failed")
			}
			panic(p)
		}
		if err != nil {
			err = errors.Join(err, rollback(done))
		}
	}()
	for _, n := range p.nodes {
		if !p.on[n.Name] {
			continue
		}
		if n.Do == nil {
			continue
		}
		log := logrus.WithField("step", n.Name)
		log.Info("Running")
		start := time.Now()
		if err = n.Do(); err != nil {
			return fmt.Errorf("%s: %w", n.Name, err)
		}
		done = append(done, n)
		if n.Verify != nil && !p.opts.Local {
			if err = n.Verify(); err != nil {
				return fmt.Errorf("%s: not done after running: %w", n.Name, err)
			}
		}
		log.WithField("duration", time.Since(start).Round(time.Second)).Info("Done")
	}
	return nil
}

func (p *Plan) onRequirement(n Node) string {
	for _, req := range n.Requires {
		if p.on[req] {
			return req
		}
	}
	return ""
}

func rollback(done []Node) error {
	var errs []error
	for _, n := range slices.Backward(done) {
		if n.Rollback == nil {
			continue
		}
		logrus.WithField("step", n.Name).Warn("Rolling back")
		if err := n.Rollback(); err != nil {
			errs = append(errs, fmt.Errorf("rolling back %s: %w", n.Name, err))
		}
	}
	return errors.Join(errs...)
}
