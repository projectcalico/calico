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

package describe

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// Every suite has to declare what it covers, or its cases land in no per-feature view
// of the CI dashboard and nobody notices them failing.
func TestEverySuiteDeclaresCoverage(t *testing.T) {
	root, err := filepath.Abs("../tests")
	if err != nil {
		t.Fatalf("resolve tests root: %v", err)
	}

	fset := token.NewFileSet()
	var undeclared []string
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		f, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return err
		}
		ast.Inspect(f, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok || !isDescribeCall(call, "CalicoDescribe") {
				return true
			}
			for _, arg := range call.Args {
				if inner, ok := arg.(*ast.CallExpr); ok && isDescribeCall(inner, "Covers") {
					return true
				}
			}
			pos := fset.Position(call.Pos())
			undeclared = append(undeclared, pos.String())
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatalf("walk tests: %v", err)
	}

	for _, pos := range undeclared {
		t.Errorf("%s: suite has no describe.Covers label", pos)
	}
}

// isDescribeCall reports whether the call is describe.<name>(...) or, inside this
// package, a bare <name>(...).
func isDescribeCall(call *ast.CallExpr, name string) bool {
	switch fn := call.Fun.(type) {
	case *ast.SelectorExpr:
		pkg, ok := fn.X.(*ast.Ident)
		return ok && pkg.Name == "describe" && fn.Sel.Name == name
	case *ast.Ident:
		return fn.Name == name
	}
	return false
}

// labelDefiners are the calls that attach a label of the caller's choosing.
// Only this package may use them, so each label a spec carries has a helper
// here that fixes its namespace.
var labelDefiners = map[string][]string{
	"framework": {"WithLabel", "WithFeature"},
	"ginkgo":    {"Label"},
}

// TestLabelsAreDefinedOnlyInDescribe fails when code outside this package
// attaches a label directly, since that skips the namespaces and the checks on
// capability and area names.
func TestLabelsAreDefinedOnlyInDescribe(t *testing.T) {
	pkgRoot, err := filepath.Abs("..")
	if err != nil {
		t.Fatalf("resolve e2e/pkg: %v", err)
	}

	var checked int
	for _, c := range parseSources(t, pkgRoot, func(rel string) bool { return !strings.HasPrefix(rel, "describe/") }) {
		checked++
		for _, pos := range directLabelCalls(c.file) {
			t.Errorf("%s: call describe.Requires, describe.Covers or describe.WithTeam instead of attaching a label directly", c.fset.Position(pos))
		}
	}
	if checked == 0 {
		t.Fatalf("found no Go files under %s: wrong working directory?", pkgRoot)
	}
}

// TestDirectLabelCallsAreFound proves the label-definition scan flags each
// call that defines a label and ignores the describe helpers, so the test above
// can't pass by finding nothing.
func TestDirectLabelCallsAreFound(t *testing.T) {
	src := `package x

var _ = []any{
	framework.WithLabel("Requires:BGP"),
	framework.WithFeature("X"),
	ginkgo.Label("Y"),
	describe.Requires(capability.BGP),
	describe.WithSerial(),
	framework.WithSerial(),
}
`
	f := parseSource(t, src)
	if got := len(directLabelCalls(f.file)); got != 3 {
		t.Errorf("want 3 direct label calls flagged, got %d", got)
	}
}

// TestEverySpecDeclaresRequirements fails when a spec under e2e/pkg/tests has
// no requirement, no RunsAnywhere and is not a fast conformance spec. Without
// that choice written down, a spec that needs BGP lands on every lane that
// selects it and fails where BGP is off.
func TestEverySpecDeclaresRequirements(t *testing.T) {
	root, err := filepath.Abs("../tests")
	if err != nil {
		t.Fatalf("resolve tests root: %v", err)
	}

	var specs int
	for _, c := range parseSources(t, root, func(rel string) bool {
		// The upgrade scenarios take their labels from data, and only an upgrade
		// phase selects them, so no lane's capabilities decide whether they run.
		return !strings.HasPrefix(rel, "upgrade/")
	}) {
		found := specsWithoutRequirements(c.file)
		specs += found.total
		for _, pos := range found.undeclared {
			t.Errorf("%s: spec declares no requirements; add describe.Requires, or describe.RunsAnywhere() if it needs nothing", c.fset.Position(pos))
		}
	}
	if specs == 0 {
		t.Fatalf("found no specs under %s: wrong working directory?", root)
	}
}

// requirementCase is a source snippet and how many of its specs declare nothing.
type requirementCase struct {
	name       string
	body       string
	undeclared int
}

// TestSpecsWithoutRequirementsFindsOnlyTheUndeclared proves each way of
// declaring is accepted and that a spec with none is flagged, wherever in the
// container nesting the decorators sit.
func TestSpecsWithoutRequirementsFindsOnlyTheUndeclared(t *testing.T) {
	cases := []requirementCase{
		{name: "no decorators", body: `describe.CalicoDescribe("a", func() { It("x", func() {}) })`, undeclared: 1},
		{name: "requires on the suite", body: `describe.CalicoDescribe(describe.Requires(capability.BGP), "a", func() { It("x", func() {}) })`, undeclared: 0},
		{name: "runs anywhere on the suite", body: `describe.CalicoDescribe(describe.RunsAnywhere(), "a", func() { It("x", func() {}) })`, undeclared: 0},
		{
			name: "requires on an inner container",
			body: `describe.CalicoDescribe("a", func() {
				framework.Context("b", describe.Requires(capability.BGP), func() { It("x", func() {}) })
				It("y", func() {})
			})`,
			undeclared: 1,
		},
		{name: "requires on the spec itself", body: `describe.CalicoDescribe("a", func() { framework.It("x", describe.Requires(capability.BGP), func() {}) })`, undeclared: 0},
		{name: "conformance", body: `describe.CalicoDescribe(framework.WithConformance(), "a", func() { It("x", func() {}) })`, undeclared: 0},
		{name: "slow conformance", body: `describe.CalicoDescribe(framework.WithConformance(), framework.WithSlow(), "a", func() { It("x", func() {}) })`, undeclared: 1},
		{name: "slow with requirements", body: `describe.CalicoDescribe(framework.WithSlow(), describe.Requires(capability.BGP), "a", func() { It("x", func() {}) })`, undeclared: 0},
		{name: "a spec outside any suite", body: `ginkgo.It("x", func() {})`, undeclared: 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := parseSource(t, "package x\n\nvar _ = "+tc.body+"\n")
			if got := len(specsWithoutRequirements(f.file).undeclared); got != tc.undeclared {
				t.Errorf("want %d undeclared specs, got %d", tc.undeclared, got)
			}
		})
	}
}

// parsedSource is a Go file with the positions it was parsed against.
type parsedSource struct {
	fset *token.FileSet
	file *ast.File
}

// parseSource parses src as a Go file, failing the test if it does not parse.
func parseSource(t *testing.T, src string) parsedSource {
	t.Helper()
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "x.go", src, 0)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	return parsedSource{fset: fset, file: f}
}

// parseSources parses every non-test Go file under root whose path relative to
// root the keep function accepts.
func parseSources(t *testing.T, root string, keep func(rel string) bool) []parsedSource {
	t.Helper()
	fset := token.NewFileSet()
	var out []parsedSource
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}

		// Only production Go files are scanned: directories and test files are skipped.
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}

		// Skip files the caller excluded, such as the describe package itself.
		if !keep(filepath.ToSlash(rel)) {
			return nil
		}
		f, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return err
		}
		out = append(out, parsedSource{fset: fset, file: f})
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", root, err)
	}
	return out
}

// calledName returns the package qualifier and function name of a call, with
// an empty qualifier for a bare call such as a dot-imported It.
func calledName(call *ast.CallExpr) (string, string) {
	switch fn := call.Fun.(type) {
	case *ast.SelectorExpr:
		if id, ok := fn.X.(*ast.Ident); ok {
			return id.Name, fn.Sel.Name
		}
	case *ast.Ident:
		return "", fn.Name
	}
	return "", ""
}

// directLabelCalls returns the position of every call in the file that
// attaches a label without going through this package.
func directLabelCalls(f *ast.File) []token.Pos {
	var found []token.Pos
	ast.Inspect(f, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}

		// Flag the call if it is one of the label-defining functions of its package.
		pkg, name := calledName(call)
		if slices.Contains(labelDefiners[pkg], name) {
			found = append(found, call.Pos())
		}
		return true
	})
	return found
}

// requirementScope is what the containers around a spec, and the spec itself,
// have declared so far.
type requirementScope struct {
	// inSuite is true once the walk is inside a CalicoDescribe, which is where
	// the rule applies.
	inSuite bool

	// requires, runsAnywhere, conformance and slow record the decorators seen.
	requires     bool
	runsAnywhere bool
	conformance  bool
	slow         bool
}

// declared reports whether the scope satisfies the rule: a requirement, an
// explicit RunsAnywhere, or a conformance spec that is not slow.
func (s requirementScope) declared() bool {
	return s.requires || s.runsAnywhere || (s.conformance && !s.slow)
}

// withDecoratorsOf returns the scope after adding the decorators among the
// call's arguments, which apply to everything the call contains.
func (s requirementScope) withDecoratorsOf(call *ast.CallExpr) requirementScope {
	if _, name := calledName(call); name == "CalicoDescribe" {
		s.inSuite = true
	}
	for _, arg := range call.Args {
		inner, ok := arg.(*ast.CallExpr)
		if !ok {
			continue
		}
		switch _, name := calledName(inner); name {
		case "Requires":
			s.requires = true
		case "RunsAnywhere":
			s.runsAnywhere = true
		case "WithConformance":
			s.conformance = true
		case "WithSlow":
			s.slow = true
		}
	}
	return s
}

// specScan is what specsWithoutRequirements found in one file.
type specScan struct {
	// total counts the specs inside a CalicoDescribe, declared or not.
	total int

	// undeclared holds the position of each spec that declares nothing.
	undeclared []token.Pos
}

// specsWithoutRequirements walks the file's call tree, carrying each
// container's decorators down to the specs inside it, and returns the specs
// that never declared their requirements.
func specsWithoutRequirements(f *ast.File) specScan {
	var scan specScan
	var visit func(n ast.Node, scope requirementScope)
	visit = func(n ast.Node, scope requirementScope) {
		if call, ok := n.(*ast.CallExpr); ok {
			scope = scope.withDecoratorsOf(call)

			// A spec is an It, and the rule only covers Calico's own suites.
			if _, name := calledName(call); (name == "It" || name == "Specify") && scope.inSuite {
				scan.total++
				if !scope.declared() {
					scan.undeclared = append(scan.undeclared, call.Pos())
				}
			}
		}

		// Visit each direct child with this node's scope.
		ast.Inspect(n, func(c ast.Node) bool {
			if c == nil || c == n {
				return c == n
			}
			visit(c, scope)
			return false
		})
	}
	visit(f, requirementScope{})
	return scan
}
