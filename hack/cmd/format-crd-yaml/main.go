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

// format-crd-yaml formats controller-gen's CRD YAML in place, byte for byte as
// prettier 3 does with its defaults. prettier keeps a flow scalar's line breaks,
// and controller-gen already wraps long values at 80 columns, so the layout is
// re-indentation and quoting only: no re-wrapping.
//
// It handles only what controller-gen emits, and fails on anything else rather
// than guess at prettier's output for it.
package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"unicode/utf8"

	"golang.org/x/text/width"
	"gopkg.in/yaml.v3"
)

// prettier's default, past which it moves a value or block scalar header that
// would overflow onto the next line.
const printWidth = 80

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: format-crd-yaml <file.yaml>...")
		os.Exit(2)
	}
	for _, path := range os.Args[1:] {
		if err := formatFile(path); err != nil {
			fmt.Fprintf(os.Stderr, "format-crd-yaml: %s: %v\n", path, err)
			os.Exit(1)
		}
	}
}

func formatFile(path string) error {
	in, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	out, err := format(in)
	if err != nil {
		return err
	}
	if bytes.Equal(in, out) {
		return nil
	}
	return os.WriteFile(path, out, 0o644)
}

type printer struct {
	// The source, by line, for the line breaks and quoting the parsed nodes lose.
	src [][]byte
	out bytes.Buffer
}

func format(in []byte) ([]byte, error) {
	// Unmarshal reads only the first document, which would drop the rest.
	dec := yaml.NewDecoder(bytes.NewReader(in))
	var doc, next yaml.Node
	if err := dec.Decode(&doc); err != nil {
		return nil, err
	}
	if err := dec.Decode(&next); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("want a single mapping document")
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode {
		return nil, fmt.Errorf("want a single mapping document")
	}
	if err := noComments(&doc); err != nil {
		return nil, err
	}
	p := &printer{src: bytes.Split(in, []byte("\n"))}
	if err := p.mapping(doc.Content[0], 0, false); err != nil {
		return nil, err
	}
	out := p.out.Bytes()

	// Anything misread from the source shows up as changed data.
	var back yaml.Node
	if err := yaml.Unmarshal(out, &back); err != nil {
		return nil, fmt.Errorf("formatted output does not parse: %w", err)
	}
	if err := sameData(doc.Content[0], back.Content[0]); err != nil {
		return nil, fmt.Errorf("formatting changed the data: %w", err)
	}
	return out, nil
}

// noComments rejects comments, which the printer would drop.
func noComments(n *yaml.Node) error {
	if n.HeadComment != "" || n.LineComment != "" || n.FootComment != "" {
		return fmt.Errorf("line %d: comments are not supported", n.Line)
	}
	for _, c := range n.Content {
		if err := noComments(c); err != nil {
			return err
		}
	}
	return nil
}

// mapping prints m's entries at indent. inItem means the first key follows a
// sequence item's "- ".
func (p *printer) mapping(m *yaml.Node, indent int, inItem bool) error {
	for i := 0; i < len(m.Content); i += 2 {
		key, val := m.Content[i], m.Content[i+1]
		if !inItem || i > 0 {
			p.out.WriteString(strings.Repeat(" ", indent))
		}
		k, err := p.flowLines(key, key.Column-1)
		if err != nil {
			return err
		}
		if len(k) != 1 {
			return fmt.Errorf("line %d: multi-line key", key.Line)
		}
		p.out.WriteString(k[0] + ":")
		if err := p.value(val, indent, indent+stringWidth(k[0])+1, key.Column-1); err != nil {
			return err
		}
	}
	return nil
}

// value prints what follows a key at indent. col is where the "key:" ends, and
// srcCol is the key's column in the source.
func (p *printer) value(val *yaml.Node, indent, col, srcCol int) error {
	switch val.Kind {
	case yaml.ScalarNode:
		if val.Style&(yaml.LiteralStyle|yaml.FoldedStyle) != 0 {
			return p.block(val, indent+2, col)
		}
		if isImplicitNull(val) {
			p.out.WriteString("\n")
			return nil
		}
		lines, err := p.flowLines(val, srcCol)
		if err != nil {
			return err
		}
		// A wrapped value whose first line would overflow starts on the next
		// line; a single-line one stays put however long.
		if len(lines) == 1 || col+1+stringWidth(lines[0]) <= printWidth {
			p.out.WriteString(" " + lines[0] + "\n")
			lines = lines[1:]
		} else {
			p.out.WriteString("\n")
		}
		for _, l := range lines {
			p.line(indent+2, l)
		}
		return nil
	case yaml.MappingNode:
		if len(val.Content) == 0 {
			p.out.WriteString(" {}\n")
			return nil
		}
		if val.Style&yaml.FlowStyle != 0 {
			return fmt.Errorf("line %d: flow mappings are not supported", val.Line)
		}
		p.out.WriteString("\n")
		return p.mapping(val, indent+2, false)
	case yaml.SequenceNode:
		if len(val.Content) == 0 {
			p.out.WriteString(" []\n")
			return nil
		}
		if val.Style&yaml.FlowStyle != 0 {
			return fmt.Errorf("line %d: flow sequences are not supported", val.Line)
		}
		p.out.WriteString("\n")
		return p.sequence(val, indent+2)
	}
	return fmt.Errorf("line %d: unsupported node", val.Line)
}

func (p *printer) sequence(s *yaml.Node, indent int) error {
	for _, item := range s.Content {
		if isImplicitNull(item) {
			p.out.WriteString(strings.Repeat(" ", indent) + "-\n")
			continue
		}
		p.out.WriteString(strings.Repeat(" ", indent) + "- ")
		switch {
		case item.Kind == yaml.ScalarNode && item.Style&(yaml.LiteralStyle|yaml.FoldedStyle) == 0:
			// The source's "- " is two columns before the item.
			lines, err := p.flowLines(item, item.Column-3)
			if err != nil {
				return err
			}
			p.out.WriteString(lines[0] + "\n")
			for _, l := range lines[1:] {
				p.line(indent+2, l)
			}
		case item.Kind == yaml.MappingNode && len(item.Content) == 0:
			p.out.WriteString("{}\n")
		case item.Kind == yaml.MappingNode && item.Style&yaml.FlowStyle == 0:
			if err := p.mapping(item, indent+2, true); err != nil {
				return err
			}
		default:
			return fmt.Errorf("line %d: unsupported sequence item", item.Line)
		}
	}
	return nil
}

// isImplicitNull reports an empty value, which prettier prints as nothing at
// all, not even the space after "key:".
func isImplicitNull(n *yaml.Node) bool {
	return n.Kind == yaml.ScalarNode && n.Style&^yaml.TaggedStyle == 0 && n.Value == "" && n.ShortTag() == "!!null"
}

// stringWidth is the columns prettier counts for s: East Asian wide and
// fullwidth characters take two, and controls and combining marks none.
func stringWidth(s string) int {
	w := 0
	for _, r := range s {
		switch {
		case r <= 0x1f, r >= 0x7f && r <= 0x9f, r >= 0x300 && r <= 0x36f:
		case width.LookupRune(r).Kind() == width.EastAsianWide, width.LookupRune(r).Kind() == width.EastAsianFullwidth:
			w += 2
		default:
			w++
		}
	}
	return w
}

func (p *printer) line(indent int, s string) {
	if s != "" {
		p.out.WriteString(strings.Repeat(" ", indent) + s)
	}
	p.out.WriteString("\n")
}

// block prints a literal or folded scalar, its content at indent. Each line
// keeps its indentation relative to the first. col is where the "key:" before
// it ends.
func (p *printer) block(n *yaml.Node, indent, col int) error {
	row := n.Line - 1
	header := strings.TrimSpace(string(p.src[row][p.offset(n):]))
	if strings.ContainsAny(header, "0123456789") {
		return fmt.Errorf("line %d: block scalar indentation indicators are not supported", n.Line)
	}
	if col+1+stringWidth(header) > printWidth {
		p.out.WriteString("\n" + strings.Repeat(" ", indent) + header + "\n")
	} else {
		p.out.WriteString(" " + header + "\n")
	}
	var lines []string
	base := -1
	for r := row + 1; r < len(p.src); r++ {
		l := string(p.src[r])
		if strings.TrimSpace(l) == "" {
			lines = append(lines, "")
			continue
		}
		ind := len(l) - len(strings.TrimLeft(l, " "))
		if base < 0 {
			base = ind
		}
		if ind < base {
			break
		}
		lines = append(lines, l[base:])
	}
	for len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	for _, l := range lines {
		p.line(indent, l)
	}
	return nil
}

// flowLines returns a plain or quoted scalar as the lines the source broke it
// into, quoted as prettier would. A plain scalar's continuation lines are those
// indented past srcCol, the source column of its key or "- ".
func (p *printer) flowLines(n *yaml.Node, srcCol int) ([]string, error) {
	row, col := n.Line-1, p.offset(n)
	switch {
	case n.Style&yaml.SingleQuotedStyle != 0:
		raw, err := p.quoted(row, col, '\'')
		if err != nil {
			return nil, err
		}
		return requote(raw, '\''), nil
	case n.Style&yaml.DoubleQuotedStyle != 0:
		raw, err := p.quoted(row, col, '"')
		if err != nil {
			return nil, err
		}
		return requote(raw, '"'), nil
	case n.Style&^yaml.TaggedStyle != 0:
		return nil, fmt.Errorf("line %d: unsupported scalar style", n.Line)
	}
	first := string(p.src[row][col:])
	// A key, or a value that fits on its line; the line may go on past it.
	if n.Value != "" && strings.HasPrefix(first, n.Value) {
		return []string{n.Value}, nil
	}
	lines := []string{strings.TrimRight(first, " ")}
	for r := row + 1; r < len(p.src); r++ {
		l := string(p.src[r])
		ind := len(l) - len(strings.TrimLeft(l, " "))
		if strings.TrimSpace(l) == "" || ind <= srcCol {
			break
		}
		lines = append(lines, strings.TrimSpace(l))
	}
	if strings.Join(lines, " ") != n.Value {
		return nil, fmt.Errorf("line %d: could not find the source of %q", n.Line, n.Value)
	}
	return lines, nil
}

// offset is n's byte offset in its source line; yaml.v3 counts columns in
// characters.
func (p *printer) offset(n *yaml.Node) int {
	l := p.src[n.Line-1]
	off := 0
	for range n.Column - 1 {
		_, size := utf8.DecodeRune(l[off:])
		off += size
	}
	return off
}

// quoted returns the source between the quote at row, col and its closing one.
func (p *printer) quoted(row, col int, q byte) (string, error) {
	var b strings.Builder
	for r, c := row, col+1; r < len(p.src); r, c = r+1, 0 {
		l := p.src[r]
		for ; c < len(l); c++ {
			switch {
			case q == '\'' && l[c] == '\'' && c+1 < len(l) && l[c+1] == '\'',
				q == '"' && l[c] == '\\' && c+1 < len(l):
				// An escape, whose second character is not the closing quote.
				b.Write(l[c : c+2])
				c++
				continue
			case l[c] == q:
				return b.String(), nil
			}
			b.WriteByte(l[c])
		}
		b.WriteByte('\n')
	}
	return "", fmt.Errorf("line %d: unterminated quoted scalar", row+1)
}

// requote applies prettier's choice of quotes to the source between a scalar's
// quotes, and splits it into lines. prettier keeps the original quotes when the
// text holds a backslash escape, and otherwise prefers double quotes unless the
// text holds one.
func requote(raw string, orig byte) []string {
	const sq, dq = "'", `"`
	quote, body := dq, raw
	switch {
	case orig == '\'' && strings.Contains(raw, `\`):
		quote = sq
	case orig == '"' && hasEscapeOtherThanQuote(raw):
	case strings.Contains(raw, dq):
		quote = sq
		if orig == '"' {
			body = strings.ReplaceAll(strings.ReplaceAll(raw, `\"`, `"`), "'", "''")
		}
	case orig == '\'':
		body = strings.ReplaceAll(raw, "''", "'")
	}
	lines := strings.Split(body, "\n")
	if len(lines) > 1 {
		for i := range lines {
			switch i {
			case 0:
				lines[i] = strings.TrimRight(lines[i], " \t")
			case len(lines) - 1:
				lines[i] = strings.TrimLeft(lines[i], " \t")
			default:
				lines[i] = strings.TrimSpace(lines[i])
			}
		}
	}
	lines[0] = quote + lines[0]
	lines[len(lines)-1] += quote
	return lines
}

func hasEscapeOtherThanQuote(raw string) bool {
	for i := 0; i+1 < len(raw); i++ {
		if raw[i] == '\\' {
			if raw[i+1] != '"' {
				return true
			}
			i++
		}
	}
	return false
}

func sameData(a, b *yaml.Node) error {
	if a.Kind != b.Kind {
		return fmt.Errorf("line %d: node kind changed", a.Line)
	}
	if a.Kind == yaml.ScalarNode {
		if a.Value != b.Value || a.ShortTag() != b.ShortTag() {
			return fmt.Errorf("line %d: %s %q became %s %q", a.Line, a.ShortTag(), a.Value, b.ShortTag(), b.Value)
		}
		return nil
	}
	if len(a.Content) != len(b.Content) {
		return fmt.Errorf("line %d: %d children became %d", a.Line, len(a.Content), len(b.Content))
	}
	for i := range a.Content {
		if err := sameData(a.Content[i], b.Content[i]); err != nil {
			return err
		}
	}
	return nil
}
