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
	"sort"
	"strings"
	"unicode/utf8"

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

// formatFile formats the file at path, rewriting it only if that changes it.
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

// printer accumulates the formatted output.
type printer struct {
	// The source, by line, for the line breaks and quoting the parsed nodes lose.
	src [][]byte
	out bytes.Buffer
}

var errNotSingleMapping = errors.New("want a single mapping document")

// format returns in as prettier would lay it out. It fails on anything it
// does not support, and when re-parsing its output shows the data changed.
func format(in []byte) ([]byte, error) {
	// yaml.v3 doesn't expose a document marker, so the printer would drop it.
	if bytes.HasPrefix(in, []byte("---")) {
		return nil, errors.New("document markers are not supported")
	}

	// Unmarshal reads only the first document, which would drop the rest.
	dec := yaml.NewDecoder(bytes.NewReader(in))
	var doc, next yaml.Node
	if err := dec.Decode(&doc); err != nil {
		return nil, err
	}
	if err := dec.Decode(&next); !errors.Is(err, io.EOF) {
		return nil, errNotSingleMapping
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode {
		return nil, errNotSingleMapping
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
	if len(back.Content) != 1 {
		return nil, errors.New("formatted output is empty")
	}
	if err := sameData(doc.Content[0], back.Content[0]); err != nil {
		return nil, fmt.Errorf("formatting changed the data: %w", err)
	}
	return out, nil
}

// noComments rejects comments, which the printer would drop.
func noComments(node *yaml.Node) error {
	if node.HeadComment != "" || node.LineComment != "" || node.FootComment != "" {
		return fmt.Errorf("line %d: comments are not supported", node.Line)
	}
	for _, child := range node.Content {
		if err := noComments(child); err != nil {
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
		keyLines, err := p.flowLines(key, key.Column-1)
		if err != nil {
			return err
		}
		if len(keyLines) != 1 {
			return fmt.Errorf("line %d: multi-line key", key.Line)
		}
		p.out.WriteString(keyLines[0] + ":")
		if err := p.value(val, indent, indent+stringWidth(keyLines[0])+1, key.Column-1); err != nil {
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

		// prettier moves a wrapped value whose first line would overflow to the
		// next line, but leaves a single-line one put however long.
		if len(lines) == 1 || fits(col, lines[0]) {
			p.out.WriteString(" " + lines[0] + "\n")
			lines = lines[1:]
		} else {
			p.out.WriteString("\n")
		}
		for _, line := range lines {
			p.line(indent+2, line)
		}
		return nil
	case yaml.MappingNode:
		if len(val.Content) == 0 {
			p.empty(indent, col, "{}")
			return nil
		}
		if val.Style&yaml.FlowStyle != 0 {
			return fmt.Errorf("line %d: flow mappings are not supported", val.Line)
		}
		p.out.WriteString("\n")
		return p.mapping(val, indent+2, false)
	case yaml.SequenceNode:
		if len(val.Content) == 0 {
			p.empty(indent, col, "[]")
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

// empty prints an empty collection after the key ending at col, moving it to
// the next line if it would overflow, as prettier does.
func (p *printer) empty(indent, col int, text string) {
	if fits(col, text) {
		p.out.WriteString(" " + text + "\n")
		return
	}
	p.out.WriteString("\n")
	p.line(indent+2, text)
}

// fits reports whether text fits on the line after the key ending at col.
func fits(col int, text string) bool {
	return col+1+stringWidth(text) <= printWidth
}

// sequence prints s's items at indent.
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
			for _, line := range lines[1:] {
				p.line(indent+2, line)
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
func isImplicitNull(node *yaml.Node) bool {
	return node.Kind == yaml.ScalarNode && node.Style&^yaml.TaggedStyle == 0 && node.Value == "" && node.ShortTag() == "!!null"
}

// stringWidth is the columns prettier's getStringWidth counts for s.
func stringWidth(s string) int {
	// prettier counts printable ASCII by length, and DEL along with it.
	ascii := true
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7f {
			ascii = false
			break
		}
	}
	if ascii {
		return len(s)
	}
	columns := 0
	for _, r := range s {
		switch {
		case inRanges(zeroWidth, r):
		case inRanges(doubleWidth, r):
			columns += 2
		default:
			columns++
		}
	}
	return columns
}

func inRanges(ranges [][2]rune, r rune) bool {
	i := sort.Search(len(ranges), func(i int) bool { return ranges[i][1] >= r })
	return i < len(ranges) && ranges[i][0] <= r
}

// isEmojiSequencePart reports the runes that join emoji into sequences, which
// prettier counts as two columns for the whole sequence, not per rune.
func isEmojiSequencePart(r rune) bool {
	switch {
	case r == 0x200D, // zero width joiner
		r == 0x20E3,              // combining enclosing keycap
		r == 0xFE0E, r == 0xFE0F, // variation selectors
		r >= 0x1F1E6 && r <= 0x1F1FF, // regional indicators, paired into flags
		r >= 0x1F3FB && r <= 0x1F3FF, // skin tone modifiers
		r >= 0xE0020 && r <= 0xE007F: // tag characters
		return true
	}
	return false
}

// line writes s at indent, or only the newline for an empty line.
func (p *printer) line(indent int, s string) {
	if s != "" {
		p.out.WriteString(strings.Repeat(" ", indent) + s)
	}
	p.out.WriteString("\n")
}

// block prints a literal or folded scalar, its content at indent. Each line
// keeps its indentation relative to the first. col is where the "key:" before
// it ends.
func (p *printer) block(node *yaml.Node, indent, col int) error {
	row := node.Line - 1
	header := strings.TrimSpace(string(p.src[row][p.offset(node):]))
	if strings.ContainsAny(header, "0123456789") {
		return fmt.Errorf("line %d: block scalar indentation indicators are not supported", node.Line)
	}

	// A header that would overflow moves to its own line, as prettier does.
	if fits(col, header) {
		p.out.WriteString(" " + header + "\n")
	} else {
		p.out.WriteString("\n" + strings.Repeat(" ", indent) + header + "\n")
	}
	var lines []string
	base := -1
	for srcRow := row + 1; srcRow < len(p.src); srcRow++ {
		line := string(p.src[srcRow])
		if strings.TrimSpace(line) == "" {
			lines = append(lines, "")
			continue
		}
		lineIndent := len(line) - len(strings.TrimLeft(line, " "))
		if base < 0 {
			base = lineIndent
		}
		if lineIndent < base {
			break
		}
		lines = append(lines, line[base:])
	}
	for len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	for _, line := range lines {
		p.line(indent, line)
	}
	return nil
}

// flowLines returns a plain or quoted scalar as the lines the source broke it
// into, quoted as prettier would. A plain scalar's continuation lines are those
// indented past srcCol, the source column of its key or "- ".
func (p *printer) flowLines(node *yaml.Node, srcCol int) ([]string, error) {
	lines, err := p.sourceLines(node, srcCol)
	if err != nil {
		return nil, err
	}
	for _, line := range lines {
		if strings.IndexFunc(line, isEmojiSequencePart) >= 0 {
			return nil, fmt.Errorf("line %d: emoji sequences are not supported", node.Line)
		}
	}
	return lines, nil
}

func (p *printer) sourceLines(node *yaml.Node, srcCol int) ([]string, error) {
	row, col := node.Line-1, p.offset(node)
	switch {
	case node.Style&yaml.SingleQuotedStyle != 0:
		raw, err := p.quoted(row, col, '\'')
		if err != nil {
			return nil, err
		}
		return requote(raw, '\''), nil
	case node.Style&yaml.DoubleQuotedStyle != 0:
		raw, err := p.quoted(row, col, '"')
		if err != nil {
			return nil, err
		}
		return requote(raw, '"'), nil
	case node.Style&^yaml.TaggedStyle != 0:
		return nil, fmt.Errorf("line %d: unsupported scalar style", node.Line)
	}
	first := string(p.src[row][col:])

	// A key, or a value that fits on its line; the line may go on past it.
	if node.Value != "" && strings.HasPrefix(first, node.Value) {
		return []string{node.Value}, nil
	}
	lines := []string{strings.TrimRight(first, " ")}
	for srcRow := row + 1; srcRow < len(p.src); srcRow++ {
		line := string(p.src[srcRow])
		lineIndent := len(line) - len(strings.TrimLeft(line, " "))
		if strings.TrimSpace(line) == "" || lineIndent <= srcCol {
			break
		}
		lines = append(lines, strings.TrimSpace(line))
	}
	if strings.Join(lines, " ") != node.Value {
		return nil, fmt.Errorf("line %d: could not find the source of %q", node.Line, node.Value)
	}
	return lines, nil
}

// offset is node's byte offset in its source line; yaml.v3 counts columns in
// characters.
func (p *printer) offset(node *yaml.Node) int {
	line := p.src[node.Line-1]
	off := 0
	for range node.Column - 1 {
		_, size := utf8.DecodeRune(line[off:])
		off += size
	}
	return off
}

// quoted returns the source between the quote at row, col and its closing one.
func (p *printer) quoted(row, col int, quote byte) (string, error) {
	var raw strings.Builder
	for srcRow, pos := row, col+1; srcRow < len(p.src); srcRow, pos = srcRow+1, 0 {
		line := p.src[srcRow]
		for ; pos < len(line); pos++ {
			switch {
			case quote == '\'' && line[pos] == '\'' && pos+1 < len(line) && line[pos+1] == '\'',
				quote == '"' && line[pos] == '\\' && pos+1 < len(line):
				// An escape, whose second character is not the closing quote.
				raw.Write(line[pos : pos+2])
				pos++
				continue
			case line[pos] == quote:
				return raw.String(), nil
			}
			raw.WriteByte(line[pos])
		}
		raw.WriteByte('\n')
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

	// prettier trims the whitespace around a multi-line scalar's line breaks,
	// which folding discards anyway.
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

// sameData reports the first difference in data between two parsed trees.
func sameData(want, got *yaml.Node) error {
	if want.Kind != got.Kind {
		return fmt.Errorf("line %d: node kind changed", want.Line)
	}
	if want.Kind == yaml.ScalarNode {
		if want.Value != got.Value || want.ShortTag() != got.ShortTag() {
			return fmt.Errorf("line %d: %s %q became %s %q", want.Line, want.ShortTag(), want.Value, got.ShortTag(), got.Value)
		}
		return nil
	}
	if len(want.Content) != len(got.Content) {
		return fmt.Errorf("line %d: %d children became %d", want.Line, len(want.Content), len(got.Content))
	}
	for i := range want.Content {
		if err := sameData(want.Content[i], got.Content[i]); err != nil {
			return err
		}
	}
	return nil
}
