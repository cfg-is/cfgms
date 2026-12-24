// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package main

import (
	"errors"
	"fmt"
	"strings"
)

// This file reads the small Python-like language of the .table files: calls at
// the top level, with strings, numbers, names, lists and nested calls as
// arguments. Anything else is an error.

type specTokenKind int

const (
	specName specTokenKind = iota
	specString
	specNumber
	specPunct
	specNewline // only outside brackets, where it ends a statement
	specEOF
)

type specToken struct {
	kind specTokenKind
	text string
	line int
}

type specLexer struct {
	src    string
	pos    int
	line   int
	depth  int
	tokens []specToken
}

func lexSpec(src string) ([]specToken, error) {
	l := &specLexer{src: src, line: 1}
	for l.pos < len(l.src) {
		if err := l.next(); err != nil {
			return nil, fmt.Errorf("line %d: %w", l.line, err)
		}
	}
	l.add(specNewline, "")
	l.add(specEOF, "")
	return l.tokens, nil
}

func (l *specLexer) add(kind specTokenKind, text string) {
	l.tokens = append(l.tokens, specToken{kind: kind, text: text, line: l.line})
}

func (l *specLexer) next() error {
	c := l.src[l.pos]
	switch {
	case c == '\n':
		if l.depth == 0 {
			l.add(specNewline, "")
		}
		l.line++
		l.pos++
	case c == ' ' || c == '\t' || c == '\r':
		l.pos++
	case c == '#':
		l.comment()
	case c == '"' || c == '\'':
		return l.quoted(c)
	case isNameByte(c):
		l.word()
	default:
		return l.punct(c)
	}
	return nil
}

func (l *specLexer) comment() {
	for l.pos < len(l.src) && l.src[l.pos] != '\n' {
		l.pos++
	}
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func isNameByte(c byte) bool {
	return c == '_' || isDigit(c) || (c|0x20 >= 'a' && c|0x20 <= 'z')
}

func (l *specLexer) word() {
	start := l.pos
	for l.pos < len(l.src) && isNameByte(l.src[l.pos]) {
		l.pos++
	}
	text := l.src[start:l.pos]
	kind := specName
	if isDigit(text[0]) {
		kind = specNumber
	}
	l.add(kind, text)
}

func (l *specLexer) punct(c byte) error {
	switch c {
	case '(', '[':
		l.depth++
	case ')', ']':
		l.depth--
	case ',', '=', '+':
	default:
		return fmt.Errorf("unexpected character %q", c)
	}
	if l.depth < 0 {
		return errors.New("closing bracket without an opening one")
	}
	l.add(specPunct, string(c))
	l.pos++
	return nil
}

// quoted reads a string in single, double or triple quotes. Only a
// triple-quoted string may hold a line break.
func (l *specLexer) quoted(quote byte) error {
	end := string(quote)
	if triple := strings.Repeat(end, 3); strings.HasPrefix(l.src[l.pos:], triple) {
		end = triple
	}
	start := l.line
	var b strings.Builder
	for i := l.pos + len(end); i < len(l.src); i++ {
		if strings.HasPrefix(l.src[i:], end) {
			l.tokens = append(l.tokens, specToken{kind: specString, text: b.String(), line: start})
			l.pos = i + len(end)
			return nil
		}
		c := l.src[i]
		if c == '\n' && len(end) == 1 {
			return errors.New("string without an end")
		}
		if c != '\\' {
			b.WriteByte(c)
			l.line += strings.Count(string(c), "\n")
			continue
		}
		i++
		text, err := unescape(l.src, i)
		if err != nil {
			return err
		}
		b.WriteString(text)
	}
	return errors.New("string without an end")
}

// unescape returns the text for the escape whose letter is src[i]. As in
// Python, an unknown escape keeps its backslash. Numeric escapes are refused.
func unescape(src string, i int) (string, error) {
	if i >= len(src) {
		return "", errors.New("string without an end")
	}
	switch c := src[i]; {
	case c == '\\' || c == '"' || c == '\'':
		return string(c), nil
	case c == 'n':
		return "\n", nil
	case c == 't':
		return "\t", nil
	case isDigit(c) || strings.IndexByte("xuUNabfrv\r\n", c) >= 0:
		return "", fmt.Errorf("string escape %q is not supported", c)
	default:
		return "\\" + string(c), nil
	}
}

// specValue is one parsed value. kind says which field holds it.
type specValue struct {
	str  string
	name string // a bare name or a number
	list []specValue
	call *specCall
	kind specValueKind
}

type specValueKind int

const (
	valueString specValueKind = iota
	valueName
	valueNumber
	valueList
	valueCall
	valueSum // list holds the parts
)

type specCall struct {
	fn     string
	args   []specValue
	kwargs map[string]specValue
	line   int
}

type specParser struct {
	tokens []specToken
	pos    int
}

// parseSpec returns the top-level calls of a .table file.
func parseSpec(src string) ([]specCall, error) {
	tokens, err := lexSpec(src)
	if err != nil {
		return nil, err
	}
	p := &specParser{tokens: tokens}
	var calls []specCall
	for {
		for p.accept(specNewline, "") {
			continue
		}
		if p.peek().kind == specEOF {
			return calls, nil
		}
		call, err := p.statement()
		if err != nil {
			return nil, err
		}
		calls = append(calls, *call)
	}
}

func (p *specParser) peek() specToken { return p.tokens[p.pos] }

func (p *specParser) accept(kind specTokenKind, text string) bool {
	if t := p.peek(); t.kind != kind || t.text != text {
		return false
	}
	p.pos++
	return true
}

func (p *specParser) fail(want string) error {
	t := p.peek()
	return fmt.Errorf("line %d: expected %s, found %q", t.line, want, t.text)
}

func (p *specParser) statement() (*specCall, error) {
	name := p.peek()
	if name.kind != specName {
		return nil, p.fail("a call")
	}
	p.pos++
	if !p.accept(specPunct, "(") {
		return nil, p.fail(`"("`)
	}
	call, err := p.arguments(name)
	if err != nil {
		return nil, err
	}
	if !p.accept(specNewline, "") {
		return nil, p.fail("the end of the line")
	}
	return call, nil
}

// arguments parses the rest of a call after its opening bracket.
func (p *specParser) arguments(name specToken) (*specCall, error) {
	call := &specCall{fn: name.text, kwargs: map[string]specValue{}, line: name.line}
	for !p.accept(specPunct, ")") {
		if err := p.argument(call); err != nil {
			return nil, err
		}
		if !p.accept(specPunct, ",") && (p.peek().kind != specPunct || p.peek().text != ")") {
			return nil, p.fail(`"," or ")"`)
		}
	}
	return call, nil
}

func (p *specParser) argument(call *specCall) error {
	key := p.peek()
	named := key.kind == specName && p.tokens[p.pos+1].kind == specPunct && p.tokens[p.pos+1].text == "="
	if named {
		p.pos += 2
	}
	value, err := p.value()
	if err != nil {
		return err
	}
	if !named {
		if len(call.kwargs) > 0 {
			return fmt.Errorf("line %d: plain argument after a named one", key.line)
		}
		call.args = append(call.args, value)
		return nil
	}
	if _, dup := call.kwargs[key.text]; dup {
		return fmt.Errorf("line %d: argument %q is given twice", key.line, key.text)
	}
	call.kwargs[key.text] = value
	return nil
}

// value parses one or more terms joined by "+".
func (p *specParser) value() (specValue, error) {
	first, err := p.term()
	if err != nil {
		return specValue{}, err
	}
	sum := specValue{kind: valueSum, list: []specValue{first}}
	for p.accept(specPunct, "+") {
		next, err := p.term()
		if err != nil {
			return specValue{}, err
		}
		sum.list = append(sum.list, next)
	}
	if len(sum.list) == 1 {
		return first, nil
	}
	return sum, nil
}

func (p *specParser) term() (specValue, error) {
	t := p.peek()
	switch {
	case t.kind == specString:
		return p.strings(), nil
	case t.kind == specNumber:
		p.pos++
		return specValue{kind: valueNumber, name: t.text}, nil
	case t.kind == specName:
		p.pos++
		if !p.accept(specPunct, "(") {
			return specValue{kind: valueName, name: t.text}, nil
		}
		call, err := p.arguments(t)
		return specValue{kind: valueCall, call: call}, err
	case p.accept(specPunct, "["):
		return p.items()
	case p.accept(specPunct, "("):
		return p.grouped()
	}
	return specValue{}, p.fail("a value")
}

// grouped reads one value in round brackets. A tuple is an error.
func (p *specParser) grouped() (specValue, error) {
	value, err := p.value()
	if err != nil {
		return specValue{}, err
	}
	if !p.accept(specPunct, ")") {
		return specValue{}, p.fail(`")"`)
	}
	return value, nil
}

// strings joins adjacent string literals, as Python does.
func (p *specParser) strings() specValue {
	var b strings.Builder
	for p.peek().kind == specString {
		b.WriteString(p.peek().text)
		p.pos++
	}
	return specValue{kind: valueString, str: b.String()}
}

func (p *specParser) items() (specValue, error) {
	list := specValue{kind: valueList}
	for !p.accept(specPunct, "]") {
		item, err := p.value()
		if err != nil {
			return specValue{}, err
		}
		list.list = append(list.list, item)
		if !p.accept(specPunct, ",") && (p.peek().kind != specPunct || p.peek().text != "]") {
			return specValue{}, p.fail(`"," or "]"`)
		}
	}
	return list, nil
}
