// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package logredact

import (
	"slices"
	"strings"
)

// A name/value pair keeps the sensitive word out of the key:
// {"Name":"db_password","Value":"x"}.

func isNameKey(key string) bool {
	return strings.EqualFold(key, "name") || strings.EqualFold(key, "key")
}

func isValueKey(key string) bool { return strings.EqualFold(key, "value") }

// namesSecret reports that fields are a name/value pair with a sensitive name.
func namesSecret[V any](fields map[string]V) bool {
	for key, value := range fields {
		if !isNameKey(key) {
			continue
		}
		if name, ok := plain(value).(string); ok && sensitiveKey(name) {
			return true
		}
	}
	return false
}

type span struct{ from, to int }

// bracket is an open object or list.
type bracket struct {
	at      int
	isValue bool   // it is the value of a "value" key
	named   bool   // one of its names is sensitive
	values  []span // what its "value" keys hold
}

// pairScan walks once through a text that may hold JSON objects.
type pairScan struct {
	s     string
	base  int // where s starts in the whole text
	level int // how many quoted texts s is inside of
	open  []bracket
	key   string // the last key
	last  byte   // the last byte that is not white space
	found []span // positions in the whole text
}

// redactPairs removes the value of every name/value pair in an object whose name
// is sensitive, also in JSON inside a string.
func redactPairs(s string) string {
	if !strings.Contains(s, "{") {
		return s
	}
	found := secretValues(s, 0, 0)
	if len(found) == 0 {
		return s
	}
	slices.SortFunc(found, func(a, b span) int { return a.from - b.from })
	var out strings.Builder
	copied := 0
	for _, f := range found {
		if f.from < copied { // inside a value that is gone
			continue
		}
		out.WriteString(s[copied:f.from])
		out.WriteString(Placeholder)
		copied = f.to
	}
	out.WriteString(s[copied:])
	return out.String()
}

func secretValues(s string, base, level int) []span {
	p := pairScan{s: s, base: base, level: level}
	for i := 0; i < len(s); {
		i = p.step(i)
	}
	for len(p.open) > 0 { // a cut text
		p.close(len(s))
	}
	return p.found
}

// step handles what starts at i and returns where to go on.
func (p *pairScan) step(i int) int {
	c, next := p.s[i], i+1
	switch c {
	case ' ', '\t', '\r', '\n':
		return next
	case '{', '[':
		p.open = append(p.open, bracket{at: i, isValue: p.atValue()})
	case '}', ']':
		p.closeWith(c, next)
	case '"', '\'', '\\':
		next = p.text(i)
	default:
		if p.atValue() {
			next = indexFrom(p.s, next, " \t\r\n,}]")
			p.addValue(span{i, next})
		}
	}
	p.last = p.s[next-1]
	return next
}

// atValue reports that the value of a "value" key starts here.
func (p *pairScan) atValue() bool {
	return p.last == ':' && len(p.open) > 0 && isValueKey(p.key)
}

func (p *pairScan) addValue(v span) {
	top := &p.open[len(p.open)-1]
	top.values = append(top.values, v)
}

// closeWith closes the innermost bracket if c belongs to it.
func (p *pairScan) closeWith(c byte, end int) {
	if len(p.open) > 0 && p.s[p.open[len(p.open)-1].at] == c-2 { // "[" and "]", "{" and "}"
		p.close(end)
	}
}

func (p *pairScan) close(end int) {
	b := p.open[len(p.open)-1]
	p.open = p.open[:len(p.open)-1]
	if b.named {
		for _, v := range b.values {
			p.found = append(p.found, span{p.base + v.from, p.base + v.to})
		}
	}
	if b.isValue {
		p.addValue(span{b.at, end})
	}
}

// text handles a quote, or the backslashes before one. It counts only inside a
// bracket and where JSON has a quote, so that an apostrophe or an inch mark in a
// sentence does not hide what follows.
func (p *pairScan) text(i int) int {
	if len(p.open) == 0 || !strings.ContainsRune("{[,:", rune(p.last)) {
		return i + 1
	}
	from, to, ok := quoted(p.s, i)
	if !ok {
		return i + 1
	}
	content, end := p.s[from:to], min(to+from-i, len(p.s))
	switch {
	case p.last != ':':
		p.key = content
	case isValueKey(p.key):
		p.addValue(span{from, to})
	case isNameKey(p.key) && sensitiveKey(content):
		p.open[len(p.open)-1].named = true
	}
	if p.level < maxDepth && strings.Contains(content, "{") {
		p.found = append(p.found, secretValues(content, p.base+from, p.level+1)...)
	}
	return end
}
