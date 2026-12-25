// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package osquery

// SQLite replaces a column alias by its expression wherever the query uses the
// alias, and a * by all expressions of a subquery. It does so again for each
// level of subqueries in FROM. A short text can so grow to billions of terms
// while it compiles, and SQLite cannot be stopped during that work. This file
// estimates the grown size first.

// maxExpandedSize bounds the words of a query after SQLite has replaced its
// aliases. An ordinary query stays below 200.
const maxExpandedSize = 2000

// costFrame counts one level of brackets.
type costFrame struct {
	id     int  // place of the opening bracket, -1 for the query itself
	done   int  // finished items
	item   int  // the current item of a list
	list   int  // finished items of a select list
	stars  int  // the select lists that a * of this level copies
	from   bool // inside a FROM list, where a new name is a table alias
	inList bool // inside a select list
}

func (f *costFrame) endItem() {
	if f.inList {
		f.list += f.item
	}
	f.done, f.item = f.done+f.item, 0
}

type costMeter struct {
	tokens []token
	known  map[string]bool
	sizes  map[string]int // the largest expression behind each alias
	stars  map[int]int    // costFrame.stars of the pass before, by id
	stack  []costFrame
}

// checkCost refuses a query that grows too large. A longer chain of aliases
// than two for each SELECT is not possible, so that many passes are enough.
func checkCost(tokens []token, known map[string]bool) error {
	m := &costMeter{tokens: tokens, known: known, sizes: map[string]int{}, stars: map[int]int{}}
	selects := 0
	for _, t := range tokens {
		if t.isWord("select") {
			selects++
		}
	}
	last := 0
	for range 2*selects + 1 {
		size := m.pass()
		if size > maxExpandedSize {
			return refuse("the query repeats too many expressions")
		}
		if size == last {
			return nil
		}
		last = size
	}
	return nil
}

// pass returns the size of the query with the sizes known so far, and updates
// them. It stops early above the limit.
func (m *costMeter) pass() int {
	m.stack = []costFrame{{id: -1}}
	for i, t := range m.tokens {
		if t.kind == tokenSign {
			m.sign(i, t)
		} else {
			m.word(i, t)
		}
		if top := m.top(); top.done+top.item > maxExpandedSize {
			return top.done + top.item
		}
	}
	m.top().endItem()
	m.stars[-1] = m.top().stars
	return m.top().done
}

func (m *costMeter) top() *costFrame { return &m.stack[len(m.stack)-1] }

func (m *costMeter) sign(i int, t token) {
	top := m.top()
	switch t.raw {
	case "(":
		m.stack = append(m.stack, costFrame{id: i, from: top.from})
	case ")": // readShape has checked that the brackets match
		m.closeFrame()
	case ",":
		top.endItem()
	case "*":
		if isStarSelect(tokenAt(m.tokens, i-1)) {
			top.item += 1 + m.stars[top.id]
		}
	}
}

// closeFrame adds the size of a bracket level to the level around it.
func (m *costMeter) closeFrame() {
	inner := *m.top()
	inner.endItem()
	m.stars[inner.id] = inner.stars
	m.stack = m.stack[:len(m.stack)-1]
	outer := m.top()
	outer.item += inner.done
	switch {
	case !outer.from:
	case inner.list > 0:
		outer.stars += inner.list // a subquery
	default:
		outer.stars += inner.stars // a join in brackets
	}
}

func (m *costMeter) word(i int, t token) {
	top := m.top()
	fromList := startsFromList(m.tokens, i)
	if fromList || (t.kind == tokenWord && fromEnds[t.lower]) {
		top.endItem()
		top.from, top.inList = fromList, t.lower == "select"
	}
	if m.definesAlias(i, t) {
		m.sizes[t.lower] = max(m.sizes[t.lower], top.item)
	}
	if t.kind == tokenWord && !tokenAt(m.tokens, i+1).isSign(".") {
		top.item += max(m.sizes[t.lower], 1)
		return
	}
	top.item++
}

// definesAlias reports whether a word names the expression before it, with or
// without AS.
func (m *costMeter) definesAlias(i int, t token) bool {
	if t.kind != tokenWord || m.top().from || isPlainKeyword(t, m.known) {
		return false
	}
	before := tokenAt(m.tokens, i-1)
	return before.isWord("as") || endsOperand(before, m.known)
}
