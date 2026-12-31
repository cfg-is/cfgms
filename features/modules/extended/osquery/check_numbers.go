// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package osquery

import "slices"

// This file is the rule for the columns that osquery uses as text, although they hold
// a number (TableReview.Number). SQLite can hand osquery each comparison of such a
// column, also one from around a subquery. So this is the list of the places where a
// query may name one; checkNumberColumns refuses every other place, also a harmless one:
//
//   - in CAST, or as a whole argument of a function;
//   - alone as a column of the result, of the query or of a subquery in FROM;
//   - in GROUP BY, ORDER BY and USING;
//   - in a comparison that stands alone or between AND, OR and NOT: =, <> or an order
//     sign with digits or a column of the same name, IN with a list of digits, IS NULL,
//     and GLOB with one text, which SQLite does not hand over as an equality.
//
// The result, USING and the comparison of two columns are refused with UNION, EXCEPT
// and INTERSECT, where the first part names the columns of the others.

var (
	numberSigns = []string{"=", "==", "<>", "!=", "<", ">", "<=", ">="}
	// The words around a comparison.
	beforeCondition    = wordSet(`where and or not on having when`)
	afterCondition     = wordSet(`and or then where group having order limit join left inner cross union except intersect`)
	betweenOrCondition = wordSet(`between and or where on having when then select from`)
	// The words around a column of a list.
	beforeResult = wordSet(`select distinct all`)
	afterSorted  = wordSet(`asc desc nulls having order limit union except intersect`)
	// clauseWords start a part of a SELECT.
	clauseWords = wordSet(`select from on where group having order limit`)
)

// maxWholeDigits keeps a whole number within 64 bits.
const maxWholeDigits = 18

// brackets says what a pair of brackets holds.
type brackets int

const (
	bracketOther brackets = iota // a group, a list of IN, a row value or another subquery
	bracketTable                 // no bracket, or a subquery in FROM
	bracketCall                  // the arguments of a function or of CAST
	bracketUsing                 // the columns of USING
)

// place says where a token stands: in which brackets, and after which clause word there.
type place struct {
	in     brackets
	clause string
}

type numberCheck struct {
	tokens   []token
	columns  map[string]bool
	known    map[string]bool // see tableNames
	places   []place         // of each token
	compound bool
}

func checkNumberColumns(tokens []token, shape shape, names tableNames) error {
	if len(names.number) == 0 {
		return nil
	}
	if shape.compound && shape.star {
		return refuse("SELECT * is not allowed together with UNION, EXCEPT or INTERSECT for these tables; name the columns")
	}
	c := &numberCheck{tokens: tokens, columns: names.number, known: names.known, compound: shape.compound}
	c.setPlaces()
	for i := range tokens {
		if c.isColumn(i) && !c.allowed(i) {
			name := show(tokens[i].raw)
			return refuse("the column %s may only stand alone as a column of the result, in GROUP BY, ORDER BY or USING, or "+
				"be compared with whole numbers or a column %s; write CAST(%s AS INTEGER) for anything else", name, name, name)
		}
	}
	return nil
}

func (c *numberCheck) setPlaces() {
	c.places = make([]place, len(c.tokens))
	open := []place{{in: bracketTable}}
	for i, t := range c.tokens {
		if t.isSign(")") && len(open) > 1 {
			open = open[:len(open)-1]
		}
		here := &open[len(open)-1]
		// The FROM of IS DISTINCT FROM starts nothing.
		if isPlainKeyword(t, c.known) && clauseWords[t.lower] && !c.at(i-1).isWord("distinct") {
			here.clause = t.lower
		}
		c.places[i] = *here
		if t.isSign("(") {
			open = append(open, place{in: c.bracketAt(i)})
		}
	}
}

// bracketAt returns what the bracket that opens at i holds.
func (c *numberCheck) bracketAt(i int) brackets {
	before := c.at(i - 1)
	switch {
	case c.at(i + 1).isWord("select"):
		inFrom := c.places[i].clause == "from" || c.places[i].clause == "on"
		if (c.keyword(i-1, wordSet("from join")) && !c.at(i-2).isWord("distinct")) || (before.isSign(",") && inFrom) {
			return bracketTable
		}
	case before.isWord("using"):
		return bracketUsing
	case before.isWord("cast"), before.kind == tokenWord && allowedFunctions[before.lower]:
		return bracketCall
	}
	return bracketOther
}

func (c *numberCheck) at(i int) token { return tokenAt(c.tokens, i) }

func (c *numberCheck) isColumn(i int) bool {
	t := c.at(i)
	return t.kind == tokenWord && c.columns[t.lower]
}

// keyword reports whether token i is one of the words and not also a name in this query.
func (c *numberCheck) keyword(i int, words map[string]bool) bool {
	t := c.at(i)
	return isPlainKeyword(t, c.known) && words[t.lower]
}

// ends reports whether token i ends the query or the brackets.
func (c *numberCheck) ends(i int) bool { return i >= len(c.tokens) || c.at(i).isSign(")") }

func (c *numberCheck) allowed(i int) bool {
	first := i
	if c.at(i - 1).isSign(".") {
		first = i - 2
	}
	return c.argument(first, i) || c.comparison(first, i) || c.sorted(first, i) ||
		(!c.compound && (c.places[i].in == bracketUsing || c.result(first, i)))
}

// argument reports whether the column from first to last is a whole argument.
func (c *numberCheck) argument(first, last int) bool {
	before, after := c.at(first-1), c.at(last+1)
	return c.places[last].in == bracketCall && (before.isSign("(") || before.isSign(",") || before.isWord("distinct")) &&
		(after.isSign(")") || after.isSign(",") || after.isWord("as"))
}

// sorted reports whether the column from first to last is a whole term of GROUP BY or
// ORDER BY.
func (c *numberCheck) sorted(first, last int) bool {
	clause, before := c.places[last].clause, c.at(first-1)
	return (clause == "group" || clause == "order") && (before.isWord("by") || before.isSign(",")) &&
		(c.at(last+1).isSign(",") || c.ends(last+1) || c.keyword(last+1, afterSorted))
}

// result reports whether the column from first to last is a column of the result as it
// is, of the query or of a subquery in FROM.
func (c *numberCheck) result(first, last int) bool {
	return c.places[last] == place{in: bracketTable, clause: "select"} && (c.at(first-1).isSign(",") || c.keyword(first-1, beforeResult)) &&
		(c.at(last+1).isSign(",") || c.at(last+1).isWord("from"))
}

// comparison reports whether the column from first to last is one side of an allowed
// comparison with nothing else at its ends.
func (c *numberCheck) comparison(first, last int) bool {
	if oneOf(c.at(first-1), numberSigns) {
		other := c.operandBefore(first - 2)
		return other >= 0 && c.conditionStarts(other) && c.conditionEnds(last+1)
	}
	end := c.rightSide(last + 1)
	return end > 0 && c.conditionStarts(first) && c.conditionEnds(end)
}

// conditionStarts reports whether a condition starts at i. After IS NOT and after the
// AND of BETWEEN an operand starts.
func (c *numberCheck) conditionStarts(i int) bool {
	before := c.at(i - 1)
	switch {
	case before.isWord("not") && c.at(i-2).isWord("is"), before.isWord("and") && c.betweenOpen(i-2):
		return false
	}
	return before.isSign("(") || c.keyword(i-1, beforeCondition)
}

// betweenOpen reports whether a BETWEEN before i, in the same brackets, has no AND yet.
func (c *numberCheck) betweenOpen(i int) bool {
	for depth := 0; i >= 0 && depth <= 0; i-- {
		switch t := c.at(i); {
		case t.isSign(")"):
			depth--
		case t.isSign("("):
			depth++
		case depth == 0 && c.keyword(i, betweenOrCondition):
			return t.lower == "between"
		}
	}
	return false
}

func (c *numberCheck) conditionEnds(i int) bool { return c.ends(i) || c.keyword(i, afterCondition) }

// operandBefore returns the first token of the whole number or number column that ends
// at i, or -1. In a compound query a column is no such operand.
func (c *numberCheck) operandBefore(i int) int {
	switch {
	case isWhole(c.at(i)):
		return i
	case !c.isColumn(i) || c.compound:
		return -1
	case c.at(i - 1).isSign("."):
		return i - 2
	}
	return i
}

// rightSide returns the place after an operator at i and what it compares with, or 0.
func (c *numberCheck) rightSide(i int) int {
	if oneOf(c.at(i), numberSigns) {
		return c.operandAfter(i + 1)
	}
	if c.at(i).isWord("is") {
		if c.at(i + 1).isWord("not") {
			i++
		}
		if c.at(i + 1).isWord("null") {
			return i + 2
		}
		return 0
	}
	if c.at(i).isWord("not") {
		i++
	}
	if c.at(i).isWord("glob") && c.at(i+1).kind == tokenText {
		return i + 2
	}
	if c.at(i).isWord("in") && c.at(i+1).isSign("(") {
		return c.numbersAfter(i + 2)
	}
	return 0
}

// operandAfter returns the place after the whole number or number column at i, or 0. In
// a compound query a column is no such operand.
func (c *numberCheck) operandAfter(i int) int {
	if isWhole(c.at(i)) {
		return i + 1
	}
	if c.at(i + 1).isSign(".") {
		i += 2
	}
	if c.isColumn(i) && !c.compound {
		return i + 1
	}
	return 0
}

// numbersAfter returns the place after a list of whole numbers and its bracket, or 0.
func (c *numberCheck) numbersAfter(i int) int {
	for isWhole(c.at(i)) {
		if c.at(i + 1).isSign(")") {
			return i + 2
		}
		if !c.at(i + 1).isSign(",") {
			return 0
		}
		i += 2
	}
	return 0
}

func isWhole(t token) bool {
	return t.kind == tokenNumber && len(t.raw) <= maxWholeDigits && digits(t.raw) == len(t.raw)
}

func oneOf(t token, signs []string) bool {
	return t.kind == tokenSign && slices.Contains(signs, t.raw)
}
