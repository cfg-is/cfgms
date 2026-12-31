// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package osquery

// This file is the rule for the columns that osquery uses as text, although they hold
// a number (TableReview.Number). SQLite hands osquery the other side of every
// equality with such a column, also one from around a subquery. So the bare column may be
// shown, sorted, ordered by size and used in a calculation, but it may be equal only to
// a whole number that stands in the query or to a column of the same name.
//
// The rule is a list of what is allowed, by the tokens beside the column. What is not in
// it is refused, also when it is harmless: CAST(column AS INTEGER) is always possible,
// because SQLite does not hand a condition on an expression to osquery.

var (
	// calculationSigns make the column part of an expression.
	calculationSigns = []string{"+", "-", "*", "/", "%", "||"}
	// orderSigns compare without an equality.
	orderSigns = []string{"<", ">", "<=", ">=", "<>", "!="}
	// beforeExpression are the words after which an expression starts.
	beforeExpression = wordSet(`select distinct all where and or not on by having case when then else between`)
	// afterExpression are the words that end an expression.
	afterExpression = wordSet(`from where and or order group having limit asc desc nulls when then else end
		union except intersect join inner left cross`)
	// afterNumberColumn may also follow a number column. IN, IS and = have rules of their own.
	afterNumberColumn = wordSet(`not like glob between`)
)

// place says what stands around a token.
type place int

const (
	placeOther place = iota // a group, a list of IN or a row value
	placeQuery              // the query itself or a subquery
	placeCall               // the arguments of a function or of CAST
	placeUsing              // the columns of USING
)

type numberCheck struct {
	tokens   []token
	columns  map[string]bool
	places   []place // of each token
	compound bool
}

// checkNumberColumns refuses a use of a number column that could compare it with
// anything but a number.
func checkNumberColumns(tokens []token, columns map[string]bool, compound bool) error {
	if len(columns) == 0 {
		return nil
	}
	c := &numberCheck{tokens: tokens, columns: columns, places: placesOf(tokens), compound: compound}
	for i := range tokens {
		if c.isColumn(i) && !c.allowed(i) {
			name := show(tokens[i].raw)
			return refuse("the column %s may only be compared with whole numbers or a column %s, and gets no other name; "+
				"write CAST(%s AS INTEGER) for anything else", name, name, name)
		}
	}
	return nil
}

func placesOf(tokens []token) []place {
	places := make([]place, len(tokens))
	open := []place{placeQuery}
	for i, t := range tokens {
		if t.isSign(")") && len(open) > 1 {
			open = open[:len(open)-1]
		}
		places[i] = open[len(open)-1]
		if t.isSign("(") {
			open = append(open, placeAfter(tokenAt(tokens, i-1), tokenAt(tokens, i+1)))
		}
	}
	return places
}

// placeAfter returns the place that a bracket between two tokens opens.
func placeAfter(before, after token) place {
	switch {
	case after.isWord("select"):
		return placeQuery
	case before.isWord("using"):
		return placeUsing
	case before.isWord("cast"), before.kind == tokenWord && allowedFunctions[before.lower]:
		return placeCall
	}
	return placeOther
}

func (c *numberCheck) at(i int) token { return tokenAt(c.tokens, i) }

func (c *numberCheck) isColumn(i int) bool {
	t := c.at(i)
	return t.kind == tokenWord && c.columns[t.lower]
}

// start returns the place of the first token of the column at i, with its table.
func (c *numberCheck) start(i int) int {
	if c.at(i - 1).isSign(".") {
		return i - 2
	}
	return i
}

func (c *numberCheck) allowed(i int) bool {
	before, after := c.at(c.start(i)-1), c.at(i+1)
	if oneOf(before, calculationSigns) {
		return true
	}
	return c.allowedBefore(c.start(i)-1, before) && (oneOf(after, calculationSigns) || c.allowedAfter(i, after))
}

func (c *numberCheck) allowedBefore(i int, before token) bool {
	switch {
	case isEquality(before):
		return c.numberBefore(i - 1)
	case before.isSign("("), before.isSign(","), oneOf(before, orderSigns):
		return true
	}
	return before.kind == tokenWord && beforeExpression[before.lower]
}

func (c *numberCheck) allowedAfter(i int, after token) bool {
	switch {
	case c.endsList(i, after):
		return c.listAllowed(i)
	case isEquality(after):
		return c.numberAfter(i + 2)
	case after.isWord("in"):
		return c.numberList(i + 2)
	case after.isWord("is"):
		return c.null(i + 2)
	case after.isWord("as"):
		return c.at(c.start(i) - 2).isWord("cast")
	case oneOf(after, orderSigns):
		return true
	}
	return after.kind == tokenWord && (afterExpression[after.lower] || afterNumberColumn[after.lower])
}

// null reports whether NULL or NOT NULL starts at i.
func (c *numberCheck) null(i int) bool {
	return c.at(i).isWord("null") || (c.at(i).isWord("not") && c.at(i+1).isWord("null"))
}

// endsList reports whether the token after the column at i ends an item or the query.
func (c *numberCheck) endsList(i int, after token) bool {
	return i+1 >= len(c.tokens) || after.isSign(",") || after.isSign(")")
}

// listAllowed reports whether the column at i may stand alone in its list. A group, a
// list of IN and a row value would compare it with something outside the brackets.
func (c *numberCheck) listAllowed(i int) bool {
	switch c.places[i] {
	case placeQuery, placeCall:
		return true
	case placeUsing:
		return !c.compound
	}
	// The end of a longer expression: (a = 1 AND pid < pid).
	before := c.at(c.start(i) - 1)
	return isEquality(before) || oneOf(before, orderSigns)
}

// numberBefore reports whether the operand that ends at i, before an equality, is only a
// whole number or a number column.
func (c *numberCheck) numberBefore(i int) bool {
	if !c.isNumber(i) {
		return false
	}
	before := c.at(c.start(i) - 1)
	return before.isSign("(") || before.isSign(",") || (before.kind == tokenWord && beforeExpression[before.lower])
}

// numberAfter reports the same for the operand that starts at i, after an equality.
func (c *numberCheck) numberAfter(i int) bool {
	if c.at(i + 1).isSign(".") {
		i += 2
	}
	after := c.at(i + 1)
	return c.isNumber(i) && (i+1 >= len(c.tokens) || after.isSign(")") || after.isSign(",") ||
		(after.kind == tokenWord && (afterExpression[after.lower] || after.lower == "as")))
}

// isNumber reports whether token i is a whole number or a number column. A compound SELECT
// gives a column of another part the name of the first one, so a column is not enough there.
func (c *numberCheck) isNumber(i int) bool {
	return isWhole(c.at(i)) || (c.isColumn(i) && !c.compound)
}

func isWhole(t token) bool { return t.kind == tokenNumber && digits(t.raw) == len(t.raw) }

// numberList reports whether a list of whole numbers in brackets starts at i.
func (c *numberCheck) numberList(i int) bool {
	if !c.at(i).isSign("(") {
		return false
	}
	for i++; ; i += 2 {
		if !isWhole(c.at(i)) {
			return false
		}
		if c.at(i + 1).isSign(")") {
			return true
		}
		if !c.at(i + 1).isSign(",") {
			return false
		}
	}
}

func isEquality(t token) bool { return t.isSign("=") || t.isSign("==") }

func oneOf(t token, signs []string) bool {
	for _, sign := range signs {
		if t.isSign(sign) {
			return true
		}
	}
	return false
}
