// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package osquery

import (
	"cmp"
	"errors"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
)

// Each operator is defined twice: conditionSQL filters the rows on a device, judge in the
// controller. For the operators on text the two have one meaning. For greater and less the
// device leaves out only rows that fail for certain, and the controller judges the rest.

// Operator compares the value of a column with the value of a filter. equals,
// not_equals, contains and starts_with ignore the case of ASCII letters only;
// every character of the value, % and _ included, stands for itself. greater
// and less compare two versions in a column that holds versions (versions.go), and two
// numbers as 64-bit floating point in every other column. A number is an
// optional minus sign and digits, with an optional decimal point between
// digits. greater and less cannot decide a row whose value is not of that form.
// A missing or NULL value is the empty text.
type Operator string

// The operators.
const (
	OpEquals     Operator = "equals"
	OpNotEquals  Operator = "not_equals"
	OpContains   Operator = "contains"
	OpStartsWith Operator = "starts_with"
	OpGreater    Operator = "greater"
	OpLess       Operator = "less"
)

// Filter is one condition on a column of a fact kind.
type Filter struct {
	Column string
	Op     Operator
	Value  string
}

// textConditions compare the lower-case cell (%[1]s) and value (%[2]s). instr
// takes both literally, where LIKE would read % and _ as wildcards.
var textConditions = map[Operator]string{
	OpEquals:     "%[1]s = %[2]s",
	OpNotEquals:  "%[1]s <> %[2]s",
	OpContains:   "instr(%[1]s, %[2]s) > 0",
	OpStartsWith: "instr(%[1]s, %[2]s) = 1",
}

var numberSigns = map[Operator]string{OpGreater: ">", OpLess: "<"}

// Operators returns every operator.
func Operators() []Operator {
	return []Operator{OpEquals, OpNotEquals, OpContains, OpStartsWith, OpGreater, OpLess}
}

func (op Operator) numeric() bool { return numberSigns[op] != "" }

func (op Operator) known() bool { return op.numeric() || textConditions[op] != "" }

// quoted returns the text as an SQL literal.
func quoted(text string) string { return "'" + strings.ReplaceAll(text, "'", "''") + "'" }

// cellSQL is the value of the column, never NULL.
func (f Filter) cellSQL() string { return "coalesce(" + f.Column + ", '')" }

// conditionSQL returns the SQL condition of a validated filter on a column with the order.
// It names the column a few times only, because the query check bounds the size of a query
// in which each name stands for its whole expression.
func (f Filter) conditionSQL(order ColumnOrder) string {
	cell := f.cellSQL()
	switch {
	case !f.Op.numeric():
		return fmt.Sprintf(textConditions[f.Op], "lower("+cell+")", "lower("+quoted(f.Value)+")")
	case order == OrderVersion:
		return versionSQL(cell, numberSigns[f.Op], f.Value)
	}
	// An empty cell and one with another character than a digit stay in the answer.
	return fmt.Sprintf("(%[1]s = '' OR %[1]s GLOB '*[^0-9]*' OR CAST(%[1]s AS REAL) %[2]s CAST(%[3]s AS REAL))",
		cell, numberSigns[f.Op], quoted(f.Value))
}

// A verdict says what filters decide about a row.
type verdict int

const (
	passes verdict = iota
	fails
	undecided // no filter fails the row, and one cannot decide it
)

// judge returns what the filters of a valid question over kind decide about the row,
// keyed by column name.
func (q Question) judge(kind FactKind, row map[string]string) verdict {
	result := passes
	for _, filter := range q.Filters {
		switch filter.judge(row[filter.Column], kind.order(filter.Column)) {
		case fails:
			return fails
		case undecided:
			result = undecided
		}
	}
	return result
}

// rowJudge returns what the filters of a question decide about a row with the columns.
type rowJudge func(columns, row []string) verdict

// rowJudge returns the judge of the live rows, or nil when the device has filtered them in
// full: only greater and less leave rows to the controller.
func (q Question) rowJudge() rowJudge {
	kind, err := q.validate()
	if err != nil || !slices.ContainsFunc(q.Filters, func(f Filter) bool { return f.Op.numeric() }) {
		return nil
	}
	return func(columns, row []string) verdict {
		cells := make(map[string]string, len(row))
		for i, column := range columns {
			cells[column] = row[i]
		}
		return q.judge(kind, cells)
	}
}

func (f Filter) judge(cell string, order ColumnOrder) verdict {
	holds, decided := false, true
	if f.Op.numeric() {
		var sign int
		sign, decided = compareCells(cell, f.Value, order)
		holds = f.Op == OpGreater && sign > 0 || f.Op == OpLess && sign < 0
	} else {
		holds = f.holdsText(cell)
	}
	switch {
	case !decided:
		return undecided
	case holds:
		return passes
	}
	return fails
}

// compareCells returns -1, 0 or 1 for a cell and the value of a valid filter with greater
// or less, and false when the order cannot decide.
func compareCells(cell, value string, order ColumnOrder) (int, bool) {
	switch {
	case order == OrderVersion && isVersion(cell):
		return compareVersions(cell, value), true
	case order == OrderRelease && isRelease(cell):
		return compareReleases(cell, value)
	case order == OrderNumber && isNumber(cell):
		return cmp.Compare(number(cell), number(value)), true
	}
	return 0, false
}

// holdsText compares a cell with one of the operators on text.
func (f Filter) holdsText(cell string) bool {
	cell, value := lowerASCII(cell), lowerASCII(f.Value)
	switch f.Op {
	case OpEquals:
		return cell == value
	case OpNotEquals:
		return cell != value
	case OpContains:
		return strings.Contains(cell, value)
	case OpStartsWith:
		return strings.HasPrefix(cell, value)
	}
	return false
}

// lowerASCII is lower() of SQLite: it changes the letters A to Z only.
func lowerASCII(text string) string {
	b := []byte(text)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

func isNumber(text string) bool {
	whole, fraction, point := strings.Cut(strings.TrimPrefix(text, "-"), ".")
	return allDigits(whole) && (!point || allDigits(fraction))
}

func allDigits(text string) bool {
	return text != "" && strings.Trim(text, "0123456789") == ""
}

// number returns the value of a text that isNumber accepts. One that is too
// large is infinite, as in SQLite.
func number(text string) float64 {
	value, err := strconv.ParseFloat(text, 64)
	if errors.Is(err, strconv.ErrSyntax) {
		return math.NaN()
	}
	return value // with a range error the value is infinite
}
