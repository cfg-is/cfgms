// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package osquery

import (
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
)

// Each operator is defined twice with one meaning: condition gives the SQL that
// a device runs, holds filters rows in the controller.

// Operator compares the value of a column with the value of a filter. equals,
// not_equals, contains and starts_with ignore the case of ASCII letters only;
// every character of the value, % and _ included, stands for itself. greater
// and less compare two numbers as 64-bit floating point. A number is an
// optional minus sign and digits, with an optional decimal point between
// digits. A row whose value is not a number matches neither greater nor less.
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

// condition returns the SQL condition of a validated filter.
func (f Filter) condition() string {
	if !f.Op.numeric() {
		return fmt.Sprintf(textConditions[f.Op],
			"lower(coalesce("+f.Column+", ''))", "lower("+quoted(f.Value)+")")
	}
	// The GLOB terms accept exactly what isNumber accepts. A NULL cell passes
	// none of them.
	return fmt.Sprintf("(%[1]s GLOB '*[0-9]' AND (%[1]s GLOB '[0-9]*' OR %[1]s GLOB '-[0-9]*') "+
		"AND substr(%[1]s, 2) NOT GLOB '*[^0-9.]*' AND %[1]s NOT GLOB '*.*.*' "+
		"AND CAST(%[1]s AS REAL) %[2]s CAST(%[3]s AS REAL))", f.Column, numberSigns[f.Op], quoted(f.Value))
}

// Match reports whether the row, keyed by column name, passes every filter. A
// question that NewQuestion would refuse matches no row.
func (q Question) Match(row map[string]string) bool {
	if _, err := q.validate(); err != nil {
		return false
	}
	for _, filter := range q.Filters {
		if !filter.holds(row[filter.Column]) {
			return false
		}
	}
	return true
}

func (f Filter) holds(cell string) bool {
	if f.Op.numeric() {
		if !isNumber(cell) {
			return false
		}
		if f.Op == OpGreater {
			return number(cell) > number(f.Value)
		}
		return number(cell) < number(f.Value)
	}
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
		return math.NaN() // NaN is neither greater nor less than any number
	}
	return value // with a range error the value is infinite
}
