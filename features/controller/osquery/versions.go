// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package osquery

import (
	"cmp"
	"fmt"
	"strconv"
	"strings"
)

// How greater and less compare the versions of a column that is marked as Version. A
// version is whole numbers with one dot between two of them, such as 10.0.19045. Two
// versions compare number by number from the left, and a number that one of them lacks
// is 0. Every other text, such as 1:2.3-4 or an empty one, is in no order: the row is
// counted as not compared.

const (
	// maxVersionParts bounds the numbers of the version in a filter.
	maxVersionParts = 6
	// maxPartDigits bounds one number of a version, so that it fits 64 bits.
	maxPartDigits = 18
	// maxVersionFilters bounds the comparisons of versions in one question. Two give a
	// range. The query check bounds the words of a query.
	maxVersionFilters = 2
)

var (
	partDigits  = strings.Repeat("[0-9]", maxPartDigits+1)
	versionZero = strings.Repeat(".0", maxVersionParts) + "."
)

func isVersion(text string) bool {
	for part := range strings.SplitSeq(text, ".") {
		if !allDigits(part) || len(part) > maxPartDigits {
			return false
		}
	}
	return true
}

// versionParts returns the numbers of a text that isVersion accepts.
func versionParts(text string) []int64 {
	var parts []int64
	for part := range strings.SplitSeq(text, ".") {
		n, _ := strconv.ParseInt(part, 10, 64) // isVersion bounds the digits
		parts = append(parts, n)
	}
	return parts
}

// compareVersions returns -1, 0 or 1 for two texts that isVersion accepts. It keeps no
// list of the numbers: a device can send a version with very many.
func compareVersions(a, b string) int {
	for a != "" || b != "" {
		var left, right string
		left, a, _ = strings.Cut(a, ".")
		right, b, _ = strings.Cut(b, ".")
		left, right = strings.TrimLeft(left, "0"), strings.TrimLeft(right, "0")
		if order := cmp.Or(cmp.Compare(len(left), len(right)), cmp.Compare(left, right)); order != 0 {
			return order
		}
	}
	return 0
}

// isVersionSQL is isVersion for a cell that is never NULL.
func isVersionSQL(cell string) string {
	return fmt.Sprintf("(%[1]s GLOB '[0-9]*' AND %[1]s GLOB '*[0-9]' AND %[1]s NOT GLOB '*[^0-9.]*' "+
		"AND %[1]s NOT GLOB '*..*' AND %[1]s NOT GLOB '*%[2]s*')", cell, partDigits)
}

// versionSQL is the comparison of a cell that isVersionSQL accepts with value. It finds
// each number of the cell behind the numbers before it, written as in value, so it also
// holds for a cell that writes a number with a zero in front: the controller compares
// the rows of a question over versions again.
func versionSQL(cell, sign, value string) string {
	padded := "(" + cell + " || '" + versionZero + "')"
	var terms []string
	prefix := ""
	for _, part := range versionParts(value) {
		number := "CAST(substr(" + padded + ", " + strconv.Itoa(len(prefix)+1) + ") AS INTEGER)"
		term := number + " " + sign + " " + strconv.FormatInt(part, 10)
		if prefix != "" {
			term = padded + " GLOB '" + prefix + "*' AND " + term
		}
		terms = append(terms, term)
		prefix += strconv.FormatInt(part, 10) + "."
	}
	if sign == numberSigns[OpGreater] {
		terms = append(terms, padded+" GLOB '"+prefix+"*[1-9]*'")
	}
	return "('.' || " + cell + " GLOB '*.0[0-9]*' OR " + strings.Join(terms, " OR ") + ")"
}
