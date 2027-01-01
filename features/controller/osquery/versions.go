// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package osquery

import (
	"cmp"
	"fmt"
	"strings"
)

// How greater and less compare the versions of a column that is marked as Version. A
// version is whole numbers with one dot between two of them, such as 10.0.19045. Two
// versions compare number by number from the left, and a number that one of them lacks
// is 0. Every other text, such as 1:2.3-4 or an empty one, is in no order: the row is
// counted as not compared.

// maxPartDigits bounds one number of a version, so that it fits 64 bits.
const maxPartDigits = 18

func isVersion(text string) bool {
	for part := range strings.SplitSeq(text, ".") {
		if !allDigits(part) || len(part) > maxPartDigits {
			return false
		}
	}
	return true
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

// versionSQL returns the condition that a cell, which is never NULL, is no version or that
// its first number does not decide the comparison with value. The controller compares the
// rest: SQL that does so names the cell too often for the query check.
func versionSQL(cell, sign, value string) string {
	first, _, _ := strings.Cut(value, ".")
	return fmt.Sprintf("(%[1]s GLOB '*[^0-9.]*' OR '.' || %[1]s || '.' GLOB '*..*' OR %[1]s GLOB '*%[2]s*' "+
		"OR CAST(%[1]s AS INTEGER) %[3]s= %[4]s)",
		cell, strings.Repeat("[0-9]", maxPartDigits+1), sign, cmp.Or(strings.TrimLeft(first, "0"), "0"))
}
