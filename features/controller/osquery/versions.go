// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package osquery

import (
	"cmp"
	"fmt"
	"strings"
)

// How greater and less compare the versions of a column with OrderVersion. A version is
// whole numbers with one dot between two of them, such as 10.0.19045. Two
// versions compare number by number from the left, and a number that one of them lacks
// is 0. Every other text, such as 1:2.3-4 or an empty one, is in no order: the row is
// counted as not compared.
//
// A column with OrderRelease, the version of an operating system or a kernel, also takes a
// version with text after it, such as "13 (trixie)" or 5.14.0-427.el9. Its numbers decide
// where both texts have a number and the two differ. Where the numbers of a text end
// before that, its text could decide, so the two are in no order. Nor is a Windows that
// did not report its update revision in an order with a revision of the same build.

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

// splitRelease returns the version at the start of a text and whether more follows, and
// false when the text does not start with a version that ends in a space, "-", "+" or "_".
func splitRelease(text string) (version string, more, ok bool) {
	rest := strings.TrimLeft(text, "0123456789.")
	version = strings.TrimSuffix(text, rest)
	return version, rest != "", isVersion(version) && (rest == "" || strings.ContainsRune(" -+_", rune(rest[0])))
}

func isRelease(text string) bool {
	_, _, ok := splitRelease(text)
	return ok
}

// lacksRevision reports that the text is a version of Windows that ends in the build, such
// as 10.0.26200: the device could not read its update revision or has an older steward.
func lacksRevision(text string) bool {
	build, windows := strings.CutPrefix(text, "10.0.")
	return windows && len(build) == 5 && allDigits(build)
}

// compareReleases returns -1, 0 or 1 for a cell and the value of a filter, two texts that
// isRelease accepts, and false when they are in no order that is certain.
func compareReleases(cell, value string) (int, bool) {
	if cell == value {
		return 0, true
	}
	if lacksRevision(cell) && strings.HasPrefix(value, cell+".") {
		return 0, false
	}
	left, leftMore, _ := splitRelease(cell)
	right, rightMore, _ := splitRelease(value)
	order := 0
	for order == 0 && left != "" && right != "" {
		var x, y string
		x, left, _ = strings.Cut(left, ".")
		y, right, _ = strings.Cut(right, ".")
		order = compareVersions(x, y)
	}
	if order != 0 {
		return order, true
	}
	return compareRest(left, leftMore, right, rightMore)
}

// compareRest decides for two versions that are equal up to here, where the numbers of one
// have ended.
func compareRest(left string, leftMore bool, right string, rightMore bool) (int, bool) {
	if left == "" && leftMore || right == "" && rightMore {
		return 0, false
	}
	order := compareVersions(left, right)
	return order, order != 0 || !leftMore && !rightMore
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
