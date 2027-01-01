// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package osquery

import (
	"fmt"
	"sync"
)

const (
	// questionBytes bounds the rows of all answers to one question.
	questionBytes = 32 << 20
	// stewardBytes bounds the rows of one steward in it, so that one device cannot
	// push out the answers of all others. It is above the limit of an encoded answer
	// because rows repeat the column names for the caller.
	stewardBytes = questionBytes / 4
)

// Budget bounds the rows of all answers to one question, whatever the number of
// stewards is. One question has one Budget, which its queries share. It counts rows
// as the REST API returns them: as JSON objects with the column names.
type Budget struct {
	mu   sync.Mutex
	left int64
	// judge says which rows of a live answer the controller leaves out. They take nothing.
	// Nil when it shows every row.
	judge rowJudge
}

// NewBudget returns the budget of a raw query, which shows every row.
func NewBudget() *Budget { return &Budget{left: questionBytes} }

// NewBudget returns the budget of the question.
func (q Question) NewBudget() *Budget { return &Budget{left: questionBytes, judge: q.rowJudge()} }

// take reserves n bytes, or nothing when less is left.
func (b *Budget) take(n int64) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if n > b.left {
		return false
	}
	b.left -= n
	return true
}

func (b *Budget) giveBack(n int64) {
	b.mu.Lock()
	b.left += n
	b.mu.Unlock()
}

// Fit reserves the rows of one device for rows that the controller holds itself.
// It returns the rows that fit, the first ones, and which limit refused one, empty
// when all fit.
func (b *Budget) Fit(columns []string, rows [][]string) ([][]string, string) {
	taken := &share{budget: b}
	for i, row := range rows {
		if !taken.keep(columns, row) {
			return rows[:i], taken.full
		}
	}
	return rows, ""
}

// share is what one answer takes from a Budget.
type share struct {
	budget *Budget
	used   int64
	// full says which limit refused a row. Empty when none did.
	full string
}

// keep reports whether one more row fits.
func (s *share) keep(columns, row []string) bool {
	if s.budget.judge != nil && s.budget.judge(columns, row) != passes {
		return true
	}
	size := rowBytes(columns, row)
	switch {
	case s.used+size > stewardBytes:
		s.full = fmt.Sprintf("the limit of %d MiB for one device of a question is reached", stewardBytes>>20)
	case !s.budget.take(size):
		s.full = fmt.Sprintf("the limit of %d MiB for all devices of the whole question is reached", questionBytes>>20)
	default:
		s.used += size
		return true
	}
	return false
}

// drop returns everything the answer took.
func (s *share) drop() { s.budget.giveBack(s.used) }

// rowBytes returns the size of a row as a JSON object.
func rowBytes(columns, row []string) int64 {
	size := int64(len(`{},`))
	for i, value := range row {
		size += int64(len(`"":"",`)) + jsonBytes(columns[i]) + jsonBytes(value)
	}
	return size
}

// jsonBytes returns the size of s inside a JSON string. The API escapes control
// characters and the signs of HTML with six bytes.
func jsonBytes(s string) int64 {
	size := int64(len(s))
	for i := range len(s) {
		switch c := s[i]; {
		case c < 0x20 || c == '<' || c == '>' || c == '&':
			size += 5
		case c == '"' || c == '\\':
			size++
		}
	}
	return size
}
