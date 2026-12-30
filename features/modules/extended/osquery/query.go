// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package osquery

import "errors"

// Verdict is the outcome of the safe-table review for one osquery table.
type Verdict int

const (
	// VerdictClosed marks a table that no set may hold. It is the zero value, so
	// an incomplete entry is refused.
	VerdictClosed Verdict = iota
	// VerdictRisky marks a table that a set may use only when a person opened it
	// for the set.
	VerdictRisky
	// VerdictSafe marks a table that a set may hold.
	VerdictSafe
)

// TableReview is the recorded review of one osquery table. See tables.go.
type TableReview struct {
	Verdict Verdict
	// Reason says why a closed table is closed, or what is risky about a risky one.
	Reason string
	// Private marks a safe table that shows what a person did or keeps, or text
	// in which people put secrets.
	Private bool
	// Minimal marks a safe table that is meant for the smallest set of a technician.
	Minimal bool
	// NoName lists the columns a query over this table may not name.
	NoName []string
	// NoRead lists the columns a query over this table may neither name nor get
	// with a *.
	NoRead []string
	// Accepted lists the steering columns a query over this table may name.
	Accepted []string
	// Paths marks a table whose path column osquery reads as a file pattern
	// after LIKE. A query over it may hold only plain patterns.
	Paths bool
}

// CheckedQuery is a query that passed CheckQuery. Its fields are private, so a
// query reaches the osquery binary only after the check.
type CheckedQuery struct {
	sql    string
	tables []string
	risky  []string // the tables that are risky on the checked platform
}

// SQL returns the checked query text: the tokens of the query on one line.
func (q *CheckedQuery) SQL() string { return q.sql }

// Tables returns the names of the tables the query uses, sorted.
func (q *CheckedQuery) Tables() []string { return append([]string(nil), q.tables...) }

// RiskyTables returns the tables of the query that are risky on the platform it
// was checked for, sorted, or nil.
func (q *CheckedQuery) RiskyTables() []string { return append([]string(nil), q.risky...) }

// ErrQueryRefused is wrapped by every refusal of CheckQuery. The text of a
// refusal is safe to show to the caller.
var ErrQueryRefused = errors.New("query refused")
