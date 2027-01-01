// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package osquery

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	osquerymodule "github.com/cfgis/cfgms/features/modules/extended/osquery"
)

const (
	maxFilters    = 8
	maxValueBytes = 256
)

// Question asks for the rows of one fact kind that pass all its filters.
type Question struct {
	Kind    string
	Filters []Filter
}

// QuestionError says why the filters of a question are not valid. Its text is
// safe to show to the caller.
type QuestionError struct{ reason string }

func (e *QuestionError) Error() string { return e.reason }

func questionError(format string, args ...any) error {
	return &QuestionError{reason: fmt.Sprintf(format, args...)}
}

// NoPlatformQueryError says that a fact kind has no live query for a platform.
// A stored kind has none for any platform.
type NoPlatformQueryError struct{ Kind, Platform string }

func (e *NoPlatformQueryError) Error() string {
	return fmt.Sprintf("fact kind %s cannot be asked of a device on platform %q", e.Kind, shown(e.Platform))
}

// UnaskableValueError says that the query check refuses the value of a filter
// because of its spelling.
type UnaskableValueError struct {
	Column string
	reason error
}

func (e *UnaskableValueError) Error() string {
	return fmt.Sprintf("this value of column %s cannot be asked of a device: %v", e.Column, e.reason)
}

func (e *UnaskableValueError) Unwrap() error { return e.reason }

// NewQuestion returns the question for the kind with a copy of the filters. It
// returns an *UnknownFactKindError or a *QuestionError.
func NewQuestion(kind string, filters []Filter) (Question, error) {
	q := Question{Kind: kind, Filters: slices.Clone(filters)}
	if _, err := q.validate(); err != nil {
		return Question{}, err
	}
	return q, nil
}

// validate checks the question and returns its fact kind.
func (q Question) validate() (FactKind, error) {
	kind, err := LookupFactKind(q.Kind)
	if err != nil {
		return FactKind{}, &UnknownFactKindError{Name: shown(q.Kind)}
	}
	if len(q.Filters) > maxFilters {
		return FactKind{}, questionError("a question has at most %d filters", maxFilters)
	}
	for _, filter := range q.Filters {
		if err := filter.validate(kind); err != nil {
			return FactKind{}, err
		}
	}
	if q.versionFilters(kind) > maxVersionFilters {
		return FactKind{}, questionError("a question compares versions with greater and less at most %d times", maxVersionFilters)
	}
	return kind, nil
}

// versionFilters returns how many filters compare versions.
func (q Question) versionFilters(kind FactKind) int {
	count := 0
	for _, filter := range q.Filters {
		if filter.Op.numeric() && kind.isVersion(filter.Column) {
			count++
		}
	}
	return count
}

func (f Filter) validate(kind FactKind) error {
	switch {
	case !slices.ContainsFunc(kind.Columns, func(c FactColumn) bool { return c.Name == f.Column }):
		return questionError("fact kind %s has no column %q", kind.Name, shown(f.Column))
	case !f.Op.known():
		return questionError("unknown operator %q", shown(string(f.Op)))
	case len(f.Value) > maxValueBytes:
		return questionError("the value of column %s is longer than %d bytes", f.Column, maxValueBytes)
	case !utf8.ValidString(f.Value):
		return questionError("the value of column %s is not valid UTF-8", f.Column)
	case strings.ContainsFunc(f.Value, unicode.IsControl):
		return questionError("the value of column %s holds a control character", f.Column)
	case f.Op.numeric():
		return f.validateOrdered(kind.order(f.Column))
	}
	return nil
}

// validateOrdered checks a filter with greater or less on a column with the order.
func (f Filter) validateOrdered(order ColumnOrder) error {
	switch {
	case order == "":
		return questionError("the operators greater and less need a column of numbers or versions, and %s holds text", f.Column)
	case order == OrderNumber && !isNumber(f.Value):
		return questionError("the operator %s needs a number", f.Op)
	case order == OrderVersion && (!isVersion(f.Value) || strings.Count(f.Value, ".") >= maxVersionParts):
		return questionError("the operator %s needs a version of 1 to %d whole numbers with dots between them, such as 10.0.19045, "+
			"for the column %s", f.Op, maxVersionParts, f.Column)
	}
	return nil
}

// LiveQuery returns the checked query that asks the question of a device with
// the platform (a GOOS value). It returns a *NoPlatformQueryError when the kind
// has no query there, and an *UnaskableValueError when the query check refuses
// a value.
func (q Question) LiveQuery(platform string) (*osquerymodule.CheckedQuery, error) {
	kind, err := q.validate()
	if err != nil {
		return nil, err
	}
	live, ok := kind.Live[platform]
	if !ok {
		return nil, &NoPlatformQueryError{Kind: kind.Name, Platform: platform}
	}
	check := func(filters []Filter) (*osquerymodule.CheckedQuery, error) {
		return osquerymodule.CheckQuery(platform, live.Tables, questionSQL(kind, live, filters))
	}
	checked, err := check(q.Filters)
	if err == nil {
		return checked, nil
	}
	// The value is the cause when the same filter passes with another value.
	for _, filter := range q.Filters {
		_, refusal := check([]Filter{filter})
		if !errors.Is(refusal, osquerymodule.ErrQueryRefused) {
			continue
		}
		plain := filter
		plain.Value = "0"
		if _, err := check([]Filter{plain}); err == nil {
			return nil, &UnaskableValueError{Column: filter.Column, reason: refusal}
		}
	}
	return nil, fmt.Errorf("osquery: question over %s: %w", kind.Name, err)
}

// questionSQL is the text a device gets: the SELECT of the kind with the filters. A row
// that says the device cannot tell the fact passes every filter. Rows that are the same in
// all columns come once: osquery can have a row for each of several things that no column
// tells apart, such as a socket in two network namespaces.
func questionSQL(kind FactKind, live LiveQuery, filters []Filter) string {
	names, condition := columnNames(kind), conditionsSQL(kind, filters)
	tells := "" // the condition that the row is not one of a device that cannot tell the fact
	if live.Unable != "" {
		names = append([]string{unableColumn}, names...)
		tells = unableColumn + " = '' AND "
		if condition != "" {
			condition = unableColumn + " <> '' OR (" + condition + ")"
		}
	}
	selected, from := "SELECT DISTINCT "+strings.Join(names, ", "), " FROM ("+live.SQL+")"
	if condition == "" {
		return selected + from
	}
	from += " WHERE " + condition
	undecidable := undecidableSQL(kind, filters)
	if undecidable == "" {
		return selected + from
	}
	// The rows that no filter fails and one cannot decide become one row, which has
	// their number in notComparedColumn and comes first, so that no limit on the rows
	// cuts it. The names of the outer SELECT differ from those
	// inside, because the query check counts an alias by its name.
	shown, merged := make([]string, len(names)), make([]string, len(names))
	for i, name := range names {
		merged[i] = mergedPrefix + name
		shown[i] = "iif(" + undecidedFlag + ", '', " + name + ") AS " + merged[i]
	}
	return "SELECT " + strings.Join(shown, ", ") + ", sum(" + undecidedFlag + ") AS " + notComparedColumn +
		" FROM (" + selected + ", " + tells + "(" + undecidable + ") AS " + undecidedFlag + from + ")" +
		" GROUP BY " + strings.Join(merged, ", ") + ", " + undecidedFlag +
		" ORDER BY " + undecidedFlag + " DESC"
}

// takeUnable takes unableColumn out of the table and returns the reason why the device
// cannot tell the fact, or "" when it can. The reason is always a text of the registry.
func takeUnable(table *Table) string {
	at := slices.Index(table.Columns, unableColumn)
	if at < 0 {
		return ""
	}
	reason := ""
	table.Columns = slices.Delete(slices.Clone(table.Columns), at, at+1)
	for i, row := range table.Rows {
		if unableReasons[row[at]] {
			reason = row[at]
		}
		table.Rows[i] = slices.Delete(row, at, at+1)
	}
	return reason
}

// isVersion reports whether the column of the kind holds versions.
func (k FactKind) isVersion(column string) bool { return k.order(column) == OrderVersion }

// order returns the order of the column of the kind.
func (k FactKind) order(column string) ColumnOrder {
	for _, c := range k.Columns {
		if c.Name == column {
			return c.Order
		}
	}
	return ""
}

// unableReasons holds the Unable texts of all kinds.
var unableReasons = func() map[string]bool {
	reasons := map[string]bool{}
	for _, kind := range factKinds {
		for _, live := range kind.Live {
			if live.Unable != "" {
				reasons[live.Unable] = true
			}
		}
	}
	return reasons
}()

func columnNames(kind FactKind) []string {
	names := make([]string, len(kind.Columns))
	for i, column := range kind.Columns {
		names[i] = column.Name
	}
	return names
}

// The names of an answer to a question with a filter that can meet rows that it cannot
// decide. notComparedColumn is 0 in a row that no filter leaves out, and in one more row,
// empty otherwise, the number of rows that were not compared. mergedPrefix stands before
// every other column. SetLive takes all this out.
const (
	notComparedColumn = "cfgms_not_compared"
	undecidedFlag     = "cfgms_undecided"
	mergedPrefix      = "cfgms_"
)

// conditionsSQL returns the condition that no filter fails the row, or "" without a filter.
func conditionsSQL(kind FactKind, filters []Filter) string {
	conditions := make([]string, len(filters))
	for i, filter := range filters {
		version := kind.isVersion(filter.Column)
		conditions[i] = filter.condition(version)
		if comparable := filter.comparableSQL(version); comparable != "" {
			conditions[i] = "(NOT " + comparable + " OR " + conditions[i] + ")"
		}
	}
	return strings.Join(conditions, " AND ")
}

// undecidableSQL returns the condition that a filter cannot decide the row, or "" when
// every filter decides every row.
func undecidableSQL(kind FactKind, filters []Filter) string {
	var conditions []string
	for _, filter := range filters {
		if comparable := filter.comparableSQL(kind.isVersion(filter.Column)); comparable != "" {
			conditions = append(conditions, "NOT "+comparable)
		}
	}
	slices.Sort(conditions)
	return strings.Join(slices.Compact(conditions), " OR ")
}

// errAnswerColumns is the error of an answer with column names that no query of a fact
// kind has.
var errAnswerColumns = errors.New("the device sent an answer with wrong column names")

// takeNotCompared takes notComparedColumn and its one row out of the answer of a device,
// gives the other columns their names, and returns the number in the row. A device can
// send any number: it counts from 0 to maxNotCompared.
func takeNotCompared(table *Table) (int, error) {
	at := slices.Index(table.Columns, notComparedColumn)
	if at < 0 {
		return 0, nil
	}
	table.Columns = slices.Delete(slices.Clone(table.Columns), at, at+1)
	seen := map[string]bool{"": true}
	for i, column := range table.Columns {
		name := strings.TrimPrefix(column, mergedPrefix)
		if seen[name] {
			return 0, errAnswerColumns
		}
		seen[name], table.Columns[i] = true, name
	}
	total, kept := 0, table.Rows[:0]
	for _, row := range table.Rows {
		if row[at] == "0" {
			kept = append(kept, slices.Delete(row, at, at+1))
			continue
		}
		count, _ := strconv.Atoi(row[at]) // the largest number when it does not fit
		total = min(total+max(0, min(count, maxNotCompared)), maxNotCompared)
	}
	table.Rows = kept
	return total, nil
}

// keepPassing leaves the rows that pass the filters of q, and returns the number of
// those that were not compared, when q compares versions: the query of a device leaves
// some of them to the controller.
func keepPassing(q Question, table *Table) int {
	kind, err := q.validate()
	if err != nil || q.versionFilters(kind) == 0 {
		return 0
	}
	notCompared := 0
	table.Rows = slices.DeleteFunc(table.Rows, func(cells []string) bool {
		row := make(map[string]string, len(cells))
		for i, column := range table.Columns {
			row[column] = cells[i]
		}
		result := q.judge(kind, row)
		if result == undecided {
			notCompared++
		}
		return result != passes
	})
	return notCompared
}

// maxNotCompared is the largest number of rows that an answer says were not compared.
const maxNotCompared = 1_000_000
