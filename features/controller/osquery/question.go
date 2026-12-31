// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package osquery

import (
	"errors"
	"fmt"
	"slices"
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
	return kind, nil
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
	case f.Op.numeric() && !isNumber(f.Value):
		return questionError("the operator %s needs a number", f.Op)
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
		return osquerymodule.CheckQuery(platform, live.Tables, filteredSQL(kind, live.SQL, filters))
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

// filteredSQL selects the columns of the kind from its SELECT, with the filters. Rows that
// are the same in all these columns come once: osquery can have a row for each of several
// things that no column tells apart, such as a socket in two network namespaces.
func filteredSQL(kind FactKind, sql string, filters []Filter) string {
	names := make([]string, len(kind.Columns))
	for i, column := range kind.Columns {
		names[i] = column.Name
	}
	conditions := make([]string, len(filters))
	for i, filter := range filters {
		conditions[i] = filter.condition()
	}
	selected := "SELECT DISTINCT " + strings.Join(names, ", ") + " FROM (" + sql + ")"
	if len(conditions) == 0 {
		return selected
	}
	return selected + " WHERE " + strings.Join(conditions, " AND ")
}
