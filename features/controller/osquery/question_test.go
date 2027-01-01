// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package osquery

import (
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	osquerymodule "github.com/cfgis/cfgms/features/modules/extended/osquery"
)

var allOperators = []Operator{OpEquals, OpNotEquals, OpContains, OpStartsWith, OpGreater, OpLess}

func numericOperator(op Operator) bool { return op == OpGreater || op == OpLess }

func TestLiveQuery_EveryKindPlatformColumnAndOperatorPassesTheCheck(t *testing.T) {
	for _, kind := range FactKinds() {
		for platform, live := range kind.Live {
			t.Run(kind.Name+"/"+platform, func(t *testing.T) {
				for _, column := range kind.Columns {
					for _, op := range allOperators {
						if numericOperator(op) && column.Order == "" {
							_, err := NewQuestion(kind.Name, []Filter{{column.Name, op, "1"}})
							assert.ErrorContains(t, err, "numbers or versions")
							continue
						}
						value := "it's 50%_ done"
						if numericOperator(op) {
							value = "-10.5"
							if column.Order == OrderVersion {
								value = "10.5"
							}
						}
						q, err := NewQuestion(kind.Name, []Filter{{column.Name, op, value}})
						require.NoError(t, err)
						checked, err := q.LiveQuery(platform)
						require.NoError(t, err, "%s %s", column.Name, op)
						assert.ElementsMatch(t, live.Tables, checked.Tables())
						got, err := osquerymodule.ResultColumns(platform, checked)
						require.NoError(t, err)
						assert.Equal(t, queryColumns(kind, live), got)
					}
				}
			})
		}
	}
}

// The largest questions: the most filters, each with the longest value, over one column and
// over every two different ones, and over all columns of the kind.
func TestLiveQuery_LargestQuestionsPassTheCheck(t *testing.T) {
	for _, kind := range FactKinds() {
		var largest []Filter
		for _, column := range kind.Columns {
			largest = append(largest, Filter{column.Name, OpContains, strings.Repeat("'", maxValueBytes)})
			if column.Order != "" {
				largest = append(largest, Filter{column.Name, OpGreater, longest(column)}, Filter{column.Name, OpLess, longest(column)})
			}
		}
		ordered := slices.DeleteFunc(slices.Clone(largest), func(f Filter) bool { return !f.Op.numeric() })
		questions := [][]Filter{largest, ordered}
		for i, one := range largest {
			for _, other := range largest[i:] {
				questions = append(questions, []Filter{one, other})
			}
		}
		for platform := range kind.Live {
			for _, filters := range questions {
				if len(filters) == 0 {
					continue
				}
				filters = slices.Repeat(filters, maxFilters)[:maxFilters]
				q, err := NewQuestion(kind.Name, filters)
				require.NoError(t, err)
				_, err = q.LiveQuery(platform)
				require.NoError(t, err, "%s/%s %v", kind.Name, platform, filters)
			}
		}
	}
}

// longest is the longest value of greater for the column.
func longest(column FactColumn) string {
	if column.Order != OrderVersion {
		return strings.Repeat("9", maxValueBytes)
	}
	return strings.Repeat(strings.Repeat("9", maxPartDigits)+".", maxValueBytes/(maxPartDigits+1)) + "9"
}

// The order of a column can differ between two kinds, and a column with the same meaning
// takes greater and less in each of them.
func TestFactKinds_OrderOfAColumn(t *testing.T) {
	for _, tc := range []struct {
		kind, column string
		want         ColumnOrder
	}{
		{"routes", "netmask", OrderNumber}, {"network_interfaces", "netmask", ""},
		{"listening_ports", "protocol", OrderNumber}, {"open_connections", "protocol", OrderNumber},
		{"certificates", "self_signed", OrderNumber}, {"software", "version", OrderVersion}, {"software", "name", ""},
	} {
		kind, err := LookupFactKind(tc.kind)
		require.NoError(t, err)
		assert.Equal(t, tc.want, kind.order(tc.column), "%s %s", tc.kind, tc.column)
	}
}

func TestLiveQuery_WithoutFilters(t *testing.T) {
	q, err := NewQuestion("uptime", nil)
	require.NoError(t, err)
	checked, err := q.LiveQuery("linux")
	require.NoError(t, err)
	assert.NotContains(t, checked.SQL(), "WHERE")
	assert.True(t, strings.HasPrefix(checked.SQL(), "SELECT DISTINCT "), "equal rows come once: %s", checked.SQL())
}

func TestNewQuestion_Refusals(t *testing.T) {
	ok := Filter{"name", OpEquals, "x"}
	long := strings.Repeat("a", 1000)
	for name, tc := range map[string]struct {
		kind    string
		filters []Filter
		text    string
	}{
		"column":            {"processes", []Filter{{"cmdline", OpEquals, "x"}}, "has no column"},
		"column injection":  {"processes", []Filter{{"name) OR (1", OpEquals, "x"}}, "has no column"},
		"long column":       {"processes", []Filter{{long, OpEquals, "x"}}, "has no column"},
		"operator":          {"processes", []Filter{{"name", "like", "x"}}, "unknown operator"},
		"long operator":     {"processes", []Filter{{"name", Operator(long), "x"}}, "unknown operator"},
		"long value":        {"processes", []Filter{{"name", OpEquals, long}}, "bytes"},
		"too many filters":  {"processes", []Filter{ok, ok, ok, ok, ok, ok, ok, ok, ok}, "at most 8"},
		"invalid UTF-8":     {"processes", []Filter{{"name", OpEquals, "a\xff"}}, "UTF-8"},
		"line break":        {"processes", []Filter{{"name", OpEquals, "a\nb"}}, "control"},
		"nul":               {"processes", []Filter{{"name", OpEquals, "a\x00"}}, "control"},
		"C1 control":        {"processes", []Filter{{"name", OpEquals, "a\u0085"}}, "control"},
		"text for greater":  {"processes", []Filter{{"pid", OpGreater, "1 OR 1=1"}}, "number"},
		"empty for less":    {"processes", []Filter{{"pid", OpLess, ""}}, "number"},
		"exponent for less": {"processes", []Filter{{"pid", OpLess, "1e3"}}, "number"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := NewQuestion(tc.kind, tc.filters)
			var refused *QuestionError
			require.ErrorAs(t, err, &refused)
			assert.Contains(t, err.Error(), tc.text)
			assert.Less(t, len(err.Error()), 300)

			// A Question written by hand is checked again before it is asked.
			_, err = Question{Kind: tc.kind, Filters: tc.filters}.LiveQuery("linux")
			require.ErrorAs(t, err, &refused)
			assert.False(t, Question{Kind: tc.kind, Filters: tc.filters}.Match(map[string]string{"name": "x"}))
		})
	}
}

func TestNewQuestion_UnknownKind(t *testing.T) {
	_, err := NewQuestion(strings.Repeat("k", 1000), nil)
	var unknown *UnknownFactKindError
	require.ErrorAs(t, err, &unknown)
	assert.Less(t, len(err.Error()), 300)
	assert.False(t, Question{Kind: "registry"}.Match(nil))
}

func TestNewQuestion_CopiesFilters(t *testing.T) {
	filters := []Filter{{"name", OpEquals, "x"}}
	q, err := NewQuestion("processes", filters)
	require.NoError(t, err)
	filters[0].Value = "y"
	assert.Equal(t, "x", q.Filters[0].Value)
}

func TestLiveQuery_PlatformWithoutTheKind(t *testing.T) {
	for _, tc := range []struct{ kind, platform string }{
		{"patches", "linux"}, {"battery", "linux"}, {"processes", "plan9"}, {"os", "linux"},
		{"processes", strings.Repeat("p", 1000)},
	} {
		q, err := NewQuestion(tc.kind, nil)
		require.NoError(t, err)
		_, err = q.LiveQuery(tc.platform)
		var missing *NoPlatformQueryError
		require.ErrorAs(t, err, &missing)
		assert.Less(t, len(err.Error()), 300)
	}
}

func TestLiveQuery_ValueThatCannotBeAsked(t *testing.T) {
	for name, tc := range map[string]struct{ kind, column, value string }{
		"format character": {"processes", "name", "zero\u200bwidth"},
		"line separator":   {"processes", "name", "a\u2028b"},
		"banned name":      {"processes", "name", "PID_with_namespace"},
	} {
		t.Run(name, func(t *testing.T) {
			q, err := NewQuestion(tc.kind, []Filter{{"pid", OpEquals, "1"}, {tc.column, OpEquals, tc.value}})
			require.NoError(t, err)
			_, err = q.LiveQuery("linux")
			var unaskable *UnaskableValueError
			require.ErrorAs(t, err, &unaskable)
			assert.Equal(t, tc.column, unaskable.Column)
			assert.NotContains(t, err.Error(), tc.value)
		})
	}
}
