// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package osquery

import (
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/storage/sqlitefile"
)

// filterCells are the values of one column; each is one row.
var filterCells = []string{
	"", "nginx", "NGINX", "Nginx-Extra", "my nginx", "50%", "500", "a_b", "axb",
	"it's", "''", `back\slash`, "Ärger", "ärger", "ÄRGER", "1 OR 1=1", "1",
	"9", "10", "010", "10.0", "-5", "-10", "2.5", "-2.5", "0", "-0",
	"5.", ".5", "-.5", "--5", "-", "+5", "1.2.3", "1e3", " 7", "7 ", "7a", "a7", "0x10", "inf", "NaN",
	"9007199254740993", strings.Repeat("9", 400),
}

var filterCases = []struct {
	op    Operator
	value string
	// want lists the cells that match; nil leaves only the comparison of both sides.
	want []string
}{
	{OpEquals, "nginx", []string{"nginx", "NGINX"}},
	{OpEquals, "", []string{""}},
	{OpEquals, "ärger", []string{"ärger"}},
	{OpEquals, "Ärger", []string{"Ärger", "ÄRGER"}},
	{OpEquals, "1 OR 1=1", []string{"1 OR 1=1"}},
	{OpEquals, "it's", []string{"it's"}},
	{OpEquals, "10", []string{"10"}},
	{OpNotEquals, "nginx", nil},
	{OpNotEquals, "", nil},
	{OpContains, "nginx", []string{"nginx", "NGINX", "Nginx-Extra", "my nginx"}},
	{OpContains, "%", []string{"50%"}},
	{OpContains, "_", []string{"a_b"}},
	{OpContains, "a_b", []string{"a_b"}},
	{OpContains, "'", []string{"it's", "''"}},
	{OpContains, "''", []string{"''"}},
	{OpContains, `\`, []string{`back\slash`}},
	{OpContains, "", filterCells},
	{OpStartsWith, "NGINX", []string{"nginx", "NGINX", "Nginx-Extra"}},
	{OpStartsWith, "50%", []string{"50%"}},
	{OpStartsWith, "är", []string{"ärger"}},
	{OpStartsWith, "", filterCells},
	{OpGreater, "9", []string{"500", "10", "010", "10.0", "9007199254740993", strings.Repeat("9", 400)}},
	{OpLess, "-5", []string{"-10"}},
	{OpLess, "0", []string{"-5", "-10", "-2.5"}},
	{OpGreater, "-2.5", nil},
	{OpGreater, "2.4", nil},
	{OpLess, "10", nil},
	{OpGreater, "0", nil},
	{OpGreater, "007", nil},
	{OpGreater, "9007199254740992", nil},
	{OpLess, strings.Repeat("9", 256), nil},
}

// The Go side and the SQL condition of the live side select the same rows.
func TestFilters_GoAndSQLiteAgree(t *testing.T) {
	db, err := sqlitefile.Open(":memory:")
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, db.Close()) })
	_, err = db.Exec(`CREATE TABLE cells (name TEXT)`)
	require.NoError(t, err)
	for _, cell := range filterCells {
		_, err = db.Exec(`INSERT INTO cells VALUES (?)`, cell)
		require.NoError(t, err)
	}
	_, err = db.Exec(`INSERT INTO cells VALUES (NULL)`)
	require.NoError(t, err)

	selected := func(t *testing.T, condition string) []string {
		rows, err := db.Query(`SELECT coalesce(name, 'NULL') FROM cells WHERE ` + condition)
		require.NoError(t, err)
		defer func() { assert.NoError(t, rows.Close()) }()
		got := []string{}
		for rows.Next() {
			var cell string
			require.NoError(t, rows.Scan(&cell))
			got = append(got, cell)
		}
		require.NoError(t, rows.Err())
		return got
	}

	for _, tc := range filterCases {
		t.Run(string(tc.op)+"/"+tc.value[:min(len(tc.value), 20)], func(t *testing.T) {
			filter := Filter{Column: "name", Op: tc.op, Value: tc.value}
			kind, column := "processes", "name"
			if filter.Op.numeric() {
				column = "pid" // a column of numbers
			}
			q, err := NewQuestion(kind, []Filter{{Column: column, Op: tc.op, Value: tc.value}})
			require.NoError(t, err)

			inGo := []string{}
			for _, cell := range filterCells {
				if matches(t, q, map[string]string{column: cell}) {
					inGo = append(inGo, cell)
				}
			}
			// The last row is NULL, which counts as the empty text.
			if matches(t, q, map[string]string{}) {
				inGo = append(inGo, "NULL")
			}
			order := ColumnOrder("")
			if filter.Op.numeric() {
				order = OrderNumber
			}
			fromDevice := selected(t, filter.conditionSQL(order))
			if order == "" {
				assert.Equal(t, inGo, fromDevice)
			} else {
				requireOnlyCertainFailuresLeftOut(t, q, column, append(slices.Clone(filterCells), "NULL"), fromDevice)
			}

			if tc.want != nil {
				want := append([]string{}, tc.want...)
				got := []string{}
				for _, cell := range inGo {
					if cell != "NULL" {
						got = append(got, cell)
					}
				}
				assert.ElementsMatch(t, want, got)
			}
		})
	}
}

// matches reports whether the row passes every filter of the question.
func matches(t *testing.T, q Question, row map[string]string) bool {
	t.Helper()
	kind, err := q.validate()
	require.NoError(t, err)
	return q.judge(kind, row) == passes
}

// requireOnlyCertainFailuresLeftOut checks the cells that a device sends for a question
// with greater or less: each one that the filter does not fail, and of the others only
// those with another character than a digit.
func requireOnlyCertainFailuresLeftOut(t *testing.T, q Question, column string, cells, fromDevice []string) {
	t.Helper()
	kind, err := LookupFactKind(q.Kind)
	require.NoError(t, err)
	for _, cell := range cells {
		value := strings.TrimPrefix(cell, "NULL")
		failed := q.judge(kind, map[string]string{column: value}) == fails
		if sent := slices.Contains(fromDevice, cell); !failed || allDigits(value) {
			assert.Equal(t, !failed, sent, "cell %q", cell)
		}
	}
}

func TestMatch_AllFiltersMustHold(t *testing.T) {
	q, err := NewQuestion("custom_properties", []Filter{
		{"name", OpStartsWith, "site-"}, {"name", OpContains, "ber"},
	})
	require.NoError(t, err)
	assert.True(t, matches(t, q, map[string]string{"name": "Site-Berlin"}))
	assert.False(t, matches(t, q, map[string]string{"name": "site-bonn"}))
	assert.False(t, matches(t, q, map[string]string{"name": "role-berlin"}))
}
