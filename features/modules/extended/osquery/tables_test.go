// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package osquery

import (
	"fmt"
	"maps"
	"regexp"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func testSchema(t testing.TB) map[string]schemaTable {
	t.Helper()
	schema, err := pinnedSchema()
	require.NoError(t, err)
	return schema
}

// reviewProblems compares a table review with a schema. It returns one line for
// each table or steering column that the review does not cover, and for each
// entry that fits nothing in the schema.
func reviewProblems(reviews map[string]TableReview, schema map[string]schemaTable) []string {
	var problems []string
	for name := range schema {
		if _, ok := reviews[name]; !ok {
			problems = append(problems, name+": no review")
		}
	}
	for name, review := range reviews {
		table, ok := schema[name]
		if !ok {
			problems = append(problems, name+": not in the schema")
			continue
		}
		problems = append(problems, entryProblems(name, review, table)...)
	}
	slices.Sort(problems)
	return problems
}

func entryProblems(name string, review TableReview, table schemaTable) []string {
	if review.Verdict != VerdictSafe {
		if review.Reason == "" {
			return []string{name + ": blocked without a reason"}
		}
		return nil
	}
	var problems []string
	covered := slices.Concat(review.NoName, review.NoRead, review.Accepted)
	columns := map[string]bool{}
	for _, c := range table.Columns {
		columns[c.Name] = true
		if c.Steering && !slices.Contains(covered, c.Name) && !bannedColumns[c.Name] {
			problems = append(problems, fmt.Sprintf("%s.%s: steering column without a decision", name, c.Name))
		}
	}
	for _, c := range covered {
		if !columns[c] {
			problems = append(problems, fmt.Sprintf("%s.%s: no such column", name, c))
		}
	}
	return problems
}

func TestReviewCoversTheSchema(t *testing.T) {
	schema := testSchema(t)
	assert.Empty(t, reviewProblems(tableReviews, schema))
	for platform, reviews := range platformReviews {
		for name, review := range reviews {
			require.Contains(t, schema[name].Platforms, platform)
			assert.Empty(t, entryProblems(name, review, schema[name]))
		}
	}
}

func TestReviewProblems_FindsEachGap(t *testing.T) {
	schema := testSchema(t)
	tests := map[string]struct {
		change func(map[string]TableReview)
		want   string
	}{
		"entry removed":           {func(m map[string]TableReview) { delete(m, "processes") }, "processes: no review"},
		"unknown table":           {func(m map[string]TableReview) { m["ghost"] = TableReview{Reason: "x"} }, "ghost: not in the schema"},
		"steering column removed": {func(m map[string]TableReview) { m["pacman_packages"] = TableReview{Verdict: VerdictSafe} }, "pacman_packages.dbpath: steering column without a decision"},
		"unknown column": {func(m map[string]TableReview) {
			m["uptime"] = TableReview{Verdict: VerdictSafe, NoName: []string{"ghost"}}
		}, "uptime.ghost: no such column"},
		"empty entry": {func(m map[string]TableReview) { m["uptime"] = TableReview{} }, "uptime: blocked without a reason"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			reviews := maps.Clone(tableReviews)
			tt.change(reviews)
			assert.Equal(t, []string{tt.want}, reviewProblems(reviews, schema))
		})
	}
}

func TestSchemaIsForThePinnedVersion(t *testing.T) {
	entries, err := schemaFiles.ReadDir(".")
	require.NoError(t, err)
	require.Len(t, entries, 1, "keep only the schema of the pinned release")
	assert.Equal(t, "schema_"+pinnedVersion+".json", entries[0].Name())
	assert.Equal(t, []string{"darwin", "linux", "windows"}, schemaPlatforms(testSchema(t)))
}

func TestSets(t *testing.T) {
	safe := SafeTables()
	assert.True(t, slices.IsSorted(safe))
	assert.Contains(t, safe, "processes")
	assert.NotContains(t, safe, "file")
	assert.Len(t, safe, 198)

	assert.Contains(t, TablesForPlatform("windows"), "services")
	assert.NotContains(t, TablesForPlatform("linux"), "services")
	assert.NotContains(t, TablesForPlatform("linux"), "file")
	assert.NotContains(t, TablesForPlatform("linux"), "groups")
	assert.Contains(t, TablesForPlatform("windows"), "groups")
	assert.NotContains(t, TablesForPlatform("windows"), "startup_items")
	assert.Contains(t, TablesForPlatform("linux"), "startup_items")
	assert.Empty(t, TablesForPlatform("plan9"))

	review, ok := ReviewOf("linux", "Users")
	require.True(t, ok)
	assert.Equal(t, VerdictSafe, review.Verdict)
	review.NoName[0] = "changed"
	assert.Equal(t, []string{"include_remote"}, tableReviews["users"].NoName, "ReviewOf must return a copy")

	review, ok = ReviewOf("windows", "Startup_items")
	require.True(t, ok)
	assert.Equal(t, TableReview{Verdict: VerdictBlocked, Reason: reasonUserPath}, review)

	review, ok = ReviewOf("linux", "no_such_table")
	assert.False(t, ok)
	assert.Equal(t, TableReview{}, review)
}

// commandColumns names the columns that hold a command line or script text.
// services.path is one too, which only its review can know.
var commandColumns = regexp.MustCompile(`^(cmdline|command|command_line|program_arguments|args|script|script_text|uninstall_string)$`)

func TestCommandLineTables_CoverTheSchema(t *testing.T) {
	want := []string{"services"}
	for name, table := range testSchema(t) {
		review := tableReviews[name]
		if review.Verdict == VerdictSafe && !review.Private &&
			slices.ContainsFunc(table.Columns, func(c schemaColumn) bool { return commandColumns.MatchString(c.Name) }) {
			want = append(want, name)
		}
	}
	assert.ElementsMatch(t, want, commandLineTables)
	for _, name := range commandLineTables {
		assert.Equal(t, VerdictSafe, tableReviews[name].Verdict, name)
		assert.False(t, tableReviews[name].Private, name)
	}
}
