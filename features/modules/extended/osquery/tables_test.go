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

var verdictNames = map[Verdict]string{VerdictClosed: "closed", VerdictRisky: "risky", VerdictSafe: "safe"}

func entryProblems(name string, review TableReview, table schemaTable) []string {
	var problems []string
	if review.Verdict != VerdictSafe && review.Reason == "" {
		problems = append(problems, name+": "+verdictNames[review.Verdict]+" without a reason")
	}
	if review.Verdict == VerdictClosed {
		return problems
	}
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
		"empty entry":            {func(m map[string]TableReview) { m["uptime"] = TableReview{} }, "uptime: closed without a reason"},
		"risky without a reason": {func(m map[string]TableReview) { m["uptime"] = TableReview{Verdict: VerdictRisky} }, "uptime: risky without a reason"},
		"risky steering column":  {func(m map[string]TableReview) { m["registry"] = TableReview{Verdict: VerdictRisky, Reason: "x"} }, "registry.key: steering column without a decision"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			reviews := maps.Clone(tableReviews)
			tt.change(reviews)
			assert.Equal(t, []string{tt.want}, reviewProblems(reviews, schema))
		})
	}
}

// platformProblems says where a platform entry is not as strict as the general one.
func platformProblems(general, entry TableReview) []string {
	var problems []string
	if entry.Verdict > general.Verdict {
		problems = append(problems, "more open verdict")
	}
	if entry.Verdict == VerdictClosed {
		return problems
	}
	if general.Paths && !entry.Paths {
		problems = append(problems, "not marked for paths")
	}
	if general.Opens != opensNothing && entry.Opens != general.Opens {
		problems = append(problems, "another mark for opened files")
	}
	for _, c := range general.NoName {
		if !slices.Contains(entry.NoName, c) {
			problems = append(problems, c+" may be named")
		}
	}
	for _, c := range general.NoRead {
		if !slices.Contains(entry.NoRead, c) && !slices.Contains(entry.NoName, c) {
			problems = append(problems, c+" may be read")
		}
	}
	for _, c := range general.Number {
		if !slices.Contains(entry.Number, c) && !slices.Contains(entry.NoName, c) {
			problems = append(problems, c+" may be compared with a text")
		}
	}
	for _, c := range entry.Accepted {
		if !slices.Contains(general.Accepted, c) {
			problems = append(problems, c+" is accepted")
		}
	}
	return problems
}

func TestPlatformEntriesAreOnlyStricter(t *testing.T) {
	assert.Less(t, VerdictClosed, VerdictRisky)
	assert.Less(t, VerdictRisky, VerdictSafe)
	for platform, reviews := range platformReviews {
		for name, review := range reviews {
			assert.Empty(t, platformProblems(tableReviews[name], review), "%s on %s", name, platform)
		}
	}
	assert.Equal(t, []string{"more open verdict"}, platformProblems(TableReview{Verdict: VerdictRisky}, TableReview{Verdict: VerdictSafe}))
	assert.Equal(t, []string{"pid may be compared with a text"},
		platformProblems(TableReview{Verdict: VerdictSafe, Number: []string{"pid"}}, TableReview{Verdict: VerdictSafe}))
	assert.Equal(t, []string{"path may be named"},
		platformProblems(TableReview{Verdict: VerdictSafe, NoName: []string{"path"}}, TableReview{Verdict: VerdictRisky}))
	assert.Equal(t, []string{"not marked for paths"},
		platformProblems(TableReview{Verdict: VerdictRisky, Paths: true}, TableReview{Verdict: VerdictRisky}))
}

func TestRiskyTables(t *testing.T) {
	risky := RiskyTables()
	assert.True(t, slices.IsSorted(risky))
	assert.Contains(t, risky, "file")
	assert.Contains(t, risky, "startup_items")
	assert.Contains(t, SafeTables(), "startup_items")
	assert.NotContains(t, risky, "curl")
	assert.Contains(t, risky, "programs")
	assert.NotContains(t, risky, "uptime")

	assert.Equal(t, []string{"darwin", "linux"}, RiskyOn("File"))
	assert.Equal(t, []string{"windows"}, RiskyOn("startup_items"))
	assert.Equal(t, []string{"linux"}, RiskyOn("groups"))
	assert.Equal(t, []string{"windows"}, RiskyOn("programs"))
	assert.Equal(t, []string{"darwin", "linux", "windows"}, RiskyOn("ycloud_instance_metadata"))
	assert.Empty(t, RiskyOn("curl"))
	assert.Empty(t, RiskyOn("no_such_table"))

	assert.Equal(t, []string{"darwin", "linux", "windows"}, ExistsOn("File"))
	assert.Equal(t, []string{"windows"}, ExistsOn("programs"))
	assert.Empty(t, ExistsOn("no_such_table"))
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
	assert.Len(t, RiskyTables(), 65)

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

	review, ok = ReviewOf("linux", "processes")
	require.True(t, ok)
	require.Equal(t, []string{"pid"}, review.Number)
	review.Number[0] = "changed"
	assert.Equal(t, []string{"pid"}, tableReviews["processes"].Number, "ReviewOf must return a copy")

	review, ok = ReviewOf("windows", "Startup_items")
	require.True(t, ok)
	assert.Equal(t, TableReview{Verdict: VerdictRisky, Reason: reasonUserPath}, review)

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

// Every column that QueryColumns lists passes the check, and a safe table has one.
func TestQueryColumns_PassTheCheck(t *testing.T) {
	for _, platform := range []string{"darwin", "linux", "windows"} {
		for _, table := range TablesForPlatform(platform) {
			columns := QueryColumns(platform, table)
			require.NotEmpty(t, columns, "%s on %s", table, platform)
			for _, column := range columns {
				_, err := CheckQuery(platform, []string{table}, "SELECT t."+column+" FROM "+table+" AS t")
				assert.NoError(t, err, "%s.%s on %s", table, column, platform)
			}
		}
	}
	for _, table := range RiskyTables() {
		for _, platform := range RiskyOn(table) {
			columns := OpenedColumns(platform, table)
			require.NotEmpty(t, columns, "%s on %s", table, platform)
			for _, column := range columns {
				_, err := CheckQuery(platform, []string{table}, "SELECT t."+column+" FROM "+table+" AS t", table)
				assert.NoError(t, err, "%s.%s on %s", table, column, platform)
			}
		}
	}
	assert.Empty(t, OpenedColumns("linux", "uptime"), "safe")
	assert.Empty(t, OpenedColumns("linux", "curl"), "closed")
	assert.NotContains(t, QueryColumns("windows", "processes"), "path")
	assert.Contains(t, QueryColumns("linux", "processes"), "path")
	assert.NotContains(t, QueryColumns("linux", "processes"), "pid_with_namespace")
	assert.Empty(t, QueryColumns("linux", "file"), "risky")
	assert.Empty(t, QueryColumns("linux", "curl"), "closed")
	assert.Empty(t, QueryColumns("windows", "deb_packages"), "another platform")
	assert.Empty(t, QueryColumns("linux", "no_such_table"))
}
