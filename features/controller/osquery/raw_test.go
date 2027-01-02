// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package osquery_test

import (
	"context"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/controller/osquery"
	osquerymodule "github.com/cfgis/cfgms/features/modules/extended/osquery"
	"github.com/cfgis/cfgms/pkg/audit"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
)

func rawTables(names ...string) osquery.RawTableList { return osquery.NewRawTableList(names, nil) }

func TestCheckRaw_EachTargetHasItsOwnTables(t *testing.T) {
	uptime, users := rawTables("uptime"), rawTables("users")
	checks, passed, err := osquery.CheckRaw("SELECT username\n  FROM users", []osquery.RawTarget{
		{Platform: "linux", Tables: uptime}, {Platform: "linux", Tables: users}, {Tables: users},
		{Platform: "linux", Tables: users}, {Platform: "plan9", Tables: users}, {Platform: "linux"},
		{Platform: "linux", Tables: rawTables("users")},
	})
	require.NoError(t, err)
	require.Len(t, checks, 7)
	assert.Equal(t, []string{"users"}, passed.Tables())
	assert.Equal(t, "SELECT username FROM users", passed.SQL())
	assert.ErrorIs(t, checks[0].Err, osquerymodule.ErrQueryRefused)
	assert.Contains(t, checks[0].Err.Error(), "users is not in your set of tables")
	assert.Nil(t, checks[0].Query)
	require.NoError(t, checks[1].Err)
	assert.Equal(t, "SELECT username FROM users", checks[1].Query.SQL())
	assert.ErrorIs(t, checks[2].Err, osquery.ErrPlatformUnknown)
	assert.Same(t, checks[1].Query, checks[3].Query, "one check for each distinct pair")
	assert.Same(t, checks[1].Query, checks[6].Query, "an equal list of another tenant")
	assert.ErrorIs(t, checks[4].Err, osquerymodule.ErrQueryRefused)
	assert.ErrorIs(t, checks[5].Err, osquerymodule.ErrQueryRefused, "without a table nothing passes")
}

// The tables of two targets never add up: a join needs both in one list.
func TestCheckRaw_NoUnionOverTheTargets(t *testing.T) {
	const join = "SELECT u.username, t.days FROM users u CROSS JOIN uptime t"
	_, _, err := osquery.CheckRaw(join, []osquery.RawTarget{
		{Platform: "linux", Tables: rawTables("uptime")}, {Platform: "linux", Tables: rawTables("users")},
	})
	assert.ErrorIs(t, err, osquerymodule.ErrQueryRefused)
	_, passed, err := osquery.CheckRaw(join, []osquery.RawTarget{{Platform: "linux", Tables: rawTables("uptime", "users")}})
	require.NoError(t, err)
	assert.Equal(t, []string{"uptime", "users"}, passed.Tables())
}

func TestCheckRaw_RefusedForEveryTarget(t *testing.T) {
	for name, targets := range map[string][]osquery.RawTarget{
		"one platform":              {{Platform: "linux", Tables: rawTables("uptime")}},
		"and one that is not known": {{Tables: rawTables("uptime")}, {Platform: "linux", Tables: rawTables("uptime")}},
		"no platform is known":      {{Tables: rawTables("uptime")}},
	} {
		for _, sql := range []string{"", strings.Repeat(" ", 9000), "DROP TABLE uptime", "SELECT username FROM users", "SELECT 1"} {
			checks, passed, err := osquery.CheckRaw(sql, targets)
			assert.ErrorIs(t, err, osquerymodule.ErrQueryRefused, "%s: %.40q", name, sql)
			assert.Nil(t, checks)
			assert.Nil(t, passed)
		}
	}
	checks, passed, err := osquery.CheckRaw("SELECT days FROM uptime", nil)
	require.Error(t, err, "without a target")
	assert.NotErrorIs(t, err, osquerymodule.ErrQueryRefused)
	assert.Nil(t, checks)
	assert.Nil(t, passed)

	// deb_packages exists on Linux only, so a device without a known platform may have it.
	checks, passed, err = osquery.CheckRaw("SELECT name FROM deb_packages", []osquery.RawTarget{{Tables: rawTables("uptime")}, {Tables: rawTables("deb_packages")}})
	require.NoError(t, err)
	assert.ErrorIs(t, checks[0].Err, osquery.ErrPlatformUnknown)
	assert.Equal(t, []string{"deb_packages"}, passed.Tables())
}

// A check that could not be made is no refusal: the query can pass the next time.
func TestCheckRaw_ACheckThatCouldNotBeMade(t *testing.T) {
	const sql = "SELECT days FROM uptime"
	tables, other := rawTables("uptime"), rawTables("users")
	checks := 0
	check := func(platform string, names []string, sql string, opened ...string) (*osquerymodule.CheckedQuery, error) {
		checks++
		if platform == "windows" {
			return nil, osquerymodule.ErrCheckFailed
		}
		return osquerymodule.CheckQuery(platform, names, sql, opened...)
	}
	windows, linux := osquery.RawTarget{Platform: "windows", Tables: tables}, osquery.RawTarget{Platform: "linux", Tables: tables}
	refused := osquery.RawTarget{Platform: "linux", Tables: other}

	got, passed, err := osquery.CheckRawWith(check, sql, []osquery.RawTarget{windows, linux, refused, windows})
	require.NoError(t, err)
	require.NotNil(t, passed)
	assert.Equal(t, 3, checks, "each pair is checked once")
	assert.Equal(t, []osquery.QueryCheck{{Err: osquerymodule.ErrCheckFailed}, {Query: passed}, got[2], {Err: osquerymodule.ErrCheckFailed}}, got)
	assert.ErrorIs(t, got[2].Err, osquerymodule.ErrQueryRefused)

	for name, targets := range map[string][]osquery.RawTarget{
		"after a refusal":      {refused, windows},
		"before a refusal":     {windows, refused},
		"no platform is known": {{Tables: other}},
	} {
		got, passed, err := osquery.CheckRawWith(check, sql, targets)
		require.ErrorIs(t, err, osquerymodule.ErrCheckFailed, name)
		assert.NotErrorIs(t, err, osquerymodule.ErrQueryRefused, name)
		assert.Nil(t, got, name)
		assert.Nil(t, passed, name)
	}
}

func TestRawTables_ListsWhatAQueryMayName(t *testing.T) {
	tables := osquery.RawTables([]string{"uptime", "npm_packages", "file", "no_such_table"}, nil)
	require.Len(t, tables, 2)
	assert.Equal(t, "npm_packages", tables[0].Name)
	assert.NotContains(t, tables[0].Platforms, "windows", "risky there")
	assert.Contains(t, tables[0].Columns, "name")
	assert.NotContains(t, tables[0].Columns, "directory", "a query may not name it")
	assert.Equal(t, "uptime", tables[1].Name)
	assert.Equal(t, []string{"darwin", "linux", "windows"}, tables[1].Platforms)
	assert.Equal(t, []string{"days", "hours", "minutes", "seconds", "total_seconds"}, tables[1].Columns)

	none := osquery.RawTables(nil, nil)
	assert.NotNil(t, none)
	assert.Empty(t, none)
}

func TestColumnsOf_IsTheUnionInTheOrderOfTheEntries(t *testing.T) {
	entry := func(rows int, columns ...string) osquery.DeviceAnswer {
		return osquery.DeviceAnswer{Rows: osquery.Table{Columns: columns, Rows: make([][]string, rows)}}
	}
	assert.Equal(t, []string{"b", "a", "c"},
		osquery.ColumnsOf([]osquery.DeviceAnswer{entry(1, "b", "a"), entry(0, "x"), entry(2, "a", "c")}))
	assert.NotNil(t, osquery.ColumnsOf(nil))
}

// storedText gives the parts to a real audit manager with a durable store, and returns
// them as the record holds them.
func storedText(t *testing.T, text osquery.QueryText) []string {
	t.Helper()
	ctx := context.Background()
	manager, err := audit.NewManager(pkgtesting.SetupTestStorage(t).GetAuditStore(), "raw-query-test")
	require.NoError(t, err)
	t.Cleanup(func() { _ = manager.Stop(ctx) })
	require.NoError(t, manager.RecordEventDurable(ctx, audit.NewEventBuilder().Tenant("msp").
		Type(business.AuditEventSystemAccess).Action("fleet.question").User("u", business.AuditUserTypeHuman).
		Resource("raw_query", "raw", "").Detail("query", text.Parts)))
	entries, err := manager.QueryEntries(ctx, &business.AuditFilter{})
	require.NoError(t, err)
	require.Len(t, entries, 1)
	stored := []string{}
	for _, part := range entries[0].Details["query"].([]any) {
		stored = append(stored, part.(string))
	}
	return stored
}

func TestAuditText_TheStoreTakesOutNoMoreThanALiteral(t *testing.T) {
	const from = "SELECT 1 FROM t WHERE a = '"
	x := strings.Repeat("x", 3000)
	euro := strings.Repeat("\u20ac", 900) // 3 bytes each: 1000 is at no border
	for name, c := range map[string]struct {
		sql, stored string // stored is empty when it is the same
		redacted    bool
	}{
		"plain":             {"SELECT days , hours FROM uptime", "", false},
		"secret in literal": {from + "auth=abc' AND b = 'c' AND d > 2", from + "auth=[REDACTED]' AND b = 'c' AND d > 2", true},
		"alias":             {"SELECT days AS token FROM uptime GROUP BY days HAVING token = 1 AND max ( hours ) > 2", "", false},
		"alias twice":       {"SELECT days AS token FROM uptime WHERE token == 1 AND token >= 2 AND hours != 3", "", false},
		"alias and literal": {"SELECT a AS token FROM t WHERE token = 'x' AND b = 2", "", false},
		"long literal":      {from + x + "' AND b = 'y' AND c > 1", "", false},
		"long with secret":  {from + x[:995] + " password=s3cret" + x + "' AND b = 2", from + x[:995] + " password=[REDACTED]' AND b = 2", true},
		"many secrets":      {from + strings.Repeat("auth=a,", 1000) + "' AND b = 2", from + strings.Repeat("auth=[REDACTED],", 1000) + "' AND b = 2", true},
		"multi-byte":        {from + euro + "' AND b = '\u00e9'", "", false},
		"escapes": {from + "it''s token=a''b' AND b = '''' AND c = '' AND d = 1",
			from + "it''s token=[REDACTED]' AND b = '''' AND c = '' AND d = 1", true},
		"a key before an escape": {"SELECT a AS token FROM t WHERE a = 'x''' AND token = 1 AND b = 2", "", false},
		"double quotes":          {from + `{"token":"a,b" , "c":"d"}' AND e = 1`, from + `{"token":[REDACTED], "c":"d"}' AND e = 1`, true},
		"the mark itself":        {from + x[:995] + "[REDACTED]" + x[:20] + "' AND b = 2", "", false},
		"long outside":           {"SELECT " + strings.Repeat("days , ", 400) + "hours FROM uptime", "", false},
		"empty":                  {"", "", false},
	} {
		text := osquery.AuditText(c.sql)
		stored := storedText(t, text)
		want := c.stored
		if want == "" {
			want = c.sql
		}
		assert.Equal(t, want, strings.Join(stored, ""), name)
		assert.Equal(t, c.redacted, text.Redacted, name)
		assert.Equal(t, text.Parts, stored, "%s: the store changes no part", name)
		for _, part := range stored {
			assert.True(t, utf8.ValidString(part), name)
			assert.NotEmpty(t, part, name)
			assert.LessOrEqual(t, len(part), 1000, name)
			assert.Equal(t, strings.Count(part, "[RED"), strings.Count(part, "[REDACTED]"), "%s: no border in the mark", name)
		}
	}
}
