// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package osquery_test

import (
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/controller/osquery"
	osquerymodule "github.com/cfgis/cfgms/features/modules/extended/osquery"
)

func rawTables(names ...string) osquery.RawTableList { return osquery.NewRawTableList(names) }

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

func TestRawTables_ListsWhatAQueryMayName(t *testing.T) {
	tables := osquery.RawTables([]string{"uptime", "npm_packages", "file", "no_such_table"})
	require.Len(t, tables, 2)
	assert.Equal(t, "npm_packages", tables[0].Name)
	assert.NotContains(t, tables[0].Platforms, "windows", "risky there")
	assert.Contains(t, tables[0].Columns, "name")
	assert.NotContains(t, tables[0].Columns, "directory", "a query may not name it")
	assert.Equal(t, "uptime", tables[1].Name)
	assert.Equal(t, []string{"darwin", "linux", "windows"}, tables[1].Platforms)
	assert.Equal(t, []string{"days", "hours", "minutes", "seconds", "total_seconds"}, tables[1].Columns)

	none := osquery.RawTables(nil)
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

func TestAuditText(t *testing.T) {
	assert.Equal(t, osquery.QueryText{Parts: []string{"SELECT days_FROM uptime"}}, osquery.AuditText("SELECT days\nFROM uptime"))

	exact := osquery.AuditText(strings.Repeat("x", 2000))
	assert.Len(t, strings.Join(exact.Parts, ""), 2000)
	assert.False(t, exact.Cut)

	// 3 bytes for each rune: neither 1000 nor 2000 is at a border.
	long := osquery.AuditText(strings.Repeat("\u20ac", 700))
	assert.True(t, long.Cut)
	assert.False(t, long.Redacted)
	assert.Equal(t, strings.Repeat("\u20ac", 666), strings.Join(long.Parts, ""))
	for _, part := range long.Parts {
		assert.True(t, utf8.ValidString(part))
		assert.LessOrEqual(t, len(part), 1000)
	}

	// A value that starts in one part and ends in the next is redacted as a whole.
	secret := osquery.AuditText(strings.Repeat("x", 985) + " password=" + strings.Repeat("s3cret", 5) + ", y")
	assert.True(t, secret.Redacted)
	text := strings.Join(secret.Parts, "")
	assert.NotContains(t, text, "s3cret")
	assert.Contains(t, text, "password=[REDACTED], y")

	assert.Equal(t, osquery.QueryText{Parts: []string{}}, osquery.AuditText(""))
}
