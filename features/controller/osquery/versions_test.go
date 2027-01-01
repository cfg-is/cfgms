// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package osquery

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	common "github.com/cfgis/cfgms/api/proto/common"
	pkgdna "github.com/cfgis/cfgms/pkg/dna"
	"github.com/cfgis/cfgms/pkg/storage/sqlitefile"
)

// versionCells are the versions that a device reports, each of one program.
var versionCells = []string{
	"1.9", "1.10", "1.10.0", "1.10.1", "159.0.4402.78", "160", "26.06.00.0", "9", "007.1", "1.2.3.4.5.6.7", "0",
	"1:2.30-1ubuntu4", "2.0rc1", "v3.1", "1..2", "1.2.", ".5", "-1", " 1.2", "", strings.Repeat("9", 18), strings.Repeat("9", 19),
}

var notVersions = []string{
	"1:2.30-1ubuntu4", "2.0rc1", "v3.1", "1..2", "1.2.", ".5", "-1", " 1.2", "", strings.Repeat("9", 19),
}

var versionCases = []struct {
	op    Operator
	value string
	want  []string
}{
	{OpGreater, "1.9", []string{"1.10", "1.10.0", "1.10.1", "159.0.4402.78", "160", "26.06.00.0", "9", "007.1", strings.Repeat("9", 18)}},
	{OpLess, "1.10", []string{"1.9", "1.2.3.4.5.6.7", "0"}},
	{OpLess, "1.10.0.0", []string{"1.9", "1.2.3.4.5.6.7", "0"}},
	{OpGreater, "1.10.0", []string{"1.10.1", "159.0.4402.78", "160", "26.06.00.0", "9", "007.1", strings.Repeat("9", 18)}},
	{OpLess, "160", []string{"1.9", "1.10", "1.10.0", "1.10.1", "159.0.4402.78", "26.06.00.0", "9", "007.1", "1.2.3.4.5.6.7", "0"}},
	{OpGreater, "159.0.4402.77", []string{"159.0.4402.78", "160", strings.Repeat("9", 18)}},
	{OpGreater, "9", []string{"159.0.4402.78", "160", "26.06.00.0", strings.Repeat("9", 18)}},
	{OpGreater, "26.6", []string{"159.0.4402.78", "160", strings.Repeat("9", 18)}},
	{OpLess, "26.6.0.1", []string{"1.9", "1.10", "1.10.0", "1.10.1", "26.06.00.0", "9", "007.1", "1.2.3.4.5.6.7", "0"}},
	{OpGreater, "1.2.3.4.5.6", []string{"1.9", "1.10", "1.10.0", "1.10.1", "159.0.4402.78", "160", "26.06.00.0", "9", "007.1", "1.2.3.4.5.6.7", strings.Repeat("9", 18)}},
	{OpLess, "0.0.1", []string{"0"}},
	{OpLess, strings.Repeat("9", 18), []string{"1.9", "1.10", "1.10.0", "1.10.1", "159.0.4402.78", "160", "26.06.00.0", "9", "007.1", "1.2.3.4.5.6.7", "0"}},
}

// versionRow is the row of the program with a version in the answer.
func versionRow(version string) []string { return []string{"program " + version, version, ""} }

func wantedRows(versions []string) [][]string {
	rows := [][]string{}
	for _, version := range versions {
		rows = append(rows, versionRow(version))
	}
	return rows
}

// The same table of cases over the live path, with SQLite in the place of the device, and
// over the stored path.
func TestVersions_LiveAndStoredCompareTheSame(t *testing.T) {
	inventory := pkgdna.SoftwareInventory{Complete: true, Total: len(versionCells)}
	statements := []string{deb, rpm}
	for _, version := range versionCells {
		inventory.Programs = append(inventory.Programs, pkgdna.SoftwareProgram{Name: "program " + version, Version: version})
		statements = append(statements, "INSERT INTO deb_packages VALUES ('program "+version+"', '"+version+"', '')")
	}
	fragment, err := pkgdna.NewFragment(pkgdna.SoftwareFragmentKind, "gatherer", inventory.State())
	require.NoError(t, err)
	dna := &common.DNA{Fragments: []*common.Fragment{fragment}}

	for _, tc := range versionCases {
		t.Run(string(tc.op)+" "+tc.value, func(t *testing.T) {
			filters := []Filter{{"version", tc.op, tc.value}}
			question, err := NewQuestion("software", filters)
			require.NoError(t, err)
			var fromDNA DeviceAnswer
			fromDNA.SetStored(question, &StoredSource{DNA: dna}, NewBudget())
			for source, answer := range map[string]DeviceAnswer{
				"live": askTables(t, "linux", "software", filters, statements...), "stored": fromDNA,
			} {
				assert.Equal(t, DeviceAnswered, answer.Outcome, "%s: %s", source, answer.Reason)
				assert.ElementsMatch(t, wantedRows(tc.want), answer.Rows.Rows, source)
				assert.Equal(t, len(notVersions), answer.NotCompared, source)
				assert.Equal(t, []string{"name", "version", "publisher"}, answer.Rows.Columns, source)
			}
		})
	}
}

func TestQuestion_VersionsInAFilter(t *testing.T) {
	for _, value := range []string{"", "1.2rc1", "1..2", "-1", "1.2.3.4.5.6.7", strings.Repeat("9", 19)} {
		_, err := NewQuestion("software", []Filter{{"version", OpLess, value}})
		var refused *QuestionError
		require.ErrorAs(t, err, &refused, value)
	}
	version := Filter{"version", OpGreater, "1"}
	_, err := NewQuestion("software", []Filter{version, version})
	require.NoError(t, err)
	_, err = NewQuestion("software", []Filter{version, version, version})
	assert.Error(t, err)
}

// A range over versions with another filter: a row counts as not compared only when no
// filter leaves it out.
func TestVersions_RangeWithATextFilter(t *testing.T) {
	setup := []string{deb, rpm, `INSERT INTO deb_packages VALUES
		('editor', '1.9', 'acme-corp'), ('editor', '1.10', 'acme-corp'), ('editor', '1.11rc1', 'acme-corp'),
		('editor', '3.0', 'acme-corp'), ('viewer', '1.10', 'acme-corp'), ('viewer', '2.0~beta', 'acme-corp')`}
	device := askTables(t, "linux", "software", []Filter{
		{"name", OpEquals, "editor"}, {"version", OpGreater, "1.9"}, {"version", OpLess, "3"},
	}, setup...)
	assert.Equal(t, [][]string{{"editor", "1.10", "acme-corp"}}, device.Rows.Rows)
	assert.Equal(t, 1, device.NotCompared)

	device = askTables(t, "linux", "software", []Filter{{"version", OpGreater, "1"}}, deb, rpm)
	assert.Equal(t, DeviceNotAvailable, device.Outcome, "a device without a package manager")
	assert.Zero(t, device.NotCompared)
}

func TestNumbers_RowsThatAreNotCompared(t *testing.T) {
	device := askTables(t, "linux", "processes", []Filter{{"memory_bytes", OpGreater, "10"}},
		`CREATE TABLE processes (pid BIGINT, parent BIGINT, name TEXT, uid BIGINT, state TEXT, resident_size BIGINT)`,
		`INSERT INTO processes VALUES (1, 0, 'a', 0, 'S', 9), (2, 0, 'b', 0, 'S', 11), (3, 0, 'c', 0, 'S', NULL), (4, 0, 'd', 0, 'S', '')`)
	require.Len(t, device.Rows.Rows, 1)
	assert.Equal(t, "2", device.Rows.Rows[0][0])
	assert.Equal(t, 2, device.NotCompared)
}

// The row with the number comes first, so an answer that a limit cuts still has it.
func TestNumbers_TheCountIsTheFirstRow(t *testing.T) {
	q, err := NewQuestion("processes", []Filter{{"memory_bytes", OpGreater, "10"}})
	require.NoError(t, err)
	checked, err := q.LiveQuery("linux")
	require.NoError(t, err)
	db, err := sqlitefile.Open(":memory:")
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, db.Close()) })
	db.SetMaxOpenConns(1)
	for _, statement := range []string{
		`CREATE TABLE processes (pid BIGINT, parent BIGINT, name TEXT, uid BIGINT, state TEXT, resident_size BIGINT)`,
		`INSERT INTO processes VALUES (1, 0, 'a', 0, 'S', 11), (2, 0, 'b', 0, 'S', 12), (3, 0, 'c', 0, 'S', NULL)`,
	} {
		_, err = db.Exec(statement)
		require.NoError(t, err)
	}
	var count int
	require.NoError(t, db.QueryRow("SELECT cfgms_not_compared FROM ("+checked.SQL()+") LIMIT 1").Scan(&count))
	assert.Equal(t, 1, count)
}

// A device can answer with any table. The number stays in its bounds, and a row that a
// filter over versions leaves out is not shown.
func TestSetLive_NotComparedOfADevice(t *testing.T) {
	q, err := NewQuestion("software", []Filter{{"version", OpGreater, "2"}})
	require.NoError(t, err)
	columns := []string{"cfgms_cfgms_cannot_tell", "cfgms_name", "cfgms_not_compared", "cfgms_publisher", "cfgms_version"}
	var device DeviceAnswer
	device.SetLive(q, &Answer{Columns: columns, Rows: [][]string{
		{"", "a", "0", "", "3"}, {"", "b", "0", "", "1"}, {"", "c", "-5", "", "2.1"}, {"", "d", "many", "", "9"},
		{"", "e", "0", "", "2rc1"}, {"", "", "7", "", ""},
	}}, nil, time.Now())
	assert.Equal(t, DeviceAnswered, device.Outcome)
	assert.Equal(t, Table{Columns: []string{"name", "publisher", "version"}, Rows: [][]string{{"a", "", "3"}}}, device.Rows)
	assert.Equal(t, 8, device.NotCompared)

	for _, count := range []string{"99999999999", strings.Repeat("9", 40)} {
		var large DeviceAnswer
		large.SetLive(q, &Answer{Columns: columns, Rows: [][]string{{"", "", count, "", ""}, {"", "", "5", "", ""}}}, nil, time.Now())
		assert.Equal(t, maxNotCompared, large.NotCompared, count)
		assert.Empty(t, large.Rows.Rows)
	}
	for _, name := range []string{"version", "cfgms_"} {
		var wrong DeviceAnswer
		wrong.SetLive(q, &Answer{Columns: []string{"cfgms_not_compared", "cfgms_version", name}, Rows: [][]string{{"0", "1", "9"}}}, nil, time.Now())
		assert.Equal(t, DeviceFailed, wrong.Outcome, name)
		assert.Empty(t, wrong.Rows.Rows, name)
	}

	var raw DeviceAnswer
	raw.SetLive(Question{}, &Answer{Columns: []string{"cfgms_not_compared"}, Rows: [][]string{{"4"}}}, nil, time.Now())
	assert.Equal(t, [][]string{{"4"}}, raw.Rows.Rows, "a raw query names its own columns")
	assert.Zero(t, raw.NotCompared)
}

func TestSummarize_AddsTheRowsThatWereNotCompared(t *testing.T) {
	sum := Summarize([]DeviceAnswer{{Outcome: DeviceAnswered, NotCompared: 2}, {Outcome: DevicePartial, NotCompared: 3}}, 0)
	assert.Equal(t, 5, sum.NotCompared)
}
