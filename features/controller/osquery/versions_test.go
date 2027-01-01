// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package osquery

import (
	"slices"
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
	{OpLess, "0", nil},
	{OpGreater, "1.2.3.4.5.6.6", []string{"1.9", "1.10", "1.10.0", "1.10.1", "159.0.4402.78", "160", "26.06.00.0", "9", "007.1", "1.2.3.4.5.6.7", strings.Repeat("9", 18)}},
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
	for _, value := range []string{"", "1.2rc1", "1..2", "-1", strings.Repeat("9", 19)} {
		_, err := NewQuestion("software", []Filter{{"version", OpLess, value}})
		var refused *QuestionError
		require.ErrorAs(t, err, &refused, value)
	}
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

const processTable = `CREATE TABLE processes (pid TEXT, parent BIGINT, name TEXT, uid BIGINT, state TEXT, resident_size TEXT)`

// Each cell of the filter cases in a column of numbers, over the live path.
func TestNumbers_LiveAnswerIsWhatTheControllerDecides(t *testing.T) {
	setup := []string{processTable}
	for _, cell := range filterCells {
		setup = append(setup, "INSERT INTO processes VALUES ("+quoted(cell)+", 0, '', 0, '', '')")
	}
	for _, tc := range filterCases {
		if !tc.op.numeric() {
			continue
		}
		filters := []Filter{{"pid", tc.op, tc.value}}
		q, err := NewQuestion("processes", filters)
		require.NoError(t, err)
		want, notCompared := []string{}, 0
		for _, cell := range filterCells {
			if matches(t, q, map[string]string{"pid": cell}) {
				want = append(want, cell)
			} else if !isNumber(cell) {
				notCompared++
			}
		}
		device := askTables(t, "linux", "processes", filters, setup...)
		got := []string{}
		for _, row := range device.Rows.Rows {
			got = append(got, row[0])
		}
		assert.ElementsMatch(t, want, got, "%s %s", tc.op, tc.value)
		assert.Equal(t, notCompared, device.NotCompared, "%s %s", tc.op, tc.value)
	}
}

// Filters over several columns of numbers: a row counts as not compared only when none of
// them leaves it out.
func TestNumbers_FiltersOnSeveralColumns(t *testing.T) {
	device := askTables(t, "linux", "processes", []Filter{
		{"memory_bytes", OpGreater, "10"}, {"pid", OpGreater, "1"}, {"parent_pid", OpLess, "9"}, {"user_id", OpLess, "5"},
	}, processTable, `INSERT INTO processes VALUES
		(1, 0, 'a', 0, 'S', 99), (2, 0, 'b', 0, 'S', 11), (3, 0, 'c', 0, 'S', NULL), (4, 0, 'd', 0, 'S', ''),
		(5, 9, 'e', 0, 'S', ''), (6, 0, 'f', 0, 'S', 9), (7, 0, 'g', -1, 'S', 12), (8, 0, 'h', 6, 'S', 'x')`)
	names := []string{}
	for _, row := range device.Rows.Rows {
		names = append(names, row[slices.Index(device.Rows.Columns, "name")])
	}
	assert.ElementsMatch(t, []string{"b", "g"}, names)
	assert.Equal(t, 2, device.NotCompared)
}

// Versions that are in no order come last in the answer of a device, so a limit on the
// rows cuts them first.
func TestVersions_RowsThatAreNotComparedComeLast(t *testing.T) {
	q, err := NewQuestion("software", []Filter{{"version", OpGreater, "1"}})
	require.NoError(t, err)
	checked, err := q.LiveQuery("linux")
	require.NoError(t, err)
	db, err := sqlitefile.Open(":memory:")
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, db.Close()) })
	db.SetMaxOpenConns(1)
	for _, statement := range []string{deb, rpm, `INSERT INTO deb_packages VALUES
		('a', '1:2-3', ''), ('b', '2.0', ''), ('c', '2rc1', ''), ('d', '3.1', '')`} {
		_, err = db.Exec(statement)
		require.NoError(t, err)
	}
	rows, err := db.Query("SELECT version FROM (" + checked.SQL() + ")")
	require.NoError(t, err)
	defer func() { assert.NoError(t, rows.Close()) }()
	var versions []string
	for rows.Next() {
		var version string
		require.NoError(t, rows.Scan(&version))
		versions = append(versions, version)
	}
	require.NoError(t, rows.Err())
	require.Len(t, versions, 4)
	assert.ElementsMatch(t, []string{"2.0", "3.1"}, versions[:2])
}

// The controller judges each row of a device that a filter with greater or less is about.
func TestSetLive_JudgesTheRowsOfADevice(t *testing.T) {
	q, err := NewQuestion("software", []Filter{{"version", OpGreater, "2"}})
	require.NoError(t, err)
	rows := func() [][]string {
		return [][]string{{"", "a", "3"}, {"", "b", "1"}, {"", "c", "2rc1"}, {"", "d", ""}, {"", "e", "2.0.1"}}
	}
	columns := []string{unableColumn, "name", "version"}
	var device DeviceAnswer
	device.SetLive(q, &Answer{Columns: columns, Rows: rows()}, nil, time.Now())
	assert.Equal(t, DeviceAnswered, device.Outcome)
	assert.Equal(t, Table{Columns: []string{"name", "version"}, Rows: [][]string{{"a", "3"}, {"e", "2.0.1"}}}, device.Rows)
	assert.Equal(t, 2, device.NotCompared)

	for _, other := range []Question{{}, {Kind: "software", Filters: []Filter{{"name", OpEquals, "a"}}}} {
		var all DeviceAnswer
		all.SetLive(other, &Answer{Columns: columns[1:], Rows: [][]string{{"a", "3"}, {"b", "1"}}}, nil, time.Now())
		assert.Len(t, all.Rows.Rows, 2, "%v", other)
		assert.Zero(t, all.NotCompared)
	}
}

func TestSummarize_AddsTheRowsThatWereNotCompared(t *testing.T) {
	sum := Summarize([]DeviceAnswer{{Outcome: DeviceAnswered, NotCompared: 2}, {Outcome: DevicePartial, NotCompared: 3}}, 0)
	assert.Equal(t, 5, sum.NotCompared)
}
