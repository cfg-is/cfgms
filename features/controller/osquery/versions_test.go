// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package osquery

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	common "github.com/cfgis/cfgms/api/proto/common"
	pkgdna "github.com/cfgis/cfgms/pkg/dna"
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
