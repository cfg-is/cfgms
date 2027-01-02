// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package osquery

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	osquerymodule "github.com/cfgis/cfgms/features/modules/extended/osquery"
)

// A person who builds a set with raw queries sees which tables open command lines.
func TestSafeTables_MarkCommandLines(t *testing.T) {
	marked := map[string]bool{}
	for _, table := range SafeTables() {
		marked[table.Name] = table.CommandLines
		if table.CommandLines {
			assert.False(t, table.Private, "%s: private says it already", table.Name)
		}
	}
	for _, name := range []string{"processes", "launchd", "services"} {
		assert.True(t, marked[name], name)
	}
	assert.False(t, marked["uptime"])
}

func TestTableReview_Verdicts(t *testing.T) {
	for name, want := range map[string]osquerymodule.Verdict{
		"uptime":        osquerymodule.VerdictSafe,
		"startup_items": osquerymodule.VerdictSafe,
		"file":          osquerymodule.VerdictRisky,
		"registry":      osquerymodule.VerdictRisky,
		"curl":          osquerymodule.VerdictClosed,
		"programs":      osquerymodule.VerdictRisky,
		"authenticode":  osquerymodule.VerdictClosed,
	} {
		review, ok := tableReview(name)
		require.True(t, ok, name)
		assert.Equal(t, want, review.Verdict, name)
		if want != osquerymodule.VerdictSafe {
			assert.NotEmpty(t, review.Reason, name)
		}
	}
	review, _ := tableReview("programs")
	windows, _ := osquerymodule.ReviewOf("windows", "programs")
	assert.Equal(t, windows.Reason, review.Reason)
	_, ok := tableReview("no_such_table")
	assert.False(t, ok)
}

func TestRisksOf_GroupsPlatformsByReason(t *testing.T) {
	general, _ := osquerymodule.ReviewOf("linux", "file")
	assert.Equal(t, []TableRisk{{Platforms: []string{"darwin", "linux"}, Reason: general.Reason}}, RisksOf("file"))
	assert.Empty(t, RisksOf("curl"))
	assert.Empty(t, RisksOf("uptime"))
	assert.Len(t, RisksOf("registry"), 1)
}

func TestRiskyTables_Catalog(t *testing.T) {
	catalog := map[string]RiskyTable{}
	var names []string
	for _, table := range RiskyTables() {
		catalog[table.Name] = table
		names = append(names, table.Name)
		assert.NotEmpty(t, table.Risks, table.Name)
	}
	assert.Equal(t, osquerymodule.RiskyTables(), names)
	assert.Equal(t, []string{"darwin", "linux"}, catalog["file"].Risks[0].Platforms)
	assert.Equal(t, []string{"windows"}, catalog["file"].ClosedOn)
	assert.Empty(t, catalog["startup_items"].ClosedOn)
	assert.Equal(t, []string{"windows"}, catalog["startup_items"].Risks[0].Platforms)
}
