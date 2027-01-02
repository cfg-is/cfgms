// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package osquery

import (
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	osquerymodule "github.com/cfgis/cfgms/features/modules/extended/osquery"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

func shippedSet(t *testing.T, id string) *business.QuerySet {
	t.Helper()
	set, ok := ShippedQuerySet(id)
	require.True(t, ok, id)
	return set
}

func TestShippedQuerySets(t *testing.T) {
	require.Len(t, ShippedQuerySets(), 3)
	minimal, agent, all := shippedSet(t, "minimal-technician"), shippedSet(t, "agent-default"), shippedSet(t, "all")

	for _, table := range osquerymodule.SafeTables() {
		review, ok := tableReview(table)
		require.True(t, ok)
		assert.Equal(t, review.Minimal, slices.Contains(minimal.Tables, table), "minimal %s", table)
		assert.Equal(t, !review.Private, slices.Contains(agent.Tables, table), "agent %s", table)
	}
	assert.Equal(t, osquerymodule.SafeTables(), all.Tables)
	assert.False(t, minimal.AllowRaw)
	assert.False(t, agent.AllowRaw)
	assert.True(t, all.AllowRaw)
	assert.Len(t, all.FactKinds, len(FactKinds()))

	for _, set := range []*business.QuerySet{minimal, agent, all} {
		assert.Subset(t, set.FactKinds, storedKindNames, set.ID)
		for _, kind := range FactKinds() {
			assert.Equal(t, (set.AllowRaw || !kind.Private) && len(missingTables(kind, set.Tables)) == 0, slices.Contains(set.FactKinds, kind.Name),
				"%s %s", set.ID, kind.Name)
		}
		assert.Equal(t, set, Effective(set), "a shipped set is its own effective set")
	}
	assert.Contains(t, minimal.FactKinds, "software")
	assert.NotContains(t, minimal.FactKinds, "processes")
	assert.Contains(t, agent.FactKinds, "processes")
}

func TestEffective_CutsWithTheSafeList(t *testing.T) {
	stored := &business.QuerySet{
		ID:        "custom",
		Tables:    []string{"processes", "curl", "gone_table", "uptime"},
		FactKinds: []string{"processes", "listening_ports", "uptime", "os", "gone_kind"},
	}
	effective := Effective(stored)
	assert.Equal(t, []string{"processes", "uptime"}, effective.Tables)
	assert.Equal(t, []string{"processes", "uptime", "os"}, effective.FactKinds)
	assert.Len(t, stored.Tables, 4, "the stored set is not changed")
}

func TestValidateQuerySet(t *testing.T) {
	long := func(n int) []string { return slices.Repeat([]string{"uptime"}, n) }
	for name, tt := range map[string]struct {
		set  business.QuerySet
		want string
	}{
		"shipped id":        {business.QuerySet{ID: "all", Name: "x"}, "all is a shipped query set"},
		"shipped name":      {business.QuerySet{Name: "Agent-Default"}, "agent-default is a shipped query set"},
		"imitated name":     {business.QuerySet{Name: "Minimal_technician."}, "minimal-technician is a shipped query set"},
		"spaced name":       {business.QuerySet{Name: "agent  default"}, "agent-default is a shipped query set"},
		"other letters":     {business.QuerySet{Name: "\u0430ll"}, "only ASCII letters"},
		"hidden mark":       {business.QuerySet{Name: "all\u200b"}, "only ASCII letters"},
		"leading mark":      {business.QuerySet{Name: "-all"}, "only ASCII letters"},
		"no name":           {business.QuerySet{}, "only ASCII letters"},
		"unknown kind":      {business.QuerySet{Name: "x", FactKinds: []string{"registry"}}, `unknown fact kind "registry"`},
		"unreviewed":        {business.QuerySet{Name: "x", Tables: []string{"no_such_table"}}, `"no_such_table" was not reviewed`},
		"upper case":        {business.QuerySet{Name: "x", Tables: []string{"Uptime"}}, `"Uptime" was not reviewed`},
		"closed":            {business.QuerySet{Name: "x", Tables: []string{"curl"}}, "table curl is closed: sends a request"},
		"closed, opened":    {business.QuerySet{Name: "x", Tables: []string{"curl"}, Openings: []business.QuerySetOpening{{Table: "curl"}}}, "table curl is closed"},
		"risky":             {business.QuerySet{Name: "x", Tables: []string{"file"}}, "table file is risky: shows the facts of any file or folder the query names"},
		"risky, no opening": {business.QuerySet{Name: "x", Tables: []string{"file"}}, "; a person with the permission to open risky tables must open it for this set"},
		"programs":          {business.QuerySet{Name: "x", Tables: []string{"programs"}}, "table programs is risky: opens a path that a local user can choose"},
		"missing table":     {business.QuerySet{Name: "x", FactKinds: []string{"listening_ports"}, Tables: []string{"listening_ports"}}, "not in the set: processes"},
		"too many tables":   {business.QuerySet{Name: "x", Tables: long(1000)}, "at most"},
		"too many kinds":    {business.QuerySet{Name: "x", FactKinds: long(100)}, "at most"},
	} {
		t.Run(name, func(t *testing.T) {
			err := ValidateQuerySet(&tt.set)
			var content *QuerySetContentError
			require.ErrorAs(t, err, &content)
			assert.Contains(t, err.Error(), tt.want)
		})
	}

	err := ValidateQuerySet(&business.QuerySet{Name: "x", Tables: []string{strings.Repeat("a", 5000)}})
	require.Error(t, err)
	assert.Less(t, len(err.Error()), 200, "a long word is cut")

	set := &business.QuerySet{Name: "x", Tables: []string{"uptime", "processes", "uptime"}, FactKinds: []string{"uptime", "os", "uptime"}}
	require.NoError(t, ValidateQuerySet(set))
	assert.Equal(t, []string{"processes", "uptime"}, set.Tables)
	assert.Equal(t, []string{"os", "uptime"}, set.FactKinds)
}

// The source columns that hold a command line, arguments or script text are
// found in the queries of the registry, so a new kind that reads one cannot
// reach a shipped set without raw queries.
func TestShippedQuerySets_NoCommandTextWithoutRaw(t *testing.T) {
	typed := regexp.MustCompile(`\b(cmdline|action|command|args|program_arguments|script|script_text)\b`)
	path := regexp.MustCompile(`\bpath\b`)
	for _, set := range []*business.QuerySet{shippedSet(t, "minimal-technician"), shippedSet(t, "agent-default")} {
		require.NotEmpty(t, set.FactKinds)
		for _, name := range set.FactKinds {
			kind, err := LookupFactKind(name)
			require.NoError(t, err)
			for platform, live := range kind.Live {
				assert.NotRegexp(t, typed, live.SQL, "%s: %s on %s", set.ID, name, platform)
				if slices.Contains(live.Tables, "services") || slices.Contains(live.Tables, "startup_items") {
					assert.NotRegexp(t, path, live.SQL, "%s: %s on %s", set.ID, name, platform)
				}
			}
		}
	}
	for _, name := range []string{"process_command_lines", "startup_items", "scheduled_tasks"} {
		assert.Contains(t, shippedSet(t, "all").FactKinds, name)
	}
}

func TestShippedQuerySets_HoldNoRiskyTable(t *testing.T) {
	riskyOnly := slices.DeleteFunc(osquerymodule.RiskyTables(), func(name string) bool {
		return slices.Contains(osquerymodule.SafeTables(), name)
	})
	require.NotEmpty(t, riskyOnly)
	for _, set := range ShippedQuerySets() {
		assert.Empty(t, set.Openings, set.ID)
		assert.Empty(t, OpenedTables(set), set.ID)
		for _, table := range riskyOnly {
			assert.NotContains(t, set.Tables, table, set.ID)
		}
	}
}

func TestEffective_RiskyTablesNeedAnOpening(t *testing.T) {
	stored := &business.QuerySet{
		ID:       "custom",
		Tables:   []string{"curl", "file", "hash", "startup_items", "uptime"},
		Openings: []business.QuerySetOpening{{Table: "curl"}, {Table: "file"}, {Table: "registry"}, {Table: "startup_items"}, {Table: "uptime"}},
	}
	effective := Effective(stored)
	assert.Equal(t, []string{"file", "startup_items", "uptime"}, effective.Tables)
	assert.Equal(t, []business.QuerySetOpening{{Table: "file"}, {Table: "startup_items"}}, effective.Openings)
	assert.Equal(t, []string{"file", "startup_items"}, OpenedTables(stored))
	assert.Len(t, stored.Openings, 5, "the stored set is not changed")
}

func TestValidateQuerySet_OpenedTables(t *testing.T) {
	set := &business.QuerySet{Name: "x", Tables: []string{"file", "startup_items", "uptime"},
		Openings: []business.QuerySetOpening{{Table: "file"}}}
	require.NoError(t, ValidateQuerySet(set))

	limit := len(osquerymodule.SafeTables())
	tables := slices.Repeat([]string{"uptime"}, limit+1)
	require.Error(t, ValidateQuerySet(&business.QuerySet{Name: "x", Tables: slices.Clone(tables)}))
	require.NoError(t, ValidateQuerySet(&business.QuerySet{Name: "x", Tables: tables,
		Openings: []business.QuerySetOpening{{Table: "file"}}}))
}
