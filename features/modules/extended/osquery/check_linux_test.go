// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

//go:build linux

// Live comparison of CheckQuery and the embedded schema with the real osquery
// binary of the pinned release. It runs only when CFGMS_E2E_OSQUERY_LINUX_BIN
// names that binary (see get_linux_test.go).
package osquery

import (
	"context"
	"encoding/json"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// liveQueryTimeout bounds one run of the real binary. A few tables walk the
// whole disk; a query that runs that long has already been compiled.
const liveQueryTimeout = 60 * time.Second

// folderWentAway is the start of the error of a table that walks folders, such as
// suid_bin in /tmp, when another process removes a folder during the walk. It says
// nothing about the query, so the test asks again.
const folderWentAway = "recursive_directory_iterator"

// runLive sends one query to the real binary with only the given tables.
func runLive(t *testing.T, bin, home, query string, tables []string) (stdout, stderr string, err error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), liveQueryTimeout)
	defer cancel()
	// #nosec G204 -- the operator names the binary of this live test
	cmd := exec.CommandContext(ctx, bin, "-S", "--json", "--disable_database", "--disable_extensions",
		"--disable_events", "--ephemeral", "--config_path="+home+"/none", "--enable_tables="+strings.Join(tables, ","))
	cmd.Env = []string{"HOME=" + home, "PATH=/usr/bin:/bin"}
	cmd.Stdin = strings.NewReader(query + " ;\n")
	var out, errOut strings.Builder
	cmd.Stdout, cmd.Stderr = &out, &errOut
	err = cmd.Run()
	if ctx.Err() != nil {
		t.Logf("stopped after %s: %s", liveQueryTimeout, query)
		return out.String(), errOut.String(), nil
	}
	return out.String(), errOut.String(), err
}

// TestLiveLinux_CheckedQueriesCompile runs SELECT * on every safe Linux table.
// The real binary must accept each query that CheckQuery accepts.
func TestLiveLinux_CheckedQueriesCompile(t *testing.T) {
	bin, home := liveOsqueryBin(t), t.TempDir()
	safe := SafeTables()
	for _, table := range TablesForPlatform("linux") {
		t.Run(table, func(t *testing.T) {
			checked, err := CheckQuery("linux", safe, "SELECT * FROM "+table+" LIMIT 1")
			require.NoError(t, err)
			_, stderr, err := runLive(t, bin, home, checked.SQL(), checked.Tables())
			for try := 1; try < 5 && strings.Contains(stderr, folderWentAway); try++ {
				_, stderr, err = runLive(t, bin, home, checked.SQL(), checked.Tables())
			}
			assert.NoError(t, err, stderr)
			assert.NotContains(t, stderr, "Error: near line")
		})
	}
}

// TestLiveLinux_OrdinaryQueriesRun runs the rewritten text of real queries.
func TestLiveLinux_OrdinaryQueriesRun(t *testing.T) {
	bin, home := liveOsqueryBin(t), t.TempDir()
	queries := []string{queryCPU, queryMemory, queryOS, queryBIOS}
	for _, q := range ordinaryQueries {
		if q.platform == "linux" {
			queries = append(queries, q.query)
		}
	}
	for _, query := range queries {
		checked, err := CheckQuery("linux", SafeTables(), query)
		require.NoError(t, err)
		stdout, stderr, err := runLive(t, bin, home, checked.SQL(), checked.Tables())
		require.NoError(t, err, "%s: %s", checked.SQL(), stderr)
		assert.True(t, json.Valid([]byte(stdout)), checked.SQL())
	}
}

// TestLiveLinux_SchemaMatches compares the columns of every Linux table of the
// embedded schema, tables that are not safe included, with those of the real binary.
//
// Of the steering flags the binary shows only that a column is hidden. An
// additional column looks like an index column, and a required one like any
// other, so a missing flag on those two cannot be found here. Only the specs tell
// them apart, and scripts/osquery-release reads those.
func TestLiveLinux_SchemaMatches(t *testing.T) {
	bin, home := liveOsqueryBin(t), t.TempDir()
	for name, table := range testSchema(t) {
		if !slices.Contains(table.Platforms, "linux") {
			continue
		}
		t.Run(name, func(t *testing.T) {
			stdout, stderr, err := runLive(t, bin, home, "PRAGMA table_xinfo("+name+")", []string{name})
			require.NoError(t, err, stderr)
			var live []liveColumn
			require.NoError(t, json.Unmarshal([]byte(stdout), &live))
			if name == "example" {
				assert.Empty(t, live, "the release does not build the example table")
				return
			}
			want, hidden := map[string]string{}, map[string]bool{}
			for _, c := range table.columnsOn("linux") {
				want[c.Name] = c.Type
			}
			// osquery adds the columns of other platforms and the aliases as
			// hidden columns.
			for _, c := range table.Columns {
				hidden[c.Name] = want[c.Name] == ""
				for _, alias := range c.Aliases {
					hidden[alias] = true
				}
			}
			got := map[string]string{}
			for _, c := range live {
				if hidden[c.Name] {
					assert.Equal(t, "1", c.Hidden, c.Name)
					continue
				}
				got[c.Name] = c.Type
			}
			assert.Equal(t, want, got)
			assert.Empty(t, unmarkedHidden(table.columnsOn("linux"), live))
		})
	}
}

// liveColumn is one row of PRAGMA table_xinfo.
type liveColumn struct{ Name, Type, Hidden string }

// unmarkedHidden returns the columns that the binary hides and the schema does
// not mark as steering.
func unmarkedHidden(columns []schemaColumn, live []liveColumn) []string {
	var names []string
	for _, c := range columns {
		hidden := slices.ContainsFunc(live, func(l liveColumn) bool { return l.Name == c.Name && l.Hidden == "1" })
		if hidden && !c.Steering {
			names = append(names, c.Name)
		}
	}
	return names
}

func TestUnmarkedHidden(t *testing.T) {
	live := []liveColumn{{"id", "TEXT", "0"}, {"ns", "TEXT", "1"}}
	assert.Empty(t, unmarkedHidden([]schemaColumn{{Name: "id"}, {Name: "ns", Steering: true}}, live))
	assert.Equal(t, []string{"ns"}, unmarkedHidden([]schemaColumn{{Name: "id"}, {Name: "ns"}}, live))
}
