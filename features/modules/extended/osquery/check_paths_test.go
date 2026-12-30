// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package osquery

import (
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// pathTables pins the tables that carry the Paths mark: osquery expands the
// text after LIKE on their path column as a file pattern.
var pathTables = []string{"extended_attributes", "file", "hash", "mdls", "plist", "signature", "yara_file"}

func TestPathTablesArePinned(t *testing.T) {
	var marked []string
	for name, review := range tableReviews {
		if review.Paths {
			marked = append(marked, name)
			assert.Equal(t, VerdictRisky, review.Verdict, name)
		}
	}
	assert.ElementsMatch(t, pathTables, marked)
}

// checkOpened checks a query with every table of the query set opened.
func checkOpened(platform, query string) (*CheckedQuery, error) {
	allowed := slices.Concat(SafeTables(), RiskyTables())
	return CheckQuery(platform, allowed, query, allowed...)
}

func TestCheckQuery_PathPatternsThatPass(t *testing.T) {
	for _, query := range []string{
		"SELECT path FROM file WHERE path LIKE '/etc/%'",
		"SELECT path FROM file WHERE directory = '/etc' AND filename LIKE '%.conf'",
		"SELECT path FROM file WHERE path NOT LIKE '/etc/%' AND directory = '/etc'",
		"SELECT path FROM file WHERE (path LIKE '/etc/%') ORDER BY path",
		"SELECT path FROM file WHERE path LiKe '/etc/%' OR path GLOB '/var/*'",
		"SELECT CASE WHEN path LIKE '/etc/%' THEN 1 ELSE path LIKE '/var/%' END FROM file WHERE directory = '/etc'",
		"SELECT path LIKE '/etc/%' AS etc, size FROM file WHERE directory = '/etc' GROUP BY path LIKE '/a', size",
		// = and IN are not expanded by osquery.
		"SELECT path FROM file WHERE path = '~x' OR directory IN ('~x', '{a,b}')",
		"SELECT sha256 FROM hash WHERE path = '/etc/' || 'hosts'",
	} {
		_, err := checkOpened("linux", query)
		assert.NoError(t, err, query)
	}
}

func TestCheckQuery_PathPatternsThatAreRefused(t *testing.T) {
	const oneText = "one text in single quotes"
	const signs = "may not hold"
	tests := []struct{ query, want string }{
		{"SELECT path FROM file WHERE path LIKE '~x/%'", signs},
		{"SELECT path FROM file WHERE path LIKE '{~x,/tmp}/%'", signs},
		{"SELECT path FROM file WHERE path LIKE '/tmp/{a,b}'", signs},
		{"SELECT path FROM file WHERE path LIKE '/tmp/~'", signs},
		{"SELECT path FROM file WHERE path NOT LIKE '~x/%'", signs},
		{"SELECT path FROM file WHERE path lIkE '~X/%'", signs},
		{"SELECT path FROM file WHERE path GLOB '~x/*'", signs},
		{"SELECT path FROM file WHERE directory LIKE '~x'", signs},
		{"SELECT path FROM file WHERE path LIKE '~' || 'x'", signs},
		{"SELECT path FROM file WHERE path LIKE '' || '~x'", oneText},
		{"SELECT f.path FROM users u, file f WHERE f.path LIKE '~' || u.username", signs},
		{"SELECT f.path FROM users u, file f WHERE f.path LIKE u.username || '/%'", oneText},
		{"SELECT f.path FROM users u, file f WHERE f.path LIKE u.directory", oneText},
		{"SELECT f.path FROM users u, file f WHERE u.username LIKE f.path", oneText},
		{"SELECT f.path FROM users u, file f WHERE f.path LIKE lower('/a')", oneText},
		{"SELECT path FROM file WHERE path LIKE (SELECT '/a' FROM time)", oneText},
		{"SELECT path FROM file WHERE path LIKE ('/etc/%')", oneText},
		{"SELECT path FROM file WHERE path LIKE +'/etc/%'", oneText},
		{"SELECT path FROM file WHERE path LIKE '/etc/%' ESCAPE '\\'", oneText},
		{"SELECT path FROM file WHERE path LIKE '/etc/%' COLLATE NOCASE", oneText},
		{"SELECT path FROM file WHERE path LIKE '/etc/%' = 1", oneText},
		{"SELECT p FROM (SELECT path AS p FROM file) WHERE p LIKE '~x/%'", signs},
		{"SELECT u.username FROM users u WHERE u.username LIKE '~%' AND EXISTS (SELECT 1 FROM file WHERE path = '/a')", signs},
	}
	for _, tt := range tests {
		checked, err := checkOpened("linux", tt.query)
		require.ErrorIs(t, err, ErrQueryRefused, tt.query)
		assert.Nil(t, checked)
		assert.Contains(t, err.Error(), tt.want, tt.query)
	}
}

func TestCheckQuery_PathPatternsOfEveryMarkedTable(t *testing.T) {
	for _, table := range pathTables {
		for _, platform := range ExistsOn(table) {
			if platform == "windows" {
				continue // closed there
			}
			_, err := checkOpened(platform, "SELECT path FROM "+table+" WHERE path LIKE '~x'")
			require.ErrorIs(t, err, ErrQueryRefused, table)
			assert.Contains(t, err.Error(), "may not hold", table)
		}
	}
}

func TestCheckQuery_PatternsStayFreeWithoutTheMark(t *testing.T) {
	for _, query := range []string{
		"SELECT name FROM processes WHERE name LIKE '~%' ESCAPE '\\'",
		"SELECT name FROM processes WHERE name LIKE '{' || cmdline",
		"SELECT p.name FROM processes p, users u WHERE p.path LIKE u.directory",
	} {
		_, err := CheckQuery("linux", SafeTables(), query)
		assert.NoError(t, err, query)
	}
}

func TestCheckQuery_ReasonsOfPathTables(t *testing.T) {
	const mounted = "with all rights, also in a folder that the device mounts from the network by itself"
	for _, table := range slices.Concat(pathTables, []string{
		"device_file", "device_hash", "device_partitions", "keychain_items", "magic", "package_bom", "yara_process",
	}) {
		assert.Contains(t, tableReviews[table].Reason, mounted, table)
	}
	for _, table := range []string{"yara_file", "yara_process"} {
		assert.Contains(t, tableReviews[table].Reason, "a rule can read any file of the device (include)", table)
	}
	assert.Contains(t, tableReviews["yara_process"].Reason, "reads the memory of processes")
}
