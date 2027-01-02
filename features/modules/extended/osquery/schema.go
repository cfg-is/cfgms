// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package osquery

import (
	"embed"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
)

// schemaFiles holds schema_<pinnedVersion>.json, written by
// scripts/osquery-release from the table specs of that release. A version bump
// without a new schema file makes CheckQuery refuse every query.
//
//go:embed schema_*.json
var schemaFiles embed.FS

// schemaColumn is one column of an osquery table.
type schemaColumn struct {
	Name string `json:"name"`
	Type string `json:"type"`
	// Platforms is set when the column exists only on some platforms.
	Platforms []string `json:"platforms"`
	// Steering marks a column that steers what the table reads, or that
	// SELECT * does not show.
	Steering bool `json:"steering"`
	// Aliases are other names osquery accepts for the column.
	Aliases []string `json:"aliases"`
}

type schemaTable struct {
	Platforms []string       `json:"platforms"`
	Columns   []schemaColumn `json:"columns"`
}

// columnsOn returns the columns the table has on platform.
func (t schemaTable) columnsOn(platform string) []schemaColumn {
	var columns []schemaColumn
	for _, c := range t.Columns {
		if len(c.Platforms) == 0 || slices.Contains(c.Platforms, platform) {
			columns = append(columns, c)
		}
	}
	return columns
}

// pinnedSchema returns the tables of the pinned release by name.
var pinnedSchema = sync.OnceValues(func() (map[string]schemaTable, error) {
	data, err := schemaFiles.ReadFile("schema_" + pinnedVersion + ".json")
	if err != nil {
		return nil, fmt.Errorf("osquery: no schema for release %s: %w", pinnedVersion, err)
	}
	var tables map[string]schemaTable
	if err := json.Unmarshal(data, &tables); err != nil {
		return nil, fmt.Errorf("osquery: schema of release %s: %w", pinnedVersion, err)
	}
	return tables, nil
})

// SafeTables returns the names of all tables that are safe on at least one
// platform, sorted. As a caller's set it allows no more than TablesForPlatform:
// CheckQuery looks at the review of the platform first.
func SafeTables() []string {
	var names []string
	for name, review := range tableReviews {
		if review.Verdict == VerdictSafe {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return names
}

// ReviewOf returns the review of a table on a platform (a GOOS value), and false
// for a table that has none. The result is a copy.
func ReviewOf(platform, table string) (TableReview, bool) {
	review, ok := reviewFor(platform, strings.ToLower(table))
	review.NoName = slices.Clone(review.NoName)
	review.NoRead = slices.Clone(review.NoRead)
	review.Accepted = slices.Clone(review.Accepted)
	review.Number = slices.Clone(review.Number)
	return review, ok
}

// TablesForPlatform returns the safe tables that exist on a platform (a GOOS
// value), sorted.
func TablesForPlatform(platform string) []string {
	tables, err := pinnedSchema()
	if err != nil {
		return nil
	}
	return slices.DeleteFunc(SafeTables(), func(name string) bool {
		review, _ := reviewFor(platform, name)
		return review.Verdict != VerdictSafe || !slices.Contains(tables[name].Platforms, platform)
	})
}

// needsQuotes holds the columns of safe tables that SQLite reads as a keyword without
// quotes, which a query may not have. A test finds one that is missing here.
var needsQuotes = wordSet(`set`)

// QueryColumns returns the columns that a query over the table may name on a platform
// (a GOOS value), in the order of the schema. There are none where the table is not
// safe or does not exist.
func QueryColumns(platform, table string) []string {
	return columnsWhere(VerdictSafe, platform, table)
}

// OpenedColumns is QueryColumns for a table where it is risky: a query may name these
// columns when the table was opened for its caller.
func OpenedColumns(platform, table string) []string {
	return columnsWhere(VerdictRisky, platform, table)
}

// columnsWhere returns the columns of QueryColumns when the table has the verdict on the
// platform.
func columnsWhere(verdict Verdict, platform, table string) []string {
	tables, err := pinnedSchema()
	review, _ := reviewFor(platform, table)
	if err != nil || review.Verdict != verdict || !slices.Contains(tables[table].Platforms, platform) {
		return nil
	}
	banned := namesOf(map[string]schemaTable{table: tables[table]}, platform).banned
	var columns []string
	for _, column := range tables[table].columnsOn(platform) {
		name := strings.ToLower(column.Name)
		if !banned[name] && !neverKeywords[name] && !needsQuotes[name] {
			columns = append(columns, column.Name)
		}
	}
	return columns
}

// ExistsOn returns the platforms (GOOS values) on which the schema has the table,
// sorted.
func ExistsOn(table string) []string {
	tables, err := pinnedSchema()
	if err != nil {
		return nil
	}
	return slices.Sorted(slices.Values(tables[strings.ToLower(table)].Platforms))
}

// RiskyOn returns the platforms (GOOS values) on which the table exists and is
// risky, sorted.
func RiskyOn(table string) []string {
	return slices.DeleteFunc(ExistsOn(table), func(platform string) bool {
		review, _ := reviewFor(platform, strings.ToLower(table))
		return review.Verdict != VerdictRisky
	})
}

// RiskyTables returns the names of all tables that are risky on at least one
// platform, sorted. A table can be in SafeTables too.
func RiskyTables() []string {
	var names []string
	for name := range tableReviews {
		if len(RiskyOn(name)) > 0 {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return names
}

// schemaPlatforms returns every platform the schema knows.
func schemaPlatforms(tables map[string]schemaTable) []string {
	known := map[string]bool{}
	for _, table := range tables {
		for _, platform := range table.Platforms {
			known[platform] = true
		}
	}
	return slices.Sorted(maps.Keys(known))
}
