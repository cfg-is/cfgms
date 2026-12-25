// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package osquery

import (
	"slices"

	osquerymodule "github.com/cfgis/cfgms/features/modules/extended/osquery"
)

// Every read of the safe-table review for query sets is in this file. The review
// can be stricter on one platform; a set names tables without a platform. The
// query check of the platform has the last word, so a table in a set never opens
// it where it is blocked.

// SafeTable is one safe table as a person picks it for a set.
type SafeTable struct {
	Name             string
	Minimal, Private bool
	// CommandLines marks a table that is not private but shows command lines or
	// script text to a raw query.
	CommandLines bool
	Platforms    []string
}

var queryPlatforms = []string{"darwin", "linux", "windows"}

// QueryPlatforms returns the platforms (GOOS values) a live query exists for.
func QueryPlatforms() []string { return slices.Clone(queryPlatforms) }

func safeTableNames() []string { return osquerymodule.SafeTables() }

// tableReview joins the reviews of a table on all platforms. It is safe when one
// platform allows it, private when one of those says so, and minimal only when all
// of those say so.
func tableReview(name string) (osquerymodule.TableReview, bool) {
	joined, reviewed := osquerymodule.ReviewOf(queryPlatforms[0], name)
	for _, platform := range queryPlatforms[1:] {
		review, _ := osquerymodule.ReviewOf(platform, name)
		switch {
		case review.Verdict != osquerymodule.VerdictSafe:
		case joined.Verdict != osquerymodule.VerdictSafe:
			joined = review
		default:
			joined.Private = joined.Private || review.Private
			joined.Minimal = joined.Minimal && review.Minimal
		}
	}
	return joined, reviewed
}

// SafeTables returns the safe tables with the platforms that have each.
func SafeTables() []SafeTable {
	platforms := map[string][]string{}
	for _, platform := range queryPlatforms {
		for _, table := range osquerymodule.TablesForPlatform(platform) {
			platforms[table] = append(platforms[table], platform)
		}
	}
	var tables []SafeTable
	for _, name := range safeTableNames() {
		review, _ := tableReview(name)
		tables = append(tables, SafeTable{
			Name: name, Minimal: review.Minimal, Private: review.Private,
			CommandLines: osquerymodule.ShowsCommandLines(name),
			Platforms:    append([]string{}, platforms[name]...),
		})
	}
	return tables
}
