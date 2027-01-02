// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package osquery

import (
	"slices"

	osquerymodule "github.com/cfgis/cfgms/features/modules/extended/osquery"
)

// The catalogs of the safe-table review for query sets are in this file. The
// review can be stricter on one platform; a set names tables without a platform.
// The query check of the platform has the last word, so a table in a set is
// refused where it is closed, and needs an opening where it is risky.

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
// of those say so. A table that is safe nowhere is risky when it is risky on a
// platform that has it, and closed when it is not; the review is that of such a
// platform.
func tableReview(name string) (osquerymodule.TableReview, bool) {
	reviews := reviewsOf(name)
	joined, safe := joinSafe(reviews)
	if safe || len(reviews) == 0 {
		return joined, len(reviews) > 0
	}
	return unsafeReview(name), true
}

// reviewsOf returns the reviews of a table on the platforms that have one.
func reviewsOf(name string) []osquerymodule.TableReview {
	var reviews []osquerymodule.TableReview
	for _, platform := range queryPlatforms {
		if review, ok := osquerymodule.ReviewOf(platform, name); ok {
			reviews = append(reviews, review)
		}
	}
	return reviews
}

// joinSafe joins the reviews that allow the table, and says whether there is one.
func joinSafe(reviews []osquerymodule.TableReview) (osquerymodule.TableReview, bool) {
	var joined osquerymodule.TableReview
	safe := false
	for _, review := range reviews {
		switch {
		case review.Verdict != osquerymodule.VerdictSafe:
		case !safe:
			joined, safe = review, true
		default:
			joined.Private = joined.Private || review.Private
			joined.Minimal = joined.Minimal && review.Minimal
		}
	}
	return joined, safe
}

// unsafeReview is the review of a table that is safe on no platform.
func unsafeReview(name string) osquerymodule.TableReview {
	platforms := osquerymodule.RiskyOn(name)
	if len(platforms) == 0 {
		platforms = osquerymodule.ExistsOn(name)
	}
	var review osquerymodule.TableReview
	if len(platforms) > 0 {
		review, _ = osquerymodule.ReviewOf(platforms[0], name)
	}
	return review
}

// TableRisk is one risk of a table and the platforms that have it.
type TableRisk struct {
	Platforms []string
	Reason    string
}

// RisksOf returns the platforms on which the table is risky, grouped by reason.
// The platforms of a group and the groups, by their first platform, are sorted.
func RisksOf(table string) []TableRisk {
	var risks []TableRisk
	for _, platform := range osquerymodule.RiskyOn(table) {
		review, _ := osquerymodule.ReviewOf(platform, table)
		i := slices.IndexFunc(risks, func(r TableRisk) bool { return r.Reason == review.Reason })
		if i < 0 {
			i = len(risks)
			risks = append(risks, TableRisk{Reason: review.Reason})
		}
		risks[i].Platforms = append(risks[i].Platforms, platform)
	}
	return risks
}

// RiskyTable is one risky table as a person picks it to open it for a set.
type RiskyTable struct {
	Name  string
	Risks []TableRisk
	// ClosedOn lists the platforms that have the table and on which it is closed.
	ClosedOn []string
}

// RiskyTables returns the tables that are risky on at least one platform, sorted.
func RiskyTables() []RiskyTable {
	var tables []RiskyTable
	for _, name := range osquerymodule.RiskyTables() {
		table := RiskyTable{Name: name, Risks: RisksOf(name)}
		for _, platform := range osquerymodule.ExistsOn(name) {
			if review, _ := osquerymodule.ReviewOf(platform, name); review.Verdict == osquerymodule.VerdictClosed {
				table.ClosedOn = append(table.ClosedOn, platform)
			}
		}
		tables = append(tables, table)
	}
	return tables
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
