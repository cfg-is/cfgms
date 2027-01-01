// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package osquery

import (
	"fmt"
	"slices"
	"strings"

	osquerymodule "github.com/cfgis/cfgms/features/modules/extended/osquery"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// A query set names the fact kinds and osquery tables a caller may ask for, and
// whether it allows raw queries: a person and an agent account alike may write one
// with such a set, API keys and scripts may not. POST /api/v1/query enforces the
// fact kinds of the sets and POST /api/v1/query/raw their tables. The older
// POST /api/v1/osquery/query does not use the sets. The shipped sets are computed here from the safe-table review
// and the fact-kind registry, so a table that the review of a build does not mark
// as safe is not in them. They are never stored.

// IDs of the shipped sets. A shipped set's name is its ID.
const (
	MinimalTechnicianSetID = business.DefaultQuerySetID
	AgentDefaultSetID      = business.AgentDefaultQuerySetID
	AllSetID               = business.AllQuerySetID
)

// maxShownName bounds a caller's word inside an error text.
const maxShownName = 64

var shippedSets = []struct {
	id, description string
	// private includes the private fact kinds.
	allowRaw, private bool
	table             func(osquerymodule.TableReview) bool
}{
	{MinimalTechnicianSetID, "The facts every technician sees on the asset page of a device.", false, false,
		func(r osquerymodule.TableReview) bool { return r.Minimal }},
	{AgentDefaultSetID, "Every safe fact that does not show what a person did or keeps.", false, false,
		func(r osquerymodule.TableReview) bool { return !r.Private }},
	{AllSetID, "Every safe table and fact kind, with raw queries.", true, true,
		func(osquerymodule.TableReview) bool { return true }},
}

// ShippedQuerySets returns the shipped sets.
func ShippedQuerySets() []*business.QuerySet {
	sets := make([]*business.QuerySet, 0, len(shippedSets))
	for _, shipped := range shippedSets {
		var tables []string
		for _, name := range safeTableNames() {
			if review, ok := tableReview(name); ok && shipped.table(review) {
				tables = append(tables, name)
			}
		}
		set := &business.QuerySet{
			ID: shipped.id, Name: shipped.id, Description: shipped.description,
			Tables: tables, AllowRaw: shipped.allowRaw, Version: 1,
		}
		for _, kind := range factKinds {
			if (shipped.private || !kind.Private) && len(missingTables(kind, tables)) == 0 {
				set.FactKinds = append(set.FactKinds, kind.Name)
			}
		}
		sets = append(sets, set)
	}
	return sets
}

// ShippedQuerySet returns the shipped set with the ID.
func ShippedQuerySet(id string) (*business.QuerySet, bool) {
	for _, set := range ShippedQuerySets() {
		if set.ID == id {
			return set, true
		}
	}
	return nil, false
}

// missingTables returns the tables of the kind that are not in tables.
func missingTables(kind FactKind, tables []string) []string {
	return slices.DeleteFunc(kind.Tables(), func(t string) bool { return slices.Contains(tables, t) })
}

// Effective returns what a stored set grants now: its tables cut with the
// current safe-table list, and only the fact kinds that still exist and have
// all their tables. Whoever uses a set reads it through this.
func Effective(set *business.QuerySet) *business.QuerySet {
	effective := *set
	effective.Tables = nil
	safe := safeTableNames()
	for _, table := range set.Tables {
		if slices.Contains(safe, table) {
			effective.Tables = append(effective.Tables, table)
		}
	}
	effective.FactKinds = nil
	for _, name := range set.FactKinds {
		kind, err := LookupFactKind(name)
		if err == nil && len(missingTables(kind, effective.Tables)) == 0 {
			effective.FactKinds = append(effective.FactKinds, name)
		}
	}
	return &effective
}

// QuerySetContentError says why the fact kinds, tables or name of a set cannot
// be saved. Its text is safe to show to the caller.
type QuerySetContentError struct{ reason string }

func (e *QuerySetContentError) Error() string { return e.reason }

func contentError(format string, args ...any) error {
	return &QuerySetContentError{reason: fmt.Sprintf(format, args...)}
}

func shown(name string) string { return name[:min(len(name), maxShownName)] }

// ValidateQuerySet checks a custom set before it is saved, and sorts its lists
// and removes repeats. It refuses, with a *QuerySetContentError, a shipped ID, a
// name that is or imitates a shipped one or has other characters than
// business.QuerySetNameRule allows, an unknown fact kind, a table that was not
// reviewed or is safe on no platform (risky or closed), a fact kind whose tables
// are not all in the set, and lists longer than the registry and the safe-table
// list.
func ValidateQuerySet(set *business.QuerySet) error {
	if !business.ValidQuerySetName(set.Name) {
		return contentError("%s", business.QuerySetNameRule)
	}
	for _, word := range []string{set.ID, set.Name} {
		if shipped, like := business.ShippedQuerySetLike(word); like {
			return contentError("%s is a shipped query set; choose another name", shipped)
		}
	}
	if len(set.FactKinds) > len(factKinds) {
		return contentError("a query set holds at most %d fact kinds", len(factKinds))
	}
	if limit := len(safeTableNames()); len(set.Tables) > limit {
		return contentError("a query set holds at most %d tables", limit)
	}
	set.Tables = sortedSet(set.Tables)
	set.FactKinds = sortedSet(set.FactKinds)
	for _, table := range set.Tables {
		if err := checkSetTable(table); err != nil {
			return err
		}
	}
	return checkSetKinds(set)
}

// checkSetKinds refuses an unknown fact kind, and one that needs a table the
// set does not hold.
func checkSetKinds(set *business.QuerySet) error {
	for _, name := range set.FactKinds {
		kind, err := LookupFactKind(name)
		if err != nil {
			return contentError("unknown fact kind %q", shown(name))
		}
		if missing := missingTables(kind, set.Tables); len(missing) > 0 {
			return contentError("fact kind %s needs tables that are not in the set: %s", name, strings.Join(missing, ", "))
		}
	}
	return nil
}

func checkSetTable(table string) error {
	review, reviewed := tableReview(table)
	switch {
	case !reviewed || table != strings.ToLower(table):
		return contentError("table %q was not reviewed", shown(table))
	case review.Verdict == osquerymodule.VerdictRisky:
		return contentError("table %s is risky: %s", table, review.Reason)
	case review.Verdict != osquerymodule.VerdictSafe:
		return contentError("table %s is closed: %s", table, review.Reason)
	}
	return nil
}

func sortedSet(names []string) []string {
	sorted := slices.Clone(names)
	slices.Sort(sorted)
	return slices.Compact(sorted)
}
