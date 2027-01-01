// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package fleet

import (
	"context"
	"errors"
	"path"
	"slices"
	"strings"
)

// MemoryQuery implements FleetQuery by scanning all stewards from a StewardProvider.
// An in-memory scan over 50k stewards completes in <100ms — good enough for v1.
// Future optimization: index by OS/tenant for O(1) lookup.
type MemoryQuery struct {
	provider StewardProvider
}

// NewMemoryQuery creates a MemoryQuery backed by the given StewardProvider.
func NewMemoryQuery(provider StewardProvider) *MemoryQuery {
	return &MemoryQuery{provider: provider}
}

// Search returns all stewards matching the filter. Fields are AND-combined.
// An empty filter returns all stewards.
func (q *MemoryQuery) Search(ctx context.Context, filter Filter) ([]StewardResult, error) {
	selection, err := q.Resolve(ctx, filter)
	return selection.Stewards, err
}

// Resolve returns the stewards matching the filter, and apart from them the undecided ones
// (Selection.Undecided).
func (q *MemoryQuery) Resolve(ctx context.Context, filter Filter) (Selection, error) {
	all, err := q.stewards(ctx, filter)
	if err != nil {
		return Selection{}, err
	}
	named := namedBy(filter)
	selection := Selection{Stewards: make([]StewardResult, 0, len(all))}
	for _, s := range all {
		if !named(s.ID) || !matchesRecord(s, filter) {
			continue
		}
		switch {
		case matchesAttributes(s, filter):
			selection.Stewards = append(selection.Stewards, toStewardResult(s))
		case s.DNAUnread || tagsDecide(s, filter):
			selection.Undecided = append(selection.Undecided, toStewardResult(s))
		}
	}
	return selection, nil
}

// tagsDecide reports whether s, which does not match f, could match it with its tags, which
// could not be read: it matches f without the terms on tags.
func tagsDecide(s StewardData, f Filter) bool {
	others, _ := f.WithoutTagTerms()
	return s.TagsUnread && matchesAttributes(s, others)
}

// Count returns the number of stewards matching the filter.
func (q *MemoryQuery) Count(ctx context.Context, filter Filter) (int, error) {
	all, err := q.stewards(ctx, filter)
	if err != nil {
		return 0, err
	}
	named := namedBy(filter)
	count := 0
	for _, s := range all {
		if named(s.ID) && matchesRecord(s, filter) && matchesAttributes(s, filter) {
			count++
		}
	}
	return count, nil
}

var errNoRecordedTenants = errors.New("the fleet source cannot tell the recorded tenants")

func (q *MemoryQuery) stewards(ctx context.Context, filter Filter) ([]StewardData, error) {
	if !filter.RecordedTenants {
		return q.provider.GetAllStewards(), nil
	}
	provider, ok := q.provider.(RecordedTenantProvider)
	if !ok {
		return nil, errNoRecordedTenants
	}
	return provider.GetStewardsWithRecordedTenant(ctx)
}

// namedBy returns the check of a steward ID against the IDs of the filter, which holds for
// every steward when the filter has none. The IDs are kept as a set: a filter can name
// thousands, and each steward of the fleet is looked up.
func namedBy(f Filter) func(id string) bool {
	if len(f.IDs) == 0 {
		return func(string) bool { return true }
	}
	ids := make(map[string]struct{}, len(f.IDs))
	for _, id := range f.IDs {
		ids[id] = struct{}{}
	}
	return func(id string) bool {
		_, named := ids[id]
		return named
	}
}

// matchesRecord returns true if s satisfies the filter fields that need no DNA: the device
// ID, the tenant scope and the status. namedBy checks the IDs.
func matchesRecord(s StewardData, f Filter) bool {
	if f.DeviceID != "" && s.ID != f.DeviceID {
		return false
	}
	if f.TenantID != "" && s.TenantID != f.TenantID {
		return false
	}
	if f.TenantSubtree != "" && s.TenantID != f.TenantSubtree && !slices.Contains(f.TenantSubtreeIDs, s.TenantID) {
		return false
	}
	return f.Status == "" || f.Status == "any" || s.Status == f.Status
}

// matchesAttributes returns true if s satisfies the filter fields that DNAAttributes
// decide.
func matchesAttributes(s StewardData, f Filter) bool {
	attrs := s.DNAAttributes
	if attrs == nil {
		attrs = map[string]string{}
	}
	return matchesSystem(attrs, f) && matchesHostname(attrs, f) &&
		matchesTagsAndValues(attrs, f, s.DNAUnread, s.TagsUnread)
}

// matchesSystem checks the operating system, platform and architecture of the filter.
func matchesSystem(attrs map[string]string, f Filter) bool {
	if f.OS != "" && attrs["os"] != f.OS {
		return false
	}
	if f.Platform != "" && attrs["platform"] != f.Platform {
		return false
	}
	return f.Architecture == "" || attrs["arch"] == f.Architecture
}

// matchesHostname checks the name glob and the hostname of the filter.
func matchesHostname(attrs map[string]string, f Filter) bool {
	if f.Name != "" {
		matched, err := path.Match(strings.ToLower(f.Name), strings.ToLower(attrs["hostname"]))
		if err != nil || !matched {
			return false
		}
	}
	if f.Hostname != "" {
		h := attrs["hostname"]
		if strings.HasSuffix(f.Hostname, "*") {
			if !strings.HasPrefix(h, strings.TrimSuffix(f.Hostname, "*")) {
				return false
			}
		} else if !strings.Contains(h, f.Hostname) {
			return false
		}
	}
	return true
}

// matchesTagsAndValues checks the tags and the attribute values of the filter. dnaUnread and
// tagsUnread are StewardData.DNAUnread and StewardData.TagsUnread.
func matchesTagsAndValues(attrs map[string]string, f Filter, dnaUnread, tagsUnread bool) bool {
	for _, tag := range f.Tags {
		if !stewardHasTag(attrs, tag) {
			return false
		}
	}
	for k, v := range f.DNAAttributes {
		// An absent attribute equals an empty value, but not when the DNA is unread. The
		// list of tags is not complete when the DNA or the controller's tags are unread.
		got, known := attrs[k]
		if got != v || (dnaUnread && !known) || (k == "tags" && (dnaUnread || tagsUnread)) {
			return false
		}
	}
	return true
}

// stewardHasTag reports whether the given tag pattern matches any tag in the steward's
// DNA["tags"] list. Tags are stored as a comma-separated string, e.g. "production, web, db".
// The pattern supports shell glob syntax via path.Match.
func stewardHasTag(attrs map[string]string, tag string) bool {
	raw, ok := attrs["tags"]
	if !ok || raw == "" {
		return false
	}
	for _, t := range strings.Split(raw, ",") {
		matched, err := path.Match(tag, strings.TrimSpace(t))
		if err == nil && matched {
			return true
		}
	}
	return false
}

// toStewardResult converts StewardData to StewardResult.
func toStewardResult(s StewardData) StewardResult {
	attrs := s.DNAAttributes
	if attrs == nil {
		attrs = map[string]string{}
	}
	return StewardResult{
		ID:             s.ID,
		TenantID:       s.TenantID,
		Hostname:       attrs["hostname"],
		OS:             attrs["os"],
		Architecture:   attrs["arch"],
		Status:         s.Status,
		LastHeartbeat:  s.LastHeartbeat,
		DNAAttributes:  attrs,
		DNAFragments:   s.DNAFragments,
		RunningVersion: attrs["steward.version"],
		Hidden:         s.Hidden,
		DNAUnread:      s.DNAUnread,
		TagsUnread:     s.TagsUnread,
	}
}
