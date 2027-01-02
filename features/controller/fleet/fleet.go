// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package fleet

import (
	"context"
	"maps"
	"time"

	commonpb "github.com/cfgis/cfgms/api/proto/common"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// StewardData is the minimal steward information needed for fleet queries.
// StewardProvider implementations translate from their internal representation to this struct.
type StewardData struct {
	ID            string
	TenantID      string
	Status        string
	LastHeartbeat time.Time
	DNAAttributes map[string]string    // Flattened DNA attributes (hostname, os, arch, platform, tags, ...)
	DNAFragments  []*commonpb.Fragment // ADR-017 fragments (cluster:* and host:* fragment-shaped state)
	Hidden        bool                 // Operator-controlled fleet-view visibility flag (Issue #2944)

	// DNAUnread reports that the stored DNA of the steward could not be read. DNAAttributes
	// then hold only what does not come from the DNA (controller tags, the version and
	// launcher identity of the record).
	DNAUnread bool

	// TagsUnread reports that the tags the controller keeps for the steward could not be
	// read. The tags in DNAAttributes are then only those of the DNA.
	TagsUnread bool

	// Live reports that the steward counts as online (service.StewardInfo.Live). Only
	// cluster reconciliation sets and reads it.
	Live bool
}

// StewardProvider is the source of steward data for fleet queries.
type StewardProvider interface {
	GetAllStewards() []StewardData
}

// RecordedTenantProvider is a StewardProvider that can also say whether the tenants it
// gives are the recorded ones (Filter.RecordedTenants).
type RecordedTenantProvider interface {
	StewardProvider
	// GetStewardsWithRecordedTenant is GetAllStewards, or an error when the records that
	// hold the tenants could not be read.
	GetStewardsWithRecordedTenant(ctx context.Context) ([]StewardData, error)
}

// Filter defines criteria for filtering stewards. All fields are optional.
// Multiple non-empty fields are AND-combined.
type Filter struct {
	TenantID      string // Scope to this tenant (exact match)
	TenantSubtree string // Match stewards owned by this tenant or by a tenant in TenantSubtreeIDs; additive with TenantID
	// TenantSubtreeIDs are the descendant tenant IDs of TenantSubtree, resolved by
	// the caller from the tenant tree's ParentID ancestry (ADR-025 A1.1: a tenant ID
	// never contains '/', so containment is never a string-prefix test). Empty means
	// only TenantSubtree itself matches (fail closed).
	TenantSubtreeIDs []string
	OS               string            // Match DNA["os"] (exact)
	Platform         string            // Match DNA["platform"] (exact)
	Architecture     string            // Match DNA["arch"] (exact)
	Tags             []string          // All tags must be present (DNA["tags"] is comma-separated)
	DNAAttributes    map[string]string // All key-value pairs must match exactly
	Status           string            // Match the fleet status (exact, e.g. "active" or "lost"); "any"/empty matches every status
	Hostname         string            // Substring/prefix-glob match on DNA["hostname"]; query-param path only — do not set from a selector-string parser
	Name             string            // Glob match on DNA["hostname"] via path.Match (use name: selector key)
	DeviceID         string            // Match by exact device ID (id: selector)
	IDs              []string          // Match stewards whose ID is any of these (OR within the set; id: selector)
	// RecordedTenants matches nothing by itself: the search fails when the tenants of the
	// stewards could not be read. A caller that decides by tenant sets it.
	RecordedTenants bool
}

// WithoutTagTerms returns f without its terms on the tags of a steward: Tags, and the "tags"
// attribute, which is compared with the same merged list. hasTagTerms is false when f has
// none.
func (f Filter) WithoutTagTerms() (others Filter, hasTagTerms bool) {
	_, byAttribute := f.DNAAttributes["tags"]
	if !byAttribute && len(f.Tags) == 0 {
		return f, false
	}
	f.Tags = nil
	f.DNAAttributes = maps.Clone(f.DNAAttributes)
	delete(f.DNAAttributes, "tags")
	return f, true
}

// StewardResult is a device record returned by a fleet query.
// Contains enough information for targeting decisions without a full DNA dump.
type StewardResult struct {
	ID             string
	TenantID       string
	Hostname       string
	OS             string
	Architecture   string
	Status         string
	LastHeartbeat  time.Time
	DNAAttributes  map[string]string
	DNAFragments   []*commonpb.Fragment // ADR-017 fragments (cluster:* and host:* fragment-shaped state)
	RunningVersion string               // populated from the steward.version DNA attribute (Issue #2260)
	Hidden         bool                 // operator-controlled fleet-view visibility flag (Issue #2918)
	DNAUnread      bool                 // the stored DNA could not be read (StewardData.DNAUnread)
	TagsUnread     bool                 // the controller's tags could not be read (StewardData.TagsUnread)
}

// Selection is the answer of a fleet query with the stewards it could not decide.
type Selection struct {
	// Stewards match the filter.
	Stewards []StewardResult
	// Undecided stewards are in the IDs, the tenant scope and the status of the filter, but
	// do not match it by what is known of them: their DNA could not be read (DNAUnread), or
	// they match every term of the filter but those on the tags, and their tags could not be
	// read (TagsUnread).
	Undecided []StewardResult
}

// FleetQuery is the single query path for all device filtering.
// REST API, workflow dispatch, and future Web UI all use this interface.
// No duplicate filtering logic elsewhere.
type FleetQuery interface {
	// Search returns the stewards that match the filter.
	Search(ctx context.Context, filter Filter) ([]StewardResult, error)
	// Resolve is Search for a caller that reports the stewards left out because their DNA
	// or their tags could not be read.
	Resolve(ctx context.Context, filter Filter) (Selection, error)
	Count(ctx context.Context, filter Filter) (int, error)
}

// Reachable reports whether a steward with this fleet status can still receive an
// action or apply a declaration. The fleet keeps the records of a revoked steward
// (permanently denied re-entry) and of a deregistered one (it comes back only as a new
// registration, never as this record) for audit; neither is reached. Every other status
// is reachable, because the steward can return and then acts on what waits for it: lost
// (re-registers), archived and dormant (registration refresh) and tampered (an operator
// restore ends it).
//
// A FleetQuery does not apply this rule: reads show retired stewards too. Whatever takes
// its targets from a query to act on them applies it first (OnlyReachable).
func Reachable(status string) bool {
	switch business.StewardStatus(status) {
	case business.StewardStatusDeregistered, business.StewardStatusRevoked:
		return false
	default:
		return true
	}
}

// OnlyReachable returns the stewards an action can target (Reachable), in order. The
// given slice is not changed.
func OnlyReachable(stewards []StewardResult) []StewardResult {
	reached := make([]StewardResult, 0, len(stewards))
	for _, st := range stewards {
		if Reachable(st.Status) {
			reached = append(reached, st)
		}
	}
	return reached
}
