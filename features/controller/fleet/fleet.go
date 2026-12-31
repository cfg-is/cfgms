// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package fleet

import (
	"context"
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

	// Live reports that the steward counts as online (service.StewardInfo.Live). Only
	// cluster reconciliation sets and reads it.
	Live bool
}

// StewardProvider is the source of steward data for fleet queries.
type StewardProvider interface {
	GetAllStewards() []StewardData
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
}

// Selection is the answer of a fleet query with the stewards it could not decide.
type Selection struct {
	// Stewards match the filter.
	Stewards []StewardResult
	// Undecided stewards do not match by what is known of them, and may match by their DNA,
	// which could not be read (DNAUnread). Every term of the filter that needs no DNA
	// matches them, so each is in the tenant scope of the filter.
	Undecided []StewardResult
}

// FleetQuery is the single query path for all device filtering.
// REST API, workflow dispatch, and future Web UI all use this interface.
// No duplicate filtering logic elsewhere.
type FleetQuery interface {
	// Search returns the stewards that match the filter.
	Search(ctx context.Context, filter Filter) ([]StewardResult, error)
	// Resolve is Search for a caller that reports the stewards left out because their DNA
	// could not be read.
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
