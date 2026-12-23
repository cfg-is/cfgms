// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package fleet

import (
	"context"
	"time"

	commonpb "github.com/cfgis/cfgms/api/proto/common"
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
}

// FleetQuery is the single query path for all device filtering.
// REST API, workflow dispatch, and future Web UI all use this interface.
// No duplicate filtering logic elsewhere.
type FleetQuery interface {
	Search(ctx context.Context, filter Filter) ([]StewardResult, error)
	Count(ctx context.Context, filter Filter) (int, error)
}
